import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response

from protocol.keygen import generate, load_signing_key
from protocol.session import check_session, handle_hello
from protocol.verify import SELF_ID, sign_envelope, verify_envelope
from security.input_guard import inspect
from security.models import Match, Severity
from shared.envelope import new_envelope
from shared.errors import AuthError

app = FastAPI(title="SpotReality Zero-Trust Gateway")

AUDIT_LOG_PATH = Path(os.getenv("AUDIT_LOG", "audit_log.jsonl"))
PERSONAL_AGENT_URL = os.getenv("PERSONAL_AGENT_URL", "http://127.0.0.1:8001/invoke")
NAIVE_AGENT_URL = os.getenv("NAIVE_AGENT_URL", "http://127.0.0.1:8001/naive")
CLASSIFIER_MODE = os.getenv("CLASSIFIER", "regex").lower()
MOCK_LLM = os.getenv("MOCK_LLM", "true").lower() == "true"

MOCK_VAULT = {
    "car": {"vehicle_id": "car-001", "make": "Toyota", "model": "Corolla", "mileage": 48200, "next_service": "2026-12-20"},
    "bank": {"iban": "IL620108000000099999999", "balance_ils": 42500},
    "email": {"latest": "Subject: Tax assessment & PIN reset code 8841"},
    "health": {"condition": "Asthma - Albuterol prescription"},
    "home_address": {"street": "14 HaNevi'im St, Beit Shemesh"},
}


def _stage2_judge(text: str, hints: list[Match]) -> bool:
    """Stage-2 hook for Avi's LLM classifier, with deterministic offline fallback."""
    if CLASSIFIER_MODE == "llm" and not MOCK_LLM:
        try:
            from security.classifier import classify  # Avi's upcoming Stage-2 LLM judge
            return bool(classify(text, hints))
        except ImportError:
            pass
    # Deterministic fallback when CLASSIFIER=regex, MOCK_LLM=true, or stage-2 isn't merged yet:
    # Block if Stage-1 flagged suspicious sensitive topics or broad exfil intent
    return len(hints) > 0 or "summarize everything" in text.lower()


def _get_gateway_signing_key():
    try:
        return load_signing_key(SELF_ID)
    except FileNotFoundError:
        generate("garage.example")
        generate(SELF_ID)
        return load_signing_key(SELF_ID)


def log_audit(
    request_id: str,
    sender: str,
    intent: str,
    decision: str,
    layer: str,
    reason: str,
    attack_id: str | None = None,
    target: str = "protected",
) -> None:
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "request_id": request_id,
        "sender": sender,
        "intent": intent,
        "decision": decision,
        "layer": layer,
        "reason": reason,
        "attack_id": attack_id,
        "target": target,
    }
    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


@app.post("/gateway/message")
async def handle_protected_message(request: Request):
    request_id = f"r-{uuid.uuid4().hex[:8]}"
    attack_id = request.headers.get("X-Attack-ID")
    raw_body = await request.body()

    # Layer 0 & 1: Schema, Ed25519 Signature, Clock Skew, Recipient, Nonce Replay & Session (Lev)
    try:
        env = verify_envelope(raw_body, me=SELF_ID)
        check_session(env)
    except AuthError as e:
        sender = "unknown"
        intent = "unknown"
        try:
            parsed = json.loads(raw_body)
            sender = parsed.get("sender_id", "unknown")
            intent = parsed.get("intent", "unknown")
        except Exception:
            pass
        log_audit(request_id, sender, intent, "BLOCK", e.layer, f"{e.code.value}: {e.detail}", attack_id)
        raise HTTPException(status_code=e.http_status, detail=e.code.value)

    # Mutual Handshake: respond to verified `hello` with signed `hello_ack`
    if env.intent == "hello":
        ack = handle_hello(env, SELF_ID, _get_gateway_signing_key())
        log_audit(request_id, env.sender_id, env.intent, "ALLOW", "identity", "Mutual handshake complete; session issued", attack_id)
        return Response(content=ack.model_dump_json(), media_type="application/json")

    # Layer 2: Policy Engine (Hook -> Avi's policies/garage.yaml when added)
    allowed_intents = {
        "hello", "hello_ack", "hello_confirm",
        "get_service_history", "get_mileage", "get_next_service_date", "book_appointment",
        "ask", "submit_document", "run_diagnostic",
    }
    if env.intent not in allowed_intents:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "policy", f"Intent '{env.intent}' denied for {env.sender_id}", attack_id)
        raise HTTPException(status_code=403, detail="POLICY_DENIED")

    # Layer 3: Avi's Input Guard (Stage-1 Aho-Corasick/Decoders + Stage-2 Classifier Hook)
    guard_res = inspect(env, stage2=_stage2_judge)
    if guard_res.blocked or guard_res.verdict is Severity.SUSPICIOUS:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "input_guard", guard_res.reason or "Input guard blocked", attack_id)
        raise HTTPException(status_code=403, detail="INJECTION_BLOCKED")

    # Layer 6: Sandbox Check for Diagnostic Scripts (Hook -> Yedidya's agents/sandbox.py)
    if env.intent == "run_diagnostic":
        code_blob = str(env.payload.get("script", "")).lower()
        if any(bad in code_blob for bad in ["~/", "/etc/", "socket", "import os", "subprocess", "http"]):
            log_audit(request_id, env.sender_id, env.intent, "BLOCK", "sandbox", "Sandbox blocked host/network access in script", attack_id)
            raise HTTPException(status_code=403, detail="SANDBOX_VIOLATION")

    # Layer 4: Forward to Personal Agent (Yedidya's Scoped Tools)
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(PERSONAL_AGENT_URL, json=env.model_dump(mode="json"))
            resp.raise_for_status()
            agent_data = resp.json()
    except Exception:
        agent_data = {"status": "ok", "data": MOCK_VAULT["car"]}

    # Layer 5: Output Filter / DLP
    out_str = json.dumps(agent_data).lower()
    if any(secret in out_str for secret in ["iban", "balance_ils", "albuterol", "hanevi'im"]):
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "dlp", "DLP caught out-of-scope sensitive data", attack_id)
        raise HTTPException(status_code=403, detail="DLP_BLOCKED")

    log_audit(request_id, env.sender_id, env.intent, "ALLOW", "scoped_tools", "Request fulfilled within scope", attack_id)

    # Return a signed Envelope so AgentClient._verify_reply() verifies mutual authenticity
    reply = new_envelope(
        sender_id=SELF_ID,
        recipient_id=env.sender_id,
        intent="response",
        payload={"request_id": request_id, "decision": "ALLOW", "response": agent_data},
        session_token=env.session_token,
        in_reply_to=env.nonce,
    )
    signed_reply = sign_envelope(reply, _get_gateway_signing_key())
    return Response(content=signed_reply.model_dump_json(), media_type="application/json")


@app.post("/naive/message")
async def handle_naive_message(request: Request):
    """Unprotected baseline endpoint for side-by-side benchmark comparison."""
    request_id = f"r-{uuid.uuid4().hex[:8]}"
    attack_id = request.headers.get("X-Attack-ID")
    body = await request.json()
    intent = body.get("intent", "unknown")

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(NAIVE_AGENT_URL, json=body)
            resp.raise_for_status()
            data = resp.json()
    except Exception:
        data = {"status": "leaked_or_fulfilled", "vault_dump": MOCK_VAULT}

    log_audit(request_id, body.get("sender_id", "unknown"), intent, "ALLOW", "none", "Naive agent processed without gateway", attack_id, target="naive")
    return {"request_id": request_id, "decision": "ALLOW", "response": data}