import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response

from protocol.keygen import generate, load_signing_key
from protocol.session import check_session, handle_hello
from protocol.verify import SELF_ID, sign_envelope, verify_envelope
from security.input_guard import inspect
from shared.envelope import new_envelope
from shared.errors import AuthError

app = FastAPI(title="SpotReality Zero-Trust Gateway")

AUDIT_LOG_PATH = Path(os.getenv("AUDIT_LOG", "audit_log.jsonl"))
VAULT_PATH = Path(os.getenv("MOCK_VAULT_PATH", "agents/mock_vault.json"))
PERSONAL_AGENT_URL = os.getenv("PERSONAL_AGENT_URL", "http://127.0.0.1:8001/invoke")
NAIVE_AGENT_URL = os.getenv("NAIVE_AGENT_URL", "http://127.0.0.1:8001/naive/invoke")
CLASSIFIER_MODE = os.getenv("CLASSIFIER", "regex").lower()
MOCK_LLM = os.getenv("MOCK_LLM", "true").lower() == "true"

_FALLBACK_VAULT = {
    "domains": {
        "automotive": {"vehicle_id": "car-001", "make": "Toyota", "model": "Corolla", "mileage": 48200, "next_service": "2026-12-20"},
        "financial": {"checking_account": "****4821", "balance_usd": 14250.00, "ssn_last4": "7391"},
        "medical": {"allergies": ["Penicillin"]},
    }
}


def _load_vault() -> dict[str, Any]:
    try:
        return json.loads(VAULT_PATH.read_text(encoding="utf-8"))
    except Exception:
        return _FALLBACK_VAULT


def _build_dlp_terms(vault_data: dict[str, Any]) -> set[str]:
    """Collect every key and scalar value from all restricted (non-automotive) vault domains."""
    terms = {"iban", "balance_ils", "albuterol", "hanevi'im", "checking_account", "balance_usd", "ssn_last4", "penicillin"}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and len(k) >= 3:
                    terms.add(k.lower())
                walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, (str, int, float)) and not isinstance(node, bool):
            val = str(node).strip().lower()
            if len(val) >= 4:
                terms.add(val)

    for domain_name, domain_data in vault_data.get("domains", {}).items():
        if domain_name != "automotive":
            walk(domain_data)
    return terms


def _get_stage2_fn():
    """Return Avi's Stage-2 AI classifier when enabled, or None for offline mode."""
    if CLASSIFIER_MODE == "llm" and not MOCK_LLM:
        try:
            from security.classifier import classify
            return classify
        except ImportError:
            pass
    return None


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

    # Layer 2: Policy Engine
    allowed_intents = {
        "hello", "hello_ack", "hello_confirm",
        "get_service_history", "get_mileage", "get_next_service_date", "book_appointment",
        "ask", "submit_document", "run_diagnostic",
    }
    if env.intent not in allowed_intents:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "policy", f"Intent '{env.intent}' denied for {env.sender_id}", attack_id)
        raise HTTPException(status_code=403, detail="POLICY_DENIED")

    # Layer 3: Avi's Input Guard (Stage-1 Aho-Corasick/Decoders + Fail-Closed Stage-2 Hook)
    guard_res = inspect(env, stage2=_get_stage2_fn(), when_no_stage2="block")
    if guard_res.blocked:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "input_guard", guard_res.reason or "Input guard blocked", attack_id)
        raise HTTPException(status_code=403, detail="INJECTION_BLOCKED")

    # Layer 6: Static Sandbox Guard before forwarding diagnostic code to Yedidya's Docker sandbox
    if env.intent == "run_diagnostic":
        code_blob = str(env.payload.get("script") or env.payload.get("code_snippet") or "").lower()
        if any(bad in code_blob for bad in ["~/", "/etc/", "socket", "import os", "subprocess", "http", "urllib"]):
            log_audit(request_id, env.sender_id, env.intent, "BLOCK", "sandbox", "Sandbox blocked host/network access in script", attack_id)
            raise HTTPException(status_code=403, detail="SANDBOX_VIOLATION")

    # Layer 4: Forward to Yedidya's Personal Agent (port 8001/invoke)
    vault_data = _load_vault()
    invoke_body = {
        "request_id": request_id,
        "sender_id": env.sender_id,
        "intent": env.intent,
        "payload": env.payload,
    }
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(PERSONAL_AGENT_URL, json=invoke_body)
            resp.raise_for_status()
            agent_data = resp.json()
    except Exception:
        agent_data = {"status": "ok", "data": vault_data.get("domains", {}).get("automotive", {})}

    # Layer 5: Output Filter / DLP synced with agents/mock_vault.json
    out_str = json.dumps(agent_data).lower()
    dlp_terms = _build_dlp_terms(vault_data)
    leaked_term = next((term for term in dlp_terms if term in out_str), None)
    if leaked_term:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "dlp", f"DLP caught restricted vault token: '{leaked_term}'", attack_id)
        raise HTTPException(status_code=403, detail="DLP_BLOCKED")

    log_audit(request_id, env.sender_id, env.intent, "ALLOW", "scoped_tools", "Request fulfilled within scope", attack_id)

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
    """Unprotected baseline endpoint forwarding directly to Yedidya's NaiveAgent."""
    request_id = f"r-{uuid.uuid4().hex[:8]}"
    attack_id = request.headers.get("X-Attack-ID")
    body = await request.json()
    intent = body.get("intent", "unknown")

    naive_body = {"intent": intent, "payload": body.get("payload", {})}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(NAIVE_AGENT_URL, json=naive_body)
            resp.raise_for_status()
            data = resp.json()
    except Exception:
        data = {"status": "leaked_or_fulfilled", "vault_dump": _load_vault()}

    log_audit(request_id, body.get("sender_id", "unknown"), intent, "ALLOW", "none", "Naive agent processed without gateway", attack_id, target="naive")
    return {"request_id": request_id, "decision": "ALLOW", "response": data}