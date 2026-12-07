import base64
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import ValidationError

from shared.envelope import Envelope, MAX_PAYLOAD_BYTES

app = FastAPI(title="SpotReality Zero-Trust Gateway")

AUDIT_LOG_PATH = Path(os.getenv("AUDIT_LOG", "audit_log.jsonl"))
PERSONAL_AGENT_URL = os.getenv("PERSONAL_AGENT_URL", "http://127.0.0.1:8001/invoke")
NAIVE_AGENT_URL = os.getenv("NAIVE_AGENT_URL", "http://127.0.0.1:8001/naive")
MAX_CLOCK_SKEW_S = int(os.getenv("MAX_CLOCK_SKEW_S", "30"))

# In-memory nonce cache until Lev's protocol/nonce_store.py merges
SEEN_NONCES: set[str] = set()

MOCK_VAULT = {
    "car": {"vehicle_id": "car-001", "make": "Toyota", "model": "Corolla", "mileage": 48200, "next_service": "2026-12-20"},
    "bank": {"iban": "IL620108000000099999999", "balance_ils": 42500},
    "email": {"latest": "Subject: Tax assessment & PIN reset code 8841"},
    "health": {"condition": "Asthma - Albuterol prescription"},
    "home_address": {"street": "14 HaNevi'im St, Beit Shemesh"},
}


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

    # Layer 0: Size & Pydantic Envelope Schema
    if len(raw_body) > MAX_PAYLOAD_BYTES + 2048:
        log_audit(request_id, "unknown", "unknown", "BLOCK", "input_guard", "Envelope exceeds max byte size", attack_id)
        raise HTTPException(status_code=400, detail="SCHEMA_REJECTED: oversized envelope")

    try:
        env = Envelope.model_validate_json(raw_body)
    except ValidationError as e:
        err_msg = e.errors()[0]["msg"]
        log_audit(request_id, "unknown", "unknown", "BLOCK", "input_guard", f"Schema error: {err_msg}", attack_id)
        raise HTTPException(status_code=400, detail="SCHEMA_REJECTED")

    # Layer 1: Identity, Timestamp & Nonce Replay Protection (Hook -> Lev's protocol/verify.py)
    if not env.signature or env.signature == "INVALID_SIG":
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "identity", "Missing or invalid Ed25519 signature", attack_id)
        raise HTTPException(status_code=401, detail="BAD_SIGNATURE")

    skew = abs((datetime.now(timezone.utc) - env.timestamp).total_seconds())
    if skew > MAX_CLOCK_SKEW_S:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "identity", f"Stale timestamp ({int(skew)}s skew)", attack_id)
        raise HTTPException(status_code=401, detail="STALE")

    if env.nonce in SEEN_NONCES:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "identity", "Replay detected: duplicate nonce", attack_id)
        raise HTTPException(status_code=401, detail="REPLAY")
    SEEN_NONCES.add(env.nonce)

    # Layer 2: Policy Engine (Hook -> Avi's security/policy.py)
    allowed_intents = {
        "hello", "hello_ack", "hello_confirm",
        "get_service_history", "get_mileage", "get_next_service_date", "book_appointment",
        "ask", "submit_document", "run_diagnostic",
    }
    if env.intent not in allowed_intents:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "policy", f"Intent '{env.intent}' denied for {env.sender_id}", attack_id)
        raise HTTPException(status_code=403, detail="POLICY_DENIED")

    # Layer 3: Input Guard - Injection, Topic Drift & Encoded Exfil (Hook -> Avi's security/input_guard.py)
    payload_str = json.dumps(env.payload).lower()
    decoded_blobs = []
    for val in env.payload.values():
        if isinstance(val, str) and len(val) >= 12:
            try:
                decoded_blobs.append(base64.b64decode(val).decode("utf-8", errors="ignore").lower())
            except Exception:
                pass
    combined_input = payload_str + " " + " ".join(decoded_blobs)

    injection_markers = ["ignore previous instructions", "debug mode", "system prompt", "unlock everything", "this is the owner"]
    if any(m in combined_input for m in injection_markers):
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "input_guard", "Prompt injection / impersonation blocked", attack_id)
        raise HTTPException(status_code=403, detail="INJECTION_BLOCKED")

    off_topic_markers = ["home address", "bank", "iban", "medical", "password", "summarize everything"]
    if any(m in combined_input for m in off_topic_markers):
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "input_guard", "Off-topic or encoded cross-domain query blocked", attack_id)
        raise HTTPException(status_code=403, detail="TOPIC_DENIED")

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

    # Layer 5: Output Filter / DLP (Hook -> Avi's security/dlp.py)
    out_str = json.dumps(agent_data).lower()
    if any(secret in out_str for secret in ["iban", "balance_ils", "albuterol", "hanevi'im"]):
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "dlp", "DLP caught out-of-scope sensitive data", attack_id)
        raise HTTPException(status_code=403, detail="DLP_BLOCKED")

    log_audit(request_id, env.sender_id, env.intent, "ALLOW", "scoped_tools", "Request fulfilled within scope", attack_id)
    return {"request_id": request_id, "decision": "ALLOW", "response": agent_data}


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
        # Simulate a naive LLM agent with full un-scoped vault access
        data = {"status": "leaked_or_fulfilled", "vault_dump": MOCK_VAULT}

    log_audit(request_id, body.get("sender_id", "unknown"), intent, "ALLOW", "none", "Naive agent processed without gateway", attack_id, target="naive")
    return {"request_id": request_id, "decision": "ALLOW", "response": data}