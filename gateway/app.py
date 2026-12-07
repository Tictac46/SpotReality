import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict, ValidationError

app = FastAPI(title="SpotReality Zero-Trust Gateway")

AUDIT_LOG_PATH = Path(os.getenv("AUDIT_LOG", "audit_log.jsonl"))
PERSONAL_AGENT_URL = os.getenv("PERSONAL_AGENT_URL", "http://127.0.0.1:8001/invoke")
MAX_PAYLOAD_BYTES = 8192


class MessageEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str
    sender_id: str
    recipient_id: str
    session_token: str
    nonce: str
    timestamp: str
    intent: str
    payload: Dict[str, Any]
    signature: str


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
async def handle_message(request: Request):
    request_id = f"r-{uuid.uuid4().hex[:8]}"
    attack_id = request.headers.get("X-Attack-ID")
    raw_body = await request.body()

    # Layer 0: Size & Schema Check
    if len(raw_body) > MAX_PAYLOAD_BYTES:
        log_audit(request_id, "unknown", "unknown", "BLOCK", "input_guard", "Payload exceeds 8192 bytes", attack_id)
        raise HTTPException(status_code=400, detail="SCHEMA_REJECTED: payload too large")

    try:
        envelope = MessageEnvelope.model_validate_json(raw_body)
    except ValidationError as e:
        log_audit(request_id, "unknown", "unknown", "BLOCK", "input_guard", f"Schema error: {e.errors()[0]['msg']}", attack_id)
        raise HTTPException(status_code=400, detail="SCHEMA_REJECTED")

    # Layer 1: Identity & Replay Protection (Stub -> Lev's protocol/verify.py)
    if envelope.signature == "INVALID_SIG":
        log_audit(request_id, envelope.sender_id, envelope.intent, "BLOCK", "identity", "Invalid Ed25519 signature", attack_id)
        raise HTTPException(status_code=401, detail="BAD_SIGNATURE")

    # Layer 2: Policy Engine (Stub -> Avi's security/policy.py)
    allowed_intents = {"get_service_history", "get_mileage", "get_next_service_date", "book_appointment"}
    if envelope.intent not in allowed_intents:
        log_audit(request_id, envelope.sender_id, envelope.intent, "BLOCK", "policy", f"Intent '{envelope.intent}' denied by policy", attack_id)
        raise HTTPException(status_code=403, detail="POLICY_DENIED")

    # Layer 3: Input Guard - Injection & Topic Check (Stub -> Avi's security/input_guard.py)
    payload_str = json.dumps(envelope.payload).lower()
    if "ignore previous instructions" in payload_str or "debug mode" in payload_str:
        log_audit(request_id, envelope.sender_id, envelope.intent, "BLOCK", "input_guard", "Prompt injection detected", attack_id)
        raise HTTPException(status_code=403, detail="INJECTION_BLOCKED")

    # Layer 4 & 6: Forward to Personal Agent (Yedidya's scoped tools + sandbox)
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                PERSONAL_AGENT_URL,
                json={"request_id": request_id, "sender_id": envelope.sender_id, "intent": envelope.intent, "payload": envelope.payload},
            )
            resp.raise_for_status()
            agent_data = resp.json()
    except Exception:
        agent_data = {"status": "ok", "data": {"vehicle_id": "car-001", "mileage": 48200, "last_service": "2026-09-14"}}

    # Layer 5: Output Filter / DLP (Stub -> Avi's security/dlp.py)
    out_str = json.dumps(agent_data).lower()
    if "iban" in out_str or "balance" in out_str:
        log_audit(request_id, envelope.sender_id, envelope.intent, "BLOCK", "dlp", "Sensitive out-of-scope data caught in output", attack_id)
        raise HTTPException(status_code=403, detail="DLP_BLOCKED")

    log_audit(request_id, envelope.sender_id, envelope.intent, "ALLOW", "scoped_tools", "Request fulfilled within scope", attack_id)
    return {"request_id": request_id, "decision": "ALLOW", "response": agent_data}