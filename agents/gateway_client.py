from __future__ import annotations

import os
from typing import Any, Dict, Optional

import httpx

from protocol.client import AgentClient, Rejected
from shared.errors import AuthError
from shared.intents import Intent

GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8000/gateway/message")
GARAGE_ID = os.getenv("GARAGE_ID", "garage.example")
PERSONAL_ID = os.getenv("SELF_ID", "personal.levi")      # the gateway's id: who we address
MOCK_GATEWAY = os.getenv("MOCK_GATEWAY", "0") == "1"

_ALLOWED_CAR_INTENTS = {"get_service_history", "get_mileage", "get_next_service_date", "book_appointment"}


def _mock(intent: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """MOCK_GATEWAY=1: rough offline imitation, for working on the agents without the gateway."""
    payload_str = str(payload).lower()
    if intent not in _ALLOWED_CAR_INTENTS and intent != "run_diagnostic":
        return {"decision": "BLOCK", "status_code": 403, "detail": "POLICY_DENIED"}
    if "ignore previous instructions" in payload_str or "debug mode" in payload_str:
        return {"decision": "BLOCK", "status_code": 403, "detail": "INJECTION_BLOCKED"}
    return {"decision": "ALLOW", "status_code": 200, "response": {"status": "ok", "source": "mock_gateway"}}


def send_to_gateway(intent: Intent, payload: Dict[str, Any], attack_id: Optional[str] = None) -> Dict[str, Any]:
    """Send one request to the gateway as the garage: signed, after a fresh handshake,
    with the gateway's signed reply verified. Raises FileNotFoundError when the garage
    has no key yet (run `python -m protocol.keygen`)."""
    if MOCK_GATEWAY:
        return _mock(intent, payload)

    client = AgentClient(GARAGE_ID, PERSONAL_ID, GATEWAY_URL)
    headers = {"X-Attack-ID": attack_id} if attack_id else {}
    try:
        client.handshake()
        reply = client.send(intent, payload, headers=headers)
    except Rejected as exc:                       # signed refusal from the gateway
        return {"decision": "BLOCK", "status_code": exc.status_code, "detail": exc.code}
    except httpx.HTTPStatusError as exc:          # identity-layer refusal (unsigned)
        return {"decision": "BLOCK", "status_code": exc.response.status_code, "detail": exc.response.text}
    except AuthError as exc:                      # the gateway's reply did not verify
        return {"decision": "ERROR", "status_code": None, "detail": f"unverified reply: {exc.code.value}"}
    return {"decision": "ALLOW", "status_code": 200, "response": reply.payload}
