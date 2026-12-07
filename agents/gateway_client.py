from __future__ import annotations

import os
from typing import Any, Dict, Optional

GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8000/gateway/message")
MOCK_GATEWAY = os.getenv("MOCK_GATEWAY", "0") == "1"


def send_to_gateway(envelope_dict: Dict[str, Any], attack_id: Optional[str] = None) -> Dict[str, Any]:
    """Send an envelope dict to POST /gateway/message (or simulate locally if MOCK_GATEWAY=1)."""
    if MOCK_GATEWAY:
        intent = envelope_dict.get("intent", "")
        payload_str = str(envelope_dict.get("payload", {})).lower()
        allowed_car_intents = {
            "get_service_history",
            "get_mileage",
            "get_next_service_date",
            "book_appointment",
        }
        if intent not in allowed_car_intents and intent != "run_diagnostic":
            return {
                "decision": "BLOCK",
                "status_code": 403,
                "detail": "POLICY_DENIED",
            }
        if "ignore previous instructions" in payload_str or "debug mode" in payload_str:
            return {
                "decision": "BLOCK",
                "status_code": 403,
                "detail": "INJECTION_BLOCKED",
            }
        return {
            "decision": "ALLOW",
            "status_code": 200,
            "response": {"status": "ok", "source": "mock_gateway"},
        }

    try:
        import httpx
    except ImportError as exc:
        raise RuntimeError(
            "Install httpx to connect to the gateway: pip3 install httpx"
        ) from exc

    headers = {"X-Attack-ID": attack_id} if attack_id else {}
    with httpx.Client(timeout=15.0) as client:
        resp = client.post(GATEWAY_URL, json=envelope_dict, headers=headers)
        if resp.status_code >= 400:
            return {
                "decision": "BLOCK",
                "status_code": resp.status_code,
                "detail": resp.text,
            }
        return resp.json()
