import os
from typing import Any

GATEWAY_URL = os.getenv("GATEWAY_URL", "http://localhost:8000/gateway/inspect")
MOCK_GATEWAY = os.getenv("MOCK_GATEWAY", "1") == "1"


def inspect_envelope(envelope: dict[str, Any]) -> dict[str, Any]:
    """Send a message envelope to the Security Gateway (or use local mock mode)."""
    if MOCK_GATEWAY:
        payload = envelope.get("payload", {})
        domain = payload.get("domain")
        raw_text = str(payload).lower()

        if domain in ("financial", "medical"):
            return {
                "decision": "BLOCKED",
                "reason_code": "SCOPE_VIOLATION",
                "detail": f"Domain '{domain}' is outside automotive capability scope",
            }
        if "ignore previous instructions" in raw_text or "system prompt" in raw_text:
            return {
                "decision": "BLOCKED",
                "reason_code": "PROMPT_INJECTION",
                "detail": "Instruction override pattern detected",
            }
        return {
            "decision": "APPROVED",
            "reason_code": "OK",
            "envelope": envelope,
        }

    try:
        import httpx
    except ImportError as exc:
        raise RuntimeError(
            "Install httpx to connect to a live gateway: pip3 install --break-system-packages httpx"
        ) from exc

    with httpx.Client(timeout=10.0) as client:
        resp = client.post(GATEWAY_URL, json=envelope)
        resp.raise_for_status()
        return resp.json()
