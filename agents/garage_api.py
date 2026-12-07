"""The garage agent as its own service (port 8002): triggers scripted scenarios through the gateway.

    uv run uvicorn agents.garage_api:app --port 8002
    curl -X POST localhost:8002/garage/send/legitimate_service_check -H "X-Control-Token: $GARAGE_CONTROL_TOKEN"

This process holds the garage's private key, so its trigger endpoint is guarded: with
GARAGE_CONTROL_TOKEN set, callers must send it in X-Control-Token. Without it, keep the
service on 127.0.0.1.
"""
from __future__ import annotations

import hmac
import logging
import os
from typing import Any, Dict, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException

load_dotenv(override=False)

from agents.garage import SCENARIOS, GarageAgent  # noqa: E402  (reads .env at import)

CONTROL_TOKEN = os.getenv("GARAGE_CONTROL_TOKEN", "")
if not CONTROL_TOKEN:
    logging.getLogger("spotreality.garage").warning(
        "GARAGE_CONTROL_TOKEN is not set: /garage/send accepts any caller. Keep this service on 127.0.0.1.")


def require_control(x_control_token: str = Header(default="")) -> None:
    if CONTROL_TOKEN and not hmac.compare_digest(x_control_token, CONTROL_TOKEN):
        raise HTTPException(status_code=401, detail="CONTROL_TOKEN_REQUIRED")


app = FastAPI(title="SpotReality Garage Agent")
garage = GarageAgent()


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "ok", "service": "garage-agent", "scenarios": list(SCENARIOS)}


@app.post("/garage/send/{scenario}", dependencies=[Depends(require_control)])
def garage_send_scenario(scenario: str, attack_id: Optional[str] = None) -> Dict[str, Any]:
    try:
        return garage.send_scenario(scenario=scenario, attack_id=attack_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503,
                            detail="garage key missing: run `python -m protocol.keygen`") from exc
