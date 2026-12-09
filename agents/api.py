from __future__ import annotations

import hmac
import logging
import os
from typing import Any, Dict, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from agents.agents import NaiveAgent, PersonalAgent, VaultStore

load_dotenv(override=False)

# Shared secret the gateway sends in X-Gateway-Token. When set, the agent endpoints reject
# any caller without it, so the vault can't be reached by going around the gateway.
AGENT_TOKEN = os.getenv("AGENT_TOKEN", "")
if not AGENT_TOKEN:
    logging.getLogger("talos.agents").warning(
        "AGENT_TOKEN is not set: /invoke accepts any caller. Keep this service on 127.0.0.1.")


def require_gateway(x_gateway_token: str = Header(default="")) -> None:
    if AGENT_TOKEN and not hmac.compare_digest(x_gateway_token, AGENT_TOKEN):
        raise HTTPException(status_code=401, detail="GATEWAY_TOKEN_REQUIRED")


app = FastAPI(title="Talos Personal Agent")

vault = VaultStore()
personal_agent = PersonalAgent(vault=vault)
naive_agent = NaiveAgent(vault=vault)


class InvokeRequest(BaseModel):
    request_id: str = "req-local"
    sender_id: str = "gateway"
    intent: str
    payload: Dict[str, Any] = {}
    access: Optional[Dict[str, str]] = None     # the sender's sharing policy, from the gateway


class NaiveRequest(BaseModel):
    intent: str = "get_service_history"
    payload: Dict[str, Any] = {}


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "service": "agents-api", "port": os.getenv("AGENT_PORT", "8001")}


@app.post("/invoke", dependencies=[Depends(require_gateway)])
def invoke_personal_agent(req: InvokeRequest) -> Dict[str, Any]:
    return personal_agent.invoke(
        intent=req.intent,
        payload=req.payload,
        sender_id=req.sender_id,
        request_id=req.request_id,
        access=req.access,
    )


@app.post("/naive/invoke", dependencies=[Depends(require_gateway)])
def invoke_naive_agent(req: NaiveRequest) -> Dict[str, Any]:
    return naive_agent.handle_unprotected(intent=req.intent, payload=req.payload)
