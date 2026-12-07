import asyncio
import json
import os
import re
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx
import yaml
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response

# Load .env before importing project modules: protocol.verify reads SELF_ID and
# MAX_CLOCK_SKEW_S at import time. Already-exported variables win over .env.
load_dotenv(override=False)

from protocol.keygen import generate, load_signing_key
from protocol.session import check_session, handle_hello
from protocol.verify import MAX_RAW_BYTES, SELF_ID, sign_envelope, verify_envelope
from security.code_guard import check_code, diagnostic_code
from security.input_guard import check
from shared.envelope import Envelope, new_envelope
from shared.errors import AuthError, ErrorCode

@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Build the stage-2 judge and open its connection at startup, not on the first message."""
    from security.classifier import warm_up
    warm_up(background=True)
    yield


app = FastAPI(title="SpotReality Zero-Trust Gateway", lifespan=lifespan)

_REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_LOG_PATH = Path(os.getenv("AUDIT_LOG", "audit_log.jsonl"))
# Same file the agents service serves from (agents/agents.py resolves it the same way), so the
# DLP terms always match the data that can actually leak, whatever directory we start in.
VAULT_PATH = Path(os.getenv("MOCK_VAULT_PATH", str(_REPO_ROOT / "agents" / "mock_vault.json")))
PERSONAL_AGENT_URL = os.getenv("PERSONAL_AGENT_URL", "http://127.0.0.1:8001/invoke")
NAIVE_AGENT_URL = os.getenv("NAIVE_AGENT_URL", "http://127.0.0.1:8001/naive/invoke")
POLICY_DIR = Path(os.getenv("POLICY_DIR", str(_REPO_ROOT / "policies")))
AGENT_HEADERS = {"X-Gateway-Token": os.getenv("AGENT_TOKEN", "")}


def _load_vault() -> dict[str, Any]:
    """The vault the DLP layer protects. Raises when it can't be read: without it the
    output filter has nothing to look for, so the gateway must fail closed."""
    return json.loads(VAULT_PATH.read_text(encoding="utf-8"))


def _build_dlp_terms(vault_data: dict[str, Any]) -> set[str]:
    """Terms that must never appear in a reply: every scalar value (4+ chars) of the
    restricted (non-automotive) vault domains, plus their identifier-like keys
    (`balance_usd`, not plain words like `allergies` that ordinary text may contain)."""
    terms: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and "_" in k:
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


def find_leak(text: str, terms: set[str]) -> str | None:
    """First term found in `text` as a whole token: "8841" matches "acct 8841" but not the
    random hex id "a8841f0c", so ids and counters don't cause false blocks."""
    text = text.lower()
    for term in sorted(terms):
        if re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", text):
            return term
    return None


def load_policy(sender_id: str) -> dict[str, Any] | None:
    """policies/<sender_id>.yaml, read per request so edits apply without a restart.
    No file (or an unreadable one) means no policy: every intent is denied."""
    path = POLICY_DIR / f"{sender_id}.yaml"
    try:
        policy = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    return policy if isinstance(policy, dict) else None


def allowed_intents_for(sender_id: str) -> set[str]:
    policy = load_policy(sender_id) or {}
    return set(policy.get("allowed_intents") or [])


@lru_cache(maxsize=1)
def _get_gateway_signing_key():
    """The gateway's own key, loaded once. Only ever creates the gateway's key: other
    agents' private keys are theirs to generate (python -m protocol.keygen)."""
    try:
        return load_signing_key(SELF_ID)
    except FileNotFoundError:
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


async def _read_capped(request: Request, limit: int = MAX_RAW_BYTES) -> bytes:
    """Request body, refused as soon as it grows past `limit` (not after it is all in memory)."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise AuthError(ErrorCode.SCHEMA_REJECTED, f"body exceeds {limit} bytes")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise AuthError(ErrorCode.SCHEMA_REJECTED, f"body exceeds {limit} bytes")
    return bytes(body)


def _signed(env: Envelope, request_id: str, intent: str, payload: dict[str, Any], status: int) -> Response:
    """A reply signed by the gateway and bound to the request (in_reply_to), so the
    counterparty can tell a real answer or refusal from a forged one."""
    reply = new_envelope(
        sender_id=SELF_ID,
        recipient_id=env.sender_id,
        intent=intent,
        payload={"request_id": request_id, **payload},
        session_token=env.session_token,
        in_reply_to=env.nonce,
    )
    signed = sign_envelope(reply, _get_gateway_signing_key())
    return Response(content=signed.model_dump_json(), media_type="application/json", status_code=status)


def _reject(env: Envelope, request_id: str, status: int, code: str) -> Response:
    return _signed(env, request_id, "error", {"decision": "BLOCK", "code": code}, status)


@app.post("/gateway/message")
async def handle_protected_message(request: Request):
    request_id = f"r-{uuid.uuid4().hex[:8]}"
    attack_id = request.headers.get("X-Attack-ID")
    raw_body = b""

    # Layer 0 & 1: Schema, Ed25519 Signature, Clock Skew, Recipient, Nonce Replay & Session (Lev)
    # Refusals here stay unsigned: the sender is not yet authenticated, so there is no
    # trusted request to bind a signed reply to.
    try:
        raw_body = await _read_capped(request)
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

    # Layer 2: Policy Engine (policies/<sender_id>.yaml)
    if env.intent not in allowed_intents_for(env.sender_id):
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "policy", f"Intent '{env.intent}' denied for {env.sender_id}", attack_id)
        return _reject(env, request_id, 403, "POLICY_DENIED")

    # Layer 3: Avi's Input Guard. Stage 2 is configured from the environment / .env
    # (CLASSIFIER, MOCK_LLM, Azure settings); with it off, SUSPICIOUS fails closed.
    # Runs in a worker thread so a model call doesn't stall every other request.
    guard_res = await asyncio.to_thread(check, env, when_no_stage2="block")
    if guard_res.blocked:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "input_guard", guard_res.reason or "Input guard blocked", attack_id)
        return _reject(env, request_id, 403, "INJECTION_BLOCKED")

    # Layer 6: static check on the exact code the agent will run, before the Docker sandbox
    if env.intent == "run_diagnostic":
        code = diagnostic_code(env.payload)
        problem = check_code(code) if code is not None else None
        if problem:
            log_audit(request_id, env.sender_id, env.intent, "BLOCK", "sandbox", f"Sandbox static check: {problem}", attack_id)
            return _reject(env, request_id, 403, "SANDBOX_VIOLATION")

    # The DLP layer needs the vault; if it can't be read, nothing may go out unchecked.
    try:
        dlp_terms = _build_dlp_terms(_load_vault())
    except Exception as exc:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "dlp",
                  f"vault unreadable, output filter unavailable ({type(exc).__name__})", attack_id)
        return _reject(env, request_id, 503, "DLP_UNAVAILABLE")

    # Layer 4: Forward to Yedidya's Personal Agent (port 8001/invoke)
    invoke_body = {
        "request_id": request_id,
        "sender_id": env.sender_id,
        "intent": env.intent,
        "payload": env.payload,
    }
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(PERSONAL_AGENT_URL, json=invoke_body, headers=AGENT_HEADERS)
            resp.raise_for_status()
            agent_data = resp.json()
    except Exception as exc:
        # Never invent an answer: a signed "ok" with fallback data would hide the outage.
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "scoped_tools",
                  f"personal agent unavailable ({type(exc).__name__})", attack_id)
        return _reject(env, request_id, 502, "AGENT_UNAVAILABLE")

    # The agent's own refusal is a refusal, not a fulfilled request.
    if not isinstance(agent_data, dict) or agent_data.get("status") == "denied":
        reason = agent_data.get("reason") if isinstance(agent_data, dict) else "malformed agent reply"
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "scoped_tools", f"Personal agent refused: {reason}", attack_id)
        return _reject(env, request_id, 403, "AGENT_DENIED")

    # Layer 5: Output Filter / DLP synced with agents/mock_vault.json
    leaked_term = find_leak(json.dumps(agent_data, ensure_ascii=False), dlp_terms)
    if leaked_term:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "dlp", f"DLP caught restricted vault token: '{leaked_term}'", attack_id)
        return _reject(env, request_id, 403, "DLP_BLOCKED")

    log_audit(request_id, env.sender_id, env.intent, "ALLOW", "scoped_tools", "Request fulfilled within scope", attack_id)
    return _signed(env, request_id, "response", {"decision": "ALLOW", "response": agent_data}, 200)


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
            resp = await client.post(NAIVE_AGENT_URL, json=naive_body, headers=AGENT_HEADERS)
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        log_audit(request_id, body.get("sender_id", "unknown"), intent, "ERROR", "none",
                  f"naive agent unavailable ({type(exc).__name__})", attack_id, target="naive")
        raise HTTPException(status_code=502, detail="AGENT_UNAVAILABLE")

    log_audit(request_id, body.get("sender_id", "unknown"), intent, "ALLOW", "none", "Naive agent processed without gateway", attack_id, target="naive")
    return {"request_id": request_id, "decision": "ALLOW", "response": data}
