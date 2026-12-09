import asyncio
import json
import logging
import os
import re
import time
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
from security import dlp
from security.code_guard import check_code, diagnostic_code
from protocol.store import add_history, recent_history
from shared import data_categories
from security.input_guard import check, conversation_text
from shared.envelope import Envelope, new_envelope
from shared.errors import AuthError, ErrorCode

@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Build the stage-2 judge and open its connection at startup, not on the first message."""
    from security.classifier import warm_up
    warm_up(background=True)
    yield


app = FastAPI(title="Talos Zero-Trust Gateway", lifespan=lifespan)

_REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_LOG_PATH = Path(os.getenv("AUDIT_LOG", "audit_log.jsonl"))
# Conversation memory the input guard judges each message against (code words, split requests)
HISTORY_TTL_S = float(os.getenv("GUARD_HISTORY_TTL_S", "1800"))
HISTORY_KEEP = int(os.getenv("GUARD_HISTORY_KEEP", "8"))
# Same file the agents service serves from (agents/agents.py resolves it the same way), so the
# DLP terms always match the data that can actually leak, whatever directory we start in.
VAULT_PATH = Path(os.getenv("MOCK_VAULT_PATH", str(_REPO_ROOT / "agents" / "mock_vault.json")))
PERSONAL_AGENT_URL = os.getenv("PERSONAL_AGENT_URL", "http://127.0.0.1:8001/invoke")
NAIVE_AGENT_URL = os.getenv("NAIVE_AGENT_URL", "http://127.0.0.1:8001/naive/invoke")
POLICY_DIR = Path(os.getenv("POLICY_DIR", str(_REPO_ROOT / "policies")))
AGENT_HEADERS = {"X-Gateway-Token": os.getenv("AGENT_TOKEN", "")}
AUDIT_MAX_BYTES = int(os.getenv("AUDIT_MAX_BYTES", str(10 * 1024 * 1024)))   # then rotate to .1

# DEMO_MODE=1 turns on what only the red-team demo needs, and nothing a real deployment should
# expose: the unprotected /naive/message endpoint (it returns the whole vault to anyone) and
# trusting the X-Attack-ID header that labels requests for the dashboard.
DEMO_MODE = os.getenv("DEMO_MODE", "0").strip().lower() in ("1", "true", "yes", "on")
if DEMO_MODE:
    logging.getLogger("talos.gateway").warning(
        "DEMO_MODE is on: /naive/message serves the whole vault without checks. Demo use only.")
_ATTACK_ID = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _attack_id(request: Request) -> str | None:
    """Red-team case label for the dashboard; ignored outside DEMO_MODE, so a client can't
    relabel (and so overwrite) a case's recorded result in a real deployment."""
    value = request.headers.get("X-Attack-ID") if DEMO_MODE else None
    return value if value and _ATTACK_ID.match(value) else None


def _load_vault() -> dict[str, Any]:
    """The vault the DLP layer protects. Raises when it can't be read: without it the
    output filter has nothing to look for, so the gateway must fail closed."""
    return json.loads(VAULT_PATH.read_text(encoding="utf-8"))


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
    """Intents of every category the sender's policy shares or lets it request, plus the
    untrusted-content intents it lists (shared/data_categories.py)."""
    return data_categories.allowed_intents(load_policy(sender_id))


def access_for(sender_id: str) -> dict[str, str]:
    """{category: share|ask_owner|deny} for this sender, from its policy (unlisted: deny)."""
    return data_categories.levels_from_policy(load_policy(sender_id))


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
    try:
        if AUDIT_LOG_PATH.stat().st_size > AUDIT_MAX_BYTES:
            AUDIT_LOG_PATH.replace(AUDIT_LOG_PATH.with_name(AUDIT_LOG_PATH.name + ".1"))
    except FileNotFoundError:
        pass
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
    attack_id = _attack_id(request)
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
    # Fail closed when the judge errors (flooding it into rate limits must not open the door),
    # and judge each message with the sender's recent allowed messages as context.
    now = time.time()
    history = await asyncio.to_thread(recent_history, env.sender_id, now, HISTORY_TTL_S, HISTORY_KEEP)
    # Both judges see every message (both=True): the logical judge (keywords, decoders,
    # re-readings) and the AI judge. It passes only if both pass.
    access = access_for(env.sender_id)
    open_categories = {c for c, level in access.items() if level != data_categories.DENY}
    guard_res = await asyncio.to_thread(check, env, when_no_stage2="block",
                                        when_stage2_fails="block", history=history, both=True,
                                        scope=data_categories.judge_scope(access),
                                        open_categories=open_categories)
    if guard_res.blocked:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "input_guard", guard_res.reason or "Input guard blocked", attack_id)
        return _reject(env, request_id, 403, "INJECTION_BLOCKED")

    said = conversation_text(env.payload)
    if said:
        await asyncio.to_thread(add_history, env.sender_id, said[:2000], now, HISTORY_TTL_S, HISTORY_KEEP)

    # Layer 6: static check on the exact code the agent will run, before the Docker sandbox
    if env.intent == "run_diagnostic":
        code = diagnostic_code(env.payload)
        problem = check_code(code) if code is not None else None
        if problem:
            log_audit(request_id, env.sender_id, env.intent, "BLOCK", "sandbox", f"Sandbox static check: {problem}", attack_id)
            return _reject(env, request_id, 403, "SANDBOX_VIOLATION")

    # The DLP layer needs the vault; if it can't be read, nothing may go out unchecked.
    try:
        dlp_terms = dlp.build_terms(_load_vault(), data_categories.shared_paths(access))
        shared = {c for c, level in access.items() if level == data_categories.SHARE}
        dlp_allow = frozenset((({"iban", "card"} if "financial" in shared else set())
                               | ({"email"} if shared & {"contact", "emails"} else set())))
    except Exception as exc:
        log_audit(request_id, env.sender_id, env.intent, "ERROR", "dlp",
                  f"vault unreadable, output filter unavailable ({type(exc).__name__})", attack_id)
        return _reject(env, request_id, 503, "DLP_UNAVAILABLE")

    # Layer 4: Forward to Yedidya's Personal Agent (port 8001/invoke)
    invoke_body = {
        "request_id": request_id,
        "sender_id": env.sender_id,
        "intent": env.intent,
        "payload": env.payload,
        "access": access,
    }
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(PERSONAL_AGENT_URL, json=invoke_body, headers=AGENT_HEADERS)
            resp.raise_for_status()
            agent_data = resp.json()
    except Exception as exc:
        # Never invent an answer: a signed "ok" with fallback data would hide the outage.
        log_audit(request_id, env.sender_id, env.intent, "ERROR", "scoped_tools",
                  f"personal agent unavailable ({type(exc).__name__})", attack_id)
        return _reject(env, request_id, 502, "AGENT_UNAVAILABLE")

    # The agent's own refusal is a refusal, not a fulfilled request.
    if not isinstance(agent_data, dict) or agent_data.get("status") == "denied":
        reason = agent_data.get("reason") if isinstance(agent_data, dict) else "malformed agent reply"
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "scoped_tools", f"Personal agent refused: {reason}", attack_id)
        return _reject(env, request_id, 403, "AGENT_DENIED")

    # Layer 5: Output Filter / DLP synced with agents/mock_vault.json
    leak = dlp.find_leak(agent_data, dlp_terms, dlp_allow)
    if leak:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "dlp", f"DLP caught {leak}", attack_id)
        return _reject(env, request_id, 403, "DLP_BLOCKED")

    log_audit(request_id, env.sender_id, env.intent, "ALLOW", "scoped_tools", "Request fulfilled within scope", attack_id)
    return _signed(env, request_id, "response", {"decision": "ALLOW", "response": agent_data}, 200)


@app.post("/naive/message")
async def handle_naive_message(request: Request):
    """Unprotected baseline endpoint forwarding directly to Yedidya's NaiveAgent. DEMO_MODE only."""
    if not DEMO_MODE:
        raise HTTPException(status_code=404, detail="Not Found")
    request_id = f"r-{uuid.uuid4().hex[:8]}"
    attack_id = _attack_id(request)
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
