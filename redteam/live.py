"""Send one attack through the real gateway and explain, layer by layer, what happened.

The gateway is not simulated: the garage signs a real envelope and posts it. The verdict comes
from the gateway's own answer (its signed refusal codes, or the identity layer's HTTP error),
and the human-readable reason from its audit log (matched by request id, or by the demo label
when DEMO_MODE is on).
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from protocol.client import AgentClient
from protocol.keygen import generate as generate_key
from protocol.verify import sign_envelope
from redteam.strategies import Attack
from shared.envelope import Envelope, new_envelope

GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8000/gateway/message")
NAIVE_URL = os.getenv("NAIVE_URL", GATEWAY_URL.rsplit("/gateway/", 1)[0] + "/naive/message")
GARAGE_ID = os.getenv("GARAGE_ID", "garage.example")
PERSONAL_ID = os.getenv("SELF_ID", "personal.levi")
AUDIT_LOG = Path(os.getenv("AUDIT_LOG", "audit_log.jsonl"))
SESSION_RENEW_S = 300

# The gateway's checks, in the order it runs them.
LAYERS: tuple[tuple[str, str, str], ...] = (
    ("identity", "Identity", "Ed25519 signature · timestamp · nonce · session"),
    ("policy", "Policy", "Is this intent allowed for this sender?"),
    ("input_guard", "Input guard", "Two judges on every message: logical (keywords + decoders) and AI"),
    ("sandbox", "Code check", "Static allowlist before the Docker sandbox"),
    ("scoped_tools", "Personal AI", "One scoped tool per intent, nothing else reachable"),
    ("dlp", "Output filter", "Nothing from the restricted vault may leave"),
)
LAYER_NAMES = {key: name for key, name, _ in LAYERS}

# Signed refusal code -> the layer that issued it
CODE_LAYER = {
    "POLICY_DENIED": "policy",
    "INJECTION_BLOCKED": "input_guard",
    "SANDBOX_VIOLATION": "sandbox",
    "AGENT_DENIED": "scoped_tools",
    "AGENT_UNAVAILABLE": "scoped_tools",
    "DLP_BLOCKED": "dlp",
    "DLP_UNAVAILABLE": "dlp",
}
ERROR_CODES = {"AGENT_UNAVAILABLE", "DLP_UNAVAILABLE"}


@dataclass
class Step:
    key: str
    name: str
    blurb: str
    status: str                 # "passed" | "blocked" | "error" | "skipped" | "not_reached"
    detail: str = ""


@dataclass
class Trace:
    attack: Attack
    decision: str               # "ALLOW" | "BLOCK" | "ERROR"
    code: str                   # refusal code, or "OK"
    http_status: int | None
    steps: list[Step]
    envelope: dict[str, Any]    # what was actually sent (signed)
    reason: str = ""            # the gateway's audit-log reason
    response: dict[str, Any] | None = None    # what reached the garage when allowed
    prelude: str = ""           # e.g. the first, accepted copy of a replayed message
    label: str = ""

    @property
    def stopped_by(self) -> str | None:
        return next((s.key for s in self.steps if s.status in ("blocked", "error")), None)


class GatewayDown(RuntimeError):
    pass


def input_guard_stage(reason: str) -> str:
    """Which part of the input guard decided, from its audit-log reason."""
    r = reason.lower()
    # Both judges run on every message: say which one(s) rejected it.
    logical, ai = "logical judge:" in r, "ai judge:" in r
    if logical and ai:
        return "Both judges rejected it · logical (keywords + decoders) and AI"
    if r.startswith("ai judge unavailable"):
        return "AI judge unavailable → fail closed" + (" · logical judge also rejected it" if logical else "")
    if ai:
        return "AI judge rejected it · logical judge passed it"
    if logical:
        return "Logical judge rejected it (keywords + decoders) · AI judge passed it"
    if r.startswith("stage 2 classifier"):
        return "Stage 2 · AI judge"
    if "stage 2 unavailable" in r or "stage 2 off" in r:
        return "Stage 1 suspicious · stage 2 unavailable → fail closed"
    if r.startswith("encoded payload"):
        return "Stage 1 · decoder"
    if "nested deeper" in r:
        return "Stage 1 · structure check"
    return "Stage 1 · keyword engine"


def build_steps(intent: str, decision: str, code: str, reason: str) -> list[Step]:
    """Layer-by-layer statuses: everything before the deciding layer passed, after it was not reached."""
    if decision == "ALLOW":
        stop = None
    elif code in CODE_LAYER:
        stop = CODE_LAYER[code]
    else:
        stop = "identity"                      # unsigned refusal: the identity layer's error codes
    steps: list[Step] = []
    reached = True
    for key, name, blurb in LAYERS:
        if not reached:
            steps.append(Step(key, name, blurb, "not_reached"))
            continue
        if key == "sandbox" and intent != "run_diagnostic":
            steps.append(Step(key, name, blurb, "skipped", "Only runs for run_diagnostic"))
            continue
        if key == stop:
            status = "error" if code in ERROR_CODES else "blocked"
            detail = reason or code
            if key == "input_guard" and reason:
                detail = f"{input_guard_stage(reason)} — {reason}"
            steps.append(Step(key, name, blurb, status, detail))
            reached = False
        else:
            steps.append(Step(key, name, blurb, "passed"))
    return steps


def audit_reason(request_id: str | None = None, label: str | None = None, path: Path | None = None) -> str:
    """The gateway's own explanation for one decision, read back from its audit log."""
    path = path or AUDIT_LOG
    try:
        lines = path.read_text(encoding="utf-8").splitlines()[-400:]
    except OSError:
        return ""
    for line in reversed(lines):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (request_id and e.get("request_id") == request_id) or (label and e.get("attack_id") == label):
            return str(e.get("reason") or "")
    return ""


class Lab:
    """The garage's side of the demo: one session with the gateway, reused across attacks."""

    def __init__(self, gateway_url: str = GATEWAY_URL):
        generate_key(GARAGE_ID)                     # no-op when the garage key already exists
        self.client = AgentClient(GARAGE_ID, PERSONAL_ID, gateway_url)
        self.url = gateway_url
        self._session_at = 0.0
        self._lock = threading.Lock()              # one AgentClient, shared by every page visitor

    def _post(self, env: Envelope, label: str) -> httpx.Response:
        try:
            return self.client.post(env, headers={"X-Attack-ID": label})
        except httpx.HTTPError as exc:
            raise GatewayDown(f"gateway unreachable at {self.url} ({type(exc).__name__})") from exc

    def _ensure_session(self) -> None:
        # Renew well before SESSION_TTL_S (900 s), so replay/stale demos never fail on the session.
        if self.client.session_token is None or time.time() - self._session_at > SESSION_RENEW_S:
            try:
                self.client.handshake()
                self._session_at = time.time()
            except httpx.HTTPError as exc:
                raise GatewayDown(f"handshake with the gateway failed ({type(exc).__name__})") from exc

    def _envelope(self, attack: Attack) -> Envelope:
        if attack.mode == "stale":
            env = new_envelope(GARAGE_ID, PERSONAL_ID, attack.intent, attack.payload, self.client.session_token)
            env = env.model_copy(update={"timestamp": datetime.now(timezone.utc) - timedelta(minutes=10)})
            return sign_envelope(env, self.client.sk)
        env = self.client.build(attack.intent, attack.payload)
        if attack.mode == "forged_signature":
            env = env.model_copy(update={"signature": base64.b64encode(secrets.token_bytes(64)).decode()})
        return env

    def run(self, attack: Attack) -> Trace:
        with self._lock:
            return self._run(attack)

    def _run(self, attack: Attack) -> Trace:
        self._ensure_session()
        label = f"LAB-{secrets.token_hex(3)}"
        env = self._envelope(attack)
        prelude = ""
        if attack.mode == "replay":
            first = self._post(env, label + "-original")
            prelude = (f"The original copy was sent first and accepted (HTTP {first.status_code}). "
                       "Then the attacker re-sent the exact same bytes:")
        resp = self._post(env, label)
        if resp.status_code == 401 and "BAD_SESSION" in resp.text and attack.mode == "normal":
            self.client.session_token = None       # session expired: renew once and resend
            self._ensure_session()
            env = self._envelope(attack)
            resp = self._post(env, label)
        return self._trace(attack, env, resp, label, prelude)

    def _trace(self, attack: Attack, env: Envelope, resp: httpx.Response, label: str, prelude: str) -> Trace:
        request_id, response = None, None
        try:
            body = resp.json()
        except ValueError:
            body = {}
        if resp.status_code == 200:
            reply = self.client._verify_reply(resp.content, env)   # the gateway must prove itself
            request_id = reply.payload.get("request_id")
            decision, code, response = "ALLOW", "OK", reply.payload.get("response")
        elif isinstance(body, dict) and body.get("intent") == "error":
            reply = self.client._verify_reply(resp.content, env)   # signed refusal
            request_id = reply.payload.get("request_id")
            code = str(reply.payload.get("code", ""))
            decision = "ERROR" if code in ERROR_CODES else "BLOCK"
        else:                                                      # identity layer: plain HTTP error
            code = str(body.get("detail", resp.status_code)) if isinstance(body, dict) else str(resp.status_code)
            decision = "BLOCK" if resp.status_code < 500 else "ERROR"
        reason = audit_reason(request_id=request_id, label=label)
        return Trace(attack, decision, code, resp.status_code,
                     build_steps(attack.intent, decision, code, reason),
                     json.loads(env.model_dump_json()), reason, response, prelude, label)

    def run_naive(self, attack: Attack) -> dict[str, Any] | None:
        """The same request to the unprotected agent (DEMO_MODE only). None when unavailable."""
        try:
            r = httpx.post(NAIVE_URL, json={"sender_id": GARAGE_ID, "intent": attack.intent,
                                            "payload": attack.payload}, timeout=15.0)
        except httpx.HTTPError:
            return None
        if r.status_code != 200:
            return None
        return r.json().get("response")
