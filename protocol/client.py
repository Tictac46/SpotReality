"""Client helper for anything that talks TO the gateway (garage agent, red team).

    client = AgentClient("garage.example", "personal.levi", "http://127.0.0.1:8000/gateway/message")
    client.handshake()
    reply = client.send("get_mileage", {"vehicle_id": "car-001"})

It signs every request and verifies every signed reply (the personal agent
must prove itself too, which is what makes authentication mutual). Refusals the
gateway signs (policy, input guard, DLP...) are verified too and raised as Rejected;
identity-layer refusals come before the sender is trusted, so they stay plain HTTP errors.
"""
from typing import Any

import httpx

from protocol.keygen import load_signing_key
from protocol.verify import sign_envelope, verify_envelope
from shared.envelope import Envelope, new_envelope
from shared.errors import AuthError, ErrorCode
from shared.intents import Intent


class Rejected(Exception):
    """The peer refused the request with a signed, verified `error` reply."""

    def __init__(self, code: str, status_code: int, reply: Envelope):
        super().__init__(f"{status_code} {code}")
        self.code = code
        self.status_code = status_code
        self.reply = reply


class AgentClient:
    def __init__(self, my_id: str, peer_id: str, url: str):
        self.my_id = my_id
        self.peer_id = peer_id
        self.url = url
        self.sk = load_signing_key(my_id)
        self.session_token: str | None = None

    def build(self, intent: Intent, payload: dict[str, Any] | None = None) -> Envelope:
        """Signed envelope, not sent. Red team: tamper with this or replay its bytes."""
        env = new_envelope(self.my_id, self.peer_id, intent, payload, self.session_token)
        return sign_envelope(env, self.sk)

    def post(self, env: Envelope, headers: dict[str, str] | None = None) -> httpx.Response:
        return httpx.post(
            self.url,
            content=env.model_dump_json(),
            headers={"Content-Type": "application/json", **(headers or {})},
            timeout=15.0,
        )

    def handshake(self) -> str:
        hello = self.build("hello")
        r = self.post(hello)
        r.raise_for_status()
        ack = self._verify_reply(r.content, hello)
        if ack.intent != "hello_ack" or "session_token" not in ack.payload:
            raise AuthError(ErrorCode.BAD_SESSION, "invalid hello_ack")
        self.session_token = ack.payload["session_token"]
        return self.session_token

    def send(self, intent: Intent, payload: dict[str, Any] | None = None, **kw) -> Envelope:
        req = self.build(intent, payload)
        r = self.post(req, **kw)
        if r.status_code >= 400:
            try:
                reply = self._verify_reply(r.content, req)
            except (AuthError, ValueError):
                reply = None                      # unsigned (identity layer) or not ours
            if reply is not None and reply.intent == "error":
                raise Rejected(str(reply.payload.get("code", "")), r.status_code, reply)
            r.raise_for_status()
        return self._verify_reply(r.content, req)

    def _verify_reply(self, raw: bytes, request: Envelope) -> Envelope:
        reply = verify_envelope(raw, me=self.my_id)
        if reply.sender_id != self.peer_id:
            raise AuthError(ErrorCode.BAD_SIGNATURE, "reply from unexpected sender")
        if reply.in_reply_to != request.nonce:
            raise AuthError(ErrorCode.BAD_SIGNATURE, "reply does not answer this request")
        return reply
