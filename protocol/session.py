"""Sessions and the handshake.

Every message is already authenticated by its own signature; sessions add
lifetime (expire after SESSION_TTL_S, forcing a fresh handshake), a place to
remember consent decisions, and a guarantee that requests only follow a handshake.

Handshake (2 messages, both signed):
    garage   -> hello      (no session_token)
    personal -> hello_ack  payload={"session_token": ...}, in_reply_to=<hello nonce>
The signed hello proves the garage; the signed hello_ack proves the personal agent.
"""
import os
import secrets
import time
from dataclasses import dataclass, field
from threading import Lock

from nacl.signing import SigningKey

from protocol.verify import sign_envelope
from shared.envelope import Envelope, new_envelope
from shared.errors import AuthError, ErrorCode

SESSION_TTL_S = int(os.getenv("SESSION_TTL_S", "900"))
HANDSHAKE_INTENTS = {"hello"}


@dataclass
class Session:
    sender_id: str
    expires_at: float
    consents: set[str] = field(default_factory=set)  # for the consent prompt (Avi)


_sessions: dict[str, Session] = {}
_lock = Lock()


def issue_session(sender_id: str) -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _lock:
        # Drop expired sessions here too: otherwise one is only removed when its token is
        # presented again, and repeated hellos would grow the store without bound.
        for t in [t for t, s in _sessions.items() if s.expires_at < now]:
            del _sessions[t]
        _sessions[token] = Session(sender_id, now + SESSION_TTL_S)
    return token


def check_session(env: Envelope) -> Session | None:
    """Raise BAD_SESSION unless `env` carries a live token issued to its sender.
    Handshake messages need no session and return None."""
    if env.intent in HANDSHAKE_INTENTS:
        return None
    if env.session_token is None:
        raise AuthError(ErrorCode.BAD_SESSION, "no session token (handshake first)")
    with _lock:
        s = _sessions.get(env.session_token)
        if s is None or s.expires_at < time.time():
            _sessions.pop(env.session_token, None)
            raise AuthError(ErrorCode.BAD_SESSION, "unknown or expired session")
        if s.sender_id != env.sender_id:
            raise AuthError(ErrorCode.BAD_SESSION, "session belongs to another sender")
        return s


def handle_hello(hello: Envelope, my_id: str, sk: SigningKey) -> Envelope:
    """Gateway side: answer a VERIFIED hello with a signed hello_ack holding a new session."""
    token = issue_session(hello.sender_id)
    ack = new_envelope(
        sender_id=my_id,
        recipient_id=hello.sender_id,
        intent="hello_ack",
        payload={"session_token": token},
        in_reply_to=hello.nonce,
    )
    return sign_envelope(ack, sk)
