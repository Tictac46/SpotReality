"""Sessions and the handshake.

Every message is already authenticated by its own signature; sessions add
lifetime (expire after SESSION_TTL_S, forcing a fresh handshake) and a guarantee that requests only follow a handshake.

Handshake (2 messages, both signed):
    garage   -> hello      (no session_token)
    personal -> hello_ack  payload={"session_token": ...}, in_reply_to=<hello nonce>
The signed hello proves the garage; the signed hello_ack proves the personal agent.
"""
import os
import secrets
import time
from dataclasses import dataclass

from nacl.signing import SigningKey

from protocol import store
from protocol.verify import sign_envelope
from shared.envelope import Envelope, new_envelope
from shared.errors import AuthError, ErrorCode

SESSION_TTL_S = int(os.getenv("SESSION_TTL_S", "900"))
# Live sessions one sender may hold; a new handshake beyond this ends its oldest session,
# so a sender spamming hellos can't grow the store.
MAX_SESSIONS_PER_SENDER = int(os.getenv("MAX_SESSIONS_PER_SENDER", "8"))
HANDSHAKE_INTENTS = {"hello"}


@dataclass
class Session:
    sender_id: str
    expires_at: float


def issue_session(sender_id: str) -> str:
    """New session token. Stored in protocol.store (shared by every worker, survives restarts);
    expired sessions and the sender's sessions beyond MAX_SESSIONS_PER_SENDER are dropped."""
    token = secrets.token_urlsafe(32)
    now = time.time()
    store.add_session(token, sender_id, now + SESSION_TTL_S, now, MAX_SESSIONS_PER_SENDER)
    return token


def check_session(env: Envelope) -> Session | None:
    """Raise BAD_SESSION unless `env` carries a live token issued to its sender.
    Handshake messages need no session and return None."""
    if env.intent in HANDSHAKE_INTENTS:
        return None
    if env.session_token is None:
        raise AuthError(ErrorCode.BAD_SESSION, "no session token (handshake first)")
    row = store.get_session(env.session_token)
    if row is None or row[1] < time.time():
        store.drop_session(env.session_token)
        raise AuthError(ErrorCode.BAD_SESSION, "unknown or expired session")
    s = Session(*row)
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
