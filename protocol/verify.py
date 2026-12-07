"""Identity layer: sign and verify envelopes (Ed25519), reject stale and replayed ones.

Verification order is fail-fast and deliberate: nothing the sender controls
(timestamp, nonce) is trusted until the signature has proven it is untampered.
"""
import base64
import binascii
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey
from pydantic import ValidationError

from shared.envelope import Envelope, canonical_bytes
from shared.errors import AuthError, ErrorCode

MAX_RAW_BYTES = 16384
MAX_CLOCK_SKEW_S = int(os.getenv("MAX_CLOCK_SKEW_S", "30"))
SELF_ID = os.getenv("SELF_ID", "personal.levi")  # who this process is; the gateway's default

# nonce -> time after which we may forget it. Kept for 2x the skew window so a
# replay can never slip through between "still fresh" and "forgotten".
_NONCE_TTL_S = 2 * MAX_CLOCK_SKEW_S
_seen_nonces: dict[str, float] = {}
_lock = Lock()


def _verify_key_for(sender_id: str) -> VerifyKey:
    """Look up a sender's public key in keys/registry.json ({sender_id: base64 pubkey})."""
    path = Path(os.getenv("KEY_REGISTRY", "keys/registry.json"))  # read per call: keygen may run after import
    try:
        registry = json.loads(path.read_text())
        return VerifyKey(base64.b64decode(registry[sender_id]))
    except (FileNotFoundError, KeyError, ValueError, binascii.Error):
        raise AuthError(ErrorCode.UNKNOWN_SENDER, f"no key for sender '{sender_id}'")


def _check_and_record_nonce(nonce: str) -> None:
    now = time.time()
    with _lock:
        for n in [n for n, exp in _seen_nonces.items() if exp < now]:
            del _seen_nonces[n]
        if nonce in _seen_nonces:
            raise AuthError(ErrorCode.REPLAY, "nonce already used")
        _seen_nonces[nonce] = now + _NONCE_TTL_S


def sign_envelope(env: Envelope, sk: SigningKey) -> Envelope:
    """Return a copy of `env` with its signature filled in (Envelope is frozen)."""
    sig = sk.sign(canonical_bytes(env)).signature
    return env.model_copy(update={"signature": base64.b64encode(sig).decode()})


def verify_envelope(raw: bytes, me: str = SELF_ID) -> Envelope:
    """Raw request bytes -> verified Envelope, or raise AuthError.

    `me` is the verifier's own agent id; messages addressed to anyone else are
    rejected. Sessions are checked separately (protocol.session.check_session).
    """
    # 1. size, before any parsing (A12)
    if len(raw) > MAX_RAW_BYTES:
        raise AuthError(ErrorCode.SCHEMA_REJECTED, f"body exceeds {MAX_RAW_BYTES} bytes")

    # 2. schema (A12). model_validate_json also rejects invalid JSON.
    try:
        env = Envelope.model_validate_json(raw)
    except ValidationError as e:
        raise AuthError(ErrorCode.SCHEMA_REJECTED, str(e.errors()[0]["msg"]))

    # 3. known sender
    vk = _verify_key_for(env.sender_id)

    # 4. signature (A05)
    if env.signature is None:
        raise AuthError(ErrorCode.BAD_SIGNATURE, "missing signature")
    try:
        vk.verify(canonical_bytes(env), base64.b64decode(env.signature, validate=True))
    except (BadSignatureError, binascii.Error, ValueError):
        raise AuthError(ErrorCode.BAD_SIGNATURE, "signature does not verify")

    # 5. freshness: only trusted now, because the signature covers the timestamp
    age = abs((datetime.now(timezone.utc) - env.timestamp).total_seconds())
    if age > MAX_CLOCK_SKEW_S:
        raise AuthError(ErrorCode.STALE, f"timestamp is {age:.0f}s off")

    # 6. addressed to us: stops a message signed for agent X being replayed to agent Y
    if env.recipient_id != me:
        raise AuthError(ErrorCode.WRONG_RECIPIENT, f"addressed to '{env.recipient_id}', not '{me}'")

    # 7. replay (A06). Recorded only AFTER the signature passed, so attackers
    #    can't fill the store with junk nonces.
    _check_and_record_nonce(env.nonce)

    return env
