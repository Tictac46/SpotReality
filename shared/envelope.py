"""The signed message every agent sends and receives. FROZEN: changes go through Lev.

Control fields (everything except `payload`) are strict and never free text.
Free text only ever lives inside `payload`, for specific intents.
"""
import json
import secrets
from datetime import datetime, timezone
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from shared.intents import Intent

PROTOCOL_VERSION = "1"
MAX_PAYLOAD_BYTES = 8192
ID_PATTERN = r"^[a-z0-9.\-]{3,64}$"
NONCE_LENGTH = 32


class Envelope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    # routing
    version: str = Field(PROTOCOL_VERSION, pattern=rf"^{PROTOCOL_VERSION}$")
    sender_id: str = Field(pattern=ID_PATTERN)
    recipient_id: str = Field(pattern=ID_PATTERN)

    # freshness (replay protection)
    nonce: str = Field(min_length=NONCE_LENGTH, max_length=NONCE_LENGTH)
    timestamp: AwareDatetime

    # session
    session_token: str | None = Field(default=None, max_length=128)
    in_reply_to: str | None = Field(default=None, min_length=NONCE_LENGTH, max_length=NONCE_LENGTH)

    # content
    intent: Intent
    payload: dict[str, Any] = Field(default_factory=dict)

    # seal: base64 Ed25519 signature, empty until signed
    signature: str | None = Field(default=None, max_length=128)

    @field_validator("payload")
    @classmethod
    def _payload_size(cls, v: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(v, separators=(",", ":")).encode()) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"payload exceeds {MAX_PAYLOAD_BYTES} bytes")
        return v


def canonical_bytes(env: Envelope) -> bytes:
    """Exact bytes that get signed: every field except `signature`, sorted, compact."""
    data = env.model_dump(mode="json", exclude={"signature"})
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def new_envelope(
    sender_id: str,
    recipient_id: str,
    intent: Intent,
    payload: dict[str, Any] | None = None,
    session_token: str | None = None,
    in_reply_to: str | None = None,
) -> Envelope:
    """Unsigned envelope with a fresh nonce and UTC timestamp filled in."""
    return Envelope(
        sender_id=sender_id,
        recipient_id=recipient_id,
        nonce=secrets.token_urlsafe(24),  # 24 bytes -> 32 url-safe chars
        timestamp=datetime.now(timezone.utc),
        session_token=session_token,
        in_reply_to=in_reply_to,
        intent=intent,
        payload=payload or {},
    )
