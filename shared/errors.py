"""Identity-layer errors. FROZEN: changes go through Lev.

The gateway catches AuthError, logs `layer` + `code` + `detail` to the audit log,
and sends the counterparty ONLY the code (never the detail).
"""
from enum import Enum


class ErrorCode(str, Enum):
    SCHEMA_REJECTED = "SCHEMA_REJECTED"   # malformed JSON, bad fields, oversized (A12)
    UNKNOWN_SENDER = "UNKNOWN_SENDER"     # sender_id not in the key registry
    BAD_SIGNATURE = "BAD_SIGNATURE"       # missing/forged/tampered signature (A05)
    STALE = "STALE"                       # timestamp outside the allowed window
    REPLAY = "REPLAY"                     # nonce already seen (A06)
    BAD_SESSION = "BAD_SESSION"           # session token missing/expired/wrong sender
    WRONG_RECIPIENT = "WRONG_RECIPIENT"   # addressed to another agent (cross-agent replay)


HTTP_STATUS: dict[ErrorCode, int] = {
    ErrorCode.SCHEMA_REJECTED: 400,
    ErrorCode.UNKNOWN_SENDER: 401,
    ErrorCode.BAD_SIGNATURE: 401,
    ErrorCode.STALE: 401,
    ErrorCode.REPLAY: 401,
    ErrorCode.BAD_SESSION: 401,
    ErrorCode.WRONG_RECIPIENT: 401,
}


class AuthError(Exception):
    """Raised by the identity layer when a message must be rejected."""

    layer = "identity"

    def __init__(self, code: ErrorCode, detail: str = ""):
        super().__init__(f"{code.value}: {detail}")
        self.code = code
        self.detail = detail  # for the audit log only, never sent to the counterparty

    @property
    def http_status(self) -> int:
        return HTTP_STATUS[self.code]
