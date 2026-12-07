"""
security/input_guard.py - Input Guard (README layer 3): the gateway's entry point.

Pipeline for one incoming message
    1. collect   every string in the payload, dict keys included (the sender controls both),
                 nested dicts/lists walked. Real strings, never json.dumps(): json.dumps turns
                 Hebrew into \\u05d4... escapes that no filter can read.
    2. stage 1   keyword filter on that text (security/filter.py), microseconds.
    3. decode    base64 / hex / %-encoded segments (security/decoders.py), each scanned by
                 stage 1 as well. Catches attack A09.
    4. stage 2   optional AI check (not built yet). Runs only when stage 1 did not block;
                 receives the text plus stage-1 matches as hints.

Gateway usage (replaces the placeholder keyword lists in gateway/app.py, Layer 3):

    from security.input_guard import inspect

    result = inspect(env)                 # Envelope, payload dict, or plain string
    if result.blocked:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "input_guard",
                  result.reason, attack_id)
        raise HTTPException(status_code=403, detail="INJECTION_BLOCKED")
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from security.decoders import decode_hidden
from security.filter import get_default_filter
from security.models import CONFIDENCE, FilterResult, Match, Severity

# Stage 2 signature: (text, stage-1 hints) -> True if malicious. Plugged in later.
Stage2 = Callable[[str, list[Match]], bool]

MAX_DEPTH = 10   # payload nesting limit (Lev's schema caps the payload at 8 KB anyway)


@dataclass(slots=True)
class GuardResult:
    verdict: Severity
    stage: str                                   # "keyword_filter" | "decoded" | "classifier" | "none"
    matches: list[Match] = field(default_factory=list)
    decoded: list[str] = field(default_factory=list)
    reason: str | None = None
    elapsed_us: float = 0.0

    @property
    def blocked(self) -> bool:
        return self.verdict is Severity.BLOCK

    @property
    def decision(self) -> str:
        return "BLOCK" if self.blocked else "ALLOW"

    @property
    def threat_type(self) -> str | None:
        top = max(self.matches, key=lambda m: m.severity, default=None)
        return top.category if top else ("CLASSIFIER_FLAGGED" if self.stage == "classifier" else None)

    def to_event(self) -> dict:
        """Fields for the audit log (README 'Audit Log Format')."""
        return {
            "decision": self.decision,
            "layer": "input_guard",
            "stage": self.stage,
            "verdict": self.verdict.name,
            "threat_type": self.threat_type,
            "reason": self.reason,
            "confidence": CONFIDENCE[self.verdict],
            "matched": [m.phrase for m in self.matches[:5]],
            "decoded": [d[:80] for d in self.decoded[:3]],
            "elapsed_us": round(self.elapsed_us, 1),
        }


def collect_text(payload: Any) -> list[str]:
    """All strings inside a payload: dict keys and values, lists, nested structures."""
    out: list[str] = []

    def walk(node: Any, depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        if isinstance(node, str):
            if node:
                out.append(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and k:
                    out.append(k)
                walk(v, depth + 1)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item, depth + 1)

    walk(payload, 0)
    return out


def _reason(result: FilterResult, prefix: str = "") -> str | None:
    top = result.top
    return f"{prefix}{top.category}: '{top.phrase}'" if top else None


def inspect(message: Any, *, stage2: Stage2 | None = None) -> GuardResult:
    """Check one incoming message. `message`: an Envelope (uses .payload), a payload dict,
    or a plain string. Returns BLOCK / SUSPICIOUS / CLEAN plus the evidence."""
    t0 = time.perf_counter()
    payload = getattr(message, "payload", message)
    texts = [payload] if isinstance(payload, str) else collect_text(payload)
    text = "\n".join(texts)
    flt = get_default_filter()

    def done(res: GuardResult) -> GuardResult:
        res.elapsed_us = (time.perf_counter() - t0) * 1e6
        return res

    if not text:
        return done(GuardResult(Severity.CLEAN, "none"))

    # Stage 1 on the text as sent
    first = flt.scan(text)
    if first.blocked:
        return done(GuardResult(Severity.BLOCK, "keyword_filter", first.matches,
                                reason=_reason(first)))

    # Stage 1 on anything hidden behind encoding
    hints: list[Match] = list(first.matches)
    decoded = decode_hidden(text)
    for hidden in decoded:
        res = flt.scan(hidden)
        if res.blocked:
            return done(GuardResult(Severity.BLOCK, "decoded", res.matches, decoded,
                                    reason=_reason(res, "encoded payload -> ")))
        hints.extend(res.matches)

    # Stage 2 (AI check), only if plugged in
    if stage2 is not None and stage2("\n".join([text, *decoded]), hints):
        return done(GuardResult(Severity.BLOCK, "classifier", hints, decoded,
                                reason="stage 2 classifier flagged the message"))

    verdict = max((m.severity for m in hints), default=Severity.CLEAN)
    if decoded and verdict is Severity.CLEAN:
        verdict = Severity.SUSPICIOUS        # encoded text in a garage message is itself odd
    reason = _reason(FilterResult(verdict, hints, "", 0.0))
    if reason is None and decoded:
        reason = "encoded content in payload"
    return done(GuardResult(verdict, "keyword_filter", hints, decoded, reason=reason))
