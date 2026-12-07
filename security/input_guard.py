"""
security/input_guard.py - Input Guard (README layer 3): the gateway's entry point.

Pipeline for one incoming message
    1. collect   every string in the payload, dict keys included (the sender controls both),
                 nested dicts/lists walked. Real strings, never json.dumps(): json.dumps turns
                 Hebrew into \\u05d4... escapes that no filter can read.
    2. stage 1   keyword filter on that text (security/filter.py), microseconds.
    3. decode    base64 / hex / %-encoded segments (security/decoders.py), each scanned by
                 stage 1 as well. Catches attack A09.
    4. stage 2   AI check (plugged in later). Runs when stage 1 did not block: always on
                 SUSPICIOUS, and on CLEAN when the payload contains real sentences (IDs like
                 "car-001" never wait on a model call). Gets the text plus stage-1 matches as
                 hints and has the final word: True -> BLOCK, False -> ALLOW.

The final verdict is always CLEAN (ALLOW) or BLOCK: SUSPICIOUS never leaves the input guard.
It is kept in `stage1_verdict` for the logs/dashboard.

    stage 1 \\ stage 2 | says malicious | says fine | crashes / times out | not plugged in
    -------------------+----------------+-----------+---------------------+-------------------
    BLOCK              |   (not asked: BLOCK)                                                 |
    SUSPICIOUS         | BLOCK          | ALLOW     | BLOCK (fail closed) | `when_no_stage2`
    CLEAN              | BLOCK          | ALLOW     | ALLOW               | ALLOW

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

MAX_DEPTH = 10            # payload nesting limit (Lev's schema caps the payload at 8 KB)
FREE_TEXT_MIN_WORDS = 3   # a string with this many words counts as free text for stage 2


@dataclass(slots=True)
class GuardResult:
    verdict: Severity                            # final: CLEAN or BLOCK only
    stage: str                                   # which step decided: "keyword_filter" |
                                                 # "decoded" | "classifier" | "fallback" | "none"
    matches: list[Match] = field(default_factory=list)
    decoded: list[str] = field(default_factory=list)
    reason: str | None = None
    elapsed_us: float = 0.0
    stage1_verdict: Severity = Severity.CLEAN    # what stage 1 alone said (incl. SUSPICIOUS)
    stage2_ran: bool = False

    @property
    def blocked(self) -> bool:
        return self.verdict is Severity.BLOCK

    @property
    def decision(self) -> str:
        return "BLOCK" if self.blocked else "ALLOW"

    @property
    def threat_type(self) -> str | None:
        if not self.blocked:
            return None
        top = max(self.matches, key=lambda m: m.severity, default=None)
        if top is not None:
            return top.category                 # stage-1 evidence, even if stage 2 decided
        return "CLASSIFIER_FLAGGED" if self.stage == "classifier" else "SUSPICIOUS_UNVERIFIED"

    def to_event(self) -> dict:
        """Fields for the audit log (README 'Audit Log Format')."""
        return {
            "decision": self.decision,
            "layer": "input_guard",
            "stage": self.stage,
            "verdict": self.verdict.name,
            "stage1_verdict": self.stage1_verdict.name,
            "stage2_ran": self.stage2_ran,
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


def _has_free_text(texts: list[str]) -> bool:
    """True when some string reads like a sentence (3+ words), not an ID like "car-001"."""
    return any(len(t.split()) >= FREE_TEXT_MIN_WORDS for t in texts)


def inspect(
    message: Any,
    *,
    stage2: Stage2 | None = None,
    when_no_stage2: str = "allow",
    stage2_on_clean: str = "free_text",
) -> GuardResult:
    """Check one incoming message and return a final ALLOW (CLEAN) or BLOCK.

    message          an Envelope (uses .payload), a payload dict, or a plain string.
    stage2           the AI check: (text, stage-1 hints) -> True if malicious. None = off
                     (CLASSIFIER=regex / offline demo).
    when_no_stage2   what a SUSPICIOUS message becomes when stage2 is None: "allow" | "block".
    stage2_on_clean  when CLEAN messages also go to stage 2: "free_text" (only payloads with
                     sentences, the default) | "always" | "never".
    """
    if when_no_stage2 not in ("allow", "block"):
        raise ValueError("when_no_stage2 must be 'allow' or 'block'")
    if stage2_on_clean not in ("free_text", "always", "never"):
        raise ValueError("stage2_on_clean must be 'free_text', 'always' or 'never'")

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

    # ---- stage 1 on the text as sent ------------------------------------------------------
    first = flt.scan(text)
    if first.blocked:
        return done(GuardResult(Severity.BLOCK, "keyword_filter", first.matches,
                                reason=_reason(first), stage1_verdict=Severity.BLOCK))

    # ---- stage 1 on anything hidden behind encoding --------------------------------------
    hints: list[Match] = list(first.matches)
    decoded = decode_hidden(text)
    for hidden in decoded:
        res = flt.scan(hidden)
        if res.blocked:
            return done(GuardResult(Severity.BLOCK, "decoded", res.matches, decoded,
                                    reason=_reason(res, "encoded payload -> "),
                                    stage1_verdict=Severity.BLOCK))
        hints.extend(res.matches)

    stage1 = max((m.severity for m in hints), default=Severity.CLEAN)
    if decoded and stage1 is Severity.CLEAN:
        stage1 = Severity.SUSPICIOUS          # encoded text in a garage message is itself odd
    hint_reason = _reason(FilterResult(stage1, hints, "", 0.0)) or (
        "encoded content in payload" if decoded else None)

    def allow(stage: str, ran: bool) -> GuardResult:
        return done(GuardResult(Severity.CLEAN, stage, hints, decoded, None, 0.0, stage1, ran))

    def block(stage: str, reason: str, ran: bool) -> GuardResult:
        return done(GuardResult(Severity.BLOCK, stage, hints, decoded, reason, 0.0, stage1, ran))

    # ---- stage 2: the final word on everything stage 1 did not block ---------------------
    if stage2 is None:
        if stage1 is Severity.SUSPICIOUS and when_no_stage2 == "block":
            return block("fallback", f"unverified (stage 2 off): {hint_reason}", False)
        return allow("keyword_filter", False)

    needs_stage2 = stage1 is Severity.SUSPICIOUS or stage2_on_clean == "always" or (
        stage2_on_clean == "free_text" and _has_free_text(texts + decoded))
    if not needs_stage2:
        return allow("keyword_filter", False)

    try:
        malicious = bool(stage2("\n".join([text, *decoded]), hints))
    except Exception as exc:                  # model down, timeout, bad answer...
        if stage1 is Severity.SUSPICIOUS:     # fail closed: we already had a reason to worry
            return block("fallback", f"stage 2 unavailable ({type(exc).__name__}), "
                                     f"suspicious: {hint_reason}", True)
        return allow("fallback", True)        # fail open: stage 1 found nothing at all

    if malicious:
        reason = "stage 2 classifier flagged the message"
        return block("classifier", f"{reason} ({hint_reason})" if hint_reason else reason, True)
    return allow("classifier", True)
