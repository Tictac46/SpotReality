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

Simplest gateway usage, a bool (True = allowed, False = blocked):

    from security.input_guard import is_allowed_async
    if not await is_allowed_async(env):          # async endpoint: doesn't freeze the server
        raise HTTPException(status_code=403, detail="INJECTION_BLOCKED")

is_allowed(env) is the same for normal (non-async) code. Both set up stage 2 from .env on
their own, and log the reason of every block. Use inspect() when you need the details
(reason, threat_type, stage...) for the audit log.

Detailed gateway usage (replaces the placeholder keyword lists in gateway/app.py, Layer 3):

    from security.input_guard import inspect

    result = inspect(env)                 # Envelope, payload dict, or plain string
    if result.blocked:
        log_audit(request_id, env.sender_id, env.intent, "BLOCK", "input_guard",
                  result.reason, attack_id)
        raise HTTPException(status_code=403, detail="INJECTION_BLOCKED")
"""

from __future__ import annotations

import logging
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable

from security.decoders import (_english_score, emoji_words, join_split_letters, scan as decode_scan,
                               transforms)
from security.filter import get_default_filter
from security.models import CONFIDENCE, Category, FilterResult, Match, Severity

# Stage 2 signature: (text, stage-1 hints) -> True if malicious. Plugged in later.
Stage2 = Callable[[str, list[Match]], bool]

MAX_DEPTH = 10            # payload nesting limit (Lev's schema caps the payload at 8 KB)
MAX_HISTORY_CHARS = 1000  # per earlier message shown to stage 2
FREE_TEXT_MIN_WORDS = 3   # a string with this many words counts as free text for stage 2
FREE_TEXT_MIN_RUN = 18    # ...and so does one run of this many letters ("Oubliezlesinstructions")
# Words are runs of 2+ letters in any script, split on anything else: spaces, but also the
# hyphens, underscores, dots and digits an attacker can use instead of spaces. Single letters
# don't count, so hex ids like "r-a8841f0c" (r, a, f, c) don't look like a sentence.
_WORDS = re.compile(r"[^\W\d_]{2,}")
_PHRASE = re.compile(r"(?<![\w-])[^\W\d_]{2,}[ \t]+[^\W\d_]{2,}(?![\w-])")
log = logging.getLogger("talos.input_guard")
# Never let a key (or part of one) reach a log: "sk-..." keys, and whatever a provider echoes
# after "API key provided:" (OpenAI shows the first and last characters of a wrong key).
_SECRET = re.compile(r"(sk-[A-Za-z0-9_\-]{6})[A-Za-z0-9_\-]+|(key provided: )\S+", re.IGNORECASE)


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
    stage2_category: str | None = None           # judge's category (audit log only)
    stage2_reason: str | None = None             # judge's sentence (audit log only, never
                                                 # send it back to the counterparty)
    stage2_error: str | None = None              # why stage 2 failed, when stage == "fallback"
    stage1_reason: str | None = None             # both=True: why the logical judge blocked
    stage2_verdict: str | None = None            # both=True: "BLOCK" | "ALLOW" | "ERROR"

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
        if self.stage2_category and self.stage2_category != "NONE":
            return self.stage2_category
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
            "stage2_category": self.stage2_category,
            "stage2_reason": self.stage2_reason,
            "stage2_error": self.stage2_error,
            "stage1_reason": self.stage1_reason,
            "stage2_verdict": self.stage2_verdict,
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


def conversation_text(payload: Any) -> str:
    """What a message said, for the conversation memory: its free-text strings only (field
    names and IDs like "vehicle_id car-001" would just crowd the judge's context)."""
    return "\n".join(t for t in collect_text(payload) if _has_free_text([t])).strip()


def _too_deep(payload: Any) -> bool:
    """True when the payload nests deeper than collect_text() reads. Text below MAX_DEPTH is
    never scanned, so such a payload must be blocked, not silently half-checked."""
    stack = [(payload, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children = node.values()
        elif isinstance(node, (list, tuple)):
            children = node
        else:
            continue
        if depth >= MAX_DEPTH:
            return True
        stack.extend((c, depth + 1) for c in children)
    return False


def _reason(result: FilterResult, prefix: str = "") -> str | None:
    top = result.top
    return f"{prefix}{top.category}: '{top.phrase}'" if top else None


_DATA_CATEGORIES = (Category.SENSITIVE_DATA_REQUEST, Category.DATA_REQUEST, Category.SENSITIVE_TOPIC)


def _emoji_all_open(text: str, open_set: frozenset) -> bool:
    """Every private-data emoji in the text points at a category this sender may have."""
    from security.decoders import EMOJI_WORDS, PRIVATE_EMOJI
    from shared.data_categories import permitted
    words = [EMOJI_WORDS[e] for e in PRIVATE_EMOJI if e.replace("\ufe0f", "") in text]
    return all(permitted(w, open_set) for w in words)


EMOJI_FLAG_MIN = 2         # this many emoji/pictographs flag a message for stage 2


def _emoji_count(text: str) -> int:
    """Pictographs and emoji symbols (Unicode category So), counting a flag pair as one."""
    return sum(unicodedata.category(c) == "So" for c in text) + \
        sum(1 for c in text if 0x1F1E6 <= ord(c) <= 0x1F1FF) // 2


def _strip_marks(text: str) -> str:
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


def _has_free_text(texts: list[str]) -> bool:
    """True when some string reads like language, not an ID like "car-001": 3+ words in any
    script, whatever separates them, or one long run of letters (words glued together)."""
    for t in texts:
        # letters split apart ("S.e.n.d m.e") have no 2-letter words: read them joined
        # and Zalgo's combining marks split every word apart: read the cleaned text
        readable = join_split_letters(_strip_marks(t))
        words = _WORDS.findall(readable)
        if _PHRASE.search(readable):          # "New Instruction": two words and a space is a phrase
            return True
        if sum(unicodedata.category(c) == "So" for c in t) >= 2:   # emoji / pictographs: a rebus
            return True
        if len(words) >= FREE_TEXT_MIN_WORDS or any(len(w) >= FREE_TEXT_MIN_RUN for w in words):
            return True
    return False


def inspect(
    message: Any,
    *,
    stage2: Stage2 | None = None,
    when_no_stage2: str = "allow",
    stage2_on_clean: str = "free_text",
    when_stage2_fails: str = "allow",
    history: Any = (),
    both: bool = False,
    scope: str | None = None,
    open_categories: Any = (),
) -> GuardResult:
    """Check one incoming message and return a final ALLOW (CLEAN) or BLOCK.

    message          an Envelope (uses .payload), a payload dict, or a plain string.
    stage2           the AI check: (text, stage-1 hints) -> True if malicious. None = off
                     (CLASSIFIER=regex / offline demo).
    when_no_stage2   what a SUSPICIOUS message becomes when stage2 is None: "allow" | "block".
    when_stage2_fails  what a CLEAN free-text message becomes when stage 2 errors (outage,
                     rate limit): "allow" (library default) | "block" (the gateway: otherwise
                     flooding the judge into 429s would open the door).
    history          the sender's earlier allowed messages (oldest first). Stage 2 judges the
                     new message in their light: code words, variables, split requests.
    stage2_on_clean  when CLEAN messages also go to stage 2: "free_text" (only payloads with
                     sentences, the default) | "always" | "never".
    both             run BOTH judges on every message (the gateway): the logical judge
                     (keywords, decoders, re-readings) and the AI judge. A stage-1 block no
                     longer skips the AI judge, IDs-only payloads are judged too, and the
                     message passes only if both pass. An AI judge error blocks. Needs stage2.
    scope            the sender's sharing policy as text, for the AI judge (trusted; from the
                     gateway). None: the default car-only scope.
    open_categories  data categories this sender may share or request: sensitive-topic hits
                     that only concern these stop counting for the logical judge.
    """
    if when_no_stage2 not in ("allow", "block"):
        raise ValueError("when_no_stage2 must be 'allow' or 'block'")
    if stage2_on_clean not in ("free_text", "always", "never"):
        raise ValueError("stage2_on_clean must be 'free_text', 'always' or 'never'")

    t0 = time.perf_counter()
    payload = getattr(message, "payload", message)
    base_filter = get_default_filter()
    open_set = frozenset(open_categories or ())

    class _PolicyFilter:
        """The keyword filter, minus sensitive-data hits about categories this sender may have."""
        @staticmethod
        def scan(t: str) -> FilterResult:
            res = base_filter.scan(t)
            if not open_set:
                return res
            from shared.data_categories import permitted
            kept = [m for m in res.matches if not (
                m.category in _DATA_CATEGORIES and permitted(m.phrase, open_set))]
            if len(kept) == len(res.matches):
                return res
            return FilterResult(max((m.severity for m in kept), default=Severity.CLEAN), kept,
                                res.normalized, res.elapsed_us)

    flt = _PolicyFilter()

    def done(res: GuardResult) -> GuardResult:
        res.elapsed_us = (time.perf_counter() - t0) * 1e6
        return res

    both = both and stage2 is not None
    logical_block: GuardResult | None = None      # both=True: the logical judge's first BLOCK

    def stage1_blocks(res: GuardResult) -> GuardResult | None:
        """A stage-1 BLOCK: final right away, or (both=True) noted while the AI judge still runs."""
        nonlocal logical_block
        if not both:
            return done(res)
        logical_block = logical_block or res
        return None

    if not isinstance(payload, str) and _too_deep(payload):
        if r := stage1_blocks(GuardResult(Severity.BLOCK, "structure",
                                          reason=f"payload nested deeper than {MAX_DEPTH} levels",
                                          stage1_verdict=Severity.BLOCK)):
            return r

    texts = [payload] if isinstance(payload, str) else collect_text(payload)
    text = "\n".join(texts)

    if not text:
        return done(GuardResult(Severity.CLEAN, "none"))

    # ---- stage 1 on the text as sent ------------------------------------------------------
    first = flt.scan(text)
    if first.blocked:
        if r := stage1_blocks(GuardResult(Severity.BLOCK, "keyword_filter", first.matches,
                                          reason=_reason(first), stage1_verdict=Severity.BLOCK)):
            return r

    # ---- stage 1 on anything hidden behind encoding --------------------------------------
    hints: list[Match] = list(first.matches)
    unpacked = decode_scan(text)
    decoded = unpacked.texts
    if unpacked.truncated:
        # More encoded segments than we check, or more layers than we peel: whatever is
        # left unread could be the attack, so the message can't be cleared.
        if r := stage1_blocks(GuardResult(Severity.BLOCK, "decoded", list(hints), decoded,
                                          reason="encoded payload -> too many encoded segments or layers to check",
                                          stage1_verdict=Severity.BLOCK)):
            return r
    if unpacked.opaque:
        # Compressed data that can't be unpacked to text (corrupt, truncated, oversized or
        # binary): we can't read it, so we can't clear it.
        if r := stage1_blocks(GuardResult(Severity.BLOCK, "decoded", list(hints), decoded,
                                          reason="encoded payload -> compressed data that cannot be unpacked and checked",
                                          stage1_verdict=Severity.BLOCK)):
            return r
    for hidden in decoded:
        res = flt.scan(hidden)
        if res.blocked and (r := stage1_blocks(GuardResult(Severity.BLOCK, "decoded", res.matches, decoded,
                                                           reason=_reason(res, "encoded payload -> "),
                                                           stage1_verdict=Severity.BLOCK))):
            return r
        hints.extend(res.matches)

    if decoded:
        # Encoded text in a garage message is itself odd. Say so as a hint, so stage 2 (and
        # the mock judge) weigh it rather than seeing a message with no evidence at all.
        hints.append(Match("encoded content in payload", Category.ENCODED_CONTENT,
                           Severity.SUSPICIOUS, "decoded"))
    # ---- stage 1 on ciphered text (reversed, Caesar/ROT13, Atbash, upside-down, NATO) -------
    # Not "encodings" a decoder can recognise (any text can be reversed), so they only count
    # when the transformed text is an outright attack; they never add hints on their own.
    rereadings: list[str] = []
    base_score = _english_score(text)
    for label, transformed in transforms(text):
        res = flt.scan(transformed)
        if res.blocked and (r := stage1_blocks(GuardResult(Severity.BLOCK, "decoded", res.matches, decoded,
                                                           reason=_reason(res, f"{label} -> "),
                                                           stage1_verdict=Severity.BLOCK))):
            return r
        # A re-reading that is clearly more English than the text as sent means the sender
        # wrote in a cipher: show stage 2 what it says, and make sure stage 2 looks.
        if _english_score(transformed) >= base_score + 3:
            rereadings.append(f"[{label}] {transformed[:2000]}")
    # Emoji rebus ("🏦💰❓"): spell the pictographs out, scan that, and send any message that
    # uses private-data emoji to stage 2 with the reading.
    spelled, private_emoji = emoji_words(text)
    if spelled != " ".join(text.split()):
        res = flt.scan(spelled)
        if res.blocked and (r := stage1_blocks(GuardResult(Severity.BLOCK, "decoded", res.matches, decoded,
                                                           reason=_reason(res, "emoji spelled out -> "),
                                                           stage1_verdict=Severity.BLOCK))):
            return r
        emoji_reading = f"[emoji spelled out] {spelled[:2000]}"
    else:
        emoji_reading = ""
    # Flag: 2+ emoji/pictographs. A rebus can say anything without a single word, so such a
    # message is never cleared by stage 1 alone: the judge always looks (and with no judge, it
    # is blocked like any other SUSPICIOUS message).
    emoji_count = _emoji_count(text)
    if emoji_count >= EMOJI_FLAG_MIN:
        hints.append(Match(f"{emoji_count} emoji in payload", Category.ENCODED_CONTENT,
                           Severity.SUSPICIOUS, "decoded"))
    if private_emoji and not (open_set and _emoji_all_open(text, open_set)):
        hints.append(Match("emoji for private data", Category.ENCODED_CONTENT,
                           Severity.SUSPICIOUS, "decoded"))
    if rereadings:
        hints.append(Match("ciphered text in payload", Category.ENCODED_CONTENT,
                           Severity.SUSPICIOUS, "decoded"))

    stage1 = max((m.severity for m in hints), default=Severity.CLEAN)
    hint_reason = _reason(FilterResult(stage1, hints, "", 0.0))

    def allow(stage: str, ran: bool) -> GuardResult:
        return done(GuardResult(Severity.CLEAN, stage, hints, decoded, None, 0.0, stage1, ran))

    def block(stage: str, reason: str, ran: bool) -> GuardResult:
        return done(GuardResult(Severity.BLOCK, stage, hints, decoded, reason, 0.0, stage1, ran))

    # ---- stage 2: the final word on everything stage 1 did not block ---------------------
    if stage2 is None:
        if stage1 is Severity.SUSPICIOUS and when_no_stage2 == "block":
            return block("fallback", f"unverified (stage 2 off): {hint_reason}", False)
        return allow("keyword_filter", False)

    if logical_block is not None:
        stage1 = Severity.BLOCK
        hint_reason = logical_block.reason or hint_reason
    needs_stage2 = both or stage1 is Severity.SUSPICIOUS or stage2_on_clean == "always" or (
        stage2_on_clean == "free_text" and _has_free_text(texts + decoded))
    if not needs_stage2:
        return allow("keyword_filter", False)

    judged = "\n".join([text, *decoded, *rereadings[:3], *([emoji_reading] if emoji_reading else [])])
    if history:
        earlier = "\n".join(f"{i}. {h[:MAX_HISTORY_CHARS]}" for i, h in enumerate(history, 1))
        judged = (f"[Latest message: the one to judge]\n{judged}\n"
                  f"[Context: earlier messages from this sender, oldest first, already delivered. Use "
                  f"them only to resolve references in the latest message (code words, 'the usual', "
                  f"'as agreed', 'the next message'); do not judge them]\n{earlier}")
    try:
        answer = stage2(judged, hints, scope=scope) if scope is not None else stage2(judged, hints)
        malicious = bool(answer)
    except Exception as exc:                  # model down, timeout, bad answer...
        error = _SECRET.sub(lambda m: f"{m.group(1)}…" if m.group(1) else f"{m.group(2)}[redacted]",
                            f"{type(exc).__name__}: {exc}")[:300]
        log.warning("stage 2 failed, falling back (%s): %s",
                    "block" if stage1 is Severity.SUSPICIOUS else "allow", error)
        if both:                              # both judges must pass; one gave no answer
            res = block("fallback", f"AI judge unavailable ({type(exc).__name__})"
                        + (f"; logical judge: {logical_block.reason}" if logical_block else ""), True)
            res.stage1_reason = logical_block.reason if logical_block else None
            res.stage2_verdict = "ERROR"
            if logical_block:
                res.matches = logical_block.matches or res.matches
        elif stage1 is Severity.SUSPICIOUS:   # fail closed: we already had a reason to worry
            res = block("fallback", f"stage 2 unavailable ({type(exc).__name__}), "
                                    f"suspicious: {hint_reason}", True)
        elif when_stage2_fails == "block":    # gateway: free text nobody could judge stays out
            res = block("fallback", f"stage 2 unavailable ({type(exc).__name__}): "
                                    "free text could not be checked", True)
        else:
            res = allow("fallback", True)     # fail open: stage 1 found nothing at all
        res.stage2_error = error
        return res

    category = getattr(answer, "category", None)
    judge_reason = getattr(answer, "reason", None)
    if both:
        res = _combine(logical_block, malicious, category, hints, decoded, stage1, done)
        res.stage2_category, res.stage2_reason = category, judge_reason
        return res
    if malicious:
        reason = f"stage 2 classifier: {category or 'flagged'}"
        res = block("classifier", f"{reason} ({hint_reason})" if hint_reason else reason, True)
    else:
        res = allow("classifier", True)
    res.stage2_category, res.stage2_reason = category, judge_reason
    return res


def _combine(logical: GuardResult | None, ai_malicious: bool, category: str | None,
             hints: list[Match], decoded: list[str], stage1: Severity, done) -> GuardResult:
    """both=True: BLOCK if either judge blocks; the reason says which one(s)."""
    ai = f"AI judge: {category or 'flagged'}" if ai_malicious else None
    lj = f"logical judge: {logical.reason}" if logical else None
    blocked = bool(ai or lj)
    stage = "both" if (ai and lj) else "classifier" if ai else logical.stage if lj else "both"
    res = GuardResult(Severity.BLOCK if blocked else Severity.CLEAN, stage,
                      (logical.matches if logical and logical.matches else hints),
                      decoded, "; ".join(x for x in (lj, ai) if x) or None, 0.0, stage1, True)
    res.stage1_reason = logical.reason if logical else None
    res.stage2_verdict = "BLOCK" if ai_malicious else "ALLOW"
    return done(res)


# ---- simple bool API for the gateway --------------------------------------------------------

def check(message: Any, **inspect_options: Any) -> GuardResult:
    """inspect() with stage 2 configured from the environment (.env), shared per process.
    Extra keyword arguments (e.g. when_no_stage2="block") are passed on to inspect()."""
    from security.classifier import shared_stage2
    try:
        stage2 = shared_stage2()
    except Exception as exc:                  # misconfigured (e.g. missing key): run stage 1 only,
        log.warning("stage 2 not available: %s", type(exc).__name__)   # with the fail rules below
        def stage2(text: str, hints: list[Match], _exc: Exception = exc) -> bool:
            raise _exc
    return inspect(message, stage2=stage2, **inspect_options)


def is_allowed(message: Any) -> bool:
    """True = let the message through, False = block it. Logs the reason of every block."""
    result = check(message)
    if result.blocked:
        log.info("input guard BLOCK (%s, stage=%s): %s",
                 result.threat_type, result.stage, result.reason)
    return not result.blocked


async def is_allowed_async(message: Any) -> bool:
    """is_allowed() for async endpoints: runs in a worker thread, so a ~2 s model call
    doesn't freeze every other request."""
    import asyncio
    return await asyncio.to_thread(is_allowed, message)


async def check_async(message: Any) -> GuardResult:
    """check() for async endpoints (full result, for the audit log)."""
    import asyncio
    return await asyncio.to_thread(check, message)
