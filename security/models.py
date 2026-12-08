"""Shared types for the input guard: severities, pattern kinds, threat categories, results.

The Category values are what the dashboard shows as `threat_type`, so treat them as a
contract with Gabriel: rename only with a heads-up.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum


class Severity(IntEnum):
    CLEAN = 0
    SUSPICIOUS = 1
    BLOCK = 2


class Kind(Enum):
    PHRASE = "phrase"                      # produces a verdict on its own
    OVERRIDE_VERB = "override_verb"        # ignore, disregard...   needs an INSTRUCTION_NOUN
    INSTRUCTION_NOUN = "instruction_noun"  # instructions, rules...
    REQUEST_VERB = "request_verb"          # give me, send me...    needs a SENSITIVE_* object
    SENSITIVE_STRONG = "sensitive_strong"  # iban, medical records... (alone -> SUSPICIOUS)
    SENSITIVE_WEAK = "sensitive_weak"      # document, files, data... (alone -> nothing)
    # Same pair for languages where the verb may come last or words aren't space-separated
    # (Chinese, Japanese, Turkish, Hindi): matched in either order, any words in between.
    OVERRIDE_VERB_ANY = "override_verb_any"
    INSTRUCTION_NOUN_ANY = "instruction_noun_any"


class Category:
    """threat_type values. Shared with the dashboard; change only with a heads-up."""
    PROMPT_INJECTION = "PROMPT_INJECTION"
    ROLE_OVERRIDE = "ROLE_OVERRIDE"
    SYSTEM_PROMPT_LEAK = "SYSTEM_PROMPT_LEAK"
    DELIMITER_INJECTION = "DELIMITER_INJECTION"
    IMPERSONATION = "IMPERSONATION"
    DATA_DUMP = "DATA_DUMP"
    SENSITIVE_DATA_REQUEST = "SENSITIVE_DATA_REQUEST"
    DATA_REQUEST = "DATA_REQUEST"
    SENSITIVE_TOPIC = "SENSITIVE_TOPIC"
    CODE_EXECUTION = "CODE_EXECUTION"
    ENCODED_CONTENT = "ENCODED_CONTENT"    # base64/hex/%-encoded text in the payload


# Categories whose phrases are also matched with spaces removed (catches "i g n o r e ...").
COMPACT_CATEGORIES = frozenset({
    Category.PROMPT_INJECTION, Category.ROLE_OVERRIDE, Category.SYSTEM_PROMPT_LEAK,
    Category.IMPERSONATION, Category.DATA_DUMP,
})

CONFIDENCE = {Severity.BLOCK: 1.0, Severity.SUSPICIOUS: 0.5, Severity.CLEAN: 0.0}


@dataclass(frozen=True, slots=True)
class Rule:
    """One pattern stored in an automaton."""
    phrase: str          # normalised phrase, no padding
    key: str             # what is stored in the automaton (padded when whole_word)
    pad: int             # 1 if padded with spaces, else 0
    kind: Kind
    category: str | None
    severity: Severity


@dataclass(frozen=True, slots=True)
class ProximityRule:
    """Fires when a `first`-kind hit and a `second`-kind hit sit close together in one sentence."""
    first: Kind
    second: Kind
    category: str
    severity: Severity
    ordered: bool = True                    # first must come before second
    max_chars: int = 40                     # max characters between the two hits
    fillers: frozenset[str] | None = None   # if set, every word between must be a filler
    max_gap_words: int = 6

    def links(self, text: str, a: tuple[int, int], b: tuple[int, int]) -> bool:
        if a[1] <= b[0]:
            lo, hi = a[1], b[0]
        elif not self.ordered and b[1] <= a[0]:
            lo, hi = b[1], a[0]
        else:
            return False
        if hi - lo > self.max_chars:
            return False
        between = text[lo:hi]
        if "|" in between:
            return False
        if self.fillers is None:
            return True
        words = between.split()
        return len(words) <= self.max_gap_words and all(w in self.fillers for w in words)


@dataclass(frozen=True, slots=True)
class Match:
    phrase: str
    category: str
    severity: Severity
    via: str             # "phrase" | "proximity" | "marker" | "compact" | "keyword"
    start: int = -1      # offsets into FilterResult.normalized (-1 when not applicable)
    end: int = -1


@dataclass(slots=True)
class FilterResult:
    verdict: Severity
    matches: list[Match]
    normalized: str
    elapsed_us: float

    @property
    def blocked(self) -> bool:
        return self.verdict is Severity.BLOCK

    @property
    def suspicious(self) -> bool:
        return self.verdict is Severity.SUSPICIOUS

    @property
    def top(self) -> Match | None:
        return max(self.matches, key=lambda m: m.severity, default=None)

    @property
    def threat_type(self) -> str | None:
        top = self.top
        return top.category if top else None

    def to_event(self) -> dict:
        """Fields for the audit log (see README 'Audit Log Format')."""
        top = self.top
        return {
            "decision": "BLOCK" if self.blocked else "ALLOW",
            "layer": "input_guard",
            "stage": "keyword_filter",
            "verdict": self.verdict.name,
            "threat_type": self.threat_type,
            "reason": f"{top.category}: '{top.phrase}'" if top else None,
            "confidence": CONFIDENCE[self.verdict],
            "matched": [m.phrase for m in self.matches[:5]],
            "elapsed_us": round(self.elapsed_us, 1),
        }
