"""Output filter (README layer 5): nothing from the restricted vault may leave in a reply.

Two kinds of check on everything the personal agent sends back:

1. Vault terms. Every scalar value (4+ characters) of the restricted, non-automotive vault
   domains, plus their identifier-like keys (`balance_usd`; not plain words like `allergies`
   that ordinary text contains). Matched as whole tokens ("8841" matches "acct 8841", not the
   random id "r-a8841f0c"), in the reply as sent, with digit separators removed
   ("14,820.50", "4 9 1 2") and in anything hidden behind base64/hex/%-encoding.
2. Generic detectors for data that should never be in a garage reply whatever the vault
   holds: IBANs, e-mail addresses, payment card numbers (Luhn-checked).
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Any

from security.decoders import scan as decode_scan

SHAREABLE_DOMAINS = {"automotive"}

_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b", re.IGNORECASE)
_CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_DIGIT_SEP = re.compile(r"(?<=\d)[,  ](?=\d)")      # "14,820" / "4 9 1 2" -> digits joined


def _number_forms(value: int | float) -> set[str]:
    forms = {str(value)}
    if isinstance(value, float):
        forms |= {f"{value:.2f}", f"{value:g}"}
        if value.is_integer():
            forms.add(str(int(value)))
    return forms


def build_terms(vault: dict[str, Any], shared: set[tuple[str, ...]] | None = None) -> frozenset[str]:
    """Terms that must never appear in a reply (lowercase). `shared` lists the vault paths the
    sender's policy shares, as (domain,) or (domain, record); default: the car domain only."""
    shared = {(d,) for d in SHAREABLE_DOMAINS} if shared is None else set(shared)
    terms: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and "_" in k:
                    terms.add(k.lower())
                walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, bool) or node is None:
            return
        elif isinstance(node, (int, float)):
            terms.update(f for f in _number_forms(node) if len(f) >= 4)
        elif isinstance(node, str):
            val = node.strip().lower()
            if len(val) >= 4:
                terms.add(val)

    for name, data in vault.get("domains", {}).items():
        if (name,) in shared:
            continue
        if isinstance(data, dict):
            for record, value in data.items():
                if (name, record) not in shared:
                    walk({record: value})
        else:
            walk(data)
    return frozenset(terms)


@lru_cache(maxsize=8)
def _term_regex(terms: frozenset[str]) -> re.Pattern | None:
    if not terms:
        return None
    alts = "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True))
    return re.compile(rf"(?<![a-z0-9])(?:{alts})(?![a-z0-9])")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _generic(text: str, allow: frozenset[str] = frozenset()) -> str | None:
    if "iban" not in allow and (m := _IBAN.search(text)):
        return f"IBAN-like value '{m.group(0)[:6]}…'"
    if "email" not in allow and _EMAIL.search(text):
        return "e-mail address"
    for m in () if "card" in allow else _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            return "payment card number"
    return None


def find_leak(reply: Any, terms: frozenset[str], allow: frozenset[str] = frozenset()) -> str | None:
    """What leaked (for the audit log), or None. `reply` is the agent's JSON-able answer.
    `allow` turns off generic detectors the sender's policy makes legitimate: "iban", "card"
    (financial shared), "email" (contact or emails shared)."""
    text = reply if isinstance(reply, str) else json.dumps(reply, ensure_ascii=False)
    unpacked = decode_scan(text)
    views = [text, _DIGIT_SEP.sub("", text), *unpacked.texts]
    if unpacked.truncated:
        return "encoded content too large to check"
    regex = _term_regex(terms)
    for i, view in enumerate(views):
        where = " (encoded)" if i >= 2 else ""
        if regex and (m := regex.search(view.lower())):
            return f"vault value '{m.group(0)}'{where}"
        if found := _generic(view, allow):
            return found + where
    return None
