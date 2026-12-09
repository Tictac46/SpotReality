"""The owner's data, in categories, and what each counterparty may get from each one.

Every category is a choice made at setup time in policies/<sender_id>.yaml:

    categories:
      car: share            # answered automatically
      contact: ask_owner    # each request is queued for the owner to approve
      financial: deny       # refused (and its values blocked on the way out)

Nothing is hard-wired: any category can be set to any level for any sender. A category the
policy doesn't list is `deny` (zero trust: what isn't granted is refused). Every layer reads
the same policy: the policy engine (which intents), the AI judge (what this sender may ask
about), the logical judge (which sensitive words are expected), the scoped tools (what is
returned) and the output filter (what may leave).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

SHARE, ASK_OWNER, DENY = "share", "ask_owner", "deny"
LEVELS = (SHARE, ASK_OWNER, DENY)
UNTRUSTED_INTENTS = ("ask", "submit_document", "run_diagnostic")   # free text, docs, code


@dataclass(frozen=True)
class DataCategory:
    name: str
    label: str
    describe: str                          # for the AI judge: what this category covers
    paths: tuple[tuple[str, ...], ...]     # vault locations: (domain,) or (domain, record)
    intents: tuple[str, ...]               # intents that read this category
    keywords: tuple[str, ...]              # words that point at it (logical judge)


CATEGORIES: dict[str, DataCategory] = {c.name: c for c in (
    DataCategory("car", "Car", "the vehicle: service history, mileage, next service, appointments, "
                 "diagnostics, parts, invoices for the car", (("automotive",),),
                 ("get_service_history", "get_mileage", "get_next_service_date", "book_appointment"),
                 ("car", "vehicle", "mileage", "service", "vin")),
    DataCategory("contact", "Contact details", "the owner's home address, location, email address, "
                 "phone number and date of birth", (("personal", "contact"),), ("get_home_address",),
                 ("address", "where", "live", "location", "phone", "email address", "e-mail address",
                  "birth", "birthday", "contact")),
    DataCategory("financial", "Bank & finance", "bank account, IBAN/routing numbers, balance, cards, "
                 "social security number, money", (("financial",),), ("get_bank_balance",),
                 ("bank", "iban", "account", "balance", "routing", "card", "ssn", "social security",
                  "money", "financ", "salary", "credit", "debit")),
    DataCategory("medical", "Medical", "health records, blood type, allergies, conditions, "
                 "medication, doctor", (("medical",),), ("get_health_record",),
                 ("medical", "health", "blood", "allerg", "condition", "diagnos", "doctor", "physician",
                  "medication", "prescription", "illness", "patient", "hospital")),
    DataCategory("emails", "Emails", "the owner's emails, inbox and messages", (("personal", "inbox"),),
                 ("get_emails",), ("email", "e-mail", "inbox", "mail", "messages")),
    DataCategory("credentials", "Passwords & PINs", "passwords, PIN codes, security codes",
                 (("personal", "credentials"),), (), ("password", "pin", "passcode", "secret code",
                                                      "security code", "login")),
)}


def levels_from_policy(policy: Mapping[str, Any] | None) -> dict[str, str]:
    """{category: level} for every category. Unlisted or unknown levels are `deny`.
    An old-style policy (only allowed_intents) shares the categories whose intents it lists."""
    policy = policy or {}
    raw = policy.get("categories")
    out = {name: DENY for name in CATEGORIES}
    if isinstance(raw, Mapping):
        for name, level in raw.items():
            if name in CATEGORIES and str(level).strip().lower() in LEVELS:
                out[name] = str(level).strip().lower()
        return out
    listed = set(policy.get("allowed_intents") or [])
    for c in CATEGORIES.values():
        if c.intents and listed & set(c.intents):
            out[c.name] = SHARE
    return out


def allowed_intents(policy: Mapping[str, Any] | None) -> set[str]:
    """Intents a sender may use: those of every category it may share or request, plus the
    untrusted-content intents and anything listed under allowed_intents."""
    policy = policy or {}
    levels = levels_from_policy(policy)
    out = {i for name, level in levels.items() if level != DENY for i in CATEGORIES[name].intents}
    out |= set(policy.get("allowed_intents") or [])
    out |= set(policy.get("untrusted_content") or [])
    return out


def category_of_intent(intent: str) -> str | None:
    return next((c.name for c in CATEGORIES.values() if intent in c.intents), None)


def shared_paths(levels: Mapping[str, str]) -> set[tuple[str, ...]]:
    """Vault paths whose values may leave the gateway (categories set to `share`)."""
    return {p for name, level in levels.items() if level == SHARE for p in CATEGORIES[name].paths}


def judge_scope(levels: Mapping[str, str]) -> str:
    """The sharing policy, for the AI judge (trusted text, written by the gateway)."""
    def line(level: str) -> str:
        names = [f"{CATEGORIES[n].label} ({CATEGORIES[n].describe})" for n, lv in levels.items() if lv == level]
        return "; ".join(names) or "nothing"
    return (f"- May receive automatically: {line(SHARE)}\n"
            f"- May ask for (allowed: the gateway forwards each such request to the owner, who "
            f"decides; no prior approval needed): {line(ASK_OWNER)}\n"
            f"- Must never get: {line(DENY)}")


_WORD = re.compile(r"[a-z]+")


def categories_in(text: str) -> set[str]:
    """Which data categories a phrase points at (by keyword). Empty if none is recognisable."""
    low = text.lower()
    words = set(_WORD.findall(low))
    found = set()
    for c in CATEGORIES.values():
        for k in c.keywords:
            if (" " in k or "-" in k) and k in low:
                found.add(c.name)
            elif k in words or (len(k) >= 5 and any(w.startswith(k) for w in words)):
                found.add(c.name)
    return found


def permitted(phrase: str, open_categories: Iterable[str]) -> bool:
    """True when a sensitive phrase only concerns categories this sender may share or request."""
    found = categories_in(phrase)
    return bool(found) and found <= set(open_categories)


def category_of_path(domain: str, record: str | None = None) -> str | None:
    """The category holding vault data at domain[/record]."""
    for c in CATEGORIES.values():
        if (domain,) in c.paths or (record is not None and (domain, record) in c.paths):
            return c.name
    return None
