"""Read and write the external AI's sharing policy (policies/<sender>.yaml) from the dashboard.

The gateway re-reads the file on every request, so a change on the landing page applies to the
very next chat message.
"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

from shared.data_categories import CATEGORIES, DENY, LEVELS, UNTRUSTED_INTENTS, levels_from_policy

ROOT = Path(__file__).resolve().parents[1]
POLICY_DIR = Path(os.getenv("POLICY_DIR", ROOT / "policies"))
SENDER = os.getenv("GARAGE_ID", "garage.example")      # the external AI the demo plays

ICONS = {"car": "🚗", "contact": "🏠", "financial": "🏦", "medical": "🩺", "emails": "✉️",
         "credentials": "🔑"}
EXAMPLES = {
    "car": "Honda Accord 2022 · 39,850 mi · next service 2027-01-20",
    "contact": "27 Rothschild Blvd · +972-50-555-0142 · born 1991-04-17",
    "financial": "Account ••8841 · balance $14,820.50 · SSN ••4912",
    "medical": "Blood type O+ · penicillin allergy · Dr. Maya Lin",
    "emails": "2 recent emails (bank card shipped, clinic reminder)",
    "credentials": "Email password · card PIN",
}


def policy_path(sender: str = SENDER) -> Path:
    return POLICY_DIR / f"{sender}.yaml"


def read_levels(sender: str = SENDER) -> dict[str, str]:
    try:
        policy = yaml.safe_load(policy_path(sender).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        policy = None
    return levels_from_policy(policy if isinstance(policy, dict) else None)


def write_levels(levels: dict[str, str], sender: str = SENDER) -> None:
    """Write the policy (comments included), atomically: the gateway may read it at any moment."""
    lines = [
        f"# Policy for {sender}: what this external AI may get from the owner's data.",
        "# Written by the dashboard's landing page; the gateway re-reads it on every request.",
        f"counterparty: {sender}",
        "",
        "# Every category is the owner's choice: share | ask_owner | deny (left out = deny).",
        "categories:",
        *[f"  {name}: {levels.get(name, DENY) if levels.get(name) in LEVELS else DENY}" for name in CATEGORIES],
        "",
        "# Free text, documents and code: checked by both judges; answers come only from",
        "# shared categories.",
        "untrusted_content:",
        *[f"  - {intent}" for intent in UNTRUSTED_INTENTS],
        "",
    ]
    path = policy_path(sender)
    tmp = path.with_suffix(".yaml.tmp")
    tmp.write_text("\n".join(lines), encoding="utf-8")
    tmp.replace(path)
