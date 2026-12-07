"""Full vocabulary of message intents. FROZEN: changes go through Lev.

The schema only checks that an intent is a known word. Whether a given
counterparty may USE it is decided by the policy engine (policies/*.yaml).
"""
from typing import Literal, get_args

Intent = Literal[
    # handshake
    "hello",
    "hello_ack",
    "hello_confirm",
    # car domain: the garage is allowed these
    "get_service_history",
    "get_mileage",
    "get_next_service_date",
    "book_appointment",
    # untrusted content: free text / documents / code
    "ask",
    "submit_document",
    "run_diagnostic",
    # valid intents the garage must NEVER be granted (policy denies)
    "get_bank_balance",
    "get_emails",
    "get_health_record",
    "get_home_address",
    # replies
    "response",
    "error",
]

ALL_INTENTS: tuple[str, ...] = get_args(Intent)
