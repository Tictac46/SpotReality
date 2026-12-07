"""Tests for shared/envelope.py. Run from the repo root: uv run pytest"""
import json
from datetime import datetime

import pytest
from pydantic import ValidationError

from shared.envelope import MAX_PAYLOAD_BYTES, Envelope, canonical_bytes, new_envelope


def base(**overrides) -> dict:
    d = json.loads(new_envelope("garage.example", "personal.levi", "get_mileage", {"vehicle_id": "car-001"}).model_dump_json())
    d.update(overrides)
    return d


def test_valid_roundtrip():
    env = Envelope.model_validate(base())
    assert env.intent == "get_mileage"
    assert len(env.nonce) == 32


def test_extra_field_rejected():
    with pytest.raises(ValidationError):
        Envelope.model_validate(base(admin=True))


def test_unknown_intent_rejected():
    with pytest.raises(ValidationError):
        Envelope.model_validate(base(intent="unlock_everything"))


def test_naive_timestamp_rejected():
    with pytest.raises(ValidationError):
        Envelope.model_validate(base(timestamp=datetime.now().isoformat()))  # no timezone


def test_oversized_payload_rejected():
    with pytest.raises(ValidationError):
        Envelope.model_validate(base(payload={"text": "x" * (MAX_PAYLOAD_BYTES + 1)}))


def test_bad_sender_id_rejected():
    with pytest.raises(ValidationError):
        Envelope.model_validate(base(sender_id="Garage Example!"))


def test_frozen():
    env = Envelope.model_validate(base())
    with pytest.raises(ValidationError):
        env.intent = "get_emails"


def test_canonical_bytes_ignore_key_order_and_signature():
    d = base()
    a = Envelope.model_validate(d)
    b = Envelope.model_validate(dict(reversed(list(d.items()))))
    assert canonical_bytes(a) == canonical_bytes(b)
    assert canonical_bytes(a.model_copy(update={"signature": "x"})) == canonical_bytes(a)


def test_canonical_bytes_change_when_content_changes():
    a = Envelope.model_validate(base())
    assert canonical_bytes(a) != canonical_bytes(a.model_copy(update={"intent": "get_emails"}))
