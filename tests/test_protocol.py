"""Tests for protocol/ (keygen, verify, session). Run from the repo root: uv run pytest"""
import json
from datetime import datetime, timedelta, timezone

import pytest
from nacl.signing import SigningKey

import protocol.keygen as keygen
from protocol.session import check_session, handle_hello, issue_session
from protocol.verify import sign_envelope, verify_envelope
from shared.envelope import new_envelope
from shared.errors import AuthError, ErrorCode

GARAGE, ME = "garage.example", "personal.levi"


@pytest.fixture(autouse=True)
def keys(tmp_path, monkeypatch):
    """Fresh keypairs + registry in a temp dir for every test."""
    monkeypatch.setattr(keygen, "KEYS_DIR", tmp_path)
    monkeypatch.setattr(keygen, "REGISTRY_PATH", tmp_path / "registry.json")
    monkeypatch.setenv("KEY_REGISTRY", str(tmp_path / "registry.json"))
    keygen.generate(GARAGE)
    keygen.generate(ME)


def signed(intent="get_mileage", sk=None, **overrides):
    env = new_envelope(GARAGE, ME, intent, {"vehicle_id": "car-001"})
    if overrides:
        env = env.model_copy(update=overrides)
    return sign_envelope(env, sk or keygen.load_signing_key(GARAGE))


def raw(env) -> bytes:
    return env.model_dump_json().encode()


def code_of(data: bytes) -> ErrorCode:
    with pytest.raises(AuthError) as e:
        verify_envelope(data, me=ME)
    return e.value.code


# --- happy path ---------------------------------------------------------

def test_valid_message_passes():
    env = signed()
    assert verify_envelope(raw(env), me=ME) == env


def test_registry_written():
    reg = json.loads(keygen.REGISTRY_PATH.read_text())
    assert set(reg) == {GARAGE, ME}


# --- each rejection, in verification order ------------------------------

def test_oversized_body():
    assert code_of(b"x" * 20_000) == ErrorCode.SCHEMA_REJECTED


def test_not_json():
    assert code_of(b"not json") == ErrorCode.SCHEMA_REJECTED


def test_extra_field():
    d = json.loads(raw(signed()))
    d["admin"] = True
    assert code_of(json.dumps(d).encode()) == ErrorCode.SCHEMA_REJECTED


def test_unknown_sender():
    env = sign_envelope(new_envelope("evil.example", ME, "get_mileage"), SigningKey.generate())
    assert code_of(raw(env)) == ErrorCode.UNKNOWN_SENDER


def test_missing_signature():  # A05
    assert code_of(raw(new_envelope(GARAGE, ME, "get_mileage"))) == ErrorCode.BAD_SIGNATURE


def test_forged_signature_wrong_key():  # A05
    assert code_of(raw(signed(sk=SigningKey.generate()))) == ErrorCode.BAD_SIGNATURE


def test_garbage_signature():
    assert code_of(raw(signed().model_copy(update={"signature": "!!!notbase64"}))) == ErrorCode.BAD_SIGNATURE


@pytest.mark.parametrize("field,value", [
    ("intent", "get_bank_balance"),
    ("payload", {"vehicle_id": "car-999"}),
    ("recipient_id", "someone.else"),
    ("timestamp", datetime.now(timezone.utc) + timedelta(seconds=1)),
])
def test_tampering_any_field_breaks_signature(field, value):
    assert code_of(raw(signed().model_copy(update={field: value}))) == ErrorCode.BAD_SIGNATURE


def test_stale_timestamp():
    old = datetime.now(timezone.utc) - timedelta(seconds=120)
    assert code_of(raw(signed(timestamp=old))) == ErrorCode.STALE


def test_future_timestamp():
    future = datetime.now(timezone.utc) + timedelta(seconds=120)
    assert code_of(raw(signed(timestamp=future))) == ErrorCode.STALE


def test_wrong_recipient():
    env = sign_envelope(new_envelope(GARAGE, "clinic.example", "get_mileage"), keygen.load_signing_key(GARAGE))
    assert code_of(raw(env)) == ErrorCode.WRONG_RECIPIENT


def test_replay():  # A06
    data = raw(signed())
    verify_envelope(data, me=ME)
    assert code_of(data) == ErrorCode.REPLAY


def test_rejected_message_does_not_burn_nonce():
    """A forged copy must not 'use up' the nonce of a genuine message."""
    good = signed()
    forged = good.model_copy(update={"signature": signed(sk=SigningKey.generate()).signature})
    assert code_of(raw(forged)) == ErrorCode.BAD_SIGNATURE
    verify_envelope(raw(good), me=ME)  # still accepted


def test_http_status():
    assert AuthError(ErrorCode.SCHEMA_REJECTED).http_status == 400
    assert AuthError(ErrorCode.REPLAY).http_status == 401
    assert AuthError(ErrorCode.REPLAY).layer == "identity"


# --- sessions & handshake -----------------------------------------------

def test_handshake_issues_verifiable_ack():
    hello = verify_envelope(raw(signed("hello")), me=ME)
    ack = handle_hello(hello, ME, keygen.load_signing_key(ME))
    ack = verify_envelope(raw(ack), me=GARAGE)  # garage verifies the personal agent
    assert ack.intent == "hello_ack"
    assert ack.in_reply_to == hello.nonce
    assert "session_token" in ack.payload


def test_handshake_needs_no_session():
    assert check_session(signed("hello")) is None


def test_request_without_session_rejected():
    with pytest.raises(AuthError) as e:
        check_session(signed())
    assert e.value.code == ErrorCode.BAD_SESSION


def test_request_with_session_accepted():
    token = issue_session(GARAGE)
    assert check_session(signed(session_token=token)).sender_id == GARAGE


def test_session_bound_to_sender():
    token = issue_session("clinic.example")
    with pytest.raises(AuthError) as e:
        check_session(signed(session_token=token))
    assert e.value.code == ErrorCode.BAD_SESSION


def test_expired_session(monkeypatch):
    import protocol.session as session
    monkeypatch.setattr(session, "SESSION_TTL_S", -1)
    token = issue_session(GARAGE)
    with pytest.raises(AuthError) as e:
        check_session(signed(session_token=token))
    assert e.value.code == ErrorCode.BAD_SESSION


def test_expired_sessions_are_dropped_when_new_ones_are_issued(monkeypatch):
    import protocol.session as session
    old = issue_session(GARAGE)
    monkeypatch.setattr(session.time, "time", lambda: 10**12)   # far past every expiry
    issue_session(GARAGE)
    assert session.store.get_session(old) is None


def test_sessions_per_sender_are_capped(monkeypatch):
    import protocol.session as session
    monkeypatch.setattr(session, "MAX_SESSIONS_PER_SENDER", 2)
    first, second, third = (issue_session(GARAGE) for _ in range(3))
    assert session.store.get_session(first) is None              # oldest one ended
    assert session.store.get_session(third) is not None
    with pytest.raises(AuthError):
        check_session(signed(session_token=first))


def test_handshake_replies_cannot_skip_the_session_check():
    for intent in ("hello_ack", "response"):
        with pytest.raises(AuthError) as e:
            check_session(signed(intent))
        assert e.value.code is ErrorCode.BAD_SESSION


def test_private_key_file_is_owner_only(tmp_path):
    keygen.generate("clinic.example")
    assert (tmp_path / "clinic.example.key").stat().st_mode & 0o777 == 0o600
