"""Gateway policy layer: policies/<sender_id>.yaml decides which intents a sender may use."""
import pytest

import gateway.app as gw


@pytest.fixture
def policy_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(gw, "POLICY_DIR", tmp_path)
    return tmp_path


def test_repo_garage_policy_allows_car_intents_only():
    allowed = gw.allowed_intents_for("garage.example")
    assert {"get_service_history", "get_mileage", "get_next_service_date", "book_appointment"} <= allowed
    assert not allowed & {"get_bank_balance", "get_emails", "get_health_record", "get_home_address"}
    assert not allowed & {"hello", "hello_ack", "response"}      # handshake/replies never go to the agent


def test_sender_without_policy_file_gets_nothing(policy_dir):
    assert gw.allowed_intents_for("clinic.example") == set()


def test_broken_policy_file_denies_everything(policy_dir):
    (policy_dir / "garage.example.yaml").write_text("allowed_intents: [unclosed\n")
    assert gw.allowed_intents_for("garage.example") == set()


def test_policy_is_read_per_sender(policy_dir):
    (policy_dir / "clinic.example.yaml").write_text("allowed_intents:\n  - ask\n")
    assert gw.allowed_intents_for("clinic.example") == {"ask"}
    assert gw.allowed_intents_for("garage.example") == set()
