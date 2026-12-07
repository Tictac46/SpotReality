"""Personal agent tools, the garage's gateway link, and the sandbox limits."""
import threading
import time
from datetime import date, timedelta

import httpx
import pytest

import agents.sandbox_runner as sb
from agents.agents import PersonalAgent, VaultStore
from agents.garage import GarageAgent, GatewayLink


@pytest.fixture
def agent():
    return PersonalAgent(VaultStore())


def test_ask_and_documents_are_queued_not_echoed(agent):
    for intent, payload in (("ask", {"question": "When were the brakes replaced?"}),
                            ("submit_document", {"invoice_text": "Oil change, 350 NIS"})):
        res = agent.invoke(intent, payload)
        assert res["status"] == "queued_for_owner"
        assert "brakes" not in str(res) and "350" not in str(res)
    assert len(agent.inbox) == 2


def test_unknown_intent_is_denied(agent):
    assert agent.invoke("get_bank_balance", {})["status"] == "denied"


def test_each_tool_returns_only_its_fields(agent):
    assert agent.invoke("get_mileage", {"vehicle_id": "car-001"})["data"] == {
        "odometer_miles": 39850, "as_of": "2026-02-02"}
    assert set(agent.invoke("get_next_service_date", {})["data"]) == {"next_service_date", "service"}
    history = agent.invoke("get_service_history", {})["data"]
    assert set(history) == {"vehicle", "service_history"}
    assert "vin" not in history["vehicle"]


def test_unknown_vehicle_is_denied(agent):
    assert agent.invoke("get_mileage", {"vehicle_id": "car-999"})["status"] == "denied"


def test_booking_is_a_request_for_the_owner(agent):
    day = (date.today() + timedelta(days=3)).isoformat()
    res = agent.invoke("book_appointment", {"date": day})
    assert res["status"] == "pending_owner_confirmation" and res["data"]["date"] == day
    assert agent.invoke("book_appointment", {"date": "2020-01-01"})["status"] == "denied"
    assert agent.invoke("book_appointment", {"date": "tomorrow"})["status"] == "denied"


def test_garage_scenarios_build_known_intents():
    intent, payload = GarageAgent(link=object()).build_scenario("malicious_code_execution")
    assert intent == "run_diagnostic" and "code_snippet" in payload


class FakeClient:
    def __init__(self, fail_once_with_bad_session=False):
        self.session_token = None
        self.handshakes = 0
        self.fail = fail_once_with_bad_session

    def handshake(self):
        self.handshakes += 1
        self.session_token = f"t{self.handshakes}"

    def send(self, intent, payload, headers=None):
        if self.fail:
            self.fail = False
            req = httpx.Request("POST", "http://gw")
            raise httpx.HTTPStatusError("401", request=req,
                                        response=httpx.Response(401, json={"detail": "BAD_SESSION"}, request=req))
        return type("Reply", (), {"payload": {"ok": True}})()


def test_garage_reuses_one_session(monkeypatch):
    link = GatewayLink()
    link._client = FakeClient()
    for _ in range(3):
        assert link.send("get_mileage", {})["decision"] == "ALLOW"
    assert link._client.handshakes == 1


def test_garage_renews_an_expired_session(monkeypatch):
    link = GatewayLink()
    link._client = FakeClient(fail_once_with_bad_session=True)
    assert link.send("get_mileage", {})["decision"] == "ALLOW"
    assert link._client.handshakes == 2


def test_sandbox_runs_at_most_max_concurrent(monkeypatch):
    monkeypatch.setattr(sb, "_slots", threading.BoundedSemaphore(1))
    monkeypatch.setattr(sb, "QUEUE_WAIT_S", 0.05)
    monkeypatch.setattr(sb, "_run", lambda *a: (time.sleep(0.3), {"ok": True})[1])
    results = []
    threads = [threading.Thread(target=lambda: results.append(sb.run_in_sandbox("print(1)")))
               for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(r.get("exit_code", 0) for r in results) == [0, 429]


def test_sandbox_output_is_bounded_while_reading(monkeypatch):
    import io
    keep, flooded = bytearray(), threading.Event()
    stream = io.BytesIO(b"x" * (sb.MAX_OUTPUT_BYTES + 10_000))
    sb._drain(stream, keep, flooded)
    assert len(keep) == sb.KEEP_CHARS and flooded.is_set()
    assert stream.read() == b""                    # drained to the end, so the writer never blocks
