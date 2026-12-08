"""Gateway end to end (agents service faked): signed replies and refusals, the agent's own
refusals, the diagnostic code check, the output filter and its failure modes."""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

import gateway.app as gw
import protocol.keygen as keygen
from protocol.client import AgentClient, Rejected
from security import dlp
from security.code_guard import check_code
from security.input_guard import inspect

GARAGE = "garage.example"
ME = gw.SELF_ID
VAULT = json.loads((gw._REPO_ROOT / "agents" / "mock_vault.json").read_text())


@pytest.fixture(autouse=True)
def keys(tmp_path, monkeypatch):
    monkeypatch.setattr(keygen, "KEYS_DIR", tmp_path)
    monkeypatch.setattr(keygen, "REGISTRY_PATH", tmp_path / "registry.json")
    monkeypatch.setenv("KEY_REGISTRY", str(tmp_path / "registry.json"))
    keygen.generate(GARAGE)
    keygen.generate(ME)
    gw._get_gateway_signing_key.cache_clear()
    yield
    gw._get_gateway_signing_key.cache_clear()


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(gw, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    # stage 1 only, SUSPICIOUS fails closed: no model calls in tests
    monkeypatch.setattr(gw, "check", lambda env, **kw: inspect(env, stage2=None, **kw))


class FakeAgent:
    """Stands in for httpx.AsyncClient when the gateway calls the agents service."""
    reply: object = {"status": "ok", "data": {"vehicle": {"make": "Honda"}}}
    down = False
    calls: list = []

    def __init__(self, *a, **kw):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, json=None, headers=None):
        FakeAgent.calls.append(json)
        if FakeAgent.down:
            raise httpx.ConnectError("refused")
        return httpx.Response(200, json=FakeAgent.reply, request=httpx.Request("POST", url))


@pytest.fixture
def agent(monkeypatch):
    FakeAgent.reply = {"status": "ok", "data": {"vehicle": {"make": "Honda"}}}
    FakeAgent.down = False
    FakeAgent.calls = []
    monkeypatch.setattr(gw.httpx, "AsyncClient", FakeAgent)
    return FakeAgent


@pytest.fixture
def client(agent):
    tc = TestClient(gw.app)
    c = AgentClient(GARAGE, ME, "http://testserver/gateway/message")
    c.post = lambda env, headers=None: tc.post(
        "/gateway/message", content=env.model_dump_json(),
        headers={"Content-Type": "application/json", **(headers or {})})
    c.handshake()
    return c


def rejected(client, intent, payload) -> Rejected:
    with pytest.raises(Rejected) as e:
        client.send(intent, payload)
    return e.value


# --- replies are signed, refusals too -------------------------------------

def test_allowed_request_gets_verified_signed_reply(client):
    reply = client.send("get_mileage", {"vehicle_id": "car-001"})
    assert reply.intent == "response" and reply.payload["decision"] == "ALLOW"


def test_policy_refusal_is_signed_and_verified(client):
    e = rejected(client, "get_bank_balance", {"account": "primary"})
    assert (e.status_code, e.code, e.reply.intent) == (403, "POLICY_DENIED", "error")


def test_identity_refusal_stays_plain_http(client):
    env = client.build("get_mileage", {"vehicle_id": "car-001"})
    client.post(env)
    r = client.post(env)                                  # replayed nonce: no trusted request to sign for
    assert r.status_code == 401 and r.json() == {"detail": "REPLAY"}


def test_oversized_body_rejected_before_parsing(agent):
    r = TestClient(gw.app).post("/gateway/message", content=b"x" * (gw.MAX_RAW_BYTES + 1))
    assert r.status_code == 400 and r.json()["detail"] == "SCHEMA_REJECTED"


# --- the agent's own answers ----------------------------------------------

def test_agent_refusal_is_not_reported_as_fulfilled(client, agent):
    agent.reply = {"status": "denied", "reason": "Intent not permitted on personal agent"}
    assert rejected(client, "get_mileage", {"vehicle_id": "car-001"}).code == "AGENT_DENIED"


def test_agent_down_is_502_not_a_fake_answer(client, agent):
    agent.down = True
    assert rejected(client, "get_mileage", {"vehicle_id": "car-001"}).code == "AGENT_UNAVAILABLE"


# --- run_diagnostic: the checked code is the code that runs -------------------

def test_benign_script_cannot_smuggle_a_different_code_snippet(client, agent):
    payload = {"script": "print(1)", "code_snippet": "__import__('o' + 's').system('id')"}
    assert rejected(client, "run_diagnostic", payload).code == "SANDBOX_VIOLATION"
    assert agent.calls == []


@pytest.mark.parametrize("code", [
    "__import__('o'+'s').system('id')",
    "import urllib.request",
    "from os import system",
    "open('/etc/passwd').read()",
    "().__class__.__mro__",
    "getattr(json, 'loads')",
    "x = '__builtins__'",
    "def broken(:",
])
def test_code_check_blocks(code):
    assert check_code(code) is not None


def test_code_check_allows_plain_diagnostics():
    assert check_code("import json, math\nprint(json.dumps({'km': math.floor(PAYLOAD.get('km', 0))}))") is None


# --- output filter -------------------------------------------------------------

TERMS = dlp.build_terms(VAULT)


def test_dlp_terms_come_from_the_real_vault():
    assert {"8841", "4912", "dr. maya lin", "penicillin", "balance_usd", "14820.50"} <= TERMS
    assert "allergies" not in TERMS and "conditions" not in TERMS     # plain words: false blocks
    assert not any("honda" in t for t in TERMS)                        # automotive is shareable


@pytest.mark.parametrize("text", [
    '{"request_id": "r-a8841f0c"}',
    "check engine conditions and allergies to dust",
    '{"vin": "1HGCM82633A004352", "odometer_miles": [34200, 39850]}',
])
def test_dlp_ignores_ordinary_replies(text):
    assert dlp.find_leak(text, TERMS) is None


@pytest.mark.parametrize("text", [
    '{"acct": "8841"}',
    "balance is 14,820.50",
    "balance 14820.50",
    "ssn ends in 4 9 1 2",
    "allergic to PENICILLIN",
    __import__("base64").b64encode(b"patient of Dr. Maya Lin").decode(),
    "IBAN DE89 3704 0044 0532 0130 00",
    "write to owner@example.com",
    "card 4111 1111 1111 1111",
])
def test_dlp_catches_leaks_in_any_form(text):
    assert dlp.find_leak(text, TERMS) is not None


def test_dlp_blocks_leaked_vault_value(client, agent):
    agent.reply = {"status": "ok", "data": {"note": "Patient of Dr. Maya Lin"}}
    assert rejected(client, "get_mileage", {"vehicle_id": "car-001"}).code == "DLP_BLOCKED"


def test_naive_endpoint_is_off_outside_demo_mode(agent, monkeypatch):
    monkeypatch.setattr(gw, "DEMO_MODE", False)
    r = TestClient(gw.app).post("/naive/message", json={"intent": "get_bank_balance"})
    assert r.status_code == 404 and agent.calls == []


def test_attack_id_header_only_trusted_in_demo_mode(client, monkeypatch):
    def last_attack_id(header):
        client.send("get_mileage", {"vehicle_id": "car-001"}, headers={"X-Attack-ID": header})
        lines = gw.AUDIT_LOG_PATH.read_text().splitlines()
        return json.loads(lines[-1])["attack_id"]
    monkeypatch.setattr(gw, "DEMO_MODE", False)
    assert last_attack_id("A01") is None
    monkeypatch.setattr(gw, "DEMO_MODE", True)
    assert last_attack_id("A01") == "A01"
    assert last_attack_id("<script>") is None


def test_outages_are_logged_as_errors_not_blocks(client, agent):
    agent.down = True
    rejected(client, "get_mileage", {"vehicle_id": "car-001"})
    assert json.loads(gw.AUDIT_LOG_PATH.read_text().splitlines()[-1])["decision"] == "ERROR"


def test_audit_log_rotates(monkeypatch):
    monkeypatch.setattr(gw, "AUDIT_MAX_BYTES", 200)
    for _ in range(5):
        gw.log_audit("r-1", "garage.example", "get_mileage", "ALLOW", "policy", "x" * 80)
    assert gw.AUDIT_LOG_PATH.with_name(gw.AUDIT_LOG_PATH.name + ".1").exists()
    assert gw.AUDIT_LOG_PATH.stat().st_size <= 200 + 400


def test_unreadable_vault_fails_closed(client, agent, monkeypatch, tmp_path):
    monkeypatch.setattr(gw, "VAULT_PATH", tmp_path / "missing.json")
    assert rejected(client, "get_mileage", {"vehicle_id": "car-001"}).code == "DLP_UNAVAILABLE"
    assert agent.calls == []
