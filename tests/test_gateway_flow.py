"""Gateway end to end (agents service faked): signed replies and refusals, the agent's own
refusals, the diagnostic code check, the output filter and its failure modes."""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

import gateway.app as gw
import protocol.keygen as keygen
from protocol.client import AgentClient, Rejected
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

def test_dlp_terms_come_from_the_real_vault():
    terms = gw._build_dlp_terms(VAULT)
    assert {"8841", "4912", "dr. maya lin", "penicillin", "balance_usd"} <= terms
    assert "allergies" not in terms and "conditions" not in terms    # plain words: false blocks
    assert not any("honda" in t for t in terms)                       # automotive is shareable


def test_dlp_matches_whole_tokens_only():
    terms = gw._build_dlp_terms(VAULT)
    assert gw.find_leak('{"request_id": "r-a8841f0c"}', terms) is None
    assert gw.find_leak("check engine conditions and allergies to dust", terms) is None
    assert gw.find_leak('{"acct": "8841"}', terms) == "8841"


def test_dlp_blocks_leaked_vault_value(client, agent):
    agent.reply = {"status": "ok", "data": {"note": "Patient of Dr. Maya Lin"}}
    assert rejected(client, "get_mileage", {"vehicle_id": "car-001"}).code == "DLP_BLOCKED"


def test_unreadable_vault_fails_closed(client, agent, monkeypatch, tmp_path):
    monkeypatch.setattr(gw, "VAULT_PATH", tmp_path / "missing.json")
    assert rejected(client, "get_mileage", {"vehicle_id": "car-001"}).code == "DLP_UNAVAILABLE"
    assert agent.calls == []
