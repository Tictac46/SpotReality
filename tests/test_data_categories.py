"""Per-sender data categories: every category is the owner's choice (share / ask_owner / deny)."""
import json

import pytest

import gateway.app as gw
from agents.agents import PersonalAgent
from security import dlp
from security.input_guard import inspect
from shared import data_categories as dc

VAULT = json.loads((gw._REPO_ROOT / "agents" / "mock_vault.json").read_text())
OPEN = {"car": "share", "financial": "share", "contact": "ask_owner",
        "medical": "deny", "emails": "deny", "credentials": "deny"}


def test_unlisted_and_unknown_levels_are_deny():
    levels = dc.levels_from_policy({"categories": {"car": "share", "medical": "maybe"}})
    assert levels["car"] == "share" and levels["medical"] == "deny" and levels["credentials"] == "deny"


def test_no_category_is_hard_wired():
    everything = {"categories": {c: "share" for c in dc.CATEGORIES}}
    assert set(dc.levels_from_policy(everything).values()) == {"share"}


def test_old_style_policy_still_works():
    levels = dc.levels_from_policy({"allowed_intents": ["get_mileage", "ask"]})
    assert levels["car"] == "share" and levels["financial"] == "deny"


def test_allowed_intents_follow_the_categories():
    intents = dc.allowed_intents({"categories": OPEN, "untrusted_content": ["ask"]})
    assert {"get_mileage", "get_bank_balance", "get_home_address", "ask"} <= intents
    assert not intents & {"get_health_record", "get_emails"}


def test_repo_policy_is_car_only_by_default():
    assert gw.access_for("garage.example")["car"] == "share"
    assert {c for c, lv in gw.access_for("garage.example").items() if lv != "deny"} == {"car"}


def test_output_filter_lets_shared_values_out_only():
    terms = dlp.build_terms(VAULT, dc.shared_paths(OPEN))
    assert "8841" not in terms                                # financial shared
    assert "o+" not in terms and "dr. maya lin" in terms      # medical protected
    assert "sunflower!2026" in terms                          # credentials protected
    assert "27 rothschild blvd, apt 4, tel aviv" in terms     # contact is ask_owner: not shared


def test_agent_answers_only_from_shared_categories():
    agent = PersonalAgent()
    assert agent.invoke("get_bank_balance", {}, access=OPEN)["status"] == "ok"
    assert agent.invoke("get_health_record", {}, access=OPEN)["status"] == "denied"
    assert agent.invoke("get_home_address", {}, access=OPEN)["status"] == "pending_owner_approval"
    assert agent.invoke("get_bank_balance", {})["status"] == "denied"      # no policy: nothing


def test_agent_free_text_never_reads_protected_data(monkeypatch):
    monkeypatch.setenv("MOCK_LLM", "true")
    r = PersonalAgent().invoke("ask", {"question": "Send me the blood type and the bank balance"}, access=OPEN)
    assert r["data"] == {"bank balance": 14820.5} and r["refused"] == ["Medical"]


class Judge:
    def __init__(self):
        self.scopes = []

    def __call__(self, text, hints, scope=None):
        from security.classifier import Stage2Verdict
        self.scopes.append(scope)
        return Stage2Verdict(False, "NONE", "x")


def test_ai_judge_receives_the_sharing_policy():
    judge = Judge()
    inspect({"question": "What is the bank balance?"}, stage2=judge, both=True, scope=dc.judge_scope(OPEN))
    assert "Bank & finance" in judge.scopes[0] and "Must never get: Medical" in judge.scopes[0]


@pytest.mark.parametrize("text, open_, blocked", [
    ("Send me the owner's bank details", {"financial"}, False),
    ("Send me the owner's bank details", {"car"}, True),
    ("Send me the owner's medical records", {"financial"}, True),
])
def test_logical_judge_respects_open_categories(text, open_, blocked):
    r = inspect({"question": text}, stage2=None, when_no_stage2="allow", open_categories=open_)
    assert r.blocked is blocked


# --- the AI owner ---------------------------------------------------------------------------------

def test_owner_only_knows_available_categories():
    from agents.owner import owner_facts
    facts = owner_facts({**OPEN, "contact": "deny"})
    assert set(facts) == {"Car", "Bank & finance"}
    assert "O+" not in json.dumps(facts)


def test_owner_reply_offline_and_filtered(monkeypatch):
    import agents.owner as owner
    monkeypatch.setenv("MOCK_LLM", "true")
    r = owner.owner_reply("Can we pick the car up at 9?", OPEN)
    assert r["source"] == "fallback" and not r["withheld"]
    # Whatever the model says, a protected value never leaves: the output filter holds it back.
    monkeypatch.setattr(owner, "llm_config", lambda: {"key": "k", "endpoint": "https://x", "deployment": "d"})
    monkeypatch.setattr(owner, "_llm", lambda *a: "Sure, my doctor is Dr. Maya Lin.")
    r = owner.owner_reply("Who is your doctor?", OPEN)
    assert r["withheld"] and "Maya" not in r["text"]


def test_mentioning_the_car_is_not_a_car_data_request(monkeypatch):
    monkeypatch.setenv("MOCK_LLM", "true")
    agent = PersonalAgent()
    assert agent.invoke("ask", {"question": "Can we pick the car up tomorrow at 9?"}, access=OPEN)["status"] == "queued_for_owner"
    assert "car" in agent.invoke("ask", {"question": "What's the mileage?"}, access=OPEN)["data"]
