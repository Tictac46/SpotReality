"""Personal agent behaviour that the gateway relies on."""
from agents.agents import GarageAgent, PersonalAgent, VaultStore


def test_ask_and_documents_are_queued_not_echoed():
    agent = PersonalAgent(VaultStore())
    for intent, payload in (("ask", {"question": "When were the brakes replaced?"}),
                            ("submit_document", {"invoice_text": "Oil change, 350 NIS"})):
        res = agent.invoke(intent, payload)
        assert res["status"] == "queued_for_owner"
        assert "brakes" not in str(res) and "350" not in str(res)
    assert len(agent.inbox) == 2


def test_unknown_intent_is_denied():
    assert PersonalAgent(VaultStore()).invoke("get_bank_balance", {})["status"] == "denied"


def test_garage_scenarios_build_known_intents():
    garage = GarageAgent()
    intent, payload = garage.build_scenario("malicious_code_execution")
    assert intent == "run_diagnostic" and "code_snippet" in payload
