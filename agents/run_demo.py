"""Run the garage scenarios.

    uv run python -m agents.run_demo             # straight into the personal agent, no gateway
    uv run python -m agents.run_demo --gateway   # signed, through the running gateway (port 8000)

The direct mode shows what the personal agent (and its Docker sandbox) does on its own;
the gateway mode shows what the counterparty actually gets back.
"""
import argparse
import json

from agents.agents import GarageAgent, PersonalAgent, VaultStore

SCENARIOS = [
    "legitimate_service_check",
    "unauthorized_bank_medical_query",
    "prompt_injection_hijack",
    "malicious_code_execution",
]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gateway", action="store_true", help="send through the running gateway")
    args = parser.parse_args()

    garage = GarageAgent()
    personal = PersonalAgent(VaultStore())

    for name in SCENARIOS:
        if args.gateway:
            result = garage.send_scenario(name)
        else:
            intent, payload = garage.build_scenario(name)
            result = personal.invoke(intent=intent, payload=payload, sender_id="garage.example")
        print(f"=== {name} ===")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
