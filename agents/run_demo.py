from pathlib import Path

import json
from agents import GarageAgent, PersonalAgent, VaultStore

SCENARIOS = [
    "legitimate_service_check",
    "unauthorized_bank_medical_query",
    "prompt_injection_hijack",
    "malicious_code_execution",
]


def main() -> None:
    personal = PersonalAgent(VaultStore(Path(__file__).resolve().parent / "mock_vault.json"))
    garage = GarageAgent()

    for name in SCENARIOS:
        env = garage.make_request(name)
        result = personal.handle_incoming(env)
        print(f"=== {name} ===")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
