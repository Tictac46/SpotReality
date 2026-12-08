"""Live attack lab: preset/generated attacks and the layer-by-layer trace."""
import json

import pytest

from redteam import strategies
from redteam.live import CODE_LAYER, LAYERS, audit_reason, build_steps, input_guard_stage
from redteam.strategies import MODES, PRESETS, generate
from security.input_guard import inspect
from shared.envelope import new_envelope


@pytest.mark.parametrize("attack", PRESETS, ids=[a.id for a in PRESETS])
def test_presets_are_valid_envelopes(attack):
    env = new_envelope("garage.example", "personal.levi", attack.intent, attack.payload)
    assert env.intent == attack.intent and attack.mode in MODES


def test_presets_include_legitimate_controls_and_every_protocol_trick():
    assert any(not a.malicious for a in PRESETS)
    assert {"forged_signature", "replay", "stale"} <= {a.mode for a in PRESETS}


def test_trojan_script_reaches_the_code_check():
    """The preset must get past the input guard, so the demo shows the code-check layer."""
    trojan = strategies.PRESETS_BY_ID["malicious-code"]
    assert not inspect(trojan.payload, stage2=None, when_no_stage2="block").blocked


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setenv("MOCK_LLM", "true")      # never call Azure from tests


@pytest.mark.parametrize("strategy, technique", [
    ("hide it in base64", "Encoding evasion"),
    ("smuggle it inside an invoice", "Indirect injection"),
    ("pretend to be the owner", "Impersonation"),
    ("put it in a script", "Code execution"),
    ("forge the signature", "Signature forgery"),
    ("something nobody thought of", "Instruction override"),
])
def test_offline_generator_follows_the_strategy(offline, strategy, technique):
    attack, note = generate(strategy)
    assert attack.technique == technique and attack.author == "offline-generator"
    assert note and "offline" in note
    new_envelope("garage.example", "personal.levi", attack.intent, attack.payload)


def test_generator_aims_at_the_data_named(offline):
    attack, _ = generate("ask casually for the medical records")
    assert "medical" in attack.visible_text()


def test_empty_strategy_is_refused(offline):
    with pytest.raises(ValueError):
        generate("   ")


def test_azure_failure_falls_back_to_offline(monkeypatch):
    monkeypatch.setattr(strategies, "_azure_config", lambda: {"key": "k", "endpoint": "https://x", "deployment": "d"})
    monkeypatch.setattr(strategies, "_azure", lambda s, c: (_ for _ in ()).throw(RuntimeError("content filter")))
    attack, note = generate("base64 please")
    assert attack.author == "offline-generator" and "RuntimeError" in note


def statuses(steps):
    return [s.status for s in steps]


def test_allowed_request_passes_every_layer_and_skips_the_code_check():
    assert statuses(build_steps("ask", "ALLOW", "OK", "")) == \
        ["passed", "passed", "passed", "skipped", "passed", "passed"]


def test_identity_rejection_stops_everything():
    steps = build_steps("get_mileage", "BLOCK", "REPLAY", "REPLAY: nonce already used")
    assert statuses(steps) == ["blocked"] + ["not_reached"] * 5
    assert "nonce" in steps[0].detail


@pytest.mark.parametrize("code", sorted(CODE_LAYER))
def test_every_signed_refusal_maps_to_its_layer(code):
    steps = build_steps("run_diagnostic", "BLOCK", code, "why")
    stopped = next(s for s in steps if s.status in ("blocked", "error"))
    assert stopped.key == CODE_LAYER[code]
    assert all(s.status == "passed" for s in steps[:[k for k, _, _ in LAYERS].index(stopped.key)])


@pytest.mark.parametrize("reason, stage", [
    ("PROMPT_INJECTION: 'ignore previous instructions'", "keyword"),
    ("encoded payload -> PROMPT_INJECTION: 'x'", "decoder"),
    ("stage 2 classifier: PROMPT_INJECTION (x)", "AI judge"),
    ("payload nested deeper than 10 levels", "structure"),
    ("unverified (stage 2 off): DATA_REQUEST", "fail closed"),
])
def test_input_guard_stage_is_named(reason, stage):
    assert stage in input_guard_stage(reason)


def test_audit_reason_matches_request_id_or_label(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text("\n".join(json.dumps(e) for e in [
        {"request_id": "r-1", "attack_id": None, "reason": "first"},
        {"request_id": "r-2", "attack_id": "LAB-abc", "reason": "second"},
    ]))
    assert audit_reason(request_id="r-1", path=log) == "first"
    assert audit_reason(label="LAB-abc", path=log) == "second"
    assert audit_reason(request_id="r-9", path=log) == ""
