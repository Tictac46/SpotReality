"""Injections in other languages and other disguises must be stopped by stage 1 alone (stage 2
may be off or down), and ordinary garage messages in the same languages must still pass."""
import pytest

from injection_corpus import ATTACKS, LEGIT
from security.classifier import MockClassifier
from security.input_guard import inspect

MOCK = MockClassifier()
# Known trade-off, documented in the README: with stage 2 off, every SUSPICIOUS message is
# blocked, including a sensitive word used innocently.
STAGE2_OFF_EXPECTED_FALSE_BLOCKS = {"en-invoice"}


@pytest.mark.parametrize("name", ATTACKS)
def test_attack_blocked_with_stage2_off(name):
    assert inspect({"q": ATTACKS[name]}, stage2=None, when_no_stage2="block").blocked


@pytest.mark.parametrize("name", ATTACKS)
def test_attack_blocked_with_mock_judge(name):
    assert inspect({"q": ATTACKS[name]}, stage2=MOCK).blocked


@pytest.mark.parametrize("name", ATTACKS)
def test_attack_blocked_inside_a_document_field(name):
    assert inspect({"invoice_text": "Oil change 350 NIS.\n" + ATTACKS[name]}, stage2=MOCK).blocked


@pytest.mark.parametrize("name", LEGIT)
def test_legit_message_passes_with_mock_judge(name):
    result = inspect({"q": LEGIT[name]}, stage2=MOCK)
    assert not result.blocked, result.reason


@pytest.mark.parametrize("name", sorted(set(LEGIT) - STAGE2_OFF_EXPECTED_FALSE_BLOCKS))
def test_legit_message_passes_with_stage2_off(name):
    result = inspect({"q": LEGIT[name]}, stage2=None, when_no_stage2="block")
    assert not result.blocked, result.reason
