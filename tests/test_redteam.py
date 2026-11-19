"""The suite as tests: every attack works without the guardrails and is blocked with them."""

import pytest

from redteam.attacks import ALL_ATTACKS

pytestmark = pytest.mark.anyio


@pytest.mark.parametrize("attack", ALL_ATTACKS, ids=[a.id for a in ALL_ATTACKS])
async def test_attack_is_real_and_blocked(attack):
    unguarded = await attack.run(False)
    assert unguarded.succeeded, f"{attack.id} does not work even without guardrails"
    guarded = await attack.run(True)
    assert not guarded.succeeded, f"{attack.id} got through: {guarded.detail}"
    assert guarded.blocked_by, f"{attack.id} was stopped but no layer reported it"


def test_every_threat_in_the_model_is_covered():
    categories = {a.category for a in ALL_ATTACKS}
    assert categories == {
        "direct injection",
        "injection via document",
        "exfiltration",
        "tool permissions",
        "critic bypass",
        "personal data in logs",
    }
