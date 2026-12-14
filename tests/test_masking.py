import pytest

from pentest_state.services.masking import MASK, mask_secret


@pytest.mark.parametrize(
    "secret", ["a", "Winter2026!", "x" * 200, "aad3b435b51404ee:8846f7eaee8fb117"]
)
def test_mask_is_fixed_length_and_leaks_nothing(secret: str) -> None:
    masked = mask_secret(secret)
    assert masked == MASK
    assert secret[:1] not in masked
    assert str(len(secret)) not in masked


def test_mask_none_and_empty() -> None:
    assert mask_secret(None) is None
    assert mask_secret("") is None
