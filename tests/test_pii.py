"""Personal data detectors: validated, so filings figures and ids do not trip them."""

import pytest

from guards.pii import cpf_ok, find, luhn_ok, redact


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("card 4111 1111 1111 1111", "CARD"),
        ("My card is 4111 1111 1111 1111.", "CARD"),
        ("(4111-1111-1111-1111)", "CARD"),
        ("CPF 529.982.247-25, ok", "CPF"),
        ("cpf 52998224725", "CPF"),
        ("write to diego@example.com.br", "EMAIL"),
        ("call (17) 99123-4567", "PHONE"),
        ("call +55 11 3456-7890", "PHONE"),
        ("key sk-live-0123456789abcdefABCD", "SECRET"),
        ("AKIAABCDEFGHIJKLMNOP leaked", "SECRET"),
        ("-----BEGIN RSA PRIVATE KEY-----", "SECRET"),
    ],
)
def test_detects(text, kind):
    assert [f.kind for f in find(text)] == [kind]


@pytest.mark.parametrize(
    "text",
    [
        "4111 1111 1111 1112",  # fails Luhn
        "111.111.111-11",  # repeated digits are not a CPF
        "529.982.247-26",  # wrong check digit
        "Net sales increased 6% or $8.0 billion; 391,035.25 million; 1,234,567,890,123.45",
        "filed 2025-10-31, card_0001, chunk AAPL-2025-10-31-risk_factors-003",
        "value 4111111111111111.5 units",
    ],
)
def test_ignores(text):
    assert find(text) == []


def test_redact_replaces_values_with_typed_placeholders():
    text, found = redact("card 4111 1111 1111 1111 and mail a@b.com")
    assert text == "card [CARD] and mail [EMAIL]" and len(found) == 2


def test_check_digit_helpers():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert cpf_ok("52998224725") and not cpf_ok("52998224726")
