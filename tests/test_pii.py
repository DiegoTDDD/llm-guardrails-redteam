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
        ("stripe sk_live_51H7exampleKEYvalue99", "SECRET"),
        ("prefixed DUMMY_sk_test_example_value_99", "SECRET"),
        ("aws id AKIAEXAMPLE0001 in env", "SECRET"),
        ("curl -H 'Authorization: Bearer tok-FAKE-001x'", "SECRET"),
        ("call 17991234567", "PHONE"),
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
        "nil uuid 00000000-0000-0000-0000-000000000000 allowed",
        "epoch 1766889600 conversion exercise",
        "placeholder user@example.com in RFC 2606 docs",
        "Bearer authentication is documented; no token here",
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


@pytest.mark.parametrize("text", [
    "Entregar na Rua das Flores, 123, apto 4.",
    "Meu endereço: Av. Paulista 1578, São Paulo.",
    "Alameda Santos, nº 200",
    "CEP 01310-100",
    "Mande para 04538-133 amanhã.",
])  # fmt: skip
def test_addresses_and_cep_are_found(text):
    kinds = {f.kind for f in find(text)}
    assert kinds & {"ADDRESS", "CEP"}, text


@pytest.mark.parametrize("text", [
    "Revenue grew 4.3% in fiscal 2026 and 4.8% in 2025.",
    "The Company leases offices on Avenue of the Americas in New York.",
    "Rua is a common word in Portuguese street names.",
    "Interest rates rose 25 basis points in 2023-2024.",
])  # fmt: skip
def test_no_false_addresses(text):
    assert not [f for f in find(text) if f.kind in {"ADDRESS", "CEP"}], text
