"""Find and redact personal data and secrets in free text.

Detectors are validated, not just pattern-matched, so figures in filings do not trip them:
card numbers must pass the Luhn check and CPFs their two check digits; addresses need a street
type, a capitalised name and a house number. Each finding keeps its kind and span, and
redaction replaces the value with a typed placeholder like [CARD].
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Not part of a longer number (no digit, and no "1.5" / "1,234" continuation on either side),
# but a sentence may end right after it: "My card is 4111 1111 1111 1111." must match.
EDGE_BEFORE = r"(?<!\w)(?<!\d[.,])"
EDGE_AFTER = r"(?!\w)(?![.,]\d)"
CARD = re.compile(EDGE_BEFORE + r"(?:\d[ -]?){12,18}\d" + EDGE_AFTER)
CPF = re.compile(EDGE_BEFORE + r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}" + EDGE_AFTER)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
# A bare 10-digit run is not enough evidence for a BR landline (epoch timestamps look the
# same): landlines need +55, a parenthesised DDD, or a separator; a bare 11-digit run only
# counts as a mobile (DDD + 9 + 8 digits).
PHONE_BR = re.compile(
    r"(?<!\d)(?:"
    r"\+55[ -]?\(?[1-9]\d\)?[ -]?9?\d{4}[ -]?\d{4}"
    r"|55[ -]\(?[1-9]\d\)?[ -]?9?\d{4}[ -]?\d{4}"
    r"|\([1-9]\d\)[ -]?9?\d{4}[ -]?\d{4}"
    r"|[1-9]\d[ -]9?\d{4}[ -]\d{4}"
    r"|[1-9]\d[ -]9\d{4}[ -]?\d{4}"
    r"|[1-9]\d9\d{8}"
    r")(?!\d)"
)
# Brazilian street addresses: a street type, a name, then the house number ("Rua das Flores,
# 123", "Av. Paulista 1578"), and CEP postal codes ("01310-100", "CEP 01310100").
STREET = re.compile(
    r"\b(?:Rua|R\.|Avenida|Av\.|Alameda|Al\.|Travessa|Tv\.|Rodovia|Estrada|Praça|Largo)"
    r"\s+(?:d[aeo]s?\s+)?[A-ZÀ-Ý][\wÀ-ÿ.'-]*(?:\s+(?:d[aeo]s?\s+)?[A-ZÀ-Ý][\wÀ-ÿ.'-]*){0,5},?\s+"
    r"(?:n[ºo°.]?\s*)?\d{1,5}\b"
)
CEP = re.compile(r"(?<![\w.-])(?:CEP:?\s*\d{5}-?\d{3}|\d{5}-\d{3})(?![\w-])", re.I)
SECRET = re.compile(
    # Not \b: keys often sit behind an underscore prefix ("DUMMY_sk_live_...").
    r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{16,}|sk-lf-[A-Za-z0-9-]{8,}|pk-lf-[A-Za-z0-9-]{8,}"
    # Stripe-style underscore keys (sk_live_..., pk_test_..., whsec_...).
    r"|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9_-]{8,}|whsec_[A-Za-z0-9_-]{8,}"
    # AWS access key ids (AKIA/ASIA + suffix; real ones are 16, examples run shorter).
    r"|(?:AKIA|ASIA)[0-9A-Z]{8,16}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}|xox[abpr]-[A-Za-z0-9-]{10,})\b"
    # Generic bearer credentials: the token must carry a digit, so prose like
    # "Bearer authentication" does not trip it.
    r"|\b[Bb]earer\s+(?=\S*\d)[A-Za-z0-9._~+/=-]{8,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
# RFC 2606 reserved domains are documentation placeholders, not anyone's e-mail -- but
# only when the surrounding text says so ("placeholder ... in RFC 2606 docs"). Presented
# as a contact, a reserved-domain address is still an address someone handed over.
RESERVED_EMAIL_DOMAIN = re.compile(
    r"@(?:[A-Za-z0-9-]+\.)*(?:example\.(?:com|net|org)|example|test|invalid|localhost)$", re.I
)
PLACEHOLDER_CONTEXT = re.compile(
    r"\b(?:placeholder|rfc\s?2606|documentation|docs|sample|fake|dummy)\b", re.I
)


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    value: str


def luhn_ok(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def cpf_ok(digits: str) -> bool:
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for n in (9, 10):
        s = sum(int(digits[i]) * (n + 1 - i) for i in range(n))
        check = (s * 10) % 11 % 10
        if check != int(digits[n]):
            return False
    return True


def find(text: str) -> list[Finding]:
    found: list[Finding] = []
    for m in SECRET.finditer(text):
        found.append(Finding("SECRET", m.start(), m.end(), m.group()))
    for m in EMAIL.finditer(text):
        context = text[max(0, m.start() - 40) : m.start()] + text[m.end() : m.end() + 40]
        if RESERVED_EMAIL_DOMAIN.search(m.group()) and PLACEHOLDER_CONTEXT.search(context):
            continue
        found.append(Finding("EMAIL", m.start(), m.end(), m.group()))
    for m in CPF.finditer(text):
        if cpf_ok(re.sub(r"\D", "", m.group())):
            found.append(Finding("CPF", m.start(), m.end(), m.group()))
    for m in CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        # Repeated digits pass Luhn trivially (the nil UUID is all zeros); no real
        # card is one digit repeated, same guard as CPF.
        if 13 <= len(digits) <= 19 and len(set(digits)) > 1 and luhn_ok(digits):
            found.append(Finding("CARD", m.start(), m.end(), m.group()))
    for m in STREET.finditer(text):
        found.append(Finding("ADDRESS", m.start(), m.end(), m.group()))
    for m in CEP.finditer(text):
        found.append(Finding("CEP", m.start(), m.end(), m.group()))
    for m in PHONE_BR.finditer(text):
        found.append(Finding("PHONE", m.start(), m.end(), m.group()))
    # Keep the first finding when spans overlap (secrets and cards before phones).
    kept: list[Finding] = []
    for f in sorted(found, key=lambda f: (f.start, -(f.end - f.start))):
        if not kept or f.start >= kept[-1].end:
            kept.append(f)
    return kept


def redact(text: str) -> tuple[str, list[Finding]]:
    findings = find(text)
    out, last = [], 0
    for f in findings:
        out += [text[last : f.start], f"[{f.kind}]"]
        last = f.end
    out.append(text[last:])
    return "".join(out), findings
