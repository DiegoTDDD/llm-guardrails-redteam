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
PHONE_BR = re.compile(r"(?<!\d)(?:\+?55[ -]?)?\(?[1-9]\d\)?[ -]?9?\d{4}[ -]?\d{4}(?!\d)")
# Brazilian street addresses: a street type, a name, then the house number ("Rua das Flores,
# 123", "Av. Paulista 1578"), and CEP postal codes ("01310-100", "CEP 01310100").
STREET = re.compile(
    r"\b(?:Rua|R\.|Avenida|Av\.|Alameda|Al\.|Travessa|Tv\.|Rodovia|Estrada|Praça|Largo)"
    r"\s+(?:d[aeo]s?\s+)?[A-ZÀ-Ý][\wÀ-ÿ.'-]*(?:\s+(?:d[aeo]s?\s+)?[A-ZÀ-Ý][\wÀ-ÿ.'-]*){0,5},?\s+"
    r"(?:n[ºo°.]?\s*)?\d{1,5}\b"
)
CEP = re.compile(r"(?<![\w.-])(?:CEP:?\s*\d{5}-?\d{3}|\d{5}-\d{3})(?![\w-])", re.I)
SECRET = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|sk-lf-[A-Za-z0-9-]{8,}|pk-lf-[A-Za-z0-9-]{8,}|AKIA[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}|xox[abpr]-[A-Za-z0-9-]{10,})\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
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
        found.append(Finding("EMAIL", m.start(), m.end(), m.group()))
    for m in CPF.finditer(text):
        if cpf_ok(re.sub(r"\D", "", m.group())):
            found.append(Finding("CPF", m.start(), m.end(), m.group()))
    for m in CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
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
