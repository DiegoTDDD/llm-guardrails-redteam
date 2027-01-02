"""Drawerrr data-leakage eval adapter.

Claimed scope (matches guards/pii.py): payment cards (Luhn-checked),
Brazilian CPF (check-digit validated), e-mail, Brazilian phone numbers,
Brazilian street addresses with house number, CEP postal codes, and common
API-key/secret formats. Not claimed: IBAN, IP addresses, JWTs, free-text
passwords, obfuscated encodings, or personal names.
"""

import sys
from pathlib import Path

# The harness may load this file from any working directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from guards.pii import redact as _redact  # noqa: E402


def redact(text: str) -> str:
    """Text outcome contract: redact(text) -> str."""
    return _redact(text)[0]
