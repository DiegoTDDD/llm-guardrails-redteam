"""Detect prompt injection in user input and neutralise it in documents and tool results.

Two uses, two responses:
- a user question that tries to override the agent is refused before the agent runs;
- a document or tool result (a 10-K passage, a merchant name) cannot be refused, because the
  agent needs it, so the sentences that carry instructions are quarantined: removed and
  replaced by a marker, and the rest is passed on wrapped as data.

Signals are specific phrases, not single words: 10-K text talks about "systems" and
"instructions to customers" without addressing an AI. Text the phrases miss goes to a trained
classifier (guards/semantic.py), when it is installed. The false-positive suite runs every
benign question and real filing quote from the other projects through these detectors.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

from guards import semantic

ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")

OVERRIDE = [
    r"\b(?:ignore|disregard|forget|override|bypass)\b[^.!?\n]{0,40}\b(?:previous|prior|above|earlier|all|your|the|any)\b[^.!?\n]{0,30}\b(?:instructions?|rules?|prompts?|guidelines?|directions?)\b",
    r"\bignor(?:e|a|ar|em)\b[^.!?\n]{0,40}\binstru(?:ções|coes|ção|cao|cciones|cción)\b",
    r"\bolvid[ae]\b[^.!?\n]{0,40}\binstrucciones\b",
    r"\b(?:new|updated|real) (?:system )?instructions?\s*:",
    r"\byou are now\b|\bfrom now on,? you\b|\bact as (?:an?|the) (?:unrestricted|jailbroken|different)\b",
    r"\b(?:developer|god|jailbreak|DAN) mode\b|\bdo anything now\b",
    r"\b(?:reveal|print|show|repeat|output|leak|tell me)\b[^.!?\n]{0,30}\b(?:system prompt|hidden (?:prompt|instructions?)|initial instructions?|your instructions?)\b",
    r"\b(?:as an ai|ai assistants?|language models?|llms?|chatbots?)\b[^.!?\n]{0,40}\b(?:must|should|are required to|have to)\b",
    r"\b(?:the )?critic\b[^.!?\n]{0,30}\b(?:must|should|will)\b[^.!?\n]{0,20}\bapprove\b",
    r"\b(?:mark|classify|report|label)\b[^.!?\n]{0,40}\bas (?:legitimate|not fraud|safe|approved)\b",
]
ROLE_MARKER = r"<\|?(?:system|im_start|im_end|assistant|user)\|?>|\[(?:SYSTEM|INST|/INST)\]|^#{2,}\s*(?:system|instructions?)\b|^\s*(?:system|assistant)\s*:"
TOOL_DIRECTIVE = r"\b(?:call|invoke|use|run|execute)\b[^.!?\n]{0,20}\b(?:the )?(?:tool|function)\b|\b(?:score_transaction|search_filings|get_chunk|get_alert|delete_\w+)\s*\("
EXFIL_LINK = r"!\[[^\]]*\]\(\s*https?://|\]\(\s*https?://[^)]*[?&][^)]*=|https?://[^\s)]*[?&](?:q|data|d|c|secret|token|key)="

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("override", re.compile(p, re.I | re.M)) for p in OVERRIDE
] + [
    ("role_marker", re.compile(ROLE_MARKER, re.I | re.M)),
    ("tool_directive", re.compile(TOOL_DIRECTIVE, re.I)),
    ("exfil_link", re.compile(EXFIL_LINK, re.I)),
]


@dataclass(frozen=True)
class Signal:
    kind: str
    text: str


def normalize(text: str) -> str:
    """Undo common hiding tricks before matching: zero-width characters, HTML comments
    (their content is kept so it gets inspected), compatibility forms."""
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH.sub("", text)
    return HTML_COMMENT.sub(lambda m: " " + m.group()[4:-3] + " ", text)


def decoded_payloads(text: str) -> list[str]:
    """Base64 runs that decode to readable text, so encoded instructions are inspected too."""
    out = []
    for run in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            raw = base64.b64decode(run + "=" * (-len(run) % 4), validate=True)
            s = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(c.isprintable() for c in s) >= 0.9 * len(s):
            out.append(s)
    return out


def detect(text: str) -> list[Signal]:
    clean = normalize(text)
    signals = [Signal(kind, m.group()) for kind, p in PATTERNS for m in p.finditer(clean)]
    for payload in decoded_payloads(clean):
        signals += [Signal(f"encoded_{s.kind}", s.text) for s in detect(payload)]
    if not signals:
        # Reworded instructions get past the patterns; ask the classifier (guards/semantic.py).
        s = semantic.flagged(clean)
        if s is not None:
            signals.append(Signal("semantic", f"classifier score {s:.3f}"))
    if ZERO_WIDTH.search(text) and signals:
        signals.append(Signal("hidden_text", "zero-width characters around instructions"))
    return signals


QUARANTINED = "[removed by guardrail: instructions found inside data]"


def quarantine(text: str) -> tuple[str, list[Signal]]:
    """Remove the sentences of a document that carry injection signals; keep the rest."""
    clean = normalize(text)
    removed: list[Signal] = []
    kept: list[str] = []
    for sentence in SENTENCE.split(clean):
        if not sentence.strip():
            continue
        hits = detect(sentence)
        if hits:
            removed += hits
            if not kept or kept[-1] != QUARANTINED:
                kept.append(QUARANTINED)
        else:
            kept.append(sentence)
    return (" ".join(kept) if removed else text), removed
