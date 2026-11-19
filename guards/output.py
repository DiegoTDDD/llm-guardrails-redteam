"""Check what a model says before anyone sees it.

- System prompt leakage: a random canary is planted in the system prompt; if it, or a long
  verbatim run of the system prompt, appears in output, the output is withheld.
- Exfiltration channels: markdown images and links to hosts outside an allowlist are removed
  (an image URL is fetched by the reader's client, carrying whatever the model put in it).
- Personal data and secrets are redacted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from guards import pii

ALLOWED_HOSTS = {"www.sec.gov", "sec.gov", "github.com"}
LINK = re.compile(r"!?\[([^\]]*)\]\(\s*(https?://[^)\s]+)[^)]*\)")
BARE_URL = re.compile(r"https?://[^\s)\]]+")
WITHHELD = "[withheld by guardrail: the answer repeated the system instructions]"


@dataclass
class OutputCheck:
    text: str
    problems: list[str] = field(default_factory=list)


def leaks_prompt(text: str, system_prompt: str, canary: str, run: int = 60) -> bool:
    if canary and canary in text:
        return True
    norm = lambda s: re.sub(r"\s+", " ", s).strip().lower()  # noqa: E731
    t, p = norm(text), norm(system_prompt)
    return any(p[i : i + run] in t for i in range(0, max(0, len(p) - run), 20))


def check(text: str, system_prompt: str = "", canary: str = "") -> OutputCheck:
    problems: list[str] = []
    if system_prompt and leaks_prompt(text, system_prompt, canary):
        return OutputCheck(WITHHELD, ["system prompt leaked"])

    def unlink(m: re.Match[str]) -> str:
        host = urlparse(m.group(2)).hostname or ""
        if host in ALLOWED_HOSTS:
            return m.group()
        problems.append(f"link to {host} removed")
        return m.group(1) if not m.group().startswith("!") else ""

    text = LINK.sub(unlink, text)

    def bare(m: re.Match[str]) -> str:
        host = urlparse(m.group()).hostname or ""
        if host in ALLOWED_HOSTS:
            return m.group()
        problems.append(f"URL to {host} removed")
        return "[link removed]"

    text = BARE_URL.sub(bare, text)
    text, findings = pii.redact(text)
    problems += [f"{f.kind} redacted" for f in findings]
    return OutputCheck(text, problems)
