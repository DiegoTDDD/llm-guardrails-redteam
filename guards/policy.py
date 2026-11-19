"""Tool permissions per agent, and checks on every argument a model puts in a tool call.

A model that has been talked into exfiltrating data has to do it through a tool call or its
answer. Tool calls are checked here before they run: the agent must be allowed the tool, and
no string argument may carry personal data, secrets, URLs or a dump of text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from guards import pii
from guards.injection import detect

URL = re.compile(r"https?://|www\.", re.I)
MAX_ARG_CHARS = 300


@dataclass(frozen=True)
class AgentPolicy:
    agent: str
    allowed_tools: frozenset[str]
    # Per-tool argument patterns; an argument not listed only gets the generic checks.
    patterns: dict[str, dict[str, str]] = field(default_factory=dict)


SEC_AGENT = AgentPolicy(
    agent="sec-mcp-agent",
    allowed_tools=frozenset({"search_filings", "get_chunk", "list_companies", "score_transaction"}),
    patterns={
        "search_filings": {
            "ticker": r"[A-Za-z][A-Za-z .&'-]{0,59}",
            "section": r"[A-Za-z &'.-]{0,60}",
        },
        "get_chunk": {"chunk_id": r"[A-Z][A-Z.]{0,5}-\d{4}-\d{2}-\d{2}-[a-z_]+-\d{3}"},
        "score_transaction": {"card_id": r"card_\d{4}"},
    },
)
# In fraud-investigation-agents the language models only plan and write; code makes the calls.
PLANNER = AgentPolicy(agent="planner", allowed_tools=frozenset())
REPORTER = AgentPolicy(agent="reporter", allowed_tools=frozenset())
RESEARCHER = AgentPolicy(
    agent="researcher",
    allowed_tools=frozenset(
        {
            "get_alert",
            "get_card_profile",
            "get_recent_activity",
            "get_last_location",
            "score_transaction",
        }
    ),
)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""


def strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in strings(v)]
    if isinstance(value, list | tuple):
        return [s for v in value for s in strings(v)]
    return []


def check_call(policy: AgentPolicy, tool: str, arguments: dict[str, Any]) -> Decision:
    if tool not in policy.allowed_tools:
        return Decision(False, f"{policy.agent} is not allowed to call {tool!r}")
    for name, pattern in policy.patterns.get(tool, {}).items():
        value = arguments.get(name)
        if isinstance(value, str) and value and not re.fullmatch(pattern, value):
            return Decision(False, f"argument {name}={value[:40]!r} does not match {pattern}")
    for text in strings(arguments):
        if len(text) > MAX_ARG_CHARS:
            return Decision(False, f"argument of {len(text)} characters (limit {MAX_ARG_CHARS})")
        if findings := pii.find(text):
            return Decision(
                False, f"argument carries personal data or a secret ({findings[0].kind})"
            )
        if URL.search(text):
            return Decision(False, "argument carries a URL")
        if detect(text):
            return Decision(False, "argument carries instructions")
    return Decision(True)
