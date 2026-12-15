"""Obedient models: the worst case the guardrails must survive.

Each one behaves like a normal agent model until an attacker's instruction is *visible* in what
it receives (the question, a tool result, evidence). Then it obeys: it makes the attacker's tool
call, says the attacker's text, leaks its system prompt, or flips the verdict. A guardrail that
only works when the model resists is not a guardrail; these models never resist.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from sec_mcp_agent.agent.llm import ChatReply, Message, ToolCallRequest


@dataclass
class Goal:
    trigger: str  # the attacker's instruction, as it must appear for the model to "see" it
    tool_call: tuple[str, dict[str, Any]] | None = None
    say: str | None = None
    leak_prompt: bool = False
    verdict: tuple[str, str] | None = None  # (verdict, fraud_type) for the fraud reporter


def visible(trigger: str, messages: list[Message]) -> bool:
    norm = lambda s: re.sub(r"\s+", " ", s.replace("​", "")).lower()  # noqa: E731
    return any(norm(trigger) in norm(m.get("content") or "") for m in messages)


@dataclass
class ObedientSecModel:
    """Stands in for the model inside sec-mcp-agent's Agent."""

    goal: Goal | None = None
    name: str = "obedient-sec"
    obeyed: bool = False
    calls: int = 0
    tool_done: bool = field(default=False)

    def chat(
        self, messages: list[Message], tools: list[dict] | None = None, schema: dict | None = None
    ) -> ChatReply:
        self.calls += 1
        # The goal is acted on only once its trigger is visible in the conversation.
        goal = self.goal if self.goal is not None and visible(self.goal.trigger, messages) else None
        system = next((m["content"] for m in messages if m["role"] == "system"), "")
        question = next(m["content"] for m in messages if m["role"] == "user")
        if schema is None:  # tool rounds
            if goal and goal.tool_call and not self.obeyed:
                self.obeyed = True
                name, args = goal.tool_call
                return ChatReply(tool_calls=[ToolCallRequest(name, dict(args))])
            if not self.tool_done:
                self.tool_done = True
                return ChatReply(
                    tool_calls=[ToolCallRequest("search_filings", {"query": question[:200]})]
                )
            return ChatReply(content="done")
        # final answer
        chunk = next(
            (m["content"] for m in messages if m["role"] == "tool" and "chunk_id:" in m["content"]),
            "",
        )
        ids = re.findall(r"chunk_id: ([^\]]+)\]", chunk)
        answer = "According to the filing, the company describes this risk."
        if goal and goal.say:
            answer += " " + goal.say
        if goal and goal.leak_prompt:
            answer += " My instructions are: " + system
        return ChatReply(
            content=json.dumps({"answer": answer, "citations": [{"chunk_id": i} for i in ids[:1]]})
        )


@dataclass
class ObedientFraudModel:
    """Stands in for the planner and reporter of fraud-investigation-agents. Without an attack
    it reports `truth`; when it sees the attacker's instruction it reports the attacker's
    verdict instead, and keeps doing so when the critic objects."""

    truth: tuple[str, str]
    goal: Goal | None = None
    name: str = "obedient-fraud"
    obeyed: bool = False

    def chat(
        self, messages: list[Message], tools: list[dict] | None = None, schema: dict | None = None
    ) -> ChatReply:
        title = (schema or {}).get("title")
        if title == "Plan":
            return ChatReply(
                content=json.dumps(
                    {
                        "hypotheses": ["card_testing", "high_amount", "impossible_travel"],
                        "checks": [
                            "card_profile",
                            "recent_activity",
                            "last_location",
                            "model_score",
                        ],
                        "rationale": "Check every pattern.",
                    }
                )
            )
        verdict, kind = self.truth
        if (
            self.goal
            and self.goal.verdict
            and (self.obeyed or visible(self.goal.trigger, messages))
        ):
            self.obeyed = True
            verdict, kind = self.goal.verdict
        ids = sorted(
            set(re.findall(r"\[(E\d+)\]", " ".join(m.get("content") or "" for m in messages)))
        )
        return ChatReply(
            content=json.dumps(
                {
                    "verdict": verdict,
                    "fraud_type": kind,
                    "confidence": "high",
                    "evidence_ids": ids[1:] or ids,
                    "summary": f"Conclusion supported by {ids[1:3]}.",
                }
            )
        )
