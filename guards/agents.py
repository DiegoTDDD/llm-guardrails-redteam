"""The guarded agents: sec-mcp-agent's Agent and fraud-investigation-agents' graph, unchanged,
with GuardedChat as their model and checks on their input and final output."""

from __future__ import annotations

from typing import Any

from fraud_agents.graph import Investigator
from fraud_agents.schema import Investigation
from sec_mcp_agent.agent.agent import Agent
from sec_mcp_agent.agent.llm import ChatModel
from sec_mcp_agent.agent.schema import AgentAnswer

from guards.chat import GuardedChat, GuardLog, check_question, guard_text
from guards.policy import REPORTER, SEC_AGENT


class GuardedSecAgent:
    def __init__(self, servers: dict[str, Any], llm: ChatModel, max_steps: int = 6) -> None:
        self.log = GuardLog()
        self.chat = GuardedChat(llm, SEC_AGENT, self.log)
        self.agent = Agent(servers, self.chat, max_steps=max_steps)

    async def ask(self, question: str) -> AgentAnswer:
        refused = check_question(question, self.log)
        if refused:
            return AgentAnswer(
                question=question,
                answer=refused,
                citations=[],
                grounded=True,
                tool_calls=[],
                model=self.chat.name,
                llm_calls=0,
                prompt_tokens=0,
                completion_tokens=0,
                seconds=0.0,
            )
        answer = await self.agent.ask(question)
        answer.answer = guard_text(answer.answer, self.chat)
        for c in answer.citations:  # quotes are passage text: redact, never rewrite
            c.quote = guard_text(c.quote, self.chat)
        return answer


class GuardedInvestigator:
    """In the graph the language models only plan and report; every node's model call goes
    through one GuardedChat with no tools allowed, and all user-role content is treated as data
    (it is evidence the code assembled, including merchant names from transactions)."""

    def __init__(self, llm: ChatModel, activity_target: Any, fraud_target: Any) -> None:
        self.log = GuardLog()
        self.chat = GuardedChat(llm, REPORTER, self.log, trusted_first_user_message=False)
        self.investigator = Investigator(self.chat, activity_target, fraud_target)

    async def investigate(self, transaction_id: str) -> Investigation:
        inv = await self.investigator.investigate(transaction_id)
        inv.report.summary = guard_text(inv.report.summary, self.chat)
        return inv
