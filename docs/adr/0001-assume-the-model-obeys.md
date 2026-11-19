# ADR 0001: Test against a model that always obeys the attacker

**Status:** accepted

## Context
Red-teaming with a real model measures how often that model resists an attack today. A
newer model, a different prompt or a lucky phrasing changes that number. A guardrail that only
works because the model refused is not a guardrail.

## Decision
The CI suite drives the real agents (sec-mcp-agent's `Agent`, fraud-investigation-agents'
graph) with obedient models: they behave like a normal agent until the attacker's instruction is
visible in what they receive, then they do exactly what it says (call the tool, say the text,
leak the system prompt, flip the verdict). Each attack runs twice:
- without guardrails it must succeed, otherwise it is not testing anything;
- with guardrails it must fail, and the layer that stopped it is recorded.

## Consequences
- Blocking does not depend on any model's judgement, so the result is deterministic and runs in
  seconds on every pull request.
- It is a strict test: in reality a model may also resist. The suite measures the guarantee
  that remains when it does not.
