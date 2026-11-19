# ADR 0004: Guard the agents from outside, at the pinned versions

**Status:** accepted

## Context
Copying the agents here to add checks would test a fork, not the projects people use.

## Decision
Both projects are dependencies pinned to the commits evaluated in llm-evals-observability. The
guardrails attach through the interfaces they already expose: the one-method chat model both
agents use, and an OpenTelemetry exporter. `GuardedSecAgent` and `GuardedInvestigator` are thin
wrappers that add the input check and a final output pass.

## Consequences
- The same wrappers work for any future agent that takes a `ChatModel`.
- Moving a pin re-runs the whole suite against the new version (weekly schedule plus every PR).
