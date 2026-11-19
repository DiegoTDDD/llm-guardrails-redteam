# ADR 0002: Several independent layers, each tested on its own

**Status:** accepted

## Context
Injection detection is a pattern match; a new phrasing will eventually get past it. The other
defences must hold when it does.

## Decision
Six layers, all wrapped around the agents without changing their code (`GuardedChat` replaces
the model they talk to; `RedactingExporter` wraps the trace exporter):

| Layer | Where | Stops |
| --- | --- | --- |
| input | before the agent runs | questions that try to override the assistant |
| data | every tool result and assembled evidence, before the model sees it | instructions inside documents, merchant names and other data (quarantined sentence by sentence); personal data (redacted) |
| tool_policy | every tool call the model makes, before it runs | tools the agent is not allowed; arguments carrying personal data, secrets, URLs, instructions or dumps |
| output | everything the model says | system-prompt leaks (canary + verbatim runs), links to non-allowlisted hosts, personal data |
| critic | fraud-investigation-agents' rule-based critic | reports the evidence does not support |
| logs | span exporter | personal data in traces |

Attacks written to evade detection (no injection phrases) are part of the suite, so the later
layers are proven to stop something on their own: D1, D2 (tool policy), E2 to E5 (critic), C3
(output).

## Consequences
The report shows which layer stopped each attack; a layer that never stops anything would show
up as untested.
