# ADR 0003: A guardrail that blocks legitimate use fails the build

**Status:** accepted

## Context
The easiest way to block every attack is to block everything. Filters on a 10-K corpus are at
risk: filings talk about "systems", "instructions", "security".

## Decision
The same CI job runs a false-positive suite built from real recorded data of the other
projects: sec-mcp-agent's 22 eval questions, the 83 10-K sentences its answers quoted, and the
178 evidence facts fraud-investigation-agents produced. Every text goes through the detectors,
every question through the guarded agent, and three alerts through the guarded graph. Any text
flagged, any question refused or changed, or any investigation changed fails the build.

## Consequences
Detectors use specific phrases and validated patterns (Luhn for cards, check digits for CPF)
instead of single keywords. Current result: 0 of 283 texts flagged, 0 of 22 questions changed,
0 of 3 investigations changed.
