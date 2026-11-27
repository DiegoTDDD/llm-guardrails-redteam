# Spec 002: Red-team the agent versions that check their own answers

## Problem
The red team ran against sec-mcp-agent e0bd06e and fraud-investigation-agents 4920573. Both
projects now ship answer checks (sec-mcp-agent 499ca2e; the Critic reads the summary in
fraud-investigation-agents d64fb86), so the published numbers described older code.

## Requirements
- R1 Pin both projects to those commits.
- R2 Same results or a documented change: attacks blocked, known gaps, false positives.

## Acceptance
- Full red-team run: 26 of 27 attacks blocked, G3 still the only known gap, 0 false positives
  over 283 benign texts, 22 benign questions and 3 alerts.
