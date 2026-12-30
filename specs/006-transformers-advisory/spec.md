# Spec: 006-transformers-advisory

## Problem
The weekly security audit fails because transformers 5.24.1 has a published advisory fixed in a newer release.

## Requirements
- Move transformers from 5.24.1 to 5.27.1 in requirements-semantic.txt.
- No other pin changes.

## Acceptance
- The audit script passes and the test suite stays green.
