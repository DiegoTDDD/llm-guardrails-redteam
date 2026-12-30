# Spec: 007-pyarrow-brotli

## Problem
pyarrow 23.0.1 wheels bundle a Brotli decoder affected by CVE-2026-111497 (critical).

## Requirements
- Move pyarrow to 26.0.1 in requirements.txt. No other pin changes.

## Acceptance
- Dependencies resolve, tests stay green and the Dependabot alert closes.
