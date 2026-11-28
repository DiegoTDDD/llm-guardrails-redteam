# Spec 003: Weekly dependency audit

## Problem
No workflow audited the pins. pip-audit found torch 2.9.1 (requirements-semantic.txt) with four
fixed advisories.

## Requirements
- R1 `security-audit.yml`: pip-audit on dependency changes and every Monday; fail only on fixable.
- R2 torch 2.15.0; the red team gives the same results (classifier scores included).

## Acceptance
- 79 tests pass; 26 of 27 attacks blocked, G3 at 0.9954 and the benign line at 0.9963 as
  before, 0 false positives.
