# Spec 001: a classifier behind the patterns; addresses in the PII detector

## Problem
Injection detection was pattern-based (README limits): a reworded instruction got past it.
Personal-data detection missed street addresses and CEP.

## Requirements
- R1. Text the patterns miss is scored by a local injection classifier (pinned model and
  revision); at the threshold it is a signal like a pattern.
- R2. The threshold keeps all benign inputs (283 texts, 22 questions, 3 graph runs) unflagged.
- R3. Paraphrased attacks (G1-G4), matching no pattern, are added; any that still gets through
  is a documented known gap whose test fails if it is ever blocked.
- R4. The layer is optional (no transformers, or GUARDS_SEMANTIC=off); CI installs and caches it.
- R5. Brazilian street addresses with a house number and CEP are detected and redacted, with no
  match in the benign suite.
