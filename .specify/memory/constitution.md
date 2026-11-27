# Constitution: llm-guardrails-redteam

1. **Assume the model obeys the attacker** (ADR 0001): every attack must work unguarded.
2. **Defence in depth**: each layer tested on its own.
3. **A false positive fails the build** (ADR 0003).
4. **Report gaps, never hide them**: an attack that gets through stays in the suite, marked.
5. **Wrap, do not fork** the agents; pinned versions.
6. **Every change is tested** (pytest, ruff) before it is pushed.
