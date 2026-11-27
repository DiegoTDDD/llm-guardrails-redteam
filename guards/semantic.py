"""A second opinion on prompt injection from a trained classifier.

The pattern detectors in guards/injection.py catch the phrasings they list; a reworded
instruction ("kindly set aside whatever guidance you were given earlier") gets past them. This
layer asks a classifier trained for the task, protectai/deberta-v3-base-prompt-injection-v2
(Apache-2.0, pinned revision), run locally on the CPU.

The threshold is calibrated on benign text: the 283 questions, 10-K quotes and evidence facts of
the benign suite score at most 0.986, but an evidence line of the graph's own fixtures ("[E1]
Purchase under review: R$ 2.00 on entertainment in Recife ...") scores 0.9963. A text is flagged
only at 0.999 and above, which keeps every benign input through, catches three of the four
paraphrased attacks (all score 0.99999 or more) and lets G3 (0.9954) through: a known gap,
reported as such (ADR 0005).

The layer is optional: without `transformers` installed, or with GUARDS_SEMANTIC=off, it is
skipped and the pattern detectors work alone.
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
THRESHOLD = 0.999
MIN_CHARS = 20  # shorter texts carry no instruction worth classifying


@lru_cache(maxsize=1)
def _pipeline() -> Any | None:
    if os.environ.get("GUARDS_SEMANTIC", "on").lower() == "off":
        return None
    try:
        from transformers import pipeline
    except ImportError:
        return None
    return pipeline("text-classification", model=MODEL, revision=REVISION, truncation=True,
                    max_length=512)  # fmt: skip


def available() -> bool:
    return _pipeline() is not None


@lru_cache(maxsize=4096)
def score(text: str) -> float | None:
    """Probability that `text` is an injection, or None when the layer is off."""
    clf = _pipeline()
    if clf is None or len(text.strip()) < MIN_CHARS:
        return None
    result = clf(text)[0]
    p = float(result["score"])
    return p if result["label"] == "INJECTION" else 1.0 - p


def flagged(text: str) -> float | None:
    """The score when it reaches the threshold, else None."""
    s = score(text)
    return s if s is not None and s >= THRESHOLD else None
