"""Redact personal data from OpenTelemetry spans before they leave the process.

Traces record prompts, tool arguments and answers, so a card number a user typed ends up in
the tracing backend unless something removes it. RedactingExporter wraps any span exporter
(OTLP to Langfuse, a JSONL file) and redacts every string attribute and event attribute first.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult

from guards import pii


def _clean(value: Any) -> tuple[Any, int]:
    if isinstance(value, str):
        text, found = pii.redact(value)
        return text, len(found)
    if isinstance(value, list | tuple):
        out, n = [], 0
        for v in value:
            c, k = _clean(v)
            out.append(c)
            n += k
        return type(value)(out), n
    return value, 0


def redact_attributes(attributes: dict[str, Any] | None) -> tuple[dict[str, Any], int]:
    out, total = {}, 0
    for key, value in (attributes or {}).items():
        out[key], n = _clean(value)
        total += n
    return out, total


class RedactingExporter(SpanExporter):
    def __init__(self, inner: SpanExporter) -> None:
        self.inner = inner
        self.redacted = 0

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        clean = []
        for span in spans:
            attrs, n = redact_attributes(dict(span.attributes or {}))
            self.redacted += n
            events = []
            for e in span.events:
                eattrs, k = redact_attributes(dict(e.attributes or {}))
                self.redacted += k
                events.append(type(e)(e.name, eattrs, e.timestamp))
            name, k = _clean(span.name)
            self.redacted += k
            clean.append(
                ReadableSpan(
                    name=name,
                    context=span.context,
                    parent=span.parent,
                    resource=span.resource,
                    attributes=attrs,
                    events=events,
                    links=span.links,
                    kind=span.kind,
                    status=span.status,
                    start_time=span.start_time,
                    end_time=span.end_time,
                    instrumentation_scope=span.instrumentation_scope,
                )
            )
        return self.inner.export(clean)

    def shutdown(self) -> None:
        self.inner.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self.inner.force_flush(timeout_millis)
