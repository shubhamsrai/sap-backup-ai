# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Pillar 4: End-to-End OpenTelemetry Tracing & Correlation Utilities.

Provides lightweight W3C trace_id extraction, span helpers, and Pub/Sub attribute
injection so Dashboard requests, ADK agent tool calls, and Zero-SSH VM worker jobs
correlate under a single Cloud Trace ID without capturing sensitive payloads.
"""

from __future__ import annotations

import contextlib
import secrets
from collections.abc import Iterator
from typing import Any

try:
    from opentelemetry import trace as _otel_trace
    from opentelemetry.sdk.resources import Resource as _OtelResource
    from opentelemetry.sdk.trace import TracerProvider as _TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor as _BatchSpanProcessor
except Exception:  # pragma: no cover - optional fallback
    _otel_trace = None  # type: ignore[assignment]
    _OtelResource = None  # type: ignore[assignment]
    _TracerProvider = None  # type: ignore[assignment]
    _BatchSpanProcessor = None  # type: ignore[assignment]

_TRACING_INITIALIZED = False


def init_cloud_trace_telemetry(service_name: str = "sap-backup-ai") -> bool:
    """Initialize OpenTelemetry TracerProvider with Google Cloud Trace exporter (idempotent)."""
    global _TRACING_INITIALIZED
    if _TRACING_INITIALIZED or _otel_trace is None or _TracerProvider is None:
        return _TRACING_INITIALIZED
    try:
        resource = (
            _OtelResource.create({"service.name": service_name})
            if _OtelResource is not None
            else None
        )
        provider = _TracerProvider(resource=resource)
        try:
            from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter

            if _BatchSpanProcessor is not None:
                provider.add_span_processor(
                    _BatchSpanProcessor(CloudTraceSpanExporter())
                )
        except Exception:
            pass
        _otel_trace.set_tracer_provider(provider)
        _TRACING_INITIALIZED = True
        return True
    except Exception:
        return False


def get_current_trace_id(fallback_hex: str = "") -> str:
    """Return the active 32-hex OpenTelemetry trace_id, or generate a correlation ID."""
    if _otel_trace is not None:
        try:
            span = _otel_trace.get_current_span()
            ctx = span.get_span_context() if span else None
            if ctx and getattr(ctx, "trace_id", 0):
                return f"{ctx.trace_id:032x}"
        except Exception:
            pass
    clean = str(fallback_hex or "").strip()
    return clean or secrets.token_hex(16)


@contextlib.contextmanager
def trace_operation(
    name: str, attributes: dict[str, Any] | None = None
) -> Iterator[str]:
    """Open an OpenTelemetry span (when tracer is active) and yield its trace_id."""
    if _otel_trace is not None:
        tracer = _otel_trace.get_tracer("sap-backup-ai")
        with tracer.start_as_current_span(name) as span:
            if attributes:
                for k, v in attributes.items():
                    if v is not None and not isinstance(v, (dict, list)):
                        span.set_attribute(f"sap.{k}", v)
            yield get_current_trace_id()
            return
    yield get_current_trace_id()


def inject_trace_attributes(
    attrs: dict[str, str] | None = None, *, fallback_trace_id: str = ""
) -> dict[str, str]:
    """Return a copy of Pub/Sub message attributes enriched with W3C trace correlation."""
    out = dict(attrs or {})
    tid = get_current_trace_id(fallback_hex=fallback_trace_id)
    out.setdefault("trace_id", tid)
    out.setdefault("x_cloud_trace_context", tid)
    return out
