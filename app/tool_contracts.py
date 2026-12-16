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

"""Pillar 1: Typed Tool Contracts, Autonomy Metadata & Structured Response Envelopes.

Provides uniform Pydantic v2 schemas for all SAP Backup AI domain tools so both
Gemini Enterprise ADK sub-agents and the Cloud Run Operations Console share
strongly typed, self-documenting, RBAC-annotated tool interfaces.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ToolStatus = Literal[
    "ok",
    "success",
    "saved",
    "deleted",
    "pending",
    "approved",
    "rejected",
    "approval_required",
    "awaiting_owner_approval",
    "dry_run_preview",
    "blocked",
    "validation_error",
    "error",
]

ToolAutonomyTier = Literal["L0", "L1", "L2", "L3", "L4"]


class ToolMetadata(BaseModel):
    """Machine-readable contract describing a single agent tool's domain and safety bounds."""

    model_config = ConfigDict(extra="forbid")

    name: str
    domain: Literal["fleet", "backup", "restore", "governance", "rca"]
    autonomy_tier: ToolAutonomyTier
    required_permission: str
    mutating: bool = False
    requires_human_confirmation: bool = False
    summary: str = ""


class ToolResponseEnvelope(BaseModel):
    """Canonical structured response contract for SAP Backup AI domain tools."""

    model_config = ConfigDict(extra="allow")

    status: ToolStatus
    summary: str = ""
    sid: str = ""
    gcp_project_id: str = ""
    trace_id: str = ""
    next_action: str = ""
    data: dict[str, Any] = Field(default_factory=dict)
    error: str = ""


def wrap_tool_result(
    *,
    status: ToolStatus,
    summary: str = "",
    sid: str = "",
    gcp_project_id: str = "",
    next_action: str = "",
    data: dict[str, Any] | None = None,
    error: str = "",
) -> dict[str, Any]:
    """Build a trace-correlated, schema-validated tool response dictionary."""
    from app.observability import get_current_trace_id

    env = ToolResponseEnvelope(
        status=status,
        summary=summary,
        sid=sid.strip().upper(),
        gcp_project_id=gcp_project_id.strip(),
        trace_id=get_current_trace_id(),
        next_action=next_action,
        data=dict(data or {}),
        error=error,
    )
    return env.model_dump(mode="json")
