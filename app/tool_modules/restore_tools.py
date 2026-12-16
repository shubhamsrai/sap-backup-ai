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

"""Restore Validation, Snapshot Discovery & Zero-SSH Recovery Domain Tools."""

from __future__ import annotations

from typing import Any

from app.tool_contracts import ToolMetadata
from app.tools import (
    discover_sid_disk_snapshots,
    execute_hana_restore,
    execute_hana_restore_steps,
    get_restore_job_status,
    list_sid_disk_snapshots,
    validate_restore_request,
)

RESTORE_TOOLS: list[Any] = [
    list_sid_disk_snapshots,
    validate_restore_request,
    execute_hana_restore,
    get_restore_job_status,
]

RESTORE_TOOL_METADATA: list[ToolMetadata] = [
    ToolMetadata(
        name="list_sid_disk_snapshots",
        domain="restore",
        autonomy_tier="L0",
        required_permission="restore.validate",
        summary="Discover latest GCE /hana/data disk snapshots filtered to a specific SAP SID.",
    ),
    ToolMetadata(
        name="validate_restore_request",
        domain="restore",
        autonomy_tier="L1",
        required_permission="restore.validate",
        summary="Validate Self-SID or Cross-SID Backint/Disk restore parameters and emit plan_hash + runbook.",
    ),
    ToolMetadata(
        name="execute_hana_restore",
        domain="restore",
        autonomy_tier="L4",
        required_permission="restore.execute",
        mutating=True,
        requires_human_confirmation=True,
        summary="Execute a Change-Freeze and Owner-approved 5-stage Zero-SSH SAP HANA restore.",
    ),
    ToolMetadata(
        name="get_restore_job_status",
        domain="restore",
        autonomy_tier="L0",
        required_permission="restore.validate",
        summary="Poll live per-stage execution progress and worker logs for a Zero-SSH restore job.",
    ),
]

__all__ = [
    "RESTORE_TOOLS",
    "RESTORE_TOOL_METADATA",
    "discover_sid_disk_snapshots",
    "execute_hana_restore",
    "execute_hana_restore_steps",
    "get_restore_job_status",
    "list_sid_disk_snapshots",
    "validate_restore_request",
]
