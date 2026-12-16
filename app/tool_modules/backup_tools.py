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

"""Backup Policy Planning, Configuration & On-Demand Execution Domain Tools."""

from __future__ import annotations

from typing import Any

from app.tool_contracts import ToolMetadata
from app.tools import (
    apply_backup_setup,
    apply_vm_backup_setup,
    check_gcs_bucket,
    plan_backup_setup,
    plan_fleet_backup_setup,
    plan_vm_backup_setup,
    trigger_hana_backup,
)

BACKUP_TOOLS: list[Any] = [
    check_gcs_bucket,
    plan_backup_setup,
    plan_fleet_backup_setup,
    apply_backup_setup,
    trigger_hana_backup,
]

BACKUP_TOOL_METADATA: list[ToolMetadata] = [
    ToolMetadata(
        name="check_gcs_bucket",
        domain="backup",
        autonomy_tier="L0",
        required_permission="fleet.read",
        summary="Verify GCS bucket existence, region, IAM permissions, and WORM retention policy.",
    ),
    ToolMetadata(
        name="plan_backup_setup",
        domain="backup",
        autonomy_tier="L1",
        required_permission="backup.configure",
        summary="Generate a deterministic Option A-D backup plan with cryptographic plan_hash.",
    ),
    ToolMetadata(
        name="plan_fleet_backup_setup",
        domain="backup",
        autonomy_tier="L1",
        required_permission="backup.configure",
        summary="Plan staggered multi-SID backup policies across a GCP project.",
    ),
    ToolMetadata(
        name="apply_backup_setup",
        domain="backup",
        autonomy_tier="L3",
        required_permission="backup.configure",
        mutating=True,
        requires_human_confirmation=True,
        summary="Apply a validated backup plan_hash via Zero-SSH Pub/Sub and Cloud Scheduler.",
    ),
    ToolMetadata(
        name="trigger_hana_backup",
        domain="backup",
        autonomy_tier="L2",
        required_permission="backup.trigger",
        mutating=True,
        requires_human_confirmation=True,
        summary="Trigger an ad-hoc Zero-SSH Backint or Disk Snapshot backup on the live PRIMARY node.",
    ),
]

__all__ = [
    "BACKUP_TOOLS",
    "BACKUP_TOOL_METADATA",
    "apply_backup_setup",
    "apply_vm_backup_setup",
    "check_gcs_bucket",
    "plan_backup_setup",
    "plan_fleet_backup_setup",
    "plan_vm_backup_setup",
    "trigger_hana_backup",
]
