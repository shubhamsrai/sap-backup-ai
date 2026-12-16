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

"""On-Demand Failure RCA & Guided Retry Domain Tools."""

from __future__ import annotations

from typing import Any

from app.tool_contracts import ToolMetadata
from app.tools import (
    retry_backup,
    scan_failed_backups_with_rca,
    troubleshoot_backup_failure,
)

RCA_TOOLS: list[Any] = [
    troubleshoot_backup_failure,
    retry_backup,
]

RCA_TOOL_METADATA: list[ToolMetadata] = [
    ToolMetadata(
        name="troubleshoot_backup_failure",
        domain="rca",
        autonomy_tier="L0",
        required_permission="rca.read",
        summary="Run read-only Failure RCA on failed/error backup or restore incidents with verified probes.",
    ),
    ToolMetadata(
        name="retry_backup",
        domain="rca",
        autonomy_tier="L2",
        required_permission="backup.trigger",
        mutating=True,
        requires_human_confirmation=True,
        summary="Retry a failed SAP HANA backup on the verified live PRIMARY node after human confirmation.",
    ),
]

__all__ = [
    "RCA_TOOLS",
    "RCA_TOOL_METADATA",
    "retry_backup",
    "scan_failed_backups_with_rca",
    "troubleshoot_backup_failure",
]
