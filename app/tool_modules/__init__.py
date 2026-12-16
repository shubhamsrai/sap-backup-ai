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

"""Domain-scoped SAP Backup AI tool modules and machine-readable tool catalog."""

from __future__ import annotations

from typing import Any

from app.tool_contracts import ToolMetadata
from app.tool_modules.backup_tools import (
    BACKUP_TOOL_METADATA,
    BACKUP_TOOLS,
    apply_backup_setup,
    check_gcs_bucket,
    plan_backup_setup,
    plan_fleet_backup_setup,
    trigger_hana_backup,
)
from app.tool_modules.fleet_tools import (
    FLEET_TOOL_METADATA,
    FLEET_TOOLS,
    discover_hana_topology,
    discover_sap_hana_fleet,
    get_all_databases_backup_status,
    resolve_vms_by_sid,
)
from app.tool_modules.governance_tools import (
    GOVERNANCE_TOOL_METADATA,
    GOVERNANCE_TOOLS,
    delete_sid_restore_owners,
    get_sid_restore_owners,
    list_approved_custom_hooks,
    list_pending_restore_approvals,
    request_restore_approval,
    request_restore_mfa_challenge,
    review_restore_approval,
    send_restore_mfa_email,
    set_sid_restore_owners,
)
from app.tool_modules.rca_tools import (
    RCA_TOOL_METADATA,
    RCA_TOOLS,
    retry_backup,
    troubleshoot_backup_failure,
)
from app.tool_modules.restore_tools import (
    RESTORE_TOOL_METADATA,
    RESTORE_TOOLS,
    execute_hana_restore,
    get_restore_job_status,
    list_sid_disk_snapshots,
    validate_restore_request,
)

DOMAIN_TOOL_GROUPS: dict[str, list[Any]] = {
    "fleet": FLEET_TOOLS,
    "backup": BACKUP_TOOLS,
    "restore": RESTORE_TOOLS,
    "governance": GOVERNANCE_TOOLS,
    "rca": RCA_TOOLS,
}


def get_tool_catalog() -> list[dict[str, Any]]:
    """Return the complete Pydantic-validated ToolMetadata catalog across all domains."""
    all_meta: list[ToolMetadata] = [
        *FLEET_TOOL_METADATA,
        *BACKUP_TOOL_METADATA,
        *RESTORE_TOOL_METADATA,
        *GOVERNANCE_TOOL_METADATA,
        *RCA_TOOL_METADATA,
    ]
    return [m.model_dump(mode="json") for m in all_meta]


__all__ = [
    "BACKUP_TOOLS",
    "BACKUP_TOOL_METADATA",
    "DOMAIN_TOOL_GROUPS",
    "FLEET_TOOLS",
    "FLEET_TOOL_METADATA",
    "GOVERNANCE_TOOLS",
    "GOVERNANCE_TOOL_METADATA",
    "RCA_TOOLS",
    "RCA_TOOL_METADATA",
    "RESTORE_TOOLS",
    "RESTORE_TOOL_METADATA",
    "apply_backup_setup",
    "check_gcs_bucket",
    "delete_sid_restore_owners",
    "discover_hana_topology",
    "discover_sap_hana_fleet",
    "execute_hana_restore",
    "get_all_databases_backup_status",
    "get_restore_job_status",
    "get_sid_restore_owners",
    "get_tool_catalog",
    "list_approved_custom_hooks",
    "list_pending_restore_approvals",
    "list_sid_disk_snapshots",
    "plan_backup_setup",
    "plan_fleet_backup_setup",
    "request_restore_approval",
    "request_restore_mfa_challenge",
    "resolve_vms_by_sid",
    "retry_backup",
    "review_restore_approval",
    "send_restore_mfa_email",
    "set_sid_restore_owners",
    "trigger_hana_backup",
    "troubleshoot_backup_failure",
    "validate_restore_request",
]
