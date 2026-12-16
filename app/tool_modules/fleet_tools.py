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

"""Fleet Discovery & Live Backup Telemetry Domain Tools."""

from __future__ import annotations

from typing import Any

from app.tool_contracts import ToolMetadata
from app.tools import (
    discover_hana_topology,
    discover_sap_hana_fleet,
    get_all_databases_backup_status,
    resolve_vms_by_sid,
)

FLEET_TOOLS: list[Any] = [
    resolve_vms_by_sid,
    discover_sap_hana_fleet,
    discover_hana_topology,
    get_all_databases_backup_status,
]

FLEET_TOOL_METADATA: list[ToolMetadata] = [
    ToolMetadata(
        name="resolve_vms_by_sid",
        domain="fleet",
        autonomy_tier="L0",
        required_permission="fleet.read",
        summary="Resolve Primary and Secondary GCE VMs strictly from SAP SID and GCP project ID.",
    ),
    ToolMetadata(
        name="discover_sap_hana_fleet",
        domain="fleet",
        autonomy_tier="L0",
        required_permission="fleet.read",
        summary="Discover all SAP HANA VMs, SIDs, HSR roles, and tenants across a GCP project.",
    ),
    ToolMetadata(
        name="discover_hana_topology",
        domain="fleet",
        autonomy_tier="L0",
        required_permission="fleet.read",
        summary="Inspect live HSR topology, Pacemaker cluster state, and tenant databases for a SID.",
    ),
    ToolMetadata(
        name="get_all_databases_backup_status",
        domain="fleet",
        autonomy_tier="L0",
        required_permission="fleet.read",
        summary="Query live Backint & Disk Snapshot backup status across SYSTEMDB and all tenants.",
    ),
]

__all__ = [
    "FLEET_TOOLS",
    "FLEET_TOOL_METADATA",
    "discover_hana_topology",
    "discover_sap_hana_fleet",
    "get_all_databases_backup_status",
    "resolve_vms_by_sid",
]
