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

"""Unified Zero-Inbound-Port Telemetry Hub for SAP HANA & Non-HANA Fleet Operations.

Architecture invariants:
- Single Cloud Run control plane NEVER opens inbound connections to SAP VMs.
  (Zero PSC-I, zero Direct VPC Egress, zero inbound DB ports, zero IAP SSH.)
- Cloud Run NEVER holds database passwords, hdbuserstore keys, or DB TLS CA certs.
- Every SAP VM (HANA, MaxDB, SAP ASE, Oracle, IBM Db2, SQL Server, or App VM) runs
  one lightweight outbound-only collector/worker that authenticates locally via
  Secret Manager and pushes a canonical JSON status & failure-log record to Cloud
  Logging (`sap_backup_telemetry`) over Private Google Access.
- Backup triggers, retries, and on-demand telemetry refreshes are dispatched via
  one private Cloud Pub/Sub topic using a strict action allow-list.
"""

from __future__ import annotations

import base64
import datetime
import json
import logging
import os
import re
import threading
from typing import Any, Literal

from app.guardrails import contains_secret_material
from app.models import PROJECT_ID_RE, SID_RE, TopologyResult

logger = logging.getLogger(__name__)

TELEMETRY_SCHEMA_VERSION = "3.0-unified-sap-backup"
DEFAULT_TELEMETRY_LOG_NAME = "sap_backup_telemetry"
DEFAULT_HUB_PUBSUB_TOPIC = "sap-backup-triggers"
TOPIC_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._~+%-]{2,254}$")
LOG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

SUPPORTED_DB_ENGINES: dict[str, dict[str, str]] = {
    "hana": {
        "display_name": "SAP HANA",
        "backup_mechanism": "backint_and_snapshot",
        "description": "GCS Backint for full/log backups and Google Cloud Agent for SAP disk snapshots.",
    },
    "maxdb": {
        "display_name": "SAP MaxDB",
        "backup_mechanism": "native_stage_gcs_purge",
        "description": "Native dbmcli backup to local staging disk, CRC32C-verified copy to GCS, and safe staging purge.",
    },
    "ase": {
        "display_name": "SAP ASE",
        "backup_mechanism": "native_stage_gcs_purge",
        "description": "Native isql dump database/transaction to local staging disk, verified GCS upload, and safe staging purge.",
    },
    "oracle": {
        "display_name": "Oracle",
        "backup_mechanism": "native_stage_gcs_purge",
        "description": "Native RMAN backup to local staging disk, verified GCS upload, and safe staging purge.",
    },
    "db2": {
        "display_name": "IBM Db2",
        "backup_mechanism": "native_stage_gcs_purge",
        "description": "Native db2 backup db to local staging disk, verified GCS upload, and safe staging purge.",
    },
    "mssql": {
        "display_name": "SQL Server",
        "backup_mechanism": "native_stage_gcs_purge",
        "description": "Native BACKUP DATABASE/LOG to local staging disk, verified GCS upload, and safe staging purge.",
    },
    "vm_snapshot": {
        "display_name": "GCE VM",
        "backup_mechanism": "gce_disk_snapshot",
        "description": "Application/crash-consistent GCE persistent disk snapshots for SAP app & non-DB servers.",
    },
}

ALLOWED_HUB_ACTIONS = frozenset(
    {
        "run_backint_full",
        "run_backint_log",
        "run_hana_disk_snapshot",
        "apply_backint_config",
        "run_backint_restore",
        "run_hana_disk_restore",
        "run_hsr_restore_prepare_primary",
        "run_hsr_restore_stop_secondary",
        "run_hsr_restore_disable_primary",
        "run_hsr_restore_rejoin_secondary",
        "run_hsr_restore_finalize_primary",
        "run_restore_step_preflight",
        "run_restore_step_maint_enable",
        "run_restore_step_post_backup",
        "run_restore_step_verify_primary_hsr",
        "run_restore_step_check_hsr_sync",
        "run_restore_step_exit_maint",
        "run_restore_step_final_validate",
        "run_restore_step_standalone_post",
        "run_native_full_stage_gcs_purge",
        "run_native_log_stage_gcs_purge",
        "purge_verified_staging",
        "refresh_telemetry",
    }
)


def is_direct_tls_fallback_enabled() -> bool:
    """Return True if legacy direct private-VPC TLS SQL fallback is allowed when telemetry is absent."""
    raw = os.environ.get("SAP_HANA_ENABLE_DIRECT_TLS_FALLBACK", "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def telemetry_log_name() -> str:
    raw = os.environ.get("SAP_BACKUP_TELEMETRY_LOG_NAME", "").strip()
    if raw and LOG_NAME_RE.match(raw):
        return raw
    return DEFAULT_TELEMETRY_LOG_NAME


def normalize_engine_id(raw_engine: str) -> str:
    low = (raw_engine or "hana").strip().lower().replace("sap ", "").replace(" ", "_")
    aliases = {
        "sap_hana": "hana",
        "hdb": "hana",
        "sap_maxdb": "maxdb",
        "sdb": "maxdb",
        "sap_ase": "ase",
        "sybase": "ase",
        "syb": "ase",
        "ora": "oracle",
        "ibm_db2": "db2",
        "db6": "db2",
        "sql_server": "mssql",
        "sqlserver": "mssql",
        "vm": "vm_snapshot",
        "gce_vm": "vm_snapshot",
    }
    norm = aliases.get(low, low)
    return norm if norm in SUPPORTED_DB_ENGINES else "hana"


def engine_display_name(engine_id: str) -> str:
    return SUPPORTED_DB_ENGINES.get(
        normalize_engine_id(engine_id), SUPPORTED_DB_ENGINES["hana"]
    )["display_name"]


def _get_authorized_session() -> Any:
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    creds, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )
    return AuthorizedSession(creds)


def fetch_fleet_telemetry_from_cloud_logging(
    *,
    gcp_project_id: str,
    sid_filter: str = "",
    engine_filter: str = "",
    lookback_hours: int = 24,
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Read latest unified backup telemetry pushed by outbound VM agents (HANA + Non-HANA).

    Zero inbound connections to SAP VMs, zero VPC connectors, zero DB drivers, zero DB credentials.
    """
    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "error": f"Invalid gcp_project_id '{gcp_project_id}'.",
            "records_by_sid": {},
        }

    wanted_sids = {
        s.strip().upper()
        for s in re.split(r"[,;\s]+", sid_filter.strip())
        if s.strip() and SID_RE.match(s.strip().upper())
    }
    wanted_engines = {
        normalize_engine_id(e)
        for e in re.split(r"[,;\s]+", engine_filter.strip())
        if e.strip()
    }

    now_utc = datetime.datetime.now(datetime.UTC)
    since_iso = (
        now_utc - datetime.timedelta(hours=max(1, min(168, lookback_hours)))
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    log_id = telemetry_log_name()

    flt = (
        f'logName="projects/{proj}/logs/{log_id}" '
        f'AND timestamp>="{since_iso}" '
        f'AND jsonPayload.schema_version="{TELEMETRY_SCHEMA_VERSION}"'
    )

    try:
        session = _get_authorized_session()
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:list",
            json={
                "resourceNames": [f"projects/{proj}"],
                "filter": flt,
                "orderBy": "timestamp desc",
                "pageSize": 200,
            },
            timeout=timeout_s,
        )
        if resp.status_code != 200:
            return {
                "status": "error",
                "error": (
                    f"Cloud Logging telemetry read failed (HTTP {resp.status_code}). "
                    "Verify roles/logging.viewer on the Cloud Run service account."
                ),
                "records_by_sid": {},
            }
        entries = resp.json().get("entries") or []
    except Exception as exc:
        logger.warning(
            "Unified telemetry hub Cloud Logging read failed: %s", type(exc).__name__
        )
        return {
            "status": "error",
            "error": f"Unified telemetry Cloud Logging read failed: {type(exc).__name__}",
            "records_by_sid": {},
        }

    # Latest primary/standalone record per SID + peer secondary nodes observed
    primaries_by_sid: dict[str, dict[str, Any]] = {}
    peers_by_sid: dict[str, dict[str, dict[str, str]]] = {}

    for entry in entries:
        jp = entry.get("jsonPayload")
        if not isinstance(jp, dict):
            continue
        sid_u = str(jp.get("sid", "")).strip().upper()
        if not SID_RE.match(sid_u):
            continue
        if wanted_sids and sid_u not in wanted_sids:
            continue

        eng_id = normalize_engine_id(
            str(jp.get("engine_id") or jp.get("db_engine") or "hana")
        )
        if wanted_engines and eng_id not in wanted_engines:
            continue

        host = str(jp.get("vm_hostname", "")).strip().lower()
        zone = str(jp.get("zone", "")).strip().lower()
        role = str(jp.get("node_role", "PRIMARY")).strip().upper()

        if host and zone:
            peers_by_sid.setdefault(sid_u, {})[host] = {
                "hostname": host,
                "zone": zone,
                "role": role,
            }

        if role in {"PRIMARY", "STANDALONE"} and sid_u not in primaries_by_sid:
            record = dict(jp)
            record["sid"] = sid_u
            record["engine_id"] = eng_id
            record["db_engine"] = engine_display_name(eng_id)
            record["_log_timestamp"] = str(entry.get("timestamp") or "")
            primaries_by_sid[sid_u] = record

    # Enrich each primary record with observed HA secondary peers
    for sid_u, rec in primaries_by_sid.items():
        primary_host = str(rec.get("vm_hostname", "")).strip().lower()
        existing_peers: dict[str, dict[str, str]] = {}
        for p in rec.get("peer_nodes") or []:
            if isinstance(p, dict) and p.get("hostname"):
                ph = str(p["hostname"]).strip().lower()
                if ph != primary_host:
                    existing_peers[ph] = {
                        "hostname": ph,
                        "zone": str(p.get("zone", "")).strip().lower(),
                    }
        for ph, info in peers_by_sid.get(sid_u, {}).items():
            if ph != primary_host and ph not in existing_peers:
                existing_peers[ph] = {"hostname": ph, "zone": info["zone"]}
        rec["secondary_nodes"] = sorted(
            existing_peers.values(), key=lambda x: x["hostname"]
        )

    return {
        "status": "success",
        "gcp_project_id": proj,
        "telemetry_log": f"projects/{proj}/logs/{log_id}",
        "sid_count": len(primaries_by_sid),
        "records_by_sid": primaries_by_sid,
    }


def build_fleet_discovery_from_telemetry(
    telemetry_res: dict[str, Any],
) -> dict[str, Any]:
    """Convert canonical Cloud Logging telemetry records into fleet discovery topologies (HANA + Non-HANA)."""
    proj = str(telemetry_res.get("gcp_project_id", ""))
    records_by_sid: dict[str, dict[str, Any]] = (
        telemetry_res.get("records_by_sid") or {}
    )

    discovered_sids: list[dict[str, Any]] = []
    engine_summary: dict[str, int] = {}

    for sid_u, rec in sorted(records_by_sid.items()):
        eng_id = normalize_engine_id(str(rec.get("engine_id") or "hana"))
        db_type = engine_display_name(eng_id)
        engine_summary[db_type] = engine_summary.get(db_type, 0) + 1

        raw_dbs = rec.get("databases") or []
        tenants = [
            str(d.get("database", "")).strip().upper()
            for d in raw_dbs
            if isinstance(d, dict) and str(d.get("database", "")).strip()
        ]
        if not tenants:
            tenants = ["SYSTEMDB", sid_u] if eng_id == "hana" else [sid_u]

        sec_nodes = rec.get("secondary_nodes") or []
        dep_type = str(
            rec.get("deployment_type") or ("HA" if sec_nodes else "STANDALONE")
        ).upper()
        if dep_type not in {"HA", "STANDALONE"}:
            dep_type = "HA" if sec_nodes else "STANDALONE"

        health = str(rec.get("cluster_health") or "HEALTHY").upper()
        if health not in {"HEALTHY", "SPLIT_BRAIN", "UNKNOWN"}:
            health = "HEALTHY"

        primary_host_lc = str(rec.get("vm_hostname", "")).strip().lower()
        primary_zone_lc = str(rec.get("zone", "")).strip().lower()
        data_disks = [
            str(d) for d in (rec.get("hana_data_disks") or []) if str(d).strip()
        ]
        if (
            eng_id == "hana"
            and not data_disks
            and primary_host_lc
            and primary_zone_lc
            and not os.environ.get("PYTEST_CURRENT_TEST")
        ):
            try:
                from app.zero_ssh import resolve_hana_data_disks_compute_api

                data_disks = resolve_hana_data_disks_compute_api(
                    proj, primary_zone_lc, primary_host_lc
                )
            except Exception:
                data_disks = []

        topo = TopologyResult(
            sid=sid_u,
            gcp_project_id=proj,
            instance_number=str(rec.get("instance_number") or "00").zfill(2),
            tenants=tenants,
            deployment_type=dep_type,  # type: ignore[arg-type]
            cluster_health=health,  # type: ignore[arg-type]
            hsr_mode=str(
                rec.get("hsr_mode") or ("sync" if dep_type == "HA" else "none")
            ),
            hsr_status=str(
                rec.get("hsr_status")
                or ("ACTIVE" if dep_type == "HA" else "STANDALONE")
            ),
            primary_node=primary_host_lc,
            primary_zone=primary_zone_lc,
            secondary_nodes=sec_nodes,
            hana_data_disks=data_disks,
            sap_agent_version=str(rec.get("agent_version") or "vm-agent-3.0"),
            source="outbound_telemetry_hub",
            diagnostics=[
                f"Outbound zero-inbound-port telemetry ({db_type}, mechanism={rec.get('backup_mechanism', 'native')}) "
                f"from {rec.get('vm_hostname', '')} at {rec.get('collected_at_utc', '')}."
            ],
        ).model_dump(mode="json")
        topo["database_type"] = db_type
        topo["engine_id"] = eng_id
        topo["backup_mechanism"] = str(
            rec.get("backup_mechanism")
            or SUPPORTED_DB_ENGINES[eng_id]["backup_mechanism"]
        )
        discovered_sids.append(topo)

    return {
        "status": "success" if discovered_sids else "not_found",
        "transport": "outbound_telemetry_hub_zero_inbound",
        "iap_ssh_used": False,
        "hdbuserstore_used": False,
        "inbound_db_ports_used": False,
        "resolution_tier": "outbound_cloud_logging_telemetry",
        "gcp_project_id": proj,
        "discovered_sid_count": len(discovered_sids),
        "engine_summary": engine_summary,
        "discovered_sids": discovered_sids,
    }


def build_backup_status_from_telemetry(
    telemetry_res: dict[str, Any],
) -> dict[str, Any]:
    """Build unified Tab 2 Backup Status response across all HANA & Non-HANA SIDs from Cloud Logging telemetry."""
    disc = build_fleet_discovery_from_telemetry(telemetry_res)
    proj = str(telemetry_res.get("gcp_project_id", ""))
    records_by_sid: dict[str, dict[str, Any]] = (
        telemetry_res.get("records_by_sid") or {}
    )

    cutoff_30d = (
        datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=30)
    ).strftime("%Y-%m-%d %H:%M:%S")

    def _keep_30d(ts: str) -> str:
        t = str(ts or "").strip()
        if len(t) >= 10 and t[:4].isdigit() and t[:19] < cutoff_30d:
            return ""
        return t

    db_rows: list[dict[str, Any]] = []
    for sid_u, rec in sorted(records_by_sid.items()):
        eng_id = normalize_engine_id(str(rec.get("engine_id") or "hana"))
        db_type = engine_display_name(eng_id)
        host = str(rec.get("vm_hostname", "")).strip().lower()
        zone = str(rec.get("zone", "")).strip().lower()
        health = str(rec.get("cluster_health") or "HEALTHY").upper()
        disk_pct = rec.get("backup_disk_usage_pct")
        mech = str(
            rec.get("backup_mechanism")
            or SUPPORTED_DB_ENGINES[eng_id]["backup_mechanism"]
        )

        for d in rec.get("databases") or []:
            if not isinstance(d, dict):
                continue
            db_name = str(d.get("database") or sid_u).strip().upper()
            full_ok = str(d.get("last_full_start_utc") or "").strip()
            full_fail = _keep_30d(str(d.get("last_full_failed_utc") or ""))
            log_ok = str(d.get("last_log_time_utc") or "").strip()
            log_fail = _keep_30d(str(d.get("last_log_failed_utc") or ""))

            full_failing = bool(full_fail and (not full_ok or full_fail > full_ok))
            log_failing = bool(log_fail and (not log_ok or log_fail > log_ok))

            db_rows.append(
                {
                    "sid": sid_u,
                    "database": db_name,
                    "database_type": str(d.get("database_type") or db_type),
                    "engine_id": eng_id,
                    "backup_mechanism": mech,
                    "role": str(
                        d.get("role")
                        or ("SYSTEMDB" if db_name == "SYSTEMDB" else "DATABASE")
                    ),
                    "primary_node": host,
                    "primary_zone": zone,
                    "cluster_health": health,
                    "last_full_type": str(d.get("last_full_type") or "none_recorded"),
                    "last_full_state": str(d.get("last_full_state") or "no_backup"),
                    "last_full_start_utc": full_ok,
                    "last_full_end_utc": str(d.get("last_full_end_utc") or ""),
                    "last_full_failed_utc": full_fail,
                    "last_full_failed_type": str(d.get("last_full_failed_type") or "")
                    if full_fail
                    else "",
                    "last_full_failed_state": str(d.get("last_full_failed_state") or "")
                    if full_fail
                    else "",
                    "full_backup_actively_failing": full_failing,
                    "last_log_state": str(d.get("last_log_state") or "no_log_backup"),
                    "last_log_time_utc": log_ok,
                    "last_log_failed_utc": log_fail,
                    "last_log_failed_state": str(d.get("last_log_failed_state") or "")
                    if log_fail
                    else "",
                    "log_backup_actively_failing": log_failing,
                    "destination": str(
                        d.get("destination")
                        or (
                            "GCS_STAGED_PURGED"
                            if mech == "native_stage_gcs_purge"
                            else "BACKINT"
                        )
                    ),
                    "hana_log_usage_pct": disk_pct,
                    "backup_disk_usage_pct": disk_pct,
                    "staging_purged": d.get("staging_purged"),
                    "message": str(d.get("message") or ""),
                    "telemetry_collected_at_utc": str(
                        rec.get("collected_at_utc") or ""
                    ),
                }
            )

    return {
        "status": "success",
        "mode": "live",
        "transport": "outbound_telemetry_hub_zero_inbound",
        "iap_ssh_used": False,
        "hdbuserstore_used": False,
        "inbound_db_ports_used": False,
        "query_mode": "outbound_vm_agent_telemetry",
        "failure_window_days": 30,
        "resolution_tier": "outbound_cloud_logging_telemetry",
        "fast_path_used": True,
        "failover_detected": False,
        "gcp_project_id": proj,
        "engine_summary": disc.get("engine_summary", {}),
        "discovered_sids": disc.get("discovered_sids", []),
        "databases": db_rows,
        "scheduler_jobs": [],
        "checked_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }


def build_failed_backups_rca_from_telemetry(
    telemetry_res: dict[str, Any],
) -> dict[str, Any]:
    """Build Tab 4 single-latest-failure-per-SID RCA payload across HANA & Non-HANA from telemetry."""
    from app.rca import classify_backup_failure

    disc = build_fleet_discovery_from_telemetry(telemetry_res)
    proj = str(telemetry_res.get("gcp_project_id", ""))
    records_by_sid: dict[str, dict[str, Any]] = (
        telemetry_res.get("records_by_sid") or {}
    )
    cutoff_30d = (
        datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=30)
    ).strftime("%Y-%m-%d %H:%M:%S")

    topo_by_sid = {t["sid"]: t for t in disc.get("discovered_sids", [])}
    failed_entries: list[dict[str, Any]] = []
    total_dbs = 0

    for sid_u, rec in sorted(records_by_sid.items()):
        dbs = rec.get("databases") or []
        total_dbs += max(1, len(dbs))
        fail = rec.get("latest_failed_backup_30d")
        if not isinstance(fail, dict) or not fail.get("start_time_utc"):
            continue
        start_ts = str(fail.get("start_time_utc") or "").strip()
        if (
            len(start_ts) >= 10
            and start_ts[:4].isdigit()
            and start_ts[:19] < cutoff_30d
        ):
            continue

        eng_id = normalize_engine_id(str(rec.get("engine_id") or "hana"))
        db_type = engine_display_name(eng_id)
        db_name = str(fail.get("database") or sid_u).strip().upper()
        entry_type = str(fail.get("entry_type") or "complete data backup")
        et_low = entry_type.lower()
        btype = (
            "native_disk_gcs_purge"
            if (
                "native" in et_low
                or "disk_gcs_purge" in et_low
                or "stage_gcs" in et_low
            )
            else (
                "backint_log"
                if "log" in et_low
                else ("hana_disk_snapshot" if "snapshot" in et_low else "backint_full")
            )
        )
        cat_msg = str(fail.get("message") or "").strip()
        b_logs = [
            str(x) for x in (fail.get("backup_log_excerpt") or []) if str(x).strip()
        ]
        bi_logs = [
            str(x) for x in (fail.get("backint_log_excerpt") or []) if str(x).strip()
        ]
        ag_logs = [
            str(x) for x in (fail.get("agent_log_excerpt") or []) if str(x).strip()
        ]
        combined_logs = [
            f"[{db_type} {db_name} backup_id={fail.get('backup_id', '')} type={entry_type}] {cat_msg}",
            *b_logs,
            *bi_logs,
            *ag_logs,
        ]

        topo_obj = (
            TopologyResult.model_validate(topo_by_sid[sid_u])
            if sid_u in topo_by_sid
            else None
        )
        disk_pct = rec.get("backup_disk_usage_pct")
        rca = classify_backup_failure(
            sid=sid_u,
            gcp_project_id=proj,
            backup_type=btype,  # type: ignore[arg-type]
            log_lines=combined_logs,
            topology=topo_obj,
            hana_log_usage_pct=disk_pct if isinstance(disk_pct, int) else None,
            diagnostics_source=f"outbound_vm_agent_telemetry:{eng_id}",
        )

        failed_entries.append(
            {
                "incident_type": "backup",
                "sid": sid_u,
                "database": db_name,
                "database_type": db_type,
                "engine_id": eng_id,
                "role": "SYSTEMDB" if db_name == "SYSTEMDB" else "TENANT",
                "primary_node": str(rec.get("vm_hostname", "")).strip().lower(),
                "primary_zone": str(rec.get("zone", "")).strip().lower(),
                "cluster_health": str(rec.get("cluster_health") or "HEALTHY").upper(),
                "backup_id": str(fail.get("backup_id") or ""),
                "entry_type": entry_type,
                "backup_type": btype,
                "state": str(fail.get("state") or "failed"),
                "start_time_utc": start_ts,
                "end_time_utc": str(fail.get("end_time_utc") or ""),
                "is_latest_failed": bool(fail.get("is_latest_failed", True)),
                "later_success_utc": str(fail.get("later_success_utc") or ""),
                "catalog_message": cat_msg,
                "hana_log_usage_pct": disk_pct,
                "backup_disk_usage_pct": disk_pct,
                "log_files_checked": [
                    str(x) for x in (fail.get("log_files_checked") or [])
                ],
                "hana_backup_log_excerpt": b_logs,
                "hana_backint_log_excerpt": bi_logs,
                "agent_log_excerpt": ag_logs,
                "bucket_name": str(
                    fail.get("bucket_name") or rec.get("bucket_name") or ""
                ).strip(),
                "staging_dir": str(
                    fail.get("staging_dir") or rec.get("staging_dir") or ""
                ).strip(),
                "rca": rca.model_dump(mode="json"),
            }
        )

    active_cnt = sum(1 for item in failed_entries if item.get("is_latest_failed"))
    return {
        "status": "success",
        "mode": "live",
        "transport": "outbound_telemetry_hub_zero_inbound",
        "iap_ssh_used": False,
        "hdbuserstore_used": False,
        "inbound_db_ports_used": False,
        "rca_scope": "latest_per_sid_30d",
        "failure_window_days": 30,
        "gcp_project_id": proj,
        "total_sids_scanned": len(records_by_sid),
        "total_databases_scanned": total_dbs,
        "failed_count": len(failed_entries),
        "failed_backup_count": len(failed_entries),
        "active_failure_count": active_cnt,
        "discovered_sids": disc.get("discovered_sids", []),
        "failed_backups": failed_entries,
        "checked_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }


def dispatch_hub_action_pubsub(
    *,
    gcp_project_id: str,
    sid: str,
    engine_id: str,
    action: str,
    payload: dict[str, Any],
    topic_name: str = "",
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Publish a strictly allow-listed backup/refresh action to one shared Pub/Sub topic (HANA + Non-HANA)."""
    proj = gcp_project_id.strip()
    sid_u = sid.strip().upper()
    eng = normalize_engine_id(engine_id)
    if not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid gcp_project_id '{gcp_project_id}'.")
    if not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    if action not in ALLOWED_HUB_ACTIONS:
        raise PermissionError(
            f"Blocked Pub/Sub action '{action}': not in allow-list {sorted(ALLOWED_HUB_ACTIONS)}."
        )
    secret_err = contains_secret_material(payload)
    if secret_err:
        raise PermissionError(secret_err)
    if payload.get("hdbuserstore_key"):
        raise PermissionError(
            "Blocked Pub/Sub payload containing hdbuserstore_key; VMs authenticate locally via Secret Manager."
        )

    topic = (
        topic_name.strip()
        or os.environ.get("SAP_BACKUP_PUBSUB_TOPIC", "").strip()
        or os.environ.get("SAP_HANA_BACKUP_PUBSUB_TOPIC", "").strip()
        or DEFAULT_HUB_PUBSUB_TOPIC
    )
    if not TOPIC_NAME_RE.match(topic):
        raise ValueError(f"Invalid Pub/Sub topic name '{topic}'.")

    operator_secret = f"sap-{eng}-{sid_u.lower()}-backup-operator"
    envelope = {
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "action": action,
        "gcp_project_id": proj,
        "sid": sid_u,
        "engine_id": eng,
        "backup_mechanism": SUPPORTED_DB_ENGINES[eng]["backup_mechanism"],
        "password_secret_name": operator_secret,
        "verify_live_primary": True,
        "dispatched_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "params": payload,
    }
    encoded = base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("ascii")
    url = f"https://pubsub.googleapis.com/v1/projects/{proj}/topics/{topic}:publish"
    session = _get_authorized_session()
    resp = session.post(
        url,
        json={
            "messages": [
                {
                    "data": encoded,
                    "attributes": {
                        "sid": sid_u,
                        "engine_id": eng,
                        "action": action,
                        "auth_mode": "vm_local_secret_manager_zero_inbound",
                    },
                }
            ]
        },
        timeout=timeout_s,
    )
    if resp.status_code != 200:
        raise RuntimeError(
            f"Pub/Sub publish failed for topic '{topic}' (HTTP {resp.status_code})."
        )
    msg_ids = (resp.json() or {}).get("messageIds") or []
    return {
        "status": "dispatched_zero_inbound_pubsub",
        "transport": "outbound_telemetry_hub_zero_inbound",
        "topic": f"projects/{proj}/topics/{topic}",
        "message_id": msg_ids[0] if msg_ids else "",
        "sid": sid_u,
        "engine_id": eng,
        "database_type": engine_display_name(eng),
        "action": action,
        "password_secret_name": operator_secret,
        "hdbuserstore_used": False,
        "iap_ssh_used": False,
        "inbound_db_ports_used": False,
    }


_MSG_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_PROGRESS_RE = re.compile(
    r"progress of service:\s*([^,]+),\s*[^,]+,\s*volume:\s*(\d+),\s*(\d+)%\s*(\d+)/(\d+)",
    re.IGNORECASE,
)
_STATE_RE = re.compile(
    r"state of service:\s*([^,]+),\s*[^,]+,\s*volume:\s*(\d+),\s*(\S+)",
    re.IGNORECASE,
)
_TOTAL_BYTES_RE = re.compile(
    r"start of progress monitoring,\s*volumes:\s*(\d+),\s*bytes:\s*(\d+)",
    re.IGNORECASE,
)
_EBID_RE = re.compile(r"backup ID\s+(\d+):\s*EBID\s+(\S+)", re.IGNORECASE)
DEFAULT_BACKUP_JOBS_LOG_NAME = "sap_backup_jobs"


def _fetch_live_hana_backup_logs(
    *,
    session: Any,
    gcp_project_id: str,
    sid: str,
    since_iso: str,
    target_databases: str = "",
    timeout_s: int = 12,
) -> dict[str, Any]:
    """Fetch live streaming HANA backup.log & backint.log entries and compute real-time progress."""
    filt = (
        f'(logName="projects/{gcp_project_id}/logs/sap_hana_backup_log" '
        f'OR logName="projects/{gcp_project_id}/logs/sap_hana_backint_log") '
        f'AND timestamp>="{since_iso}"'
    )
    resp = session.post(
        "https://logging.googleapis.com/v2/entries:list",
        json={
            "resourceNames": [f"projects/{gcp_project_id}"],
            "filter": filt,
            "orderBy": "timestamp asc",
            "pageSize": 200,
        },
        timeout=timeout_s,
    )
    empty: dict[str, Any] = {
        "progress_pct": None,
        "bytes_done": 0,
        "bytes_total": 0,
        "volumes_total": 0,
        "current_phase": "",
        "backup_id": "",
        "ebids": [],
        "log_completed": False,
        "log_failed": False,
        "backup_log_lines": [],
        "backint_log_lines": [],
        "log_sources": [],
    }
    if resp.status_code != 200:
        return empty

    wanted_dbs = {
        d.strip().upper()
        for d in re.split(r"[,;\s]+", target_databases.strip())
        if d.strip() and d.strip().upper() != "ALL"
    }

    backup_lines: list[str] = []
    backint_lines: list[str] = []
    sources: list[str] = []
    vol_progress: dict[str, tuple[int, int, int, str]] = {}
    monitored_total_bytes = 0
    volumes_total = 0
    current_phase = ""
    backup_id = ""
    ebids: list[str] = []
    log_completed = False
    log_failed = False

    sid_marker = f"/usr/sap/{sid.upper()}/" if sid else ""

    for entry in resp.json().get("entries") or []:
        log_name = str(entry.get("logName") or "")
        labels = entry.get("labels") or {}
        fpath = str(labels.get("agent.googleapis.com/log_file_path") or "")
        if sid_marker and fpath and sid_marker not in fpath:
            continue
        if wanted_dbs and fpath:
            if "SYSTEMDB" in wanted_dbs and len(wanted_dbs) == 1:
                if "/DB_" in fpath:
                    continue
            elif "SYSTEMDB" not in wanted_dbs:
                if not any(f"/DB_{db}/" in fpath for db in wanted_dbs):
                    continue
        if fpath and fpath not in sources:
            sources.append(fpath)

        pl = entry.get("jsonPayload") or {}
        msg = (
            str(pl.get("message") or "")
            if isinstance(pl, dict)
            else str(entry.get("textPayload") or "")
        ).strip()
        if not msg:
            continue

        if log_name.endswith("/sap_hana_backup_log"):
            # Focus on data backup lines (skip routine periodic LOGBCKUP noise)
            if " LOGBCKUP " in msg and " BACKUP " not in msg:
                continue
            backup_lines.append(msg)
            m_tot = _TOTAL_BYTES_RE.search(msg)
            if m_tot:
                volumes_total = int(m_tot.group(1))
                monitored_total_bytes = int(m_tot.group(2))
            m_prog = _PROGRESS_RE.search(msg)
            if m_prog:
                svc, vol, pct_s, done_s, tot_s = m_prog.groups()
                vol_progress[vol] = (int(done_s), int(tot_s), int(pct_s), svc.strip())
                current_phase = (
                    f"{svc.strip()} vol {vol}: {pct_s}% "
                    f"({int(done_s) / (1024**3):.2f} / {int(tot_s) / (1024**3):.2f} GiB)"
                )
            m_state = _STATE_RE.search(msg)
            if m_state:
                svc, vol, st_txt = m_state.groups()
                current_phase = f"{svc.strip()} vol {vol}: {st_txt}"
            m_ebid = _EBID_RE.search(msg)
            if m_ebid:
                backup_id = m_ebid.group(1)
                ebid_val = m_ebid.group(2)
                if ebid_val not in ebids:
                    ebids.append(ebid_val)
            if "SAVE DATA finished successfully" in msg:
                log_completed = True
                current_phase = "SAVE DATA finished successfully"
            elif "DATA SNAPSHOT" in msg.upper() and "FINISHED SUCCESSFULLY" in msg.upper():
                log_completed = True
                current_phase = "HANA Data Snapshot finished successfully"
            elif "CLOSE DATA SNAPSHOT" in msg.upper() or "CONFIRM DATA SNAPSHOT" in msg.upper():
                current_phase = "Confirming HANA Data Snapshot in backup catalog..."
            elif "CREATE DATA SNAPSHOT" in msg.upper() or "PREPARE DATA SNAPSHOT" in msg.upper():
                current_phase = "Creating HANA internal Data Snapshot..."
            elif "ERROR" in msg and "BACKUP" in msg:
                log_failed = True
                current_phase = msg[-180:]
        elif log_name.endswith("/sap_hana_backint_log"):
            # Exclude routine log_backup lines from Backint stream
            if "/log_backup_" in msg or " -l LOG" in msg:
                continue
            backint_lines.append(msg)

    bytes_done = sum(v[0] for v in vol_progress.values())
    bytes_total = max(monitored_total_bytes, sum(v[1] for v in vol_progress.values()))
    progress_pct: int | None = None
    if log_completed:
        progress_pct = 100
        if bytes_total > 0:
            bytes_done = bytes_total
    elif bytes_total > 0:
        progress_pct = max(0, min(100, round((bytes_done / bytes_total) * 100)))
    elif backup_lines:
        progress_pct = 5

    return {
        "progress_pct": progress_pct,
        "bytes_done": bytes_done,
        "bytes_total": bytes_total,
        "volumes_total": volumes_total or len(vol_progress),
        "current_phase": current_phase,
        "backup_id": backup_id,
        "ebids": ebids[:10],
        "log_completed": log_completed,
        "log_failed": log_failed,
        "backup_log_lines": backup_lines[-40:],
        "backint_log_lines": backint_lines[-30:],
        "log_sources": sources,
    }


def fetch_backup_jobs_from_cloud_logging(
    *,
    gcp_project_id: str,
    sid: str = "",
    message_id: str = "",
    since_utc: str = "",
    target_databases: str = "",
    include_live_logs: bool = True,
    lookback_minutes: int = 30,
    limit: int = 15,
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Fetch recent VM worker execution status (`sap_backup_jobs`) + live streaming HANA `backup.log`/`backint.log`."""
    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid gcp_project_id '{gcp_project_id}'.")
    sid_u = sid.strip().upper()
    if sid_u and not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    mid = message_id.strip()
    if mid and not _MSG_ID_RE.match(mid):
        raise ValueError(f"Invalid message_id '{message_id}'.")
    since_clean = since_utc.strip()
    if since_clean and not _ISO_TS_RE.match(since_clean):
        since_clean = ""

    mins = max(1, min(1440, int(lookback_minutes)))
    page_sz = max(1, min(50, int(limit)))
    cutoff_iso = (
        datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=mins)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    filters = [
        f'logName="projects/{proj}/logs/{DEFAULT_BACKUP_JOBS_LOG_NAME}"',
        f'timestamp>="{cutoff_iso}"',
    ]
    if sid_u:
        filters.append(f'jsonPayload.sid="{sid_u}"')

    session = _get_authorized_session()
    resp = session.post(
        "https://logging.googleapis.com/v2/entries:list",
        json={
            "resourceNames": [f"projects/{proj}"],
            "filter": " AND ".join(filters),
            "orderBy": "timestamp desc",
            "pageSize": page_sz,
        },
        timeout=timeout_s,
    )
    if resp.status_code != 200:
        return {
            "status": "error",
            "gcp_project_id": proj,
            "error": f"Cloud Logging query failed (HTTP {resp.status_code}).",
            "jobs": [],
        }

    jobs: list[dict[str, Any]] = []
    for entry in resp.json().get("entries") or []:
        pl = entry.get("jsonPayload") or {}
        if not isinstance(pl, dict):
            continue
        item = {
            "timestamp": str(entry.get("timestamp") or ""),
            "pubsub_message_id": str(pl.get("pubsub_message_id") or ""),
            "sid": str(pl.get("sid") or ""),
            "database": str(pl.get("database") or ""),
            "engine_id": str(pl.get("engine_id") or "hana"),
            "action": str(pl.get("action") or ""),
            "entry_type": str(pl.get("entry_type") or ""),
            "state": str(pl.get("state") or "unknown"),
            "progress_pct": (
                int(pl["progress_pct"])
                if isinstance(pl.get("progress_pct"), (int, float))
                else None
            ),
            "current_phase": str(pl.get("current_phase") or "")[:200],
            "vm_hostname": str(
                pl.get("vm_hostname")
                or (entry.get("labels") or {}).get("vm_hostname")
                or ""
            ),
            "zone": str(
                pl.get("zone")
                or ((entry.get("resource") or {}).get("labels") or {}).get("zone")
                or ""
            ),
            "start_time_utc": str(pl.get("start_time_utc") or ""),
            "end_time_utc": str(pl.get("end_time_utc") or ""),
            "destination": str(pl.get("destination") or ""),
            "staging_purged": bool(pl.get("staging_purged", False)),
            "gcs_objects": [str(u)[:300] for u in (pl.get("gcs_objects") or [])[:20]],
            "message": str(pl.get("message") or "")[:600],
            "log_excerpt": [str(ln)[:300] for ln in (pl.get("log_excerpt") or [])[:30]],
        }
        jobs.append(item)

    matched_job: dict[str, Any] | None = None
    if mid:
        for j in jobs:
            if j["pubsub_message_id"] == mid:
                matched_job = j
                break

    live_logs: dict[str, Any] | None = None
    if include_live_logs:
        log_since = since_clean
        if not log_since and matched_job and matched_job.get("start_time_utc"):
            st_raw = matched_job["start_time_utc"].strip().replace(" ", "T")
            if len(st_raw) == 19:
                log_since = f"{st_raw}Z"
        if not log_since:
            log_since = (
                datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=5)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
        db_filter = target_databases or (
            str(matched_job.get("database") or "") if matched_job else ""
        )
        live_logs = _fetch_live_hana_backup_logs(
            session=session,
            gcp_project_id=proj,
            sid=sid_u,
            since_iso=log_since,
            target_databases=db_filter,
            timeout_s=min(12, timeout_s),
        )

    return {
        "status": "ok",
        "gcp_project_id": proj,
        "sid": sid_u,
        "message_id": mid,
        "matched_job": matched_job,
        "live_logs": live_logs,
        "jobs": jobs,
    }


DEFAULT_RESTORE_JOBS_LOG_NAME = "sap_restore_jobs"
_RESTORE_JOB_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{4,64}$")
_RESTORE_ADVANCE_LOCK = threading.Lock()
_DISPATCHED_STAGE_CACHE: set[tuple[str, int]] = set()
_IN_MEMORY_RESTORE_PLANS: dict[str, dict[str, Any]] = {}


def write_restore_orchestration_event(
    *,
    gcp_project_id: str,
    payload: dict[str, Any],
    severity: str = "INFO",
    timeout_s: int = 15,
) -> bool:
    """Write a non-secret restore orchestration/dispatch record to Cloud Logging `sap_restore_jobs`."""
    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid gcp_project_id '{gcp_project_id}'.")
    if contains_secret_material(payload):
        raise PermissionError("Refused writing secret material to sap_restore_jobs.")
    session = _get_authorized_session()
    entry = {
        "logName": f"projects/{proj}/logs/{DEFAULT_RESTORE_JOBS_LOG_NAME}",
        "resource": {"type": "global", "labels": {"project_id": proj}},
        "severity": severity,
        "labels": {
            "sap_sid": str(payload.get("sid") or ""),
            "restore_job_id": str(payload.get("restore_job_id") or ""),
            "sap_audit_id": str(payload.get("audit_id") or "")[:64],
            "sap_audit_actor": str(payload.get("initiated_by") or "")[:128],
        },
        "jsonPayload": payload,
    }
    try:
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:write",
            json={"entries": [entry]},
            timeout=timeout_s,
        )
        return resp.status_code == 200
    except Exception as exc:
        logger.warning(
            "Failed to write restore orchestration event: %s", type(exc).__name__
        )
        return False


def register_restore_job_plan(restore_job_id: str, plan_meta: dict[str, Any]) -> None:
    """Cache active restore orchestration plan in memory and mark Stage 1 dispatched."""
    with _RESTORE_ADVANCE_LOCK:
        _IN_MEMORY_RESTORE_PLANS[restore_job_id] = dict(plan_meta)
        _DISPATCHED_STAGE_CACHE.add((restore_job_id, 1))
        if len(_IN_MEMORY_RESTORE_PLANS) > 64:
            oldest = next(iter(_IN_MEMORY_RESTORE_PLANS))
            del _IN_MEMORY_RESTORE_PLANS[oldest]


def fetch_and_advance_restore_job(
    *,
    gcp_project_id: str,
    restore_job_id: str,
    sid: str = "",
    auto_advance: bool = True,
    include_live_logs: bool = True,
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Read live Zero-SSH restore stage progress from `sap_restore_jobs` and idempotently advance HSR stages."""
    from app.zero_ssh import publish_backup_action_pubsub

    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid gcp_project_id '{gcp_project_id}'.")
    rjid = restore_job_id.strip()
    if not _RESTORE_JOB_ID_RE.match(rjid):
        raise ValueError(f"Invalid restore_job_id '{restore_job_id}'.")
    sid_u = sid.strip().upper()
    if sid_u and not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")

    session = _get_authorized_session()
    cutoff_iso = (
        datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=12)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    filt = (
        f'logName="projects/{proj}/logs/{DEFAULT_RESTORE_JOBS_LOG_NAME}" '
        f'AND jsonPayload.restore_job_id="{rjid}" '
        f'AND timestamp>="{cutoff_iso}"'
    )
    resp = session.post(
        "https://logging.googleapis.com/v2/entries:list",
        json={
            "resourceNames": [f"projects/{proj}"],
            "filter": filt,
            "orderBy": "timestamp asc",
            "pageSize": 200,
        },
        timeout=timeout_s,
    )
    if resp.status_code != 200:
        return {
            "status": "error",
            "gcp_project_id": proj,
            "restore_job_id": rjid,
            "error": f"Cloud Logging query failed (HTTP {resp.status_code}).",
        }

    with _RESTORE_ADVANCE_LOCK:
        plan_meta: dict[str, Any] = dict(_IN_MEMORY_RESTORE_PLANS.get(rjid) or {})

    dispatched_indices: set[int] = set()
    stage_states: dict[int, dict[str, Any]] = {}
    all_log_lines: list[str] = []
    captured_hsr_config: dict[str, Any] = {}

    for entry in resp.json().get("entries") or []:
        pl = entry.get("jsonPayload") or {}
        if not isinstance(pl, dict):
            continue
        ev_type = str(pl.get("event_type") or "")
        if ev_type == "restore_orchestration_plan" and not plan_meta:
            plan_meta = dict(pl)
        elif ev_type == "restore_stage_dispatched":
            idx = int(pl.get("stage_index") or 0)
            if idx > 0:
                dispatched_indices.add(idx)
                stage_states.setdefault(
                    idx,
                    {
                        "stage_index": idx,
                        "stage_id": str(pl.get("stage_id") or ""),
                        "title": str(pl.get("stage_title") or ""),
                        "action": str(pl.get("action") or ""),
                        "target_vm_hostname": str(pl.get("target_vm_hostname") or ""),
                        "state": "dispatched",
                        "current_step": "Dispatched to VM worker via Pub/Sub",
                        "steps_completed": [],
                        "message": str(pl.get("message") or ""),
                        "log_excerpt": [],
                        "updated_at_utc": str(
                            pl.get("dispatched_at_utc") or entry.get("timestamp") or ""
                        ),
                    },
                )
        elif ev_type == "restore_stage_event":
            idx = int(pl.get("stage_index") or 1)
            st_val = str(pl.get("state") or "running")
            excerpt = [str(x)[:300] for x in (pl.get("log_excerpt") or [])]
            hsr_cap = pl.get("captured_hsr_config")
            if isinstance(hsr_cap, dict):
                for ck, cv in hsr_cap.items():
                    if cv:
                        captured_hsr_config[str(ck)] = cv
            stage_states[idx] = {
                "stage_index": idx,
                "stage_id": str(pl.get("stage_id") or ""),
                "title": str(pl.get("stage_title") or ""),
                "action": str(pl.get("action") or ""),
                "target_vm_hostname": str(pl.get("vm_hostname") or ""),
                "state": st_val,
                "current_step": str(pl.get("current_step") or ""),
                "steps_completed": [str(x) for x in (pl.get("steps_completed") or [])],
                "message": str(pl.get("message") or "")[:500],
                "log_excerpt": excerpt[-40:],
                "updated_at_utc": str(
                    pl.get("updated_at_utc") or entry.get("timestamp") or ""
                ),
            }
            if excerpt:
                all_log_lines = excerpt[-40:]

    planned_stages: list[dict[str, Any]] = list(plan_meta.get("stages") or [])
    if not sid_u:
        sid_u = str(plan_meta.get("sid") or "").strip().upper()
    tenant = str(plan_meta.get("target_tenant_db") or sid_u)
    stage_total = len(planned_stages) or max(stage_states.keys(), default=1)

    # Merge planned stages with observed live status
    merged_stages: list[dict[str, Any]] = []
    for idx in range(1, stage_total + 1):
        spec = (
            planned_stages[idx - 1]
            if idx - 1 < len(planned_stages)
            else {
                "stage_index": idx,
                "stage_id": f"stage_{idx}",
                "title": f"Stage {idx}",
            }
        )
        obs = stage_states.get(idx)
        merged_stages.append(
            {
                "stage_index": idx,
                "stage_total": stage_total,
                "stage_id": str(
                    spec.get("stage_id") or (obs or {}).get("stage_id") or ""
                ),
                "title": str(
                    spec.get("title") or (obs or {}).get("title") or f"Stage {idx}"
                ),
                "action": str(spec.get("action") or (obs or {}).get("action") or ""),
                "node_role": str(spec.get("node_role") or ""),
                "target_vm_hostname": str(
                    spec.get("target_vm_hostname")
                    or (obs or {}).get("target_vm_hostname")
                    or ""
                ),
                "state": str((obs or {}).get("state") or "pending"),
                "current_step": str(
                    (obs or {}).get("current_step")
                    or ("Waiting for previous stage" if idx > 1 else "Queued")
                ),
                "steps_completed": list((obs or {}).get("steps_completed") or []),
                "message": str((obs or {}).get("message") or ""),
                "log_excerpt": list((obs or {}).get("log_excerpt") or []),
                "updated_at_utc": str((obs or {}).get("updated_at_utc") or ""),
            }
        )

    # Idempotently advance to next HSR stage when previous stage succeeded and zero stages failed
    has_failure = any(s["state"] == "failed" for s in merged_stages)
    newly_dispatched_stage: dict[str, Any] | None = None
    if auto_advance and not has_failure and planned_stages and sid_u:
        for i in range(len(merged_stages) - 1):
            cur_st = merged_stages[i]
            nxt_st = merged_stages[i + 1]
            nxt_idx = nxt_st["stage_index"]
            if cur_st["state"] == "succeeded" and nxt_st["state"] == "pending":
                with _RESTORE_ADVANCE_LOCK:
                    already = (
                        nxt_idx in dispatched_indices
                        or (rjid, nxt_idx) in _DISPATCHED_STAGE_CACHE
                    )
                    if not already:
                        _DISPATCHED_STAGE_CACHE.add((rjid, nxt_idx))
                if not already:
                    nxt_spec = planned_stages[nxt_idx - 1]
                    nxt_params = dict(nxt_spec.get("params") or {})
                    nxt_actor = str(plan_meta.get("initiated_by") or "")
                    nxt_audit = str(plan_meta.get("audit_id") or "")
                    nxt_params.update(
                        {
                            "restore_job_id": rjid,
                            "stage_id": nxt_spec["stage_id"],
                            "stage_index": nxt_idx,
                            "stage_total": stage_total,
                            "stage_title": nxt_spec["title"],
                            "initiated_by": nxt_actor,
                            "audit_id": nxt_audit,
                        }
                    )
                    if captured_hsr_config.get("secondary_site_name"):
                        nxt_params["captured_hsr_site_name"] = str(
                            captured_hsr_config["secondary_site_name"]
                        )
                    if captured_hsr_config.get("replication_mode"):
                        nxt_params["captured_hsr_replication_mode"] = str(
                            captured_hsr_config["replication_mode"]
                        )
                    if captured_hsr_config.get("operation_mode"):
                        nxt_params["captured_hsr_operation_mode"] = str(
                            captured_hsr_config["operation_mode"]
                        )
                    if captured_hsr_config.get("primary_site_name"):
                        nxt_params["captured_primary_site_name"] = str(
                            captured_hsr_config["primary_site_name"]
                        )
                    pub_res = publish_backup_action_pubsub(
                        gcp_project_id=proj,
                        sid=sid_u,
                        action=str(nxt_spec["action"]),
                        target_vm_hostname=str(nxt_spec["target_vm_hostname"]),
                        initiated_by=nxt_actor,
                        audit_id=nxt_audit,
                        payload=nxt_params,
                    )
                    now_iso = datetime.datetime.now(datetime.UTC).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    )
                    write_restore_orchestration_event(
                        gcp_project_id=proj,
                        payload={
                            "event_type": "restore_stage_dispatched",
                            "restore_job_id": rjid,
                            "sid": sid_u,
                            "initiated_by": nxt_actor,
                            "audit_id": nxt_audit,
                            "stage_index": nxt_idx,
                            "stage_total": stage_total,
                            "stage_id": nxt_spec["stage_id"],
                            "stage_title": nxt_spec["title"],
                            "action": nxt_spec["action"],
                            "target_vm_hostname": nxt_spec["target_vm_hostname"],
                            "pubsub_message_id": pub_res.get("message_id", ""),
                            "dispatched_at_utc": now_iso,
                            "message": f"Automatically advanced to {nxt_spec['title']} on {nxt_spec['target_vm_hostname']}.",
                        },
                    )
                    nxt_st["state"] = "dispatched"
                    nxt_st["current_step"] = (
                        f"Dispatched to {nxt_spec['target_vm_hostname']} via Pub/Sub"
                    )
                    nxt_st["message"] = (
                        f"Published {nxt_spec['action']} (msg {pub_res.get('message_id', '')})."
                    )
                    newly_dispatched_stage = nxt_st
                break

    succeeded_count = sum(1 for s in merged_stages if s["state"] == "succeeded")
    if has_failure:
        overall_state = "failed"
    elif stage_total > 0 and succeeded_count == stage_total:
        overall_state = "succeeded"
    else:
        overall_state = "running"

    # Compute smooth progress percentage
    if overall_state == "succeeded":
        progress_pct = 100
    else:
        in_prog_bonus = (
            0.4
            if any(s["state"] in {"running", "dispatched"} for s in merged_stages)
            else 0.0
        )
        progress_pct = min(
            95,
            max(
                5,
                round(((succeeded_count + in_prog_bonus) / max(1, stage_total)) * 100),
            ),
        )

    live_logs: dict[str, Any] | None = None
    if include_live_logs and sid_u:
        started_iso = str(plan_meta.get("started_at_utc") or "").strip()
        if not _ISO_TS_RE.match(started_iso):
            started_iso = (
                datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=15)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
        live_logs = _fetch_live_hana_backup_logs(
            session=session,
            gcp_project_id=proj,
            sid=sid_u,
            since_iso=started_iso,
            target_databases=tenant,
            timeout_s=min(12, timeout_s),
        )

    return {
        "status": "ok",
        "gcp_project_id": proj,
        "restore_job_id": rjid,
        "sid": sid_u,
        "target_tenant_db": tenant,
        "deployment_mode": str(plan_meta.get("deployment_mode") or ""),
        "overall_state": overall_state,
        "progress_pct": progress_pct,
        "stages_completed": succeeded_count,
        "stage_total": stage_total,
        "stages": merged_stages,
        "captured_hsr_config": captured_hsr_config,
        "newly_dispatched_stage": newly_dispatched_stage,
        "worker_log_lines": all_log_lines,
        "live_logs": live_logs,
    }


def _norm_utc_ts(raw_ts: str) -> str:
    txt = str(raw_ts or "").strip()
    if not txt:
        return ""
    txt = txt.replace("T", " ").replace("Z", "").replace(" UTC", "").strip()
    return txt[:19]


def build_failed_restore_rca_item(
    *,
    archive: dict[str, Any],
    gcp_project_id: str,
    topology: TopologyResult | None = None,
    later_success_utc: str = "",
) -> dict[str, Any]:
    """Normalize a failed restore archive or restore job record into a Tab 4 RCA incident."""
    from app.rca import _analyze_restore_stage_posture, classify_restore_failure

    proj = (gcp_project_id or str(archive.get("gcp_project_id") or "")).strip()
    sid_u = str(archive.get("sid") or "").strip().upper() or "SAP"
    tenant = str(archive.get("target_tenant_db") or sid_u).strip().upper()
    rjid = str(archive.get("restore_job_id") or archive.get("archive_id") or "").strip()
    stages = [s for s in (archive.get("stages") or []) if isinstance(s, dict)]
    posture = _analyze_restore_stage_posture(archive)

    failed_stage = next(
        (s for s in stages if str(s.get("state") or "").lower() == "failed"), None
    )
    failed_title = str(
        (failed_stage or {}).get("title")
        or archive.get("failed_stage_title")
        or "Restore Stage"
    ).strip()
    failed_action = str(
        (failed_stage or {}).get("action")
        or archive.get("failed_stage_action")
        or ""
    ).strip()
    failed_msg = str(
        (failed_stage or {}).get("message")
        or archive.get("summary_banner")
        or archive.get("error")
        or "Restore failed."
    ).strip()
    primary = (
        str(archive.get("primary_node") or "").strip().lower()
        or (topology.primary_node if topology else "")
        or str((failed_stage or {}).get("target_vm_hostname") or "").strip().lower()
    )
    secondary = (
        str(archive.get("secondary_node") or "").strip().lower()
        or (
            str(topology.secondary_nodes[0].get("hostname", "")).strip().lower()
            if topology and topology.secondary_nodes
            else ""
        )
    )
    primary_zone = (
        str(archive.get("primary_zone") or "").strip().lower()
        or (topology.primary_zone if topology else "")
    )
    dep_mode = str(archive.get("deployment_mode") or "").strip()
    rec_method = str(archive.get("recovery_method") or "").strip()
    rec_label = str(archive.get("recovery_method_label") or rec_method).strip()

    worker_lines = [str(x) for x in (archive.get("worker_log_lines") or []) if str(x).strip()]
    stage_lines = [
        str(x)
        for x in ((failed_stage or {}).get("log_excerpt") or [])
        if str(x).strip()
    ]
    hana_lines = [str(x) for x in (archive.get("hana_log_lines") or []) if str(x).strip()]
    agent_excerpt = stage_lines or worker_lines

    combined_logs = [
        f"[Restore Failed {sid_u}/{tenant} job={rjid} stage={failed_title}] {failed_msg}",
        *agent_excerpt[-20:],
        *hana_lines[-10:],
    ]

    low_blob = "\n".join([failed_title, failed_action, rec_label, *combined_logs]).lower()
    btype: Literal["restore_backint", "restore_disk_snapshot", "restore_hsr"] = (
        "restore_disk_snapshot"
        if ("hanadiskrestore" in low_blob or "disk snapshot" in low_blob or "using snapshot" in low_blob)
        else (
            "restore_hsr"
            if any(
                t in low_blob
                for t in ("hsr", "sr_disable", "sr_unregister", "sr_register", "pacemaker", "maintenance-mode")
            )
            else "restore_backint"
        )
    )

    rca = classify_restore_failure(
        sid=sid_u,
        gcp_project_id=proj,
        backup_type=btype,
        log_lines=combined_logs,
        topology=topology,
        failed_stage_title=failed_title,
        failed_stage_action=failed_action,
        deployment_mode=dep_mode,
        recovery_method=rec_method,
        primary_node=primary,
        secondary_node=secondary,
        diagnostics_source="sap_restore_archives",
    )

    failed_ts = _norm_utc_ts(
        str(
            (failed_stage or {}).get("updated_at_utc")
            or archive.get("archived_at_utc")
            or ""
        )
    )
    later_norm = _norm_utc_ts(later_success_utc)
    is_latest = not bool(later_norm and failed_ts and later_norm > failed_ts)

    short_stage = failed_title.split(":", 1)[0].strip() if ":" in failed_title else failed_title[:42]
    entry_label = f"Restore Failed · {short_stage}" if short_stage else "Restore Failed"

    # Extract bucket name if noted in pre-flight logs
    bucket_name = ""
    for st in stages:
        for ln in st.get("log_excerpt") or []:
            m_b = re.search(r"bucket=([a-z0-9][a-z0-9._-]{2,62})", str(ln), re.I)
            if m_b:
                bucket_name = m_b.group(1)
                break
        if bucket_name:
            break

    return {
        "incident_type": "restore",
        "gcp_project_id": proj,
        "sid": sid_u,
        "database": tenant,
        "database_type": "SAP HANA",
        "engine_id": "hana",
        "role": "RESTORE",
        "primary_node": primary,
        "secondary_node": secondary,
        "primary_zone": primary_zone,
        "cluster_health": (topology.cluster_health if topology else "HEALTHY"),
        "backup_id": rjid,
        "restore_job_id": rjid,
        "archive_id": str(archive.get("archive_id") or ""),
        "entry_type": entry_label,
        "backup_type": btype,
        "state": "failed",
        "start_time_utc": failed_ts,
        "end_time_utc": failed_ts,
        "is_latest_failed": is_latest,
        "later_success_utc": "" if is_latest else later_norm,
        "catalog_message": failed_msg[:600],
        "summary_banner": str(archive.get("summary_banner") or failed_msg)[:500],
        "deployment_mode": dep_mode,
        "execution_mode": str(archive.get("execution_mode") or "automated"),
        "recovery_method": rec_method,
        "recovery_method_label": rec_label,
        "os_distro": str(archive.get("os_distro") or "sles"),
        "instance_number": str(archive.get("instance_number") or "00"),
        "stage_total": int(posture.get("stage_total") or len(stages) or 1),
        "stages_completed": int(posture.get("stages_completed") or 0),
        "failed_stage_index": int(posture.get("failed_stage_index") or 0),
        "failed_stage_title": failed_title,
        "failed_stage_action": failed_action,
        "failed_stage_vm": str(posture.get("failed_stage_vm") or primary),
        "stages": stages,
        "captured_hsr_config": posture.get("captured_hsr_config") or {},
        "plan_summary": archive.get("plan_summary") or {},
        "bucket_name": bucket_name,
        "log_files_checked": [
            f"projects/{proj}/logs/sap_restore_archives",
            f"projects/{proj}/logs/sap_restore_jobs",
        ]
        if proj
        else ["sap_restore_archives", "sap_restore_jobs"],
        "hana_backup_log_excerpt": hana_lines[-20:],
        "hana_backint_log_excerpt": [],
        "agent_log_excerpt": agent_excerpt[-30:],
        "rca": rca.model_dump(mode="json"),
    }


def fetch_failed_restores_for_rca(
    *,
    gcp_project_id: str,
    sid_filter: str = "",
    lookback_days: int = 30,
    limit: int = 10,
    topologies_by_sid: dict[str, dict[str, Any]] | None = None,
    timeout_s: int = 12,
) -> list[dict[str, Any]]:
    """Discover failed SAP HANA restores from `sap_restore_archives` and `sap_restore_jobs` for Tab 4 RCA."""
    from app.restore_archive import fetch_restore_screen_archives

    proj = gcp_project_id.strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return []

    wanted_sids = {
        s.strip().upper()
        for s in re.split(r"[,;\s]+", sid_filter.strip())
        if s.strip() and SID_RE.match(s.strip().upper())
    }
    topo_map = topologies_by_sid or {}

    failed_by_job: dict[str, dict[str, Any]] = {}
    latest_success_by_key: dict[tuple[str, str], str] = {}

    try:
        arch_failed = fetch_restore_screen_archives(
            gcp_project_id=proj,
            outcome="failed",
            lookback_days=lookback_days,
            limit=max(1, min(30, limit * 2)),
            timeout_s=timeout_s,
        )
        for rec in arch_failed.get("archives") or []:
            if not isinstance(rec, dict):
                continue
            sid_u = str(rec.get("sid") or "").strip().upper()
            if wanted_sids and sid_u not in wanted_sids:
                continue
            rjid = str(rec.get("restore_job_id") or rec.get("archive_id") or "").strip()
            if rjid:
                failed_by_job[rjid] = rec

        arch_ok = fetch_restore_screen_archives(
            gcp_project_id=proj,
            outcome="succeeded",
            lookback_days=lookback_days,
            limit=max(1, min(30, limit * 2)),
            timeout_s=timeout_s,
        )
        for rec in arch_ok.get("archives") or []:
            if not isinstance(rec, dict):
                continue
            sid_u = str(rec.get("sid") or "").strip().upper()
            tenant = str(rec.get("target_tenant_db") or sid_u).strip().upper()
            ts_ok = _norm_utc_ts(str(rec.get("archived_at_utc") or ""))
            if sid_u and ts_ok:
                prev = latest_success_by_key.get((sid_u, tenant), "")
                if ts_ok > prev:
                    latest_success_by_key[(sid_u, tenant)] = ts_ok
    except Exception as exc:
        logger.warning(
            "Failed restore archive query skipped (%s)", type(exc).__name__
        )

    # Also catch any failed restore stages in `sap_restore_jobs` that were never archived
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            session = _get_authorized_session()
            cutoff_iso = (
                datetime.datetime.now(datetime.UTC)
                - datetime.timedelta(days=max(1, min(90, lookback_days)))
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            filt = (
                f'logName="projects/{proj}/logs/{DEFAULT_RESTORE_JOBS_LOG_NAME}" '
                f'AND jsonPayload.event_type="restore_stage_event" '
                f'AND jsonPayload.state="failed" '
                f'AND timestamp>="{cutoff_iso}"'
            )
            resp = session.post(
                "https://logging.googleapis.com/v2/entries:list",
                json={
                    "resourceNames": [f"projects/{proj}"],
                    "filter": filt,
                    "orderBy": "timestamp desc",
                    "pageSize": max(1, min(30, limit * 2)),
                },
                timeout=min(10, timeout_s),
            )
            if resp.status_code == 200:
                for entry in resp.json().get("entries") or []:
                    pl = entry.get("jsonPayload") or {}
                    if not isinstance(pl, dict):
                        continue
                    sid_u = str(pl.get("sid") or "").strip().upper()
                    if wanted_sids and sid_u not in wanted_sids:
                        continue
                    rjid = str(pl.get("restore_job_id") or "").strip()
                    if not rjid or rjid in failed_by_job:
                        continue
                    ts_val = str(pl.get("updated_at_utc") or entry.get("timestamp") or "")
                    failed_by_job[rjid] = {
                        "gcp_project_id": proj,
                        "restore_job_id": rjid,
                        "sid": sid_u,
                        "target_tenant_db": str(pl.get("target_tenant_db") or sid_u).upper(),
                        "overall_state": "failed",
                        "archived_at_utc": ts_val,
                        "primary_node": str(pl.get("vm_hostname") or "").lower(),
                        "summary_banner": str(pl.get("message") or "Restore stage failed."),
                        "stage_total": int(pl.get("stage_total") or 1),
                        "stages_completed": max(0, int(pl.get("stage_index") or 1) - 1),
                        "stages": [
                            {
                                "stage_index": int(pl.get("stage_index") or 1),
                                "stage_total": int(pl.get("stage_total") or 1),
                                "stage_id": str(pl.get("stage_id") or ""),
                                "title": str(pl.get("stage_title") or "Failed Restore Stage"),
                                "action": str(pl.get("action") or ""),
                                "target_vm_hostname": str(pl.get("vm_hostname") or ""),
                                "state": "failed",
                                "current_step": str(pl.get("current_step") or "Failed"),
                                "message": str(pl.get("message") or ""),
                                "updated_at_utc": ts_val,
                                "log_excerpt": [str(x) for x in (pl.get("log_excerpt") or [])],
                            }
                        ],
                        "worker_log_lines": [str(x) for x in (pl.get("log_excerpt") or [])],
                        "hana_log_lines": [],
                    }
        except Exception as exc:
            logger.warning(
                "Failed restore jobs query skipped (%s)", type(exc).__name__
            )

    items: list[dict[str, Any]] = []
    for rec in failed_by_job.values():
        sid_u = str(rec.get("sid") or "").strip().upper()
        tenant = str(rec.get("target_tenant_db") or sid_u).strip().upper()
        topo_dict = topo_map.get(sid_u)
        topo_obj: TopologyResult | None = None
        if isinstance(topo_dict, dict):
            try:
                topo_obj = TopologyResult.model_validate(topo_dict)
            except Exception:
                topo_obj = None
        items.append(
            build_failed_restore_rca_item(
                archive=rec,
                gcp_project_id=proj,
                topology=topo_obj,
                later_success_utc=latest_success_by_key.get((sid_u, tenant), ""),
            )
        )

    items.sort(
        key=lambda x: (1 if x.get("is_latest_failed") else 0, str(x.get("start_time_utc") or "")),
        reverse=True,
    )
    return items[: max(1, min(30, limit))]
