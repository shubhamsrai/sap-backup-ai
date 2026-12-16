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

"""Durable Cloud Logging archival for completed (SUCCEEDED / FAILED) restore screens.

Stores complete, scrubbed point-in-time recovery screen snapshots (validated plan
summary, stage-by-stage outcomes, progress, summary banner, VM worker logs, and
HANA backup/backint logs) in Cloud Logging (`sap_restore_archives`) with an
in-memory fallback ring for immediate read-after-write visibility and local dev.
"""

from __future__ import annotations

import datetime
import logging
import os
import re
import secrets
import threading
from collections import deque
from typing import Any

from app.audit_log import sanitize_audit_value
from app.models import PROJECT_ID_RE, SID_RE

ARCHIVE_SCHEMA_VERSION = "1.0-restore-archive"
DEFAULT_RESTORE_ARCHIVE_LOG = "sap_restore_archives"
_LOG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

logger = logging.getLogger("sap_restore_archives")

_ARCHIVE_LOCK = threading.Lock()
_RECENT_ARCHIVES: deque[dict[str, Any]] = deque(maxlen=100)
_ARCHIVED_JOB_IDS: set[str] = set()


def restore_archive_log_name() -> str:
    raw = os.environ.get("SAP_BACKUP_RESTORE_ARCHIVE_LOG_NAME", "").strip()
    if raw and _LOG_NAME_RE.match(raw):
        return raw
    return DEFAULT_RESTORE_ARCHIVE_LOG


def _scrub_str_list(
    lines: list[Any], *, max_items: int = 250, max_len: int = 400
) -> list[str]:
    out: list[str] = []
    for raw in (lines or [])[-max_items:]:
        val = sanitize_audit_value(str(raw))
        out.append(str(val)[:max_len])
    return out


def _scrub_stages(stages: list[Any]) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for raw in (stages or [])[:20]:
        if not isinstance(raw, dict):
            continue
        cleaned.append(
            {
                "stage_index": int(raw.get("stage_index") or len(cleaned) + 1),
                "stage_total": int(raw.get("stage_total") or len(stages or []) or 1),
                "stage_id": str(raw.get("stage_id") or "")[:64],
                "title": str(sanitize_audit_value(str(raw.get("title") or "")))[:200],
                "action": str(raw.get("action") or "")[:64],
                "target_vm_hostname": str(raw.get("target_vm_hostname") or "")[:64],
                "node_role": str(raw.get("node_role") or "")[:32],
                "state": str(raw.get("state") or "unknown").lower()[:32],
                "current_step": str(
                    sanitize_audit_value(str(raw.get("current_step") or ""))
                )[:200],
                "message": str(sanitize_audit_value(str(raw.get("message") or "")))[
                    :400
                ],
                "updated_at_utc": str(raw.get("updated_at_utc") or "")[:64],
                "log_excerpt": _scrub_str_list(
                    list(raw.get("log_excerpt") or []), max_items=60, max_len=320
                ),
            }
        )
    return cleaned


def _write_archive_to_cloud_logging(
    *, gcp_project_id: str, record: dict[str, Any], timeout_s: int = 12
) -> bool:
    proj = gcp_project_id.strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        k_svc = os.environ.get("K_SERVICE", "").strip()
        k_rev = os.environ.get("K_REVISION", "").strip()
        k_cfg = os.environ.get("K_CONFIGURATION", "").strip()
        region = (
            os.environ.get("DASHBOARD_DEFAULT_REGION", "").strip()
            or os.environ.get("GOOGLE_CLOUD_REGION", "").strip()
            or "global"
        )
        resource: dict[str, Any] = (
            {
                "type": "cloud_run_revision",
                "labels": {
                    "project_id": proj,
                    "service_name": k_svc,
                    "revision_name": k_rev,
                    "configuration_name": k_cfg or k_svc,
                    "location": region,
                },
            }
            if k_svc
            else {"type": "global", "labels": {"project_id": proj}}
        )
        outcome = str(record.get("overall_state") or "unknown").lower()
        severity = "ERROR" if outcome == "failed" else "NOTICE"
        entry = {
            "logName": f"projects/{proj}/logs/{restore_archive_log_name()}",
            "resource": resource,
            "severity": severity,
            "labels": {
                "sap_archive_id": str(record.get("archive_id") or "")[:64],
                "restore_job_id": str(record.get("restore_job_id") or "")[:64],
                "sap_sid": str(record.get("sid") or "")[:16],
                "sap_restore_outcome": outcome[:32],
                "sap_audit_actor": str(record.get("archived_by") or "anonymous")[:128],
                "sap_audit_id": str(record.get("audit_id") or "")[:64],
            },
            "jsonPayload": record,
        }
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:write",
            json={"entries": [entry]},
            timeout=timeout_s,
        )
        return resp.status_code == 200
    except Exception as exc:
        logger.warning(
            "Cloud Logging restore archive write fallback (%s)", type(exc).__name__
        )
        return False


def save_restore_screen_archive(
    *,
    gcp_project_id: str,
    restore_job_id: str,
    sid: str,
    target_tenant_db: str = "",
    overall_state: str,
    archived_by: str = "",
    archived_by_role: str = "",
    audit_id: str = "",
    restore_plan_hash: str = "",
    deployment_mode: str = "",
    execution_mode: str = "automated",
    recovery_method: str = "",
    recovery_method_label: str = "",
    primary_node: str = "",
    secondary_node: str = "",
    os_distro: str = "",
    instance_number: str = "",
    elapsed_seconds: int = 0,
    progress_pct: int = 100,
    stages_completed: int = 0,
    stage_total: int = 1,
    summary_banner: str = "",
    stages: list[dict[str, Any]] | None = None,
    worker_log_lines: list[str] | None = None,
    hana_log_lines: list[str] | None = None,
    plan_summary: dict[str, Any] | None = None,
    source_trigger: str = "console_ui",
) -> dict[str, Any]:
    """Persist one complete recovery screen snapshot (idempotent per restore_job_id)."""
    proj = gcp_project_id.strip()
    sid_u = sid.strip().upper()
    rjid = restore_job_id.strip()
    outcome = overall_state.strip().lower()
    if outcome not in {"succeeded", "failed"}:
        raise ValueError(
            "Only completed recoveries ('succeeded' or 'failed') can be archived."
        )
    if not rjid:
        raise ValueError("restore_job_id is required to archive a recovery screen.")
    if sid_u and not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")

    # Idempotency: if already archived by UI, return it; if only archived by background monitor,
    # upgrade with the complete UI screen snapshot (verified user, plan_summary, summary_banner)
    with _ARCHIVE_LOCK:
        for existing in _RECENT_ARCHIVES:
            if existing.get("restore_job_id") == rjid:
                was_bg = existing.get("source_trigger") == "background_monitor"
                if source_trigger == "console_ui" and was_bg:
                    existing["source_trigger"] = "console_ui"
                    if archived_by:
                        existing["archived_by"] = archived_by.strip().lower()
                    if archived_by_role:
                        existing["archived_by_role"] = archived_by_role.strip().lower()
                    if audit_id:
                        existing["audit_id"] = audit_id.strip()
                    if restore_plan_hash:
                        existing["restore_plan_hash"] = restore_plan_hash.strip()[:32]
                    if execution_mode:
                        existing["execution_mode"] = execution_mode.strip()[:40]
                    if recovery_method:
                        existing["recovery_method"] = recovery_method.strip()[:40]
                    if recovery_method_label:
                        existing["recovery_method_label"] = str(
                            sanitize_audit_value(recovery_method_label)
                        )[:200]
                    if primary_node:
                        existing["primary_node"] = primary_node.strip().lower()[:64]
                    if secondary_node:
                        existing["secondary_node"] = secondary_node.strip().lower()[:64]
                    if os_distro:
                        existing["os_distro"] = os_distro.strip().lower()[:16]
                    if instance_number:
                        existing["instance_number"] = instance_number.strip()[:4]
                    if elapsed_seconds > 0:
                        existing["elapsed_seconds"] = int(elapsed_seconds)
                    if summary_banner:
                        existing["summary_banner"] = str(
                            sanitize_audit_value(summary_banner)
                        )[:500]
                    if plan_summary:
                        safe_ps = sanitize_audit_value(plan_summary)
                        if isinstance(safe_ps, dict):
                            existing["plan_summary"] = safe_ps
                    if worker_log_lines and len(worker_log_lines) >= len(
                        existing.get("worker_log_lines") or []
                    ):
                        existing["worker_log_lines"] = _scrub_str_list(worker_log_lines)
                    if hana_log_lines and len(hana_log_lines) >= len(
                        existing.get("hana_log_lines") or []
                    ):
                        existing["hana_log_lines"] = _scrub_str_list(hana_log_lines)
                    enriched_copy = dict(existing)
                    break
                return {
                    "status": "archived",
                    "already_archived": True,
                    "archive": existing,
                }
        else:
            enriched_copy = None

    if enriched_copy is not None:
        persisted = _write_archive_to_cloud_logging(
            gcp_project_id=proj, record=enriched_copy
        )
        return {
            "status": "archived",
            "already_archived": False,
            "persisted_to_cloud_logging": persisted,
            "log_name": f"projects/{proj}/logs/{restore_archive_log_name()}"
            if proj
            else restore_archive_log_name(),
            "archive": enriched_copy,
        }

    now_iso = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    archive_id = f"arch-{(sid_u or 'sap').lower()}-{int(datetime.datetime.now(datetime.UTC).timestamp())}-{secrets.token_hex(3)}"
    safe_plan_summary = sanitize_audit_value(plan_summary or {})
    if not isinstance(safe_plan_summary, dict):
        safe_plan_summary = {}

    clean_stages = _scrub_stages(stages or [])
    record: dict[str, Any] = {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "event_type": "restore_screen_archive",
        "archive_id": archive_id,
        "archived_at_utc": now_iso,
        "archived_by": (archived_by or "system-monitor").strip().lower(),
        "archived_by_role": (archived_by_role or "operator").strip().lower(),
        "audit_id": audit_id.strip(),
        "source_trigger": source_trigger.strip()[:40],
        "gcp_project_id": proj,
        "restore_job_id": rjid,
        "restore_plan_hash": restore_plan_hash.strip()[:32],
        "sid": sid_u,
        "target_tenant_db": (target_tenant_db or sid_u).strip().upper(),
        "deployment_mode": deployment_mode.strip()[:40],
        "execution_mode": execution_mode.strip()[:40],
        "recovery_method": recovery_method.strip()[:40],
        "recovery_method_label": str(sanitize_audit_value(recovery_method_label))[:200],
        "primary_node": primary_node.strip().lower()[:64],
        "secondary_node": secondary_node.strip().lower()[:64],
        "os_distro": os_distro.strip().lower()[:16],
        "instance_number": instance_number.strip()[:4],
        "overall_state": outcome,
        "elapsed_seconds": max(0, int(elapsed_seconds)),
        "progress_pct": max(0, min(100, int(progress_pct))),
        "stages_completed": max(0, int(stages_completed)),
        "stage_total": max(1, int(stage_total or len(clean_stages) or 1)),
        "summary_banner": str(sanitize_audit_value(summary_banner))[:500],
        "stages": clean_stages,
        "worker_log_lines": _scrub_str_list(worker_log_lines or []),
        "hana_log_lines": _scrub_str_list(hana_log_lines or []),
        "plan_summary": safe_plan_summary,
    }

    with _ARCHIVE_LOCK:
        _RECENT_ARCHIVES.appendleft(record)
        _ARCHIVED_JOB_IDS.add(rjid)

    persisted_cloud = _write_archive_to_cloud_logging(
        gcp_project_id=proj, record=record
    )
    return {
        "status": "archived",
        "already_archived": False,
        "persisted_to_cloud_logging": persisted_cloud,
        "log_name": f"projects/{proj}/logs/{restore_archive_log_name()}"
        if proj
        else restore_archive_log_name(),
        "archive": record,
    }


def fetch_restore_screen_archives(
    *,
    gcp_project_id: str,
    sid: str = "",
    outcome: str = "",
    lookback_days: int = 90,
    limit: int = 30,
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Query archived restore screens from Cloud Logging merged with recent in-memory archives."""
    proj = gcp_project_id.strip()
    sid_u = sid.strip().upper()
    out_l = outcome.strip().lower()
    if sid_u and not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID filter '{sid}'.")
    if out_l and out_l not in {"succeeded", "failed"}:
        raise ValueError(f"Invalid outcome filter '{outcome}'.")

    days = max(1, min(365, int(lookback_days)))
    lim = max(1, min(100, int(limit)))
    log_id = restore_archive_log_name()
    source = "in_memory_buffer"
    by_job_id: dict[str, dict[str, Any]] = {}

    if proj and PROJECT_ID_RE.match(proj) and not os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            from app.telemetry_hub import _get_authorized_session

            cutoff_iso = (
                datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=days)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            filters = [
                f'logName="projects/{proj}/logs/{log_id}"',
                f'timestamp>="{cutoff_iso}"',
            ]
            if sid_u:
                filters.append(f'labels.sap_sid="{sid_u}"')
            if out_l:
                filters.append(f'labels.sap_restore_outcome="{out_l}"')

            session = _get_authorized_session()
            resp = session.post(
                "https://logging.googleapis.com/v2/entries:list",
                json={
                    "resourceNames": [f"projects/{proj}"],
                    "filter": " AND ".join(filters),
                    "orderBy": "timestamp desc",
                    "pageSize": lim,
                },
                timeout=timeout_s,
            )
            if resp.status_code == 200:
                source = "cloud_logging"
                for raw_e in resp.json().get("entries") or []:
                    pl = raw_e.get("jsonPayload")
                    if isinstance(pl, dict):
                        rj = str(pl.get("restore_job_id") or pl.get("archive_id") or "")
                        if not rj:
                            continue
                        prev = by_job_id.get(rj)
                        if prev is None or (
                            prev.get("source_trigger") == "background_monitor"
                            and pl.get("source_trigger") == "console_ui"
                        ):
                            by_job_id[rj] = pl
        except Exception as exc:
            logger.warning(
                "Cloud Logging restore archive query fallback (%s)", type(exc).__name__
            )

    with _ARCHIVE_LOCK:
        mem_items = list(_RECENT_ARCHIVES)

    for rec in mem_items:
        if proj and rec.get("gcp_project_id") and rec.get("gcp_project_id") != proj:
            continue
        if sid_u and str(rec.get("sid") or "").upper() != sid_u:
            continue
        if out_l and str(rec.get("overall_state") or "").lower() != out_l:
            continue
        rj = str(rec.get("restore_job_id") or rec.get("archive_id") or "")
        if rj and rj not in by_job_id:
            by_job_id[rj] = rec

    archives = sorted(
        by_job_id.values(),
        key=lambda a: str(a.get("archived_at_utc") or ""),
        reverse=True,
    )[:lim]

    cloud_logging_url = (
        f"https://console.cloud.google.com/logs/query;"
        f"query=logName%3D%22projects%2F{proj}%2Flogs%2F{log_id}%22"
        f"?project={proj}"
        if proj and PROJECT_ID_RE.match(proj)
        else ""
    )

    return {
        "status": "ok",
        "gcp_project_id": proj,
        "log_name": f"projects/{proj}/logs/{log_id}" if proj else log_id,
        "source": source,
        "cloud_logging_url": cloud_logging_url,
        "count": len(archives),
        "archives": archives,
    }


def clear_in_memory_restore_archives() -> None:
    with _ARCHIVE_LOCK:
        _RECENT_ARCHIVES.clear()
        _ARCHIVED_JOB_IDS.clear()
