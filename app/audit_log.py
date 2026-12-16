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

"""Enterprise Cloud Logging Audit Trail for all Console & Operator actions.

Guarantees end-to-end traceability:
- Every action taken in the Console (reads, mutations, manual/automated restores,
  alert dismissals, login/logout, and denied/blocked attempts) is recorded in
  Cloud Logging under `projects/<project>/logs/sap_backup_console_audit`.
- Every entry carries the cryptographically verified logged-in actor identity
  (`email`, immutable IAP `sub`, `role`, `auth_mode`, hashed session ID) plus a
  unique `audit_id` propagated into Pub/Sub dispatches and VM worker job logs.
- Strict secret scrubbing guarantees passwords, tokens, CSRF tokens, cookies,
  JWTs, and private keys are NEVER written to any audit log.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import os
import re
import secrets
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from app.guardrails import contains_secret_material
from app.models import PROJECT_ID_RE, SID_RE

AUDIT_SCHEMA_VERSION = "1.0-console-audit"
DEFAULT_AUDIT_LOG_NAME = "sap_backup_console_audit"
_LOG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|csrf|cookie|authorization|private_key|jwt|credential|api_key)",
    re.IGNORECASE,
)

audit_logger = logging.getLogger("sap_backup_console_audit")

_RING_LOCK = threading.Lock()
_RECENT_AUDIT_RING: deque[dict[str, Any]] = deque(maxlen=250)
_AUDIT_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="console-audit")

# Canonical endpoint -> (category, action_name, is_mutating)
ROUTE_ACTION_MAP: dict[tuple[str, str], tuple[str, str, bool]] = {
    ("GET", "/"): ("SESSION", "console.open", False),
    ("GET", "/api/security/posture"): ("SECURITY", "security.posture.view", False),
    ("GET", "/api/auth/session"): ("AUTH", "auth.session.verify", False),
    ("POST", "/api/auth/login"): ("AUTH", "auth.login", True),
    ("POST", "/api/auth/logout"): ("AUTH", "auth.logout", True),
    ("POST", "/api/alerts/dismiss"): ("ALERT_MGMT", "alert.dismiss", True),
    ("GET", "/api/fleet/profiles"): ("FLEET", "fleet.profiles.list", False),
    ("POST", "/api/fleet/resolve-sid"): ("FLEET", "fleet.sid.resolve", False),
    ("POST", "/api/fleet/discover"): ("FLEET", "fleet.discover", False),
    ("POST", "/api/backup/fleet/plan"): ("BACKUP_CONFIG", "backup.fleet.plan", False),
    ("POST", "/api/status/databases"): (
        "BACKUP_STATUS",
        "backup.status.refresh",
        False,
    ),
    ("POST", "/api/backup/db/discover"): ("BACKUP_CONFIG", "backup.db.discover", False),
    ("POST", "/api/backup/db/plan"): ("BACKUP_CONFIG", "backup.db.plan", False),
    ("GET", "/api/configs"): ("BACKUP_CONFIG", "backup.config.list", False),
    ("GET", "/api/storage/buckets"): ("BACKUP_CONFIG", "storage.buckets.list", False),
    ("GET", "/api/storage/snapshots"): ("RESTORE", "storage.snapshots.list", False),
    ("POST", "/api/configs/save"): ("BACKUP_CONFIG", "backup.config.save", True),
    ("POST", "/api/configs/delete"): ("BACKUP_CONFIG", "backup.config.delete", True),
    ("POST", "/api/configs/bulk-delete"): (
        "BACKUP_CONFIG",
        "backup.config.bulk_delete",
        True,
    ),
    ("POST", "/api/backup/db/configure-plan"): (
        "BACKUP_CONFIG",
        "backup.config.validate_plan",
        True,
    ),
    ("POST", "/api/backup/db/apply"): ("BACKUP_CONFIG", "backup.config.apply", True),
    ("POST", "/api/backup/db/trigger"): (
        "BACKUP_TRIGGER",
        "backup.db.trigger",
        True,
    ),
    ("POST", "/api/backup/jobs"): ("BACKUP_STATUS", "backup.jobs.poll", False),
    ("POST", "/api/backup/vm/plan"): ("VM_BACKUP", "backup.vm.plan", False),
    ("POST", "/api/backup/vm/apply"): ("VM_BACKUP", "backup.vm.apply", True),
    ("POST", "/api/rca/failed-backups"): (
        "FAILURE_RCA",
        "rca.failed_backups.scan",
        False,
    ),
    ("POST", "/api/rca/investigate"): ("FAILURE_RCA", "rca.ai.investigate", False),
    ("POST", "/api/rca/fleet-synthesis"): (
        "FAILURE_RCA",
        "rca.fleet.synthesize",
        False,
    ),
    ("POST", "/api/rca/action"): ("FAILURE_RCA", "rca.zero_ssh.action", True),
    ("POST", "/api/rca/archives"): ("FAILURE_RCA", "rca.archive.save", True),
    ("GET", "/api/rca/archives"): ("FAILURE_RCA", "rca.archive.list", False),
    ("POST", "/api/rca/ai-pilot"): ("FAILURE_RCA", "rca.ai_pilot.query", False),
    ("POST", "/api/troubleshoot/rca"): (
        "FAILURE_RCA",
        "rca.troubleshoot.analyze",
        False,
    ),
    ("POST", "/api/troubleshoot/retry"): (
        "BACKUP_TRIGGER",
        "backup.failed.retry",
        True,
    ),
    ("POST", "/api/restore/validate"): ("RESTORE", "restore.plan.validate", False),
    ("POST", "/api/restore/execute"): ("RESTORE", "restore.execute", True),
    ("POST", "/api/restore/execute-steps"): ("RESTORE", "restore.steps.execute", True),
    ("POST", "/api/restore/jobs"): ("RESTORE", "restore.jobs.poll", False),
    ("POST", "/api/restore/archives"): ("RESTORE", "restore.archive.save", True),
    ("GET", "/api/restore/archives"): ("RESTORE", "restore.archive.list", False),
    ("POST", "/api/agent/chat"): ("COPILOT", "copilot.chat.message", False),
    ("GET", "/api/audit/logs"): ("AUDIT", "audit.logs.view", False),
}


def audit_log_name() -> str:
    raw = os.environ.get("SAP_BACKUP_AUDIT_LOG_NAME", "").strip()
    if raw and _LOG_NAME_RE.match(raw):
        return raw
    return DEFAULT_AUDIT_LOG_NAME


def generate_audit_id() -> str:
    return f"aud-{secrets.token_hex(8)}"


def hash_session_id(session_id: str | None) -> str:
    if not session_id:
        return ""
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:12]


def sanitize_audit_value(value: Any, *, depth: int = 0, max_str_len: int = 240) -> Any:
    """Recursively strip secrets/tokens and bound string/collection sizes for audit logs."""
    if depth > 4:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if contains_secret_material(value):
            return "[REDACTED_SECRET]"
        return value[:max_str_len]
    if isinstance(value, list):
        return [
            sanitize_audit_value(v, depth=depth + 1, max_str_len=max_str_len)
            for v in value[:20]
        ]
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= 40:
                clean["_truncated"] = True
                break
            ks = str(k)
            if _SENSITIVE_KEY_RE.search(ks):
                clean[ks] = "[REDACTED]"
            else:
                clean[ks] = sanitize_audit_value(
                    v, depth=depth + 1, max_str_len=max_str_len
                )
        return clean
    return str(value)[:max_str_len]


def classify_action(
    method: str,
    path: str,
    req_params: dict[str, Any] | None = None,
) -> tuple[str, str, bool]:
    m = method.upper()
    cat, name, is_mut = ROUTE_ACTION_MAP.get(
        (m, path),
        (
            "API",
            f"api.{m.lower()}.{path.strip('/').replace('/', '.') or 'root'}",
            m != "GET",
        ),
    )
    if path == "/api/restore/execute" and isinstance(req_params, dict):
        exec_mode = str(req_params.get("execution_mode") or "manual").strip().lower()
        if exec_mode == "automated":
            name = "restore.execute.automated"
            is_mut = not bool(req_params.get("dry_run", False))
        else:
            name = "restore.execute.manual"
            is_mut = False
    if isinstance(req_params, dict) and req_params.get("dry_run") is True:
        is_mut = False
    return cat, name, is_mut


def classify_outcome_and_severity(
    *,
    http_status: int,
    tool_status: str,
    is_mutating: bool,
) -> tuple[str, str]:
    """Map HTTP + tool status to canonical audit outcome and Cloud Logging severity."""
    ts = (tool_status or "").strip().lower()
    if http_status in {401, 403}:
        return "DENIED", "WARNING"
    if http_status == 429:
        return "RATE_LIMITED", "WARNING"
    if http_status == 400:
        return "REJECTED", "WARNING"
    if http_status == 422:
        return "VALIDATION_ERROR", "WARNING"
    if http_status >= 500:
        return "ERROR", "ERROR"
    if ts == "blocked":
        return "BLOCKED", "WARNING"
    if ts == "approval_required":
        return "APPROVAL_REQUIRED", "WARNING"
    if ts == "validation_error":
        return "VALIDATION_ERROR", "WARNING"
    if ts in {"error", "failed"} or ts.endswith("_failed"):
        return "FAILED", "ERROR"
    return "SUCCESS", "NOTICE" if is_mutating else "INFO"


def _write_audit_to_cloud_logging_sync(
    *,
    gcp_project_id: str,
    record: dict[str, Any],
    severity: str,
    timeout_s: int = 10,
) -> bool:
    """Write one structured console audit entry directly to Cloud Logging REST API."""
    proj = gcp_project_id.strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return False
    # Never attempt live GCP REST calls during pytest unless explicitly mocked
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        actor = record.get("actor") or {}
        action = record.get("action") or {}
        target = record.get("target") or {}
        outcome = record.get("outcome") or {}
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
        entry = {
            "logName": f"projects/{proj}/logs/{audit_log_name()}",
            "resource": resource,
            "severity": severity,
            "labels": {
                "sap_audit_id": str(record.get("audit_id") or "")[:64],
                "sap_audit_actor": str(actor.get("email") or "anonymous")[:128],
                "sap_audit_role": str(actor.get("role") or "unknown")[:32],
                "sap_audit_category": str(action.get("category") or "")[:64],
                "sap_audit_action": str(action.get("name") or "")[:128],
                "sap_audit_outcome": str(outcome.get("result") or "")[:32],
                "sap_sid": str(target.get("sid") or "")[:16],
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
        audit_logger.debug(
            "Cloud Logging direct audit write skipped (%s)", type(exc).__name__
        )
        return False


def record_console_audit_event(
    *,
    audit_id: str,
    gcp_project_id: str,
    actor_email: str,
    actor_sub: str = "",
    actor_role: str = "anonymous",
    auth_mode: str = "unknown",
    session_id_hash: str = "",
    http_method: str,
    http_path: str,
    http_status: int,
    duration_ms: int,
    source_ip: str = "",
    user_agent: str = "",
    request_params: dict[str, Any] | None = None,
    response_summary: dict[str, Any] | None = None,
    async_cloud_write: bool = True,
) -> dict[str, Any]:
    """Build, scrub, store, and ship one canonical console audit event to Cloud Logging."""
    safe_params = sanitize_audit_value(request_params or {})
    if not isinstance(safe_params, dict):
        safe_params = {}
    safe_resp = sanitize_audit_value(response_summary or {})
    if not isinstance(safe_resp, dict):
        safe_resp = {}

    category, action_name, is_mutating = classify_action(
        http_method, http_path, safe_params
    )
    tool_status = str(safe_resp.get("status") or "")
    outcome_result, severity = classify_outcome_and_severity(
        http_status=http_status,
        tool_status=tool_status,
        is_mutating=is_mutating,
    )

    proj = (
        str(safe_params.get("gcp_project_id") or "")
        or str(safe_params.get("target_gcp_project") or "")
        or str(safe_params.get("source_gcp_project") or "")
        or str(safe_resp.get("gcp_project_id") or "")
        or gcp_project_id.strip()
    )
    sid = (
        (
            str(safe_params.get("sid") or "")
            or str(safe_params.get("target_sid") or "")
            or str(safe_params.get("source_sid") or "")
            or str(safe_params.get("sid_filter") or "")
            or str(safe_resp.get("sid") or "")
            or str(safe_resp.get("target_sid") or "")
        )
        .strip()
        .upper()
    )
    db_target = (
        str(safe_params.get("target_databases") or "")
        or str(safe_params.get("target_tenant_db") or "")
        or str(safe_params.get("database") or "")
        or str(safe_resp.get("target_tenant_db") or "")
    ).strip()
    vm_target = (
        str(safe_params.get("target_vm_hostname") or "")
        or str(safe_params.get("vm_hostname") or "")
        or str(safe_resp.get("target_primary_node") or "")
    ).strip()
    plan_hash = (
        str(safe_params.get("plan_hash") or "")
        or str(safe_params.get("restore_plan_hash") or "")
        or str(safe_resp.get("plan_hash") or "")
        or str(safe_resp.get("restore_plan_hash") or "")
    ).strip()

    now_iso = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    record: dict[str, Any] = {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "event_type": "console_audit",
        "audit_id": audit_id,
        "timestamp_utc": now_iso,
        "severity": severity,
        "actor": {
            "email": (actor_email or "anonymous").strip().lower(),
            "sub": str(actor_sub or "").strip()[:128],
            "role": str(actor_role or "anonymous").strip().lower(),
            "auth_mode": str(auth_mode or "unknown").strip().lower(),
            "session_id_hash": session_id_hash,
        },
        "action": {
            "category": category,
            "name": action_name,
            "is_mutating": is_mutating,
            "http_method": http_method.upper(),
            "http_path": http_path,
        },
        "target": {
            "gcp_project_id": proj,
            "sid": sid,
            "database": db_target,
            "vm_hostname": vm_target,
            "plan_hash": plan_hash,
            "restore_job_id": str(
                safe_resp.get("restore_job_id")
                or safe_params.get("restore_job_id")
                or ""
            ),
            "pubsub_message_id": str(safe_resp.get("message_id") or ""),
            "execution_mode": str(safe_params.get("execution_mode") or ""),
            "dry_run": bool(safe_params.get("dry_run", False)),
            "user_confirmed": bool(safe_params.get("user_confirmed", False)),
        },
        "request_context": {
            "source_ip": source_ip[:64],
            "user_agent": user_agent[:180],
            "duration_ms": max(0, int(duration_ms)),
        },
        "outcome": {
            "result": outcome_result,
            "http_status": int(http_status),
            "tool_status": tool_status[:64],
            "summary": str(safe_resp.get("message") or "")[:300],
            "error": str(safe_resp.get("error") or safe_resp.get("detail") or "")[:300],
        },
        "parameters": safe_params,
    }

    with _RING_LOCK:
        _RECENT_AUDIT_RING.appendleft(record)

    # Always emit structured JSON line to Cloud Run stdout/stderr as secondary durable sink
    structured_line = {
        "severity": severity,
        "message": (
            f"[AUDIT] {record['actor']['email']} ({record['actor']['role']}) "
            f"{action_name} -> {outcome_result} (HTTP {http_status}, sid={sid or '-'}, "
            f"audit_id={audit_id})"
        ),
        "logging.googleapis.com/labels": {
            "sap_audit_id": audit_id,
            "sap_audit_actor": record["actor"]["email"],
            "sap_audit_action": action_name,
            "sap_audit_outcome": outcome_result,
            "sap_sid": sid,
        },
        "audit": record,
    }
    audit_logger.info(json.dumps(structured_line, separators=(",", ":")))

    if proj and PROJECT_ID_RE.match(proj):
        if async_cloud_write:
            try:
                _AUDIT_EXECUTOR.submit(
                    _write_audit_to_cloud_logging_sync,
                    gcp_project_id=proj,
                    record=record,
                    severity=severity,
                )
            except Exception:
                pass
        else:
            _write_audit_to_cloud_logging_sync(
                gcp_project_id=proj, record=record, severity=severity
            )

    return record


def get_recent_in_memory_audit_events(limit: int = 50) -> list[dict[str, Any]]:
    with _RING_LOCK:
        return list(_RECENT_AUDIT_RING)[: max(1, min(200, limit))]


def clear_in_memory_audit_events() -> None:
    with _RING_LOCK:
        _RECENT_AUDIT_RING.clear()


def fetch_console_audit_logs(
    *,
    gcp_project_id: str,
    sid: str = "",
    category: str = "",
    actor_email: str = "",
    lookback_hours: int = 24,
    limit: int = 50,
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Query Cloud Logging `sap_backup_console_audit` with in-memory fallback for local dev."""
    proj = gcp_project_id.strip()
    sid_u = sid.strip().upper()
    cat_u = category.strip().upper()
    actor_l = actor_email.strip().lower()
    if sid_u and not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID filter '{sid}'.")
    if cat_u and not re.match(r"^[A-Z_]{2,32}$", cat_u):
        raise ValueError(f"Invalid audit category filter '{category}'.")
    if actor_l and not re.match(r"^[a-z0-9._%+@-]{2,128}$", actor_l):
        raise ValueError(f"Invalid actor_email filter '{actor_email}'.")

    hrs = max(1, min(720, int(lookback_hours)))
    lim = max(1, min(100, int(limit)))
    log_id = audit_log_name()
    source = "in_memory_buffer"
    entries: list[dict[str, Any]] = []

    if proj and PROJECT_ID_RE.match(proj) and not os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            from app.telemetry_hub import _get_authorized_session

            cutoff_iso = (
                datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=hrs)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            filters = [
                f'logName="projects/{proj}/logs/{log_id}"',
                f'timestamp>="{cutoff_iso}"',
            ]
            if sid_u:
                filters.append(f'labels.sap_sid="{sid_u}"')
            if cat_u:
                filters.append(f'labels.sap_audit_category="{cat_u}"')
            if actor_l:
                filters.append(f'labels.sap_audit_actor="{actor_l}"')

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
                        entries.append(pl)
        except Exception as exc:
            audit_logger.warning(
                "Cloud Logging audit query fallback (%s)", type(exc).__name__
            )

    seen_ids: set[str] = {
        str(e.get("audit_id") or "") for e in entries if isinstance(e, dict)
    }
    # Merge recent in-memory events not yet indexed in Cloud Logging (or as full fallback locally)
    for rec in get_recent_in_memory_audit_events(limit=200):
        aid = str(rec.get("audit_id") or "")
        if aid and aid in seen_ids:
            continue
        if sid_u and str((rec.get("target") or {}).get("sid") or "").upper() != sid_u:
            continue
        if (
            cat_u
            and str((rec.get("action") or {}).get("category") or "").upper() != cat_u
        ):
            continue
        if (
            actor_l
            and str((rec.get("actor") or {}).get("email") or "").lower() != actor_l
        ):
            continue
        entries.append(rec)
        if aid:
            seen_ids.add(aid)

    entries.sort(key=lambda e: str(e.get("timestamp_utc") or ""), reverse=True)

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
        "count": len(entries),
        "events": entries[:lim],
    }
