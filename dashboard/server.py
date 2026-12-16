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

"""Hardened FastAPI BFF server for the SAP HANA Backup & Restore Dashboard.

Security controls enforced:
- Loopback-only binding (127.0.0.1) — never exposed to 0.0.0.0.
- Server-side ephemeral session store (256-bit cryptographic IDs, 2-hour TTL,
  HttpOnly + SameSite=Strict cookies, explicit logout invalidation).
- Synchronizer CSRF token (X-CSRF-Token verified with hmac.compare_digest) on
  every state-changing POST endpoint.
- Per-IP sliding-window rate limiting on all /api/* routes.
- Strict Content-Security-Policy (no unsafe-inline/unsafe-eval), X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cache-Control: no-store.
- Strict Pydantic request schemas (extra='forbid') + zero-secret guardrail checks.
- All mutating SAP HANA tools pass through app.guardrails.backup_guardrail_callback.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import uvicorn
from a2a.server.tasks import InMemoryTaskStore
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types as genai_types
from pydantic import BaseModel, ConfigDict, Field

from app.agent import (
    DOMAIN_TOOLS,
    SKILLS,
    SKILLS_DIR,
    build_scoped_copilot_agent,
    root_agent,
)
from app.agent import MODEL as GEMINI_MODEL
from app.app_utils.a2a import attach_a2a_routes
from app.audit_log import (
    fetch_console_audit_logs,
    generate_audit_id,
    hash_session_id,
    record_console_audit_event,
)
from app.custom_hooks import (
    BUILTIN_HOOK_BLUEPRINTS,
    delete_custom_hook,
    list_custom_hooks,
    resolve_and_validate_hooks_for_execution,
    upsert_custom_hook,
)
from app.enterprise_ai import (
    analyze_backup_finops_engine,
    build_sandbox_dr_drill_plan,
    evaluate_fleet_sla_and_collisions,
    scan_cyber_resilience_posture_engine,
)
from app.enterprise_backup_suite import (
    create_legal_hold,
    create_maintenance_window,
    delete_maintenance_window,
    detect_fleet_policy_drift,
    evaluate_32110_resilience,
    generate_compliance_evidence_pack,
    list_legal_holds,
    list_maintenance_windows,
    list_sla_policy_templates,
    release_legal_hold,
)
from app.fleet import list_backup_profiles
from app.governance import (
    AUTONOMY_TIER_META,
    classify_action_autonomy,
    create_dual_approval_request,
    get_approval_request,
    get_governance_policy,
    list_dual_approval_requests,
    review_dual_approval_request,
    save_governance_policy,
)
from app.guardrails import backup_guardrail_callback, contains_secret_material
from app.planning import STRATEGY_DISPLAY_LABELS, ordered_hana_databases
from app.rbac import (
    RCA_ACTION_REQUIRED_PERMISSION,
    ROLE_PERMISSIONS,
    check_permission,
    generate_gcp_iam_grant_commands,
    get_gcp_iam_sync_status,
    get_rbac_source_mode,
    is_gcp_iam_write_enabled,
    list_role_bindings,
    list_roles_with_gcp_iam_metadata,
    resolve_actor_authorization,
    revoke_role_binding,
    upsert_role_binding,
)
from app.rca import (
    analyze_failed_backup_with_gemini,
    build_simulated_rca_incident,
    get_real_world_rca_scenarios,
    investigate_failed_backup_structured,
    is_restore_incident,
    synthesize_fleet_failures_with_gemini,
)
from app.rca_archive import fetch_rca_archives, save_rca_archive
from app.restore_archive import (
    fetch_restore_screen_archives,
    save_restore_screen_archive,
)
from app.telemetry_hub import (
    dispatch_hub_action_pubsub,
    engine_display_name,
    fetch_and_advance_restore_job,
    fetch_backup_jobs_from_cloud_logging,
    fetch_fleet_telemetry_from_cloud_logging,
    is_direct_tls_fallback_enabled,
    normalize_engine_id,
    write_restore_orchestration_event,
)
from app.token_finops import (
    MODEL_TIER_CONFIG,
    check_token_budget_gate,
    compute_skill_token_telemetry,
    execute_tier0_fast_path,
    get_ai_finops_summary,
    get_token_budget_policy,
    record_token_usage,
    route_model_tier,
    save_token_budget_policy,
)
from app.tools import (
    apply_backup_setup,
    apply_vm_backup_setup,
    check_gcs_bucket,
    discover_hana_topology,
    discover_sap_hana_fleet,
    discover_sid_disk_snapshots,
    execute_hana_restore,
    execute_hana_restore_steps,
    get_all_databases_backup_status,
    get_restore_job_status,
    plan_backup_setup,
    plan_fleet_backup_setup,
    plan_vm_backup_setup,
    resolve_vms_by_sid,
    retry_backup,
    scan_failed_backups_with_rca,
    trigger_hana_backup,
    troubleshoot_backup_failure,
    validate_restore_request,
)
from app.zero_ssh import (
    get_security_posture,
    is_cloud_zero_ssh_mode,
    is_managed_cloud_runtime,
    publish_backup_action_pubsub,
)

logger = logging.getLogger("sap_hana_dashboard")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

STATIC_DIR = (Path(__file__).resolve().parent / "static").resolve()
ALLOWED_STATIC_FILES: dict[str, str] = {
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "favicon.svg": "image/svg+xml",
}

SESSION_COOKIE_NAME = "hana_dash_sid"
HOST_SESSION_COOKIE_NAME = "__Host-hana_dash_sid"
DISMISSED_COOKIE_NAME = "hana_dash_dismissed"
HOST_DISMISSED_COOKIE_NAME = "__Host-hana_dash_dismissed"
_SAFE_DISMISS_KEY_RE = re.compile(r"^[A-Za-z0-9:_ ./+-]{1,160}$")
IAP_JWT_HEADER = "x-goog-iap-jwt-assertion"
IAP_ISSUER = "https://cloud.google.com/iap"
# Google IAP PEM certs map ({kid: PEM}); verified natively by google-auth + cryptography (ES256, zero PyJWT dependency).
IAP_CERTS_URL = "https://www.gstatic.com/iap/verify/public_key"
IAP_ALLOWED_ALGS = frozenset({"ES256"})
SESSION_TTL_SECONDS = 7200  # 2-hour bounded session TTL (never infinite)
MAX_SESSIONS = 256
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_READ_MAX = 60
RATE_LIMIT_WRITE_MAX = 20

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def is_cloud_iap_auth_mode() -> bool:
    """Return True when Cloud Run IAP JWT authentication is enforced (auto-enabled on Cloud Run)."""
    raw = os.environ.get("DASHBOARD_AUTH_MODE", "").strip().lower()
    if raw == "cloud_iap":
        return True
    return is_managed_cloud_runtime()


def _resolve_operator_emails() -> set[str]:
    raw = os.environ.get("DASHBOARD_OPERATOR_EMAILS", "").strip()
    if not raw:
        return set()
    return {e.strip().lower() for e in raw.split(",") if e.strip()}


def _resolve_default_project_id() -> str:
    """Resolve default GCP project dynamically from runtime environment (never hardcoded)."""
    for env_key in (
        "DASHBOARD_DEFAULT_PROJECT",
        "DASHBOARD_DEFAULT_PROJECT_ID",
        "GOOGLE_CLOUD_PROJECT",
        "GCLOUD_PROJECT",
    ):
        val = os.environ.get(env_key, "").strip()
        if val and not val.startswith("YOUR_"):
            return val
    return ""


def _resolve_default_region() -> str:
    """Resolve default GCP region/location dynamically from runtime environment (never hardcoded)."""
    for env_key in ("DASHBOARD_DEFAULT_REGION", "GOOGLE_CLOUD_REGION"):
        val = os.environ.get(env_key, "").strip()
        if val and val.lower() != "global" and not val.startswith("YOUR_"):
            return val
    return "US"


def _mask_email(email: str) -> str:
    s = email.strip()
    if "@" not in s:
        return s or "operator"
    local_p, domain = s.split("@", maxsplit=1)
    prefix = local_p[:2] if len(local_p) > 2 else local_p[:1]
    return f"{prefix}***@{domain}"


def verify_cloud_iap_jwt(token: str, expected_audience: str) -> dict[str, Any]:
    """Cryptographically verify a Cloud Run IAP JWT assertion (ES256 only, fail-closed)."""
    raw = (token or "").strip()
    aud = (expected_audience or "").strip()
    if not raw or not aud:
        raise HTTPException(
            status_code=401,
            detail="Cloud IAP authentication required (missing JWT assertion or audience).",
        )
    try:
        from google.auth import jwt as google_jwt
        from google.auth.transport import requests as google_requests
        from google.oauth2 import id_token

        header = google_jwt.decode_header(raw)
        alg = str(header.get("alg", "")).strip()
        if alg not in IAP_ALLOWED_ALGS:
            raise HTTPException(
                status_code=401,
                detail="Rejected IAP token with disallowed signing algorithm.",
            )
        claims = id_token.verify_token(
            raw,
            google_requests.Request(),
            audience=aud,
            certs_url=IAP_CERTS_URL,
            clock_skew_in_seconds=10,
        )
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Cloud IAP JWT verification failed: %s", type(exc).__name__)
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired Cloud IAP authentication token.",
        ) from exc

    if str(claims.get("iss", "")) != IAP_ISSUER:
        raise HTTPException(status_code=401, detail="Invalid IAP token issuer.")
    email = str(claims.get("email", "")).strip().lower()
    sub = str(claims.get("sub", "")).strip()
    if not email or not sub:
        raise HTTPException(
            status_code=401, detail="IAP token missing verified identity claims."
        )
    return {"email": email, "sub": sub, "exp": claims.get("exp")}


@dataclass
class _DashboardSession:
    """Server-side operator session with bounded TTL, RBAC role, and isolated tool state."""

    session_id: str
    csrf_token: str
    created_at: float
    expires_at: float
    user_email: str = "local-operator"
    user_sub: str = ""
    role: Literal["viewer", "operator"] = "operator"
    auth_mode: str = "local_loopback"
    tool_state: dict[str, Any] = field(default_factory=dict)
    adk_session_id: str = field(default_factory=lambda: secrets.token_urlsafe(16))


class _SessionStore:
    """Thread-safe bounded server-side session store."""

    def __init__(
        self,
        ttl_seconds: int = SESSION_TTL_SECONDS,
        max_sessions: int = MAX_SESSIONS,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_sessions = max_sessions
        self._lock = threading.Lock()
        self._sessions: dict[str, _DashboardSession] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._sessions.items() if v.expires_at <= now]
        for k in expired:
            del self._sessions[k]

    def create(
        self,
        *,
        user_email: str = "local-operator",
        user_sub: str = "",
        role: Literal["viewer", "operator"] = "operator",
        auth_mode: str = "local_loopback",
    ) -> _DashboardSession:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            if len(self._sessions) >= self._max_sessions:
                oldest_key = min(
                    self._sessions, key=lambda k: self._sessions[k].created_at
                )
                del self._sessions[oldest_key]
            sid = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(32)
            sess = _DashboardSession(
                session_id=sid,
                csrf_token=csrf,
                created_at=now,
                expires_at=now + self._ttl,
                user_email=user_email,
                user_sub=user_sub,
                role=role,
                auth_mode=auth_mode,
            )
            self._sessions[sid] = sess
            return sess

    def get(self, session_id: str | None) -> _DashboardSession | None:
        if not session_id:
            return None
        now = time.time()
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return None
            if sess.expires_at <= now:
                del self._sessions[session_id]
                return None
            return sess

    def delete(self, session_id: str | None) -> None:
        if not session_id:
            return
        with self._lock:
            self._sessions.pop(session_id, None)


class _RateLimiter:
    """Sliding-window in-memory rate limiter keyed by client IP and bucket."""

    def __init__(self, window_seconds: int = RATE_LIMIT_WINDOW_SECONDS) -> None:
        self._window = window_seconds
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def check(self, client_ip: str, bucket: str, limit: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self._window
        key = (client_ip, bucket)
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(self._window - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


@dataclass
class _ToolShim:
    """Minimal object satisfying backup_guardrail_callback's tool.name contract."""

    name: str


class _SessionToolContext:
    """Session-scoped ToolContext shim carrying server-side state across calls."""

    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state
        self.tool_confirmation = None


_DIFFABLE_CONFIG_FIELDS: tuple[str, ...] = (
    "vm_hostname",
    "secondary_vm_hostname",
    "db_engine",
    "backup_strategy",
    "staging_dir",
    "disk_retention_count",
    "max_disk_usage_pct",
    "bucket_name",
    "daily_schedule_cron",
    "daily_full_retention_count",
    "weekly_schedule_cron",
    "weekly_full_retention_count",
    "weekly_bucket_name",
    "weekly_storage_class",
    "monthly_schedule_cron",
    "monthly_full_retention_count",
    "monthly_bucket_name",
    "monthly_storage_class",
    "log_retention_days",
    "timezone",
    "scheduler_target",
    "alert_notification_channel",
    "hdbuserstore_key",
    "folder_prefix",
    "bucket_location",
    "bucket_storage_class",
)


def _build_component_update_matrix(
    previous_cfg: dict[str, Any] | None,
    plan_obj: dict[str, Any],
) -> list[dict[str, str]]:
    """Build a human-readable list of every GCP/VM/Dashboard component updated by the active backup policy."""
    new_cfg = plan_obj.get("config") or {}
    new_strat = str(
        plan_obj.get("backup_strategy") or new_cfg.get("backup_strategy") or ""
    )
    old_strat = str((previous_cfg or {}).get("backup_strategy") or "")
    new_label = STRATEGY_DISPLAY_LABELS.get(new_strat, new_strat)
    old_label = STRATEGY_DISPLAY_LABELS.get(old_strat, old_strat)
    strat_changed = bool(old_strat and old_strat != new_strat)

    recon = plan_obj.get("strategy_reconciliation") or {}
    desired_jobs = list(recon.get("desired_scheduler_jobs") or [])
    obsolete_files = list(recon.get("obsolete_backint_parameter_files") or [])
    active_buckets = list(
        plan_obj.get("all_target_buckets") or [plan_obj.get("bucket_name", "")]
    )
    prev_buckets = [
        b
        for b in [
            str((previous_cfg or {}).get("bucket_name") or "").strip(),
            str((previous_cfg or {}).get("weekly_bucket_name") or "").strip(),
            str((previous_cfg or {}).get("monthly_bucket_name") or "").strip(),
        ]
        if b
    ]
    dropped_buckets = sorted(set(prev_buckets) - set(active_buckets))
    backint_cfg = plan_obj.get("backint_config") or {}
    snap_cfg = plan_obj.get("disk_snapshot_retention") or {}
    is_opt_d = new_strat == "native_disk_gcs_purge"
    uses_snap = new_strat in {
        "hybrid_weekly_backint_daily_snapshot_log",
        "daily_snapshot_and_backint_log",
    }

    items: list[dict[str, str]] = [
        {
            "component": "Backup Strategy",
            "action": "switch" if strat_changed else "enforce",
            "detail": (
                f"Switching from {old_label} -> {new_label}."
                if strat_changed
                else f"Active policy: {new_label}."
            ),
        },
        {
            "component": "GCS Lifecycle Policies",
            "action": "update",
            "detail": (
                f"Replaces SID-scoped lifecycle rules on {', '.join('gs://' + b for b in active_buckets if b)}"
                + (
                    f" and prunes stale SID rules from {', '.join('gs://' + b for b in dropped_buckets)}."
                    if dropped_buckets
                    else "."
                )
            ),
        },
        {
            "component": "VM Backint JSONs & HANA global.ini",
            "action": "update" if not is_opt_d else "deactivate_backint",
            "detail": (
                "Option D switches to native SQL disk staging -> GCS -> purge (Backint skipped)."
                if is_opt_d
                else (
                    f"Writes {len(backint_cfg.get('parameter_files') or {})} active JSON file(s), "
                    f"points parameters.json & global.ini data_backup_parameter_file to "
                    f"{str(backint_cfg.get('primary_data_parameter_file') or '').rsplit('/', 1)[-1]}"
                    + (
                        f", and removes obsolete file(s): {', '.join(obsolete_files)}."
                        if obsolete_files
                        else "."
                    )
                )
            ),
        },
        {
            "component": "Cloud Scheduler Jobs",
            "action": "reconcile",
            "detail": (
                f"Creates/updates: {', '.join(desired_jobs) or 'none'}; "
                "automatically deletes any stale managed jobs for this SID from prior policies."
            ),
        },
        {
            "component": "HANA Disk Snapshot (hanadiskbackup)",
            "action": "enable" if uses_snap else "disable",
            "detail": (
                f"Enabled daily on {', '.join(snap_cfg.get('source_disks') or ['auto-detected /hana/data'])} "
                f"(retain {snap_cfg.get('retention_count', 0)}d)."
                if uses_snap
                else "Not used by this policy (any prior daily-disk-snapshot Scheduler job will be removed)."
            ),
        },
        {
            "component": "Cloud Logging Metrics & Monitoring Alerts",
            "action": "update",
            "detail": f"Updates log-based metrics and alert policy filters/docs for {new_label}.",
        },
        {
            "component": "Dashboard Tabs (1, 2, 3, 4)",
            "action": "sync",
            "detail": (
                "Syncs Saved Configurations, Tab 2 Backup Status policy badges & ad-hoc backup defaults, "
                "Tab 3 Restore backup source (Disk Snapshot / Backint), and Tab 4 Failure RCA context."
            ),
        },
    ]
    return items


def _compute_config_diff(
    previous: dict[str, Any] | None,
    current: dict[str, Any],
) -> list[dict[str, Any]]:
    """Compute a clean field-level diff when updating an existing backup configuration."""
    if not previous:
        return []
    changes: list[dict[str, Any]] = []
    for fld in _DIFFABLE_CONFIG_FIELDS:
        old_val = previous.get(fld)
        new_val = current.get(fld)
        if old_val != new_val:
            changes.append({"field": fld, "before": old_val, "after": new_val})
    return changes


DEFAULT_SAVED_CONFIG_LOG_NAME = "sap_backup_saved_configs"


class _SavedConfigStore:
    """Thread-safe persistent store of non-secret SAP backup configurations.

    Durably backs up every saved/validated/applied/deleted configuration to Cloud Logging
    (`sap_backup_saved_configs`) so Cloud Run revisions and scaled instances always show
    the operator's saved configurations across deployments and browser refreshes.
    """

    def __init__(
        self,
        *,
        path: Path | None = None,
        enable_disk: bool = True,
    ) -> None:
        self._path = path or (
            Path.home()
            / ".cache"
            / "sap-hana-backup-agent"
            / "saved_backup_configs.json"
        )
        self._enable_disk = enable_disk
        self._lock = threading.Lock()
        self._items: dict[str, dict[str, Any]] = {}
        self._deleted_timestamps: dict[str, str] = {}
        self._last_cloud_sync: dict[str, float] = {}
        if self._enable_disk:
            self._load()

    @staticmethod
    def _norm_engine(db_engine: str = "") -> str:
        eng = (db_engine or "hana").strip().lower()
        return eng if eng in {"hana", "maxdb", "ase", "oracle", "db2", "mssql"} else "hana"

    @classmethod
    def _key(cls, gcp_project_id: str, sid: str, db_engine: str = "hana") -> str:
        return (
            f"{gcp_project_id.strip()}::{cls._norm_engine(db_engine)}::{sid.strip().upper()}"
        )

    def _load(self) -> None:
        try:
            if not self._path.is_file():
                return
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                normalized: dict[str, dict[str, Any]] = {}
                for v in raw.values():
                    if not isinstance(v, dict):
                        continue
                    proj = str(v.get("gcp_project_id") or "").strip()
                    sid = str(v.get("sid") or "").strip().upper()
                    if not proj or not sid:
                        continue
                    cfg_obj = v.get("config") if isinstance(v.get("config"), dict) else {}
                    eng = self._norm_engine(
                        str(v.get("db_engine") or cfg_obj.get("db_engine") or "hana")
                    )
                    norm_key = self._key(proj, sid, eng)
                    rec = dict(v)
                    rec["db_engine"] = eng
                    rec["config_id"] = norm_key
                    normalized[norm_key] = rec
                self._items = normalized
        except (OSError, ValueError, TypeError):
            pass

    def _save_locked(self) -> None:
        if not self._enable_disk:
            return
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix="hana_cfg_", suffix=".tmp", dir=str(self._path.parent)
            )
            try:
                os.chmod(tmp_name, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(self._items, fh, indent=2)
                os.replace(tmp_name, self._path)
            except OSError:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
        except OSError:
            pass

    def _write_cloud_logging(
        self, *, gcp_project_id: str, record: dict[str, Any]
    ) -> bool:
        proj = gcp_project_id.strip()
        if not self._enable_disk or not proj or os.environ.get("PYTEST_CURRENT_TEST"):
            return False
        if not re.match(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$", proj):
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
            entry = {
                "logName": f"projects/{proj}/logs/{DEFAULT_SAVED_CONFIG_LOG_NAME}",
                "resource": resource,
                "severity": "NOTICE",
                "labels": {
                    "sap_sid": str(record.get("sid") or "")[:16],
                    "sap_db_engine": str(record.get("db_engine") or "hana")[:16],
                    "sap_config_status": str(record.get("status") or "saved")[:32],
                    "sap_config_deleted": "true" if record.get("deleted") else "false",
                    "sap_audit_actor": str(record.get("saved_by") or "operator")[:128],
                },
                "jsonPayload": record,
            }
            resp = session.post(
                "https://logging.googleapis.com/v2/entries:write",
                json={"entries": [entry]},
                timeout=10,
            )
            return resp.status_code == 200
        except Exception as exc:
            logger.warning(
                "Saved config Cloud Logging write fallback (%s)", type(exc).__name__
            )
            return False

    def sync_from_cloud_logging(
        self, gcp_project_id: str, *, force: bool = False
    ) -> bool:
        """Hydrate latest saved configurations from Cloud Logging (`sap_backup_saved_configs`)."""
        proj = (gcp_project_id or "").strip()
        if not self._enable_disk or not proj or os.environ.get("PYTEST_CURRENT_TEST"):
            return False
        if not re.match(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$", proj):
            return False
        now_m = time.monotonic()
        with self._lock:
            last_s = self._last_cloud_sync.get(proj, 0.0)
            if not force and (now_m - last_s) < 15.0:
                return False
            self._last_cloud_sync[proj] = now_m

        try:
            from app.telemetry_hub import _get_authorized_session

            cutoff = (
                datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=365)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            session = _get_authorized_session()
            resp = session.post(
                "https://logging.googleapis.com/v2/entries:list",
                json={
                    "resourceNames": [f"projects/{proj}"],
                    "filter": (
                        f'logName="projects/{proj}/logs/{DEFAULT_SAVED_CONFIG_LOG_NAME}" '
                        f'AND timestamp>="{cutoff}"'
                    ),
                    "orderBy": "timestamp desc",
                    "pageSize": 250,
                },
                timeout=10,
            )
            if resp.status_code != 200:
                return False

            seen_remote: dict[str, dict[str, Any]] = {}
            for entry in resp.json().get("entries") or []:
                pl = entry.get("jsonPayload")
                if not isinstance(pl, dict):
                    continue
                r_proj = str(pl.get("gcp_project_id") or proj).strip()
                r_sid = str(pl.get("sid") or "").strip().upper()
                if not r_proj or not r_sid:
                    continue
                cfg_obj = pl.get("config") if isinstance(pl.get("config"), dict) else {}
                r_eng = self._norm_engine(
                    str(pl.get("db_engine") or cfg_obj.get("db_engine") or "hana")
                )
                key = self._key(r_proj, r_sid, r_eng)
                if key not in seen_remote:
                    rec = dict(pl)
                    rec["db_engine"] = r_eng
                    rec["config_id"] = key
                    seen_remote[key] = rec

            with self._lock:
                changed = False
                for key, remote_rec in seen_remote.items():
                    remote_ts = str(remote_rec.get("updated_at_utc") or "")
                    local_rec = self._items.get(key)
                    local_ts = (
                        str(local_rec.get("updated_at_utc") or "") if local_rec else ""
                    )
                    del_ts = self._deleted_timestamps.get(key, "")
                    if remote_rec.get("deleted"):
                        if remote_ts >= local_ts and key in self._items:
                            del self._items[key]
                            self._deleted_timestamps[key] = remote_ts
                            changed = True
                    else:
                        if remote_ts >= local_ts and remote_ts > del_ts:
                            self._items[key] = remote_rec
                            changed = True
                if changed:
                    self._save_locked()
            return True
        except Exception as exc:
            logger.warning(
                "Saved config Cloud Logging sync fallback (%s)", type(exc).__name__
            )
            return False

    def get(
        self, gcp_project_id: str, sid: str, db_engine: str = ""
    ) -> dict[str, Any] | None:
        proj = gcp_project_id.strip()
        sid_u = sid.strip().upper()
        with self._lock:
            if db_engine.strip():
                item = self._items.get(self._key(proj, sid_u, db_engine))
                return json.loads(json.dumps(item)) if item else None
            # Backward-compatible lookup when db_engine is omitted: prefer HANA, then any engine match
            hana_item = self._items.get(self._key(proj, sid_u, "hana"))
            if hana_item:
                return json.loads(json.dumps(hana_item))
            for rec in self._items.values():
                if (
                    str(rec.get("gcp_project_id") or "").strip() == proj
                    and str(rec.get("sid") or "").strip().upper() == sid_u
                    and not rec.get("deleted")
                ):
                    return json.loads(json.dumps(rec))
            return None

    def list_all(self) -> list[dict[str, Any]]:
        with self._lock:
            items = [
                json.loads(json.dumps(v))
                for v in self._items.values()
                if not v.get("deleted")
            ]
        items.sort(key=lambda x: str(x.get("updated_at_utc", "")), reverse=True)
        return items

    def upsert(
        self,
        *,
        gcp_project_id: str,
        sid: str,
        config: dict[str, Any],
        plan_hash: str,
        status: str,
        tenants: list[str] | None = None,
        all_target_buckets: list[str] | None = None,
        saved_by: str = "",
        audit_id: str = "",
        db_engine: str = "",
    ) -> dict[str, Any]:
        now_utc = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        eng = self._norm_engine(db_engine or str(config.get("db_engine") or "hana"))
        key = self._key(gcp_project_id, sid, eng)
        with self._lock:
            existing = self._items.get(key) or {}
            clean_buckets = [
                b
                for b in (
                    all_target_buckets
                    or existing.get("all_target_buckets")
                    or (
                        [config.get("bucket_name", "")]
                        if config.get("bucket_name")
                        else []
                    )
                )
                if str(b).strip()
            ]
            cfg_copy = json.loads(json.dumps(config))
            cfg_copy["db_engine"] = eng
            record: dict[str, Any] = {
                "config_id": key,
                "gcp_project_id": gcp_project_id.strip(),
                "sid": sid.strip().upper(),
                "db_engine": eng,
                "config": cfg_copy,
                "tenants": list(tenants or existing.get("tenants") or []),
                "all_target_buckets": clean_buckets,
                "last_plan_hash": plan_hash
                or str(existing.get("last_plan_hash") or ""),
                "status": status,
                "saved_by": saved_by.strip().lower()
                or str(existing.get("saved_by") or "operator"),
                "audit_id": audit_id.strip() or str(existing.get("audit_id") or ""),
                "deleted": False,
                "updated_at_utc": now_utc,
                "last_applied_at_utc": (
                    now_utc
                    if status in {"applied", "live_apply_completed", "previewed"}
                    else existing.get("last_applied_at_utc", "")
                ),
            }
            self._items[key] = record
            self._deleted_timestamps.pop(key, None)
            self._save_locked()
            out = json.loads(json.dumps(record))
        self._write_cloud_logging(gcp_project_id=gcp_project_id, record=out)
        return out

    def delete(
        self,
        *,
        gcp_project_id: str,
        sid: str,
        db_engine: str = "",
        deleted_by: str = "",
        audit_id: str = "",
    ) -> bool:
        now_utc = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        proj = gcp_project_id.strip()
        sid_u = sid.strip().upper()
        deleted_engines: list[str] = []
        with self._lock:
            if db_engine.strip():
                eng = self._norm_engine(db_engine)
                key = self._key(proj, sid_u, eng)
                existed = key in self._items
                self._items.pop(key, None)
                self._deleted_timestamps[key] = now_utc
                deleted_engines.append(eng)
            else:
                matching_keys = [
                    k
                    for k, v in list(self._items.items())
                    if str(v.get("gcp_project_id") or "").strip() == proj
                    and str(v.get("sid") or "").strip().upper() == sid_u
                ]
                existed = bool(matching_keys)
                for k in matching_keys:
                    rec = self._items.pop(k, None) or {}
                    eng = self._norm_engine(str(rec.get("db_engine") or "hana"))
                    self._deleted_timestamps[k] = now_utc
                    if eng not in deleted_engines:
                        deleted_engines.append(eng)
                if not deleted_engines:
                    default_key = self._key(proj, sid_u, "hana")
                    self._deleted_timestamps[default_key] = now_utc
                    deleted_engines.append("hana")
            self._save_locked()
        for eng in deleted_engines:
            tombstone = {
                "config_id": self._key(proj, sid_u, eng),
                "gcp_project_id": proj,
                "sid": sid_u,
                "db_engine": eng,
                "status": "deleted",
                "deleted": True,
                "saved_by": deleted_by.strip().lower() or "operator",
                "audit_id": audit_id.strip(),
                "updated_at_utc": now_utc,
            }
            self._write_cloud_logging(gcp_project_id=proj, record=tombstone)
        return existed

    def mark_applied(
        self,
        *,
        gcp_project_id: str,
        sid: str,
        plan_hash: str,
        status: str,
        db_engine: str = "",
    ) -> dict[str, Any] | None:
        now_utc = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        key = self._key(gcp_project_id, sid, db_engine or "hana")
        with self._lock:
            record = self._items.get(key)
            if not record:
                return None
            record["last_plan_hash"] = plan_hash
            record["status"] = status
            record["updated_at_utc"] = now_utc
            record["last_applied_at_utc"] = now_utc
            self._save_locked()
            out = json.loads(json.dumps(record))
        self._write_cloud_logging(gcp_project_id=gcp_project_id, record=out)
        return out


# ---------------------------------------------------------------------------
# Strict Request Models (extra="forbid" prevents mass-assignment / injection)
# ---------------------------------------------------------------------------


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class DatabaseStatusRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    vm_hostname: str = Field(default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
    secondary_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    sid_filter: str = Field(default="", pattern=r"^$|^[A-Za-z0-9, ]{1,64}$")
    hdbuserstore_key: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_-]{1,32}$")
    dry_run: bool = False


class SidResolveRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    force_refresh: bool = False
    dry_run: bool = False


class FleetDiscoverRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid_filter: str = Field(default="", pattern=r"^$|^[A-Za-z0-9, ]{1,64}$")
    force_refresh: bool = False
    dry_run: bool = False


class FleetPlanRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sids_csv: str = Field(default="ALL", pattern=r"^[A-Za-z0-9, ]{1,64}$")
    bucket_name: str = Field(
        ..., pattern=r"^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    profile_name: Literal[
        "prod_gold",
        "prod_fast_rto_hybrid",
        "prod_compliance_tiered",
        "nonprod_silver",
        "all_db_native_disk_gcs",
    ] = "prod_gold"
    timezone: str = Field(default="UTC", pattern=r"^[A-Za-z0-9_/+.-]{1,64}$")
    alert_notification_channel: str = Field(default="", max_length=160)
    hdbuserstore_key: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_-]{1,32}$")
    create_bucket_if_missing: bool = False
    bucket_location: str = Field(
        default_factory=_resolve_default_region, pattern=r"^[a-zA-Z0-9-]{2,32}$"
    )
    stagger_minutes_between_sids: int = Field(default=30, ge=0, le=180)
    weekly_bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    monthly_bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    monthly_schedule_cron: str = Field(default="", max_length=64)
    monthly_full_retention_count: int = Field(default=-1, ge=-1, le=120)
    weekly_storage_class: Literal["", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        ""
    )
    monthly_storage_class: Literal[
        "", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"
    ] = ""
    dry_run: bool = False


class DiscoverAndBucketRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    vm_hostname: str = Field(default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
    secondary_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    sid_filter: str = Field(default="", pattern=r"^$|^[A-Za-z0-9, ]{1,64}$")
    bucket_name: str = Field(
        ..., pattern=r"^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    dry_run: bool = False
    mock_cluster_state: Literal[
        "healthy", "failover", "multi_sid_host", "split_brain", "unknown"
    ] = "healthy"
    mock_bucket_exists: bool = True


class ConfigureAndPlanRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    vm_hostname: str = Field(default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
    secondary_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    bucket_name: str = Field(
        ..., pattern=r"^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    db_engine: Literal["hana", "maxdb", "ase", "oracle", "db2", "mssql"] = "hana"
    backup_strategy: Literal[
        "backint_full_and_log",
        "hybrid_weekly_backint_daily_snapshot_log",
        "daily_snapshot_and_backint_log",
        "native_disk_gcs_purge",
    ] = "backint_full_and_log"
    staging_dir: str = Field(default="/backup", pattern=r"^/[A-Za-z0-9._/-]{1,128}$")
    disk_retention_count: int = Field(default=1, ge=0, le=30)
    pre_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    post_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    max_disk_usage_pct: int = Field(default=85, ge=50, le=95)
    daily_schedule_cron: str = Field(default="", max_length=64)
    weekly_schedule_cron: str = Field(default="", max_length=64)
    monthly_schedule_cron: str = Field(default="", max_length=64)
    timezone: str = Field(default="UTC", pattern=r"^[A-Za-z0-9_/+.-]{1,64}$")
    daily_full_retention_count: int = Field(default=0, ge=0, le=90)
    weekly_full_retention_count: int = Field(default=0, ge=0, le=52)
    monthly_full_retention_count: int = Field(default=0, ge=0, le=120)
    log_retention_days: int = Field(default=30, ge=1, le=3650)
    weekly_bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    monthly_bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    weekly_storage_class: Literal["", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        ""
    )
    monthly_storage_class: Literal[
        "", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"
    ] = ""
    alert_notification_channel: str = Field(default="", max_length=160)
    scheduler_target: Literal["pubsub", "http_cloud_run"] = "pubsub"
    hdbuserstore_key: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_-]{1,32}$")
    folder_prefix: str = Field(default="", pattern=r"^$|^[a-zA-Z0-9/_-]{1,64}$")
    create_bucket_if_missing: bool = False
    bucket_location: str = Field(
        default_factory=_resolve_default_region, pattern=r"^[a-zA-Z0-9-]{2,32}$"
    )
    bucket_storage_class: Literal["STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        "STANDARD"
    )
    dry_run: bool = False


class DbPlanRequest(_StrictModel):
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    bucket_name: str = Field(
        ..., pattern=r"^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    db_engine: Literal["hana", "maxdb", "ase", "oracle", "db2", "mssql"] = "hana"
    backup_strategy: Literal[
        "backint_full_and_log",
        "hybrid_weekly_backint_daily_snapshot_log",
        "daily_snapshot_and_backint_log",
        "native_disk_gcs_purge",
    ] = "backint_full_and_log"
    staging_dir: str = Field(default="/backup", pattern=r"^/[A-Za-z0-9._/-]{1,128}$")
    disk_retention_count: int = Field(default=1, ge=0, le=30)
    pre_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    post_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    max_disk_usage_pct: int = Field(default=85, ge=50, le=95)
    daily_schedule_cron: str = Field(default="0 2 * * *", max_length=64)
    weekly_schedule_cron: str = Field(default="", max_length=64)
    monthly_schedule_cron: str = Field(default="", max_length=64)
    timezone: str = Field(default="UTC", pattern=r"^[A-Za-z0-9_/+.-]{1,64}$")
    weekly_full_retention_count: int = Field(default=4, ge=0, le=52)
    daily_full_retention_count: int = Field(default=14, ge=0, le=90)
    monthly_full_retention_count: int = Field(default=0, ge=0, le=120)
    log_retention_days: int = Field(default=30, ge=1, le=3650)
    weekly_bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    monthly_bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    weekly_storage_class: Literal["", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        ""
    )
    monthly_storage_class: Literal[
        "", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"
    ] = ""
    alert_notification_channel: str = Field(default="", max_length=160)
    scheduler_target: Literal["pubsub", "http_cloud_run"] = "pubsub"
    hdbuserstore_key: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_-]{1,32}$")
    folder_prefix: str = Field(
        default="sap-hana-backups", pattern=r"^[a-zA-Z0-9/_-]{1,64}$"
    )
    create_bucket_if_missing: bool = False
    bucket_location: str = Field(
        default_factory=_resolve_default_region, pattern=r"^[a-zA-Z0-9-]{2,32}$"
    )
    bucket_storage_class: Literal["STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        "STANDARD"
    )
    dry_run: bool = False


class DbApplyRequest(_StrictModel):
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    plan_hash: str = Field(..., pattern=r"^[a-fA-F0-9]{16,64}$")
    dry_run: bool = False
    user_confirmed: bool = False
    bucket_creation_confirmed: bool = False


class SaveConfigRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    vm_hostname: str = Field(default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
    secondary_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    db_engine: Literal["hana", "maxdb", "ase", "oracle", "db2", "mssql"] = "hana"
    backup_strategy: Literal[
        "backint_full_and_log",
        "hybrid_weekly_backint_daily_snapshot_log",
        "daily_snapshot_and_backint_log",
        "native_disk_gcs_purge",
    ] = "backint_full_and_log"
    staging_dir: str = Field(default="/backup", pattern=r"^/[A-Za-z0-9._/-]{1,128}$")
    disk_retention_count: int = Field(default=1, ge=0, le=30)
    pre_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    post_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    max_disk_usage_pct: int = Field(default=85, ge=50, le=95)
    daily_schedule_cron: str = Field(default="", max_length=64)
    daily_full_retention_count: int = Field(default=0, ge=0, le=90)
    weekly_schedule_cron: str = Field(default="", max_length=64)
    weekly_full_retention_count: int = Field(default=0, ge=0, le=52)
    weekly_bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    weekly_storage_class: Literal["", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        ""
    )
    monthly_schedule_cron: str = Field(default="", max_length=64)
    monthly_full_retention_count: int = Field(default=0, ge=0, le=120)
    monthly_bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    monthly_storage_class: Literal[
        "", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"
    ] = ""
    log_retention_days: int = Field(default=30, ge=1, le=3650)
    timezone: str = Field(default="UTC", pattern=r"^[A-Za-z0-9_/+.-]{1,64}$")
    scheduler_target: Literal["pubsub", "http_cloud_run"] = "pubsub"
    alert_notification_channel: str = Field(default="", max_length=160)
    hdbuserstore_key: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_-]{1,32}$")
    folder_prefix: str = Field(default="", pattern=r"^$|^[a-zA-Z0-9/_-]{1,64}$")
    create_bucket_if_missing: bool = False
    bucket_location: str = Field(
        default_factory=_resolve_default_region, pattern=r"^$|^[a-zA-Z0-9-]{2,32}$"
    )
    bucket_storage_class: Literal["STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        "STANDARD"
    )


class DeleteConfigRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    db_engine: Literal["", "hana", "maxdb", "ase", "oracle", "db2", "mssql"] = ""


class BulkDeleteConfigsRequest(_StrictModel):
    items: list[DeleteConfigRequest] = Field(..., min_length=1, max_length=100)


class DbTriggerRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    target_databases: str = Field(default="ALL", pattern=r"^[A-Za-z0-9_, ]{1,128}$")
    backup_type: Literal[
        "backint_full",
        "backint_log",
        "hana_disk_snapshot",
        "native_disk_gcs_purge",
    ] = "backint_full"
    hdbuserstore_key: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_-]{1,32}$")
    db_engine: Literal["", "hana", "maxdb", "ase", "oracle", "db2", "mssql"] = ""
    bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    staging_dir: str = Field(default="/backup", pattern=r"^/[A-Za-z0-9._/-]{1,128}$")
    disk_retention_count: int = Field(default=1, ge=0, le=30)
    pre_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    post_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    max_disk_usage_pct: int = Field(default=85, ge=50, le=95)
    dry_run: bool = False
    user_confirmed: bool = False


class VmPlanRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    vm_hostname: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
    zone: str = Field(default="", pattern=r"^$|^[a-z]+-[a-z0-9]+-[a-z]$")
    disks_csv: str = Field(default="", max_length=256)
    schedule_frequency: Literal["daily", "hourly", "weekly"] = "daily"
    start_time_utc: str = Field(default="03:00", pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    retention_days: int = Field(default=14, ge=1, le=365)
    storage_location: str = Field(default="us", pattern=r"^[a-zA-Z0-9-]{2,32}$")
    include_data_disks: bool = False
    dry_run: bool = False


class VmApplyRequest(_StrictModel):
    vm_hostname: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
    plan_hash: str = Field(..., pattern=r"^[a-fA-F0-9]{16,64}$")
    dry_run: bool = False
    user_confirmed: bool = False


class TroubleshootRcaRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(default="", pattern=r"^$|^[A-Za-z][A-Za-z0-9]{2}$")
    vm_hostname: str = Field(default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
    secondary_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    backup_type: Literal[
        "backint_full",
        "backint_log",
        "hana_disk_snapshot",
        "native_disk_gcs_purge",
        "restore_backint",
        "restore_disk_snapshot",
        "restore_hsr",
        "unknown",
    ] = "unknown"
    error_log_snippet: str = Field(default="", max_length=6000)
    hana_log_usage_pct: int = Field(default=-1, ge=-1, le=100)
    dry_run: bool = False
    mock_failure_scenario: Literal[
        "",
        "stale_snapshot",
        "gcs_403_iam",
        "gcs_429_quota",
        "orphaned_ebid_log_full",
        "secondary_node_trigger",
        "snapshot_rate_limit",
        "hdbuserstore_auth",
    ] = "stale_snapshot"


class FailedBackupsRcaRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid_filter: str = Field(
        default="",
        pattern=r"^$|^[A-Za-z][A-Za-z0-9]{2}(?:[,;\s]+[A-Za-z][A-Za-z0-9]{2})*$",
    )
    vm_hostname: str = Field(default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
    hdbuserstore_key: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_-]{1,32}$")
    dry_run: bool = False


class AiPilotRcaRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    database: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9_]{0,29}$")
    question: str = Field(default="", max_length=1500)
    failed_backup: dict[str, Any] = Field(default_factory=dict)
    reset_history: bool = False
    dry_run: bool = False


class RcaInvestigateRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    database: str = Field(default="", pattern=r"^$|^[A-Za-z][A-Za-z0-9_]{0,29}$")
    failed_backup: dict[str, Any] = Field(default_factory=dict)
    reasoning_mode: Literal["fast", "deep"] = "fast"
    force_refresh: bool = False
    dry_run: bool = False


class RcaFleetSynthesisRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    failed_backups: list[dict[str, Any]] = Field(default_factory=list, max_length=30)
    dry_run: bool = False


class RcaActionRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    engine_id: str = Field(default="hana", pattern=r"^[a-z0-9_-]{2,32}$")
    action: Literal[
        "refresh_telemetry",
        "purge_verified_staging",
        "run_restore_step_preflight",
        "run_hsr_restore_disable_primary",
        "run_restore_step_post_backup",
        "run_restore_step_verify_primary_hsr",
        "run_hsr_restore_rejoin_secondary",
        "run_restore_step_check_hsr_sync",
        "run_restore_step_exit_maint",
        "run_restore_step_final_validate",
    ]
    bucket_name: str = Field(default="", max_length=80)
    folder_prefix: str = Field(default="", max_length=120)
    staging_dir: str = Field(default="", max_length=160)
    disk_retention_count: int = Field(default=2, ge=0, le=30)
    target_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    secondary_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    target_tenant_db: str = Field(default="", pattern=r"^$|^[A-Za-z][A-Za-z0-9_]{0,29}$")
    instance_number: str = Field(default="", pattern=r"^$|^[0-9]{2}$")
    os_distro: Literal["", "sles", "rhel"] = ""
    deployment_mode: str = Field(default="", max_length=40)
    restore_job_id: str = Field(default="", pattern=r"^$|^[a-zA-Z0-9_-]{4,64}$")
    hsr_replication_mode: str = Field(default="", max_length=32)
    user_confirmed: bool = False
    dry_run: bool = False


class RcaArchiveCreateRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    database: str = Field(default="", pattern=r"^$|^[A-Za-z][A-Za-z0-9_]{0,29}$")
    engine_id: str = Field(default="hana", max_length=32)
    database_type: str = Field(default="SAP HANA", max_length=64)
    backup_type: str = Field(default="backint_full", max_length=40)
    backup_id: str = Field(default="", max_length=64)
    primary_node: str = Field(default="", max_length=64)
    failed_at_utc: str = Field(default="", max_length=64)
    root_cause_category: str = Field(default="UNKNOWN_BACKUP_FAILURE", max_length=64)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    confidence_pct: int = Field(default=80, ge=0, le=100)
    retry_verdict: str = Field(default="FIX_PREREQ_FIRST", max_length=40)
    summary: str = Field(default="", max_length=1500)
    resolution_status: Literal["open", "mitigated", "resolved", "intentional"] = (
        "resolved"
    )
    resolution_note: str = Field(default="", max_length=800)
    action_taken: str = Field(default="", max_length=300)
    verification_probes: list[dict[str, Any]] = Field(
        default_factory=list, max_length=10
    )
    causal_timeline: list[dict[str, Any]] = Field(default_factory=list, max_length=10)
    hypotheses: list[dict[str, Any]] = Field(default_factory=list, max_length=6)
    recommended_actions: list[dict[str, Any]] = Field(
        default_factory=list, max_length=8
    )
    evidence_items: list[dict[str, Any]] = Field(default_factory=list, max_length=18)


class DismissAlertsRequest(_StrictModel):
    keys: list[str] = Field(default_factory=list, max_length=100)


class BackupJobsQueryRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(default="", pattern=r"^$|^[A-Za-z][A-Za-z0-9]{2}$")
    message_id: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_-]{1,64}$")
    since_utc: str = Field(
        default="", pattern=r"^$|^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"
    )
    target_databases: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_, ]{1,128}$")
    include_live_logs: bool = True
    lookback_minutes: int = Field(default=30, ge=1, le=1440)
    limit: int = Field(default=15, ge=1, le=50)


class TroubleshootRetryRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    target_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    zone: str = Field(default="", pattern=r"^$|^[a-z]+-[a-z0-9]+-[a-z]$")
    backup_type: Literal[
        "backint_full",
        "backint_log",
        "hana_disk_snapshot",
        "native_disk_gcs_purge",
    ] = "backint_full"
    instance_number: str = Field(default="", pattern=r"^$|^\d{2}$")
    hdbuserstore_key: str = Field(default="", pattern=r"^$|^[A-Za-z0-9_-]{1,32}$")
    data_disk_name: str = Field(default="", pattern=r"^$|^[a-z][a-z0-9-]{0,62}$")
    abandon_prepared_snapshot: bool = False
    target_databases: str = Field(default="ALL", pattern=r"^[A-Za-z0-9_, ]{1,128}$")
    db_engine: Literal["", "hana", "maxdb", "ase", "oracle", "db2", "mssql"] = ""
    bucket_name: str = Field(
        default="", pattern=r"^$|^(?:gs://)?[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/?$"
    )
    staging_dir: str = Field(default="/backup", pattern=r"^/[A-Za-z0-9._/-]{1,128}$")
    disk_retention_count: int = Field(default=1, ge=0, le=30)
    pre_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    post_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    max_disk_usage_pct: int = Field(default=85, ge=50, le=95)
    dry_run: bool = False
    user_confirmed: bool = False


class RestoreValidateRequest(_StrictModel):
    restore_scope: Literal["db_only", "vm_and_db"] = "db_only"
    source_sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    source_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    source_gcp_project: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    target_sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    target_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    target_gcp_project: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    db_operation_mode: Literal["restore", "recovery"] = "recovery"
    vm_operation_mode: Literal["restore", "recovery", "not_applicable"] = (
        "not_applicable"
    )
    recovery_timestamp_utc: str = Field(default="", max_length=64)
    restore_backup_source: Literal["backint", "disk_snapshot"] = "backint"
    source_snapshot_name: str = Field(
        default="", pattern=r"^$|^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$"
    )
    source_snapshot_group_name: str = Field(
        default="", pattern=r"^$|^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$"
    )
    data_disk_name: str = Field(
        default="", pattern=r"^$|^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$"
    )
    data_disk_zone: str = Field(
        default="", pattern=r"^$|^[a-z]+-[a-z0-9]+-[a-z]$"
    )
    new_disk_name: str = Field(
        default="", pattern=r"^$|^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$"
    )
    new_disk_type: Literal[
        "",
        "pd-ssd",
        "pd-balanced",
        "pd-extreme",
        "hyperdisk-balanced",
        "hyperdisk-extreme",
    ] = ""
    restore_target_type: Literal["tenant_only", "full_system"] = "tenant_only"
    target_tenant_db: str = Field(
        default="", pattern=r"^$|^[A-Za-z][A-Za-z0-9_]{0,29}$"
    )
    recovery_method: Literal[
        "", "pitr", "most_recent", "specific_backup_id", "snapshot_point"
    ] = ""
    specific_backup_id: str = Field(default="", pattern=r"^$|^[0-9]{1,25}$")
    target_deployment_type: Literal["auto", "standalone", "ha_hsr_pacemaker"] = "auto"
    os_distro: Literal["sles", "rhel"] = "sles"
    secondary_vm_hostname: str = Field(
        default="", pattern=r"^$|^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$"
    )
    instance_number: str = Field(default="00", pattern=r"^[0-9]{2}$")
    hsr_replication_mode: Literal["sync", "syncmem", "async"] = "sync"
    execution_mode: Literal["manual", "automated"] = "manual"
    pre_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    post_hook_ids: list[str] = Field(default_factory=list, max_length=5)


class RestoreExecuteRequest(_StrictModel):
    restore_plan_hash: str = Field(..., pattern=r"^[a-f0-9]{16}$")
    execution_mode: Literal["manual", "automated"] = "manual"
    user_confirmed: bool = False
    apps_stopped_confirmed: bool = False
    confirm_target_sid: str = Field(default="", pattern=r"^$|^[A-Za-z][A-Za-z0-9]{2}$")
    dry_run: bool = False
    pre_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    post_hook_ids: list[str] = Field(default_factory=list, max_length=5)
    approval_id: str = Field(default="", max_length=40)
    change_ticket: str = Field(default="", max_length=32)
    mfa_code: str = Field(default="", max_length=12)
    mfa_challenge_id: str = Field(default="", max_length=1024)
    emergency_override: bool = False
    emergency_reason: str = Field(default="", max_length=300)


class RestoreExecuteStepsRequest(_StrictModel):
    restore_plan_hash: str = Field(..., pattern=r"^[a-f0-9]{16}$")
    step_ids: list[str] = Field(..., min_length=1, max_length=15)
    user_confirmed: bool = False
    apps_stopped_confirmed: bool = False
    confirm_target_sid: str = Field(default="", pattern=r"^$|^[A-Za-z][A-Za-z0-9]{2}$")
    dry_run: bool = False
    approval_id: str = Field(default="", max_length=40)
    change_ticket: str = Field(default="", max_length=32)
    mfa_code: str = Field(default="", max_length=12)
    mfa_challenge_id: str = Field(default="", max_length=1024)
    emergency_override: bool = False
    emergency_reason: str = Field(default="", max_length=300)


class RestoreJobStatusRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    restore_job_id: str = Field(..., pattern=r"^[a-zA-Z0-9_-]{4,64}$")
    sid: str = Field(default="", pattern=r"^$|^[A-Za-z][A-Za-z0-9]{2}$")
    auto_advance: bool = True
    include_live_logs: bool = True


class RestoreArchiveCreateRequest(_StrictModel):
    gcp_project_id: str = Field(..., pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    restore_job_id: str = Field(..., pattern=r"^[a-zA-Z0-9_-]{4,64}$")
    sid: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9]{2}$")
    target_tenant_db: str = Field(default="", max_length=32)
    overall_state: Literal["succeeded", "failed"]
    restore_plan_hash: str = Field(default="", max_length=32)
    deployment_mode: str = Field(default="", max_length=40)
    execution_mode: str = Field(default="automated", max_length=40)
    recovery_method: str = Field(default="", max_length=40)
    recovery_method_label: str = Field(default="", max_length=200)
    primary_node: str = Field(default="", max_length=64)
    secondary_node: str = Field(default="", max_length=64)
    os_distro: str = Field(default="", max_length=16)
    instance_number: str = Field(default="", max_length=4)
    elapsed_seconds: int = Field(default=0, ge=0, le=86400)
    progress_pct: int = Field(default=100, ge=0, le=100)
    stages_completed: int = Field(default=0, ge=0, le=50)
    stage_total: int = Field(default=1, ge=1, le=50)
    summary_banner: str = Field(default="", max_length=600)
    stages: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    worker_log_lines: list[str] = Field(default_factory=list, max_length=300)
    hana_log_lines: list[str] = Field(default_factory=list, max_length=300)
    plan_summary: dict[str, Any] = Field(default_factory=dict)


class AgentChatRequest(_StrictModel):
    message: str = Field(..., min_length=1, max_length=3000)
    gcp_project_id: str = Field(default="", max_length=64)
    sid: str = Field(default="", max_length=8)
    model_mode: Literal["auto", "fast", "reasoning", "zero_token"] = "auto"
    fast_action: str = Field(default="", max_length=40)
    force_refresh: bool = False
    databases: list[dict[str, Any]] = Field(default_factory=list, max_length=200)


class TokenBudgetUpdateRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    monthly_budget_usd: float = Field(default=50.0, ge=1.0, le=10000.0)
    daily_user_token_limit: int = Field(default=150_000, ge=5_000, le=5_000_000)
    max_tool_calls_per_turn: int = Field(default=4, ge=1, le=12)
    max_output_tokens_fast: int = Field(default=1024, ge=256, le=4096)
    max_output_tokens_reasoning: int = Field(default=2048, ge=512, le=8192)
    max_history_turns: int = Field(default=4, ge=1, le=12)
    deterministic_cache_ttl_seconds: int = Field(default=60, ge=0, le=600)
    enable_tier0_fast_path: bool = True
    enable_role_scoped_lazy_tools: bool = True
    auto_downgrade_to_tier0_on_budget: bool = True
    soft_alert_pct: int = Field(default=80, ge=50, le=99)


class EnterpriseDriftRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    default_template_id: str = Field(default="prod_fast_rto_snapshot", max_length=64)


class LegalHoldCreateRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    sid: str = Field(..., min_length=3, max_length=3)
    recovery_point_name: str = Field(..., min_length=3, max_length=160)
    recovery_point_type: str = Field(default="disk_snapshot", max_length=40)
    case_reference: str = Field(default="", max_length=80)
    reason: str = Field(..., min_length=5, max_length=300)


class LegalHoldReleaseRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    hold_id: str = Field(..., min_length=4, max_length=40)


class MaintenanceWindowCreateRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    sids: list[str] = Field(default_factory=lambda: ["*"], max_length=30)
    start_utc: str = Field(..., min_length=10, max_length=40)
    end_utc: str = Field(..., min_length=10, max_length=40)
    reason: str = Field(..., min_length=4, max_length=240)
    change_ticket: str = Field(default="", max_length=40)


class MaintenanceWindowDeleteRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    window_id: str = Field(..., min_length=4, max_length=40)


class CompliancePackRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)


class CustomHookUpsertRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    hook_id: str = Field(default="", max_length=40)
    name: str = Field(..., min_length=3, max_length=120)
    activity: Literal["backup", "restore", "both"] = "both"
    phase: Literal["pre", "post"] = "pre"
    script_path: str = Field(..., min_length=10, max_length=180)
    sha256: str = Field(default="", max_length=64)
    run_as_user: Literal["root", "sidadm", "sapadm"] = "sidadm"
    on_failure: Literal["abort", "warn_continue"] = "abort"
    timeout_seconds: int = Field(default=300, ge=10, le=1800)
    sids: list[str] = Field(default_factory=lambda: ["*"], max_length=30)
    safe_env: dict[str, str] = Field(default_factory=dict)
    description: str = Field(default="", max_length=300)


class CustomHookDeleteRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    hook_id: str = Field(..., min_length=4, max_length=40)


class CustomHookRunRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    sid: str = Field(..., min_length=3, max_length=3)
    activity: Literal["backup", "restore"] = "backup"
    phase: Literal["pre", "post"] = "pre"
    hook_id: str = Field(..., min_length=4, max_length=40)
    runtime_env: dict[str, str] = Field(default_factory=dict)
    user_confirmed: bool = False
    dry_run: bool = True


class GovernanceUpdateRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    organization_domain: str = Field(default="", max_length=120)
    autonomy_ceiling: Literal["L1", "L2"] = "L1"
    require_dual_approval_l4: bool = False
    require_mfa_for_restore: bool = False
    require_mfa_for_approval_signoff: bool = False
    restore_approval_ttl_minutes: int = Field(default=30, ge=5, le=1440)
    require_change_ticket_l3_l4: bool = False
    change_freeze_active: bool = False
    change_freeze_reason: str = Field(default="", max_length=300)
    change_freeze_until_utc: str = Field(default="", max_length=64)
    min_rpo_hours_prod: int = Field(default=24, ge=1, le=720)
    min_log_rpo_minutes_prod: int = Field(default=60, ge=5, le=1440)
    allow_l2_actions: list[str] = Field(default_factory=list, max_length=20)


class DualApprovalCreateRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    action_name: str = Field(..., min_length=2, max_length=80)
    target_sid: str = Field(..., min_length=3, max_length=3)
    target_summary: str = Field(default="", max_length=300)
    plan_hash: str = Field(default="", max_length=64)
    change_ticket: str = Field(default="", max_length=32)


class DualApprovalReviewRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    approval_id: str = Field(..., min_length=4, max_length=40)
    decision: Literal["approved", "rejected"]
    note: str = Field(default="", max_length=300)
    mfa_code: str = Field(default="", max_length=12)
    mfa_challenge_id: str = Field(default="", max_length=1024)


class SidOwnersUpsertRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    sid: str = Field(..., min_length=3, max_length=3)
    owner_email: str = Field(..., min_length=5, max_length=160)
    subowner_email: str = Field(default="", max_length=160)
    organization_domain: str = Field(default="", max_length=120)


class RestoreMfaEmailDispatchRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    target_sid: str = Field(..., min_length=3, max_length=3)
    restore_plan_hash: str = Field(default="", max_length=64)
    recovery_summary: str = Field(default="", max_length=300)
    change_ticket: str = Field(default="", max_length=32)


class MfaEnrollRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)


class MfaConfirmRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    code: str = Field(..., pattern=r"^\d{6}$")


class MfaChallengeRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    purpose: Literal["restore_execute", "approval_signoff"] = "restore_execute"
    target_sid: str = Field(default="", max_length=8)
    plan_hash: str = Field(default="", max_length=64)


class EnterpriseAuditRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    sid: str = Field(default="", max_length=8)
    databases: list[dict[str, Any]] = Field(default_factory=list, max_length=200)


class EnterpriseDrDrillPlanRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    sid: str = Field(..., min_length=3, max_length=3)
    drill_vpc: str = Field(..., min_length=2, max_length=80)
    drill_subnet: str = Field(..., min_length=2, max_length=80)
    drill_zone: str = Field(default="", max_length=40)
    vm_hostname: str = Field(default="", max_length=80)
    source_snapshot_name: str = Field(default="latest", max_length=80)
    production_subnet: str = Field(default="", max_length=80)
    ttl_minutes: int = Field(default=90, ge=30, le=240)


class RbacBindingUpsertRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    subject_type: Literal["user", "group", "serviceAccount", "domain"] = "user"
    subject: str = Field(..., min_length=3, max_length=160)
    roles: list[str] = Field(..., min_length=1, max_length=7)
    projects: list[str] = Field(default_factory=lambda: ["*"], max_length=20)
    sids: list[str] = Field(default_factory=lambda: ["*"], max_length=30)
    expires_at_utc: str = Field(default="", max_length=64)
    note: str = Field(default="", max_length=240)
    binding_id: str = Field(default="", max_length=40)


class RbacBindingRevokeRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    binding_id: str = Field(..., min_length=3, max_length=40)


class RbacIamSnippetRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    subject_type: Literal["user", "group", "serviceAccount", "domain"] = "user"
    subject: str = Field(..., min_length=3, max_length=160)
    role_id: str = Field(..., min_length=3, max_length=64)
    sids: list[str] = Field(default_factory=lambda: ["*"], max_length=30)
    expires_at_utc: str = Field(default="", max_length=64)


class RbacCheckRequest(_StrictModel):
    gcp_project_id: str = Field(default="", max_length=64)
    subject_email: str = Field(..., min_length=3, max_length=160)
    permission: str = Field(..., min_length=3, max_length=80)
    sid: str = Field(default="", max_length=8)


# ---------------------------------------------------------------------------
# App Factory
# ---------------------------------------------------------------------------


def _read_session_cookie(request: Request) -> str | None:
    return request.cookies.get(HOST_SESSION_COOKIE_NAME) or request.cookies.get(
        SESSION_COOKIE_NAME
    )


def _set_session_cookie(response: Response, request: Request, session_id: str) -> None:
    """Attach hardened session cookie (__Host- over HTTPS/Cloud Run, HttpOnly, SameSite=Strict)."""
    is_https = (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
        or is_cloud_iap_auth_mode()
    )
    cookie_name = HOST_SESSION_COOKIE_NAME if is_https else SESSION_COOKIE_NAME
    response.set_cookie(
        key=cookie_name,
        value=session_id,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="strict",
        secure=is_https,
        path="/",
    )


class _DismissedAlertStore:
    """Thread-safe per-user store for dismissed alert dedupe keys surviving session rotation."""

    def __init__(self, max_users: int = 256, max_keys_per_user: int = 200) -> None:
        self._lock = threading.Lock()
        self._max_users = max_users
        self._max_keys = max_keys_per_user
        self._by_user: dict[str, set[str]] = {}

    def get(self, user_key: str) -> set[str]:
        uk = (user_key or "").strip().lower()
        if not uk:
            return set()
        with self._lock:
            return set(self._by_user.get(uk, set()))

    def add(self, user_key: str, keys: set[str] | list[str]) -> set[str]:
        uk = (user_key or "").strip().lower()
        if not uk:
            return set()
        with self._lock:
            if uk not in self._by_user and len(self._by_user) >= self._max_users:
                oldest = next(iter(self._by_user))
                del self._by_user[oldest]
            cur = self._by_user.setdefault(uk, set())
            for raw_k in keys:
                k = str(raw_k).strip()[:160]
                if k and _SAFE_DISMISS_KEY_RE.match(k):
                    cur.add(k)
            if len(cur) > self._max_keys:
                self._by_user[uk] = set(sorted(cur)[-self._max_keys :])
            return set(self._by_user[uk])

    def clear(self) -> None:
        with self._lock:
            self._by_user.clear()


def _read_dismissed_cookie(request: Request) -> set[str]:
    """Read server-managed dismissed alert keys from hardened HttpOnly cookie (Base64URL or legacy pipe format)."""
    from urllib.parse import unquote

    raw = (
        request.cookies.get(HOST_DISMISSED_COOKIE_NAME)
        or request.cookies.get(DISMISSED_COOKIE_NAME)
        or ""
    ).strip()
    if not raw:
        return set()
    out: set[str] = set()
    # Primary format: Base64URL-encoded JSON array (strictly [A-Za-z0-9_-] cookie value)
    try:
        pad = "=" * (-len(raw) % 4)
        decoded = base64.urlsafe_b64decode((raw + pad).encode("ascii")).decode("utf-8")
        parsed = json.loads(decoded)
        if isinstance(parsed, list):
            for item in parsed:
                k = str(item).strip()
                if k and _SAFE_DISMISS_KEY_RE.match(k):
                    out.add(k)
                if len(out) >= 40:
                    break
            return out
    except Exception:
        pass
    # Legacy fallback: pipe-separated URL-encoded keys
    for part in raw.split("|"):
        k = unquote(part).strip()
        if k and _SAFE_DISMISS_KEY_RE.match(k):
            out.add(k)
        if len(out) >= 40:
            break
    return out


def _set_dismissed_cookie(response: Response, request: Request, keys: set[str]) -> None:
    """Persist dismissed non-sensitive alert dedupe keys across reloads/Cloud Run restarts via Base64URL HttpOnly cookie."""
    is_https = (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
        or is_cloud_iap_auth_mode()
    )
    cookie_name = HOST_DISMISSED_COOKIE_NAME if is_https else DISMISSED_COOKIE_NAME
    clean = [k for k in sorted(keys)[-40:] if _SAFE_DISMISS_KEY_RE.match(k)]
    # Ensure Base64URL payload stays well under browser 4KB cookie limit
    while clean:
        payload = json.dumps(clean, separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        if len(b64) <= 3400:
            break
        clean = clean[1:]
    else:
        b64 = ""
    response.set_cookie(
        key=cookie_name,
        value=b64,
        max_age=30 * 86400,
        httponly=True,
        samesite="lax",
        secure=is_https,
        path="/",
    )


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


def _merge_saved_configs_into_backup_status(
    status_res: dict[str, Any],
    saved_configs: list[dict[str, Any]],
    *,
    gcp_project_id: str,
    sid_filter: str = "",
    vm_hostname: str = "",
) -> dict[str, Any]:
    """Ensure every saved database configuration (including HANA SYSTEMDB + tenant DBs) appears in Tab 2 Backup Status."""
    proj = gcp_project_id.strip()
    if not proj or not saved_configs:
        return status_res

    wanted_sids = {
        s.strip().upper()
        for s in re.split(r"[,;\s]+", sid_filter.strip())
        if s.strip()
    }
    host_filter = vm_hostname.strip().lower()

    matching_configs: list[dict[str, Any]] = []
    for rec in saved_configs:
        if str(rec.get("gcp_project_id", "")).strip() != proj:
            continue
        r_sid = str(rec.get("sid", "")).strip().upper()
        if wanted_sids and r_sid not in wanted_sids:
            continue
        cfg = rec.get("config") or {}
        if host_filter:
            hosts_in_cfg = {
                str(cfg.get("vm_hostname", "")).strip().lower(),
                str(cfg.get("secondary_vm_hostname", "")).strip().lower(),
            }
            if host_filter not in hosts_in_cfg:
                continue
        matching_configs.append(rec)

    if not matching_configs:
        return status_res

    discovered_sids: list[dict[str, Any]] = [
        dict(t)
        for t in (status_res.get("discovered_sids") or [])
        if isinstance(t, dict)
    ]
    db_rows: list[dict[str, Any]] = [
        dict(r) for r in (status_res.get("databases") or []) if isinstance(r, dict)
    ]

    topo_by_sid: dict[str, dict[str, Any]] = {
        str(t.get("sid", "")).strip().upper(): t for t in discovered_sids if t.get("sid")
    }
    existing_keys: set[tuple[str, str]] = {
        (
            str(r.get("sid", "")).strip().upper(),
            str(r.get("database", "")).strip().upper(),
        )
        for r in db_rows
    }

    for rec in matching_configs:
        sid_u = str(rec.get("sid", "")).strip().upper()
        if not sid_u:
            continue
        cfg = rec.get("config") or {}
        eng_id = normalize_engine_id(
            str(rec.get("db_engine") or cfg.get("db_engine") or "hana")
        )
        db_type = engine_display_name(eng_id)
        strategy = str(
            cfg.get("backup_strategy")
            or ("native_disk_gcs_purge" if eng_id != "hana" else "backint_full_and_log")
        )
        bucket_name = str(cfg.get("bucket_name") or "").strip().removeprefix("gs://")
        saved_status = str(rec.get("status") or "saved")
        p_host = str(cfg.get("vm_hostname") or "").strip().lower()
        s_host = str(cfg.get("secondary_vm_hostname") or "").strip().lower()
        raw_tenants = [
            str(t).strip().upper()
            for t in (rec.get("tenants") or [])
            if str(t).strip()
        ]
        if eng_id == "hana":
            expected_dbs = ordered_hana_databases(
                sid_u, raw_tenants or ["SYSTEMDB", sid_u]
            )
        else:
            expected_dbs = raw_tenants or [sid_u]

        strategy_label = STRATEGY_DISPLAY_LABELS.get(strategy, strategy)
        is_opt_d = strategy == "native_disk_gcs_purge" or eng_id != "hana"
        uses_snap = strategy in {
            "hybrid_weekly_backint_daily_snapshot_log",
            "daily_snapshot_and_backint_log",
        }
        strategy_dest = (
            "GCS_STAGED_PURGED"
            if is_opt_d
            else ("SNAPSHOT + BACKINT" if uses_snap else "BACKINT")
        )

        # Annotate existing live rows with saved configuration context
        for row in db_rows:
            if str(row.get("sid", "")).strip().upper() == sid_u:
                row.setdefault("gcp_project_id", proj)
                row.setdefault("engine_id", eng_id)
                row["configured_strategy"] = strategy
                row["configured_strategy_label"] = strategy_label
                row["configured_bucket"] = bucket_name
                row["saved_config_status"] = saved_status
                row["destination"] = strategy_dest

        live_topo = topo_by_sid.get(sid_u)
        if live_topo is None:
            live_topo = {
                "sid": sid_u,
                "gcp_project_id": proj,
                "db_engine": db_type,
                "engine_id": eng_id,
                "instance_number": str(cfg.get("instance_number") or "00"),
                "tenants": expected_dbs,
                "deployment_type": "HA" if s_host else "STANDALONE",
                "cluster_health": "CONFIGURED",
                "hsr_mode": "sync" if s_host else "none",
                "hsr_status": "CONFIGURED" if s_host else "STANDALONE",
                "primary_node": p_host,
                "primary_zone": "",
                "secondary_nodes": [{"hostname": s_host, "zone": ""}] if s_host else [],
                "source": "saved_config",
            }
            discovered_sids.append(live_topo)
            topo_by_sid[sid_u] = live_topo
        else:
            merged_tenants = list(live_topo.get("tenants") or [])
            for db_n in expected_dbs:
                if db_n not in merged_tenants:
                    merged_tenants.append(db_n)
            live_topo["tenants"] = (
                ordered_hana_databases(sid_u, merged_tenants)
                if eng_id == "hana"
                else merged_tenants
            )

        row_primary = str(live_topo.get("primary_node") or p_host)
        row_zone = str(live_topo.get("primary_zone") or "")
        row_health = str(live_topo.get("cluster_health") or "CONFIGURED")

        for db_name in expected_dbs:
            if (sid_u, db_name) in existing_keys:
                continue
            existing_keys.add((sid_u, db_name))
            role_val = (
                "SYSTEMDB"
                if (eng_id == "hana" and db_name == "SYSTEMDB")
                else ("TENANT" if eng_id == "hana" else "DATABASE")
            )
            db_rows.append(
                {
                    "sid": sid_u,
                    "gcp_project_id": proj,
                    "database": db_name,
                    "database_type": db_type,
                    "engine_id": eng_id,
                    "backup_mechanism": (
                        "native_stage_gcs_purge" if is_opt_d else "backint_and_snapshot"
                    ),
                    "role": role_val,
                    "primary_node": row_primary,
                    "primary_zone": row_zone,
                    "cluster_health": row_health,
                    "last_full_type": "none_recorded",
                    "last_full_state": "no_backup",
                    "last_full_start_utc": "",
                    "last_full_end_utc": "",
                    "last_full_failed_utc": "",
                    "last_full_failed_type": "",
                    "last_full_failed_state": "",
                    "full_backup_actively_failing": False,
                    "last_log_state": "no_log_backup"
                    if eng_id == "hana"
                    else "not_applicable",
                    "last_log_time_utc": "",
                    "last_log_failed_utc": "",
                    "last_log_failed_state": "",
                    "log_backup_actively_failing": False,
                    "destination": strategy_dest,
                    "configured_strategy": strategy,
                    "configured_strategy_label": strategy_label,
                    "configured_bucket": bucket_name,
                    "saved_config_status": saved_status,
                    "message": (
                        "Identified from saved configuration; ready for ad-hoc or scheduled backup."
                    ),
                }
            )

    out = dict(status_res)
    out["gcp_project_id"] = proj
    out["discovered_sids"] = discovered_sids
    out["databases"] = db_rows
    out["saved_configs_merged"] = True
    if db_rows and out.get("status") != "success":
        out["status"] = "success"
        out.pop("error", None)
        out.setdefault(
            "checked_at_utc",
            datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        )
    return out


def _discover_databases_for_saved_config(
    *,
    gcp_project_id: str,
    sid: str,
    db_engine: str,
    vm_hostname: str,
    secondary_vm_hostname: str,
    tool_context: Any,
    initiated_by: str = "",
    audit_id: str = "",
) -> dict[str, Any]:
    """Log into / query the target database on config save to identify all databases (e.g., SYSTEMDB + tenant DBs for HANA)."""
    proj = gcp_project_id.strip()
    sid_u = sid.strip().upper()
    eng_id = normalize_engine_id(db_engine)
    host_v = vm_hostname.strip().lower()
    sec_v = secondary_vm_hostname.strip().lower()

    discovered_dbs: list[str] = []
    resolved_primary = host_v
    resolved_secondary = sec_v
    discovery_source = "saved_config_default"
    refresh_dispatched = False

    def _extract_from_telemetry_rec(rec: dict[str, Any]) -> None:
        nonlocal discovered_dbs, resolved_primary, resolved_secondary, discovery_source
        dbs_raw = [
            str(d.get("database") or "").strip().upper()
            for d in (rec.get("databases") or [])
            if isinstance(d, dict) and str(d.get("database") or "").strip()
        ]
        if dbs_raw:
            discovered_dbs = (
                ordered_hana_databases(sid_u, dbs_raw)
                if eng_id == "hana"
                else list(dict.fromkeys(dbs_raw))
            )
            discovery_source = "live_db_telemetry"
        p_h = str(rec.get("vm_hostname") or "").strip().lower()
        if p_h and not resolved_primary:
            resolved_primary = p_h
        if not resolved_secondary:
            for sn in rec.get("secondary_nodes") or []:
                if isinstance(sn, dict) and str(sn.get("hostname") or "").strip():
                    resolved_secondary = str(sn["hostname"]).strip().lower()
                    break

    in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST"))
    if is_cloud_zero_ssh_mode():
        # 1. Request immediate live DB login & catalog scan from the outbound VM agent (Zero-SSH Pub/Sub)
        try:
            publish_backup_action_pubsub(
                gcp_project_id=proj,
                sid=sid_u,
                action="refresh_telemetry",
                payload={"reason": "config_saved_db_discovery", "db_engine": eng_id},
                initiated_by=initiated_by,
                audit_id=audit_id,
            )
            refresh_dispatched = True
        except Exception:
            refresh_dispatched = False

        # 2. Query live DB inventory emitted by the VM agent (M_DATABASES -> SYSTEMDB + all tenants)
        try:
            tel = fetch_fleet_telemetry_from_cloud_logging(
                gcp_project_id=proj, sid_filter=sid_u
            )
            recs = (
                tel.get("records_by_sid") or {} if tel.get("status") == "success" else {}
            )
            if sid_u in recs:
                _extract_from_telemetry_rec(recs[sid_u])
            elif refresh_dispatched and not in_pytest:
                # Give a newly onboarded VM agent a brief moment to emit its immediate refresh
                time.sleep(2.5)
                tel2 = fetch_fleet_telemetry_from_cloud_logging(
                    gcp_project_id=proj, sid_filter=sid_u
                )
                recs2 = (
                    tel2.get("records_by_sid") or {}
                    if tel2.get("status") == "success"
                    else {}
                )
                if sid_u in recs2:
                    _extract_from_telemetry_rec(recs2[sid_u])
        except Exception:
            pass

        # 3. Optional direct TLS fallback if enabled & telemetry not yet available
        if (
            not discovered_dbs
            and eng_id == "hana"
            and host_v
            and is_direct_tls_fallback_enabled()
            and not in_pytest
        ):
            try:
                disc = discover_hana_topology(
                    gcp_project_id=proj,
                    vm_hostname=host_v,
                    secondary_vm_hostname=sec_v,
                    dry_run=False,
                    mock_cluster_state="healthy",
                    tool_context=tool_context,
                )
                for topo in disc.get("discovered_sids") or []:
                    if str(topo.get("sid", "")).upper() == sid_u:
                        t_dbs = [
                            str(t).strip().upper()
                            for t in (topo.get("tenants") or [])
                            if str(t).strip()
                        ]
                        if t_dbs:
                            discovered_dbs = ordered_hana_databases(sid_u, t_dbs)
                            discovery_source = "live_db_tls_sql"
                        break
            except Exception:
                pass
    elif not in_pytest and eng_id == "hana" and host_v:
        try:
            disc = discover_hana_topology(
                gcp_project_id=proj,
                vm_hostname=host_v,
                secondary_vm_hostname=sec_v,
                dry_run=False,
                mock_cluster_state="healthy",
                tool_context=tool_context,
            )
            for topo in disc.get("discovered_sids") or []:
                if str(topo.get("sid", "")).upper() == sid_u:
                    t_dbs = [
                        str(t).strip().upper()
                        for t in (topo.get("tenants") or [])
                        if str(t).strip()
                    ]
                    if t_dbs:
                        discovered_dbs = ordered_hana_databases(sid_u, t_dbs)
                        discovery_source = "live_db_query"
                    break
        except Exception:
            pass

    if not discovered_dbs:
        discovered_dbs = (
            ordered_hana_databases(sid_u, ["SYSTEMDB", sid_u])
            if eng_id == "hana"
            else [sid_u]
        )

    return {
        "discovered_databases": discovered_dbs,
        "discovery_source": discovery_source,
        "telemetry_refresh_dispatched": refresh_dispatched,
        "primary_node": resolved_primary,
        "secondary_node": resolved_secondary,
    }


def _build_backup_status_with_saved(
    *,
    gcp_project_id: str,
    config_store: _SavedConfigStore,
    tool_context: Any,
    vm_hostname: str = "",
    secondary_vm_hostname: str = "",
    hdbuserstore_key: str = "",
    sid_filter: str = "",
    dry_run: bool = False,
) -> dict[str, Any]:
    """Query live backup status (when available) and merge all saved database configurations for Tab 2."""
    in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST"))
    if dry_run or is_cloud_zero_ssh_mode() or not in_pytest:
        try:
            live_res = get_all_databases_backup_status(
                gcp_project_id=gcp_project_id,
                vm_hostname=vm_hostname,
                secondary_vm_hostname=secondary_vm_hostname,
                hdbuserstore_key=hdbuserstore_key,
                dry_run=dry_run,
                tool_context=tool_context,
                sid_filter=sid_filter,
            )
        except Exception:
            live_res = {
                "status": "not_found",
                "gcp_project_id": gcp_project_id,
                "discovered_sids": [],
                "databases": [],
            }
    else:
        live_res = {
            "status": "not_found",
            "gcp_project_id": gcp_project_id,
            "discovered_sids": [],
            "databases": [],
        }
    return _merge_saved_configs_into_backup_status(
        live_res,
        config_store.list_all(),
        gcp_project_id=gcp_project_id,
        sid_filter=sid_filter,
        vm_hostname=vm_hostname,
    )


def create_dashboard_app(enable_disk_config_store: bool = True) -> FastAPI:
    """Create the hardened unified Cloud Run app (Dashboard UI + Gemini Enterprise A2A)."""
    serve_mode = os.environ.get("SERVE_MODE", "unified").strip().lower()
    if serve_mode not in {"unified", "dashboard", "a2a"}:
        serve_mode = "unified"

    session_store = _SessionStore()
    dismissed_store = _DismissedAlertStore()
    rate_limiter = _RateLimiter()
    config_store = _SavedConfigStore(enable_disk=enable_disk_config_store)
    bg_restore_tasks: set[asyncio.Task[None]] = set()
    adk_session_service = InMemorySessionService()
    adk_runner = Runner(
        agent=root_agent,
        app_name="app",
        session_service=adk_session_service,
        auto_create_session=True,
    )

    @contextlib.asynccontextmanager
    async def _lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        if serve_mode in {"unified", "a2a"}:
            await attach_a2a_routes(
                app_instance,
                agent=root_agent,
                runner=adk_runner,
                task_store=InMemoryTaskStore(),
                rpc_path="/a2a/app",
            )
        yield

    api = FastAPI(
        title="SAP Backup & Recovery Unified Operations Hub (HANA + Non-HANA)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    # GZip compression reduces 718 KB static JS/CSS/HTML & large JSON status payloads by ~80%
    api.add_middleware(GZipMiddleware, minimum_size=500)
    api.state.session_store = session_store
    api.state.dismissed_store = dismissed_store
    api.state.rate_limiter = rate_limiter
    api.state.config_store = config_store
    api.state.serve_mode = serve_mode

    @api.middleware("http")
    async def security_headers_and_rate_limit(
        request: Request, call_next: Any
    ) -> Response:
        path = request.url.path
        audit_id = generate_audit_id()
        from app.observability import get_current_trace_id

        trace_id = get_current_trace_id(
            fallback_hex=str(request.headers.get("x-cloud-trace-context", "")).split("/")[0]
        )
        request.state.audit_id = audit_id
        request.state.trace_id = trace_id
        request.state.audit_actor = None
        t0 = time.monotonic()

        should_audit = path == "/" or (
            path.startswith("/api/") and path != "/api/health"
        )
        req_params: dict[str, Any] = {}
        if should_audit:
            if request.query_params:
                req_params.update(dict(request.query_params))
            if request.method != "GET":
                try:
                    raw_req = await request.body()
                    if raw_req and len(raw_req) <= 65536:
                        parsed_req = json.loads(raw_req.decode("utf-8"))
                        if isinstance(parsed_req, dict):
                            req_params.update(parsed_req)
                except Exception:
                    pass

        def _emit_audit(resp_obj: Response, resp_summary: dict[str, Any]) -> None:
            if not should_audit:
                return
            # Avoid flooding Cloud Logging with identical 2-second polling ticks while keeping errors/denials/completions
            if (
                path in {"/api/backup/jobs", "/api/restore/jobs"}
                and resp_obj.status_code == 200
            ):
                ov = str(resp_summary.get("overall_state") or "").lower()
                if ov not in {"succeeded", "failed"}:
                    return
            actor = getattr(request.state, "audit_actor", None)
            if not isinstance(actor, dict):
                # Fall back to session cookie lookup if endpoint exited before require_session
                cookie_sid = _read_session_cookie(request)
                fallback_sess = session_store.get(cookie_sid)
                if fallback_sess is not None:
                    actor = {
                        "email": fallback_sess.user_email,
                        "sub": fallback_sess.user_sub,
                        "role": fallback_sess.role,
                        "auth_mode": fallback_sess.auth_mode,
                        "session_id_hash": hash_session_id(fallback_sess.session_id),
                    }
                else:
                    actor = {
                        "email": "unauthenticated",
                        "sub": "",
                        "role": "anonymous",
                        "auth_mode": (
                            "cloud_iap"
                            if is_cloud_iap_auth_mode()
                            else "local_loopback"
                        ),
                        "session_id_hash": "",
                    }
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            record_console_audit_event(
                audit_id=audit_id,
                gcp_project_id=_resolve_default_project_id(),
                actor_email=str(actor.get("email") or "unauthenticated"),
                actor_sub=str(actor.get("sub") or ""),
                actor_role=str(actor.get("role") or "anonymous"),
                auth_mode=str(actor.get("auth_mode") or "unknown"),
                session_id_hash=str(actor.get("session_id_hash") or ""),
                http_method=request.method,
                http_path=path,
                http_status=resp_obj.status_code,
                duration_ms=elapsed_ms,
                source_ip=_client_ip(request),
                user_agent=request.headers.get("user-agent", ""),
                request_params=req_params,
                response_summary=resp_summary,
            )

        if serve_mode == "a2a" and not (
            path == "/api/health" or path.startswith("/a2a/")
        ):
            return JSONResponse(
                status_code=404,
                content={"status": "not_found", "error": "A2A endpoint only."},
                headers={
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Cache-Control": "no-store, max-age=0",
                },
            )
        if path.startswith("/api/") and path != "/api/health":
            is_write = request.method != "GET"
            limit = RATE_LIMIT_WRITE_MAX if is_write else RATE_LIMIT_READ_MAX
            bucket = "write" if is_write else "read"
            allowed, retry_after = rate_limiter.check(
                _client_ip(request), bucket, limit
            )
            if not allowed:
                rl_resp = JSONResponse(
                    status_code=429,
                    content={
                        "status": "rate_limited",
                        "error": "Too many requests. Please wait before retrying.",
                    },
                    headers={
                        "Retry-After": str(retry_after),
                        "Cache-Control": "no-store, max-age=0",
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                        "Content-Security-Policy": CSP_HEADER,
                        "X-Audit-Id": audit_id,
                    },
                )
                _emit_audit(
                    rl_resp,
                    {"status": "rate_limited", "error": "Rate limit exceeded."},
                )
                return rl_resp

        response: Response = await call_next(request)
        resp_summary: dict[str, Any] = {}
        ctype = response.headers.get("content-type", "").lower()
        if should_audit and path.startswith("/api/") and "application/json" in ctype:
            body_chunks = [chunk async for chunk in response.body_iterator]
            raw_bytes = b"".join(body_chunks)
            try:
                parsed_resp = json.loads(raw_bytes.decode("utf-8"))
                if isinstance(parsed_resp, dict):
                    for fld in (
                        "status",
                        "error",
                        "detail",
                        "message",
                        "plan_hash",
                        "restore_plan_hash",
                        "restore_job_id",
                        "message_id",
                        "sid",
                        "target_sid",
                        "target_tenant_db",
                        "target_primary_node",
                        "gcp_project_id",
                        "overall_state",
                    ):
                        if fld in parsed_resp:
                            resp_summary[fld] = parsed_resp[fld]
            except Exception:
                pass
            rebuilt = Response(
                content=raw_bytes,
                status_code=response.status_code,
                media_type=response.media_type,
            )
            rebuilt.raw_headers = [
                (k, v)
                for k, v in response.headers.raw
                if k.lower() != b"content-length"
            ] + [(b"content-length", str(len(raw_bytes)).encode("ascii"))]
            response = rebuilt

        response.headers["Content-Security-Policy"] = CSP_HEADER
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Audit-Id"] = audit_id
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        _emit_audit(response, resp_summary)
        return response

    @api.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        # Log sanitized diagnostic server-side; never expose stack traces to clients.
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "error": "An internal error occurred while processing the request.",
            },
            headers={
                "Cache-Control": "no-store, max-age=0",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": CSP_HEADER,
            },
        )

    def _set_request_actor(
        request: Request,
        *,
        email: str,
        sub: str = "",
        role: str = "viewer",
        auth_mode: str = "cloud_iap",
        session_id: str | None = None,
    ) -> None:
        request.state.audit_actor = {
            "email": email,
            "sub": sub,
            "role": role,
            "auth_mode": auth_mode,
            "session_id_hash": hash_session_id(session_id),
        }

    def _resolve_session_authz(
        sess: _DashboardSession, gcp_project_id: str = ""
    ) -> dict[str, Any]:
        proj = str(gcp_project_id or "").strip() or _resolve_default_project_id()
        authz = resolve_actor_authorization(
            actor_email=sess.user_email,
            gcp_project_id=proj,
            bootstrap_super_emails=_resolve_operator_emails(),
            is_local_dev=sess.auth_mode == "local_loopback",
        )
        sess.role = "operator" if authz.get("legacy_role") == "operator" else "viewer"
        sess.tool_state["_actor_authz"] = authz
        return authz

    def _tool_ctx_with_audit(
        request: Request, sess: _DashboardSession, gcp_project_id: str = ""
    ) -> _SessionToolContext:
        authz = _resolve_session_authz(sess, gcp_project_id)
        sess.tool_state["_audit_context"] = {
            "actor_email": sess.user_email,
            "actor_sub": sess.user_sub,
            "actor_role": ",".join(authz.get("roles") or [sess.role]),
            "audit_id": str(getattr(request.state, "audit_id", "")),
        }
        sess.tool_state["verified_actor"] = sess.user_email
        pub_url = os.environ.get("DASHBOARD_PUBLIC_URL", "").strip()
        if not pub_url:
            base = str(request.base_url).rstrip("/")
            if (
                request.headers.get("x-forwarded-proto", "").lower() == "https"
                and base.startswith("http://")
            ):
                base = "https://" + base[len("http://") :]
            pub_url = base
        sess.tool_state["dashboard_base_url"] = pub_url
        return _SessionToolContext(sess.tool_state)

    def _authenticate_cloud_iap(
        request: Request,
    ) -> tuple[str, str, Literal["viewer", "operator"]]:
        expected_aud = os.environ.get("IAP_EXPECTED_AUDIENCE", "").strip()
        jwt_token = request.headers.get(IAP_JWT_HEADER, "")
        identity = verify_cloud_iap_jwt(jwt_token, expected_aud)
        email = identity["email"]
        sub = str(identity.get("sub") or "")
        authz = resolve_actor_authorization(
            actor_email=email,
            gcp_project_id=_resolve_default_project_id(),
            bootstrap_super_emails=_resolve_operator_emails(),
            is_local_dev=False,
        )
        role: Literal["viewer", "operator"] = (
            "operator" if authz.get("legacy_role") == "operator" else "viewer"
        )
        _set_request_actor(
            request,
            email=email,
            sub=sub,
            role=",".join(authz.get("roles") or [role]),
            auth_mode="cloud_iap",
        )
        return email, sub, role

    def require_session(request: Request) -> _DashboardSession:
        sid = _read_session_cookie(request)
        sess = session_store.get(sid)
        if is_cloud_iap_auth_mode():
            email, sub, role = _authenticate_cloud_iap(request)
            if (
                sess is None
                or sess.user_email != email
                or sess.auth_mode != "cloud_iap"
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Valid Cloud IAP session required. Reload the dashboard to establish a session.",
                )
            sess.role = role
            sess.user_sub = sub or sess.user_sub
            _set_request_actor(
                request,
                email=sess.user_email,
                sub=sess.user_sub,
                role=sess.role,
                auth_mode=sess.auth_mode,
                session_id=sess.session_id,
            )
            return sess
        if sess is None:
            raise HTTPException(
                status_code=401,
                detail="Authentication required. Reload the dashboard or start a new session.",
            )
        _set_request_actor(
            request,
            email=sess.user_email,
            sub=sess.user_sub,
            role=sess.role,
            auth_mode=sess.auth_mode,
            session_id=sess.session_id,
        )
        return sess

    def require_csrf_session(request: Request) -> _DashboardSession:
        sess = require_session(request)
        token = request.headers.get("x-csrf-token", "")
        if not token or not hmac.compare_digest(token, sess.csrf_token):
            raise HTTPException(
                status_code=403,
                detail="Invalid or missing CSRF token.",
            )
        return sess

    def require_permission(
        request: Request,
        permission: str,
        *,
        gcp_project_id: str = "",
        sid: str = "",
        require_csrf: bool = True,
    ) -> tuple[_DashboardSession, dict[str, Any]]:
        sess = (
            require_csrf_session(request)
            if require_csrf
            else require_session(request)
        )
        authz = _resolve_session_authz(sess, gcp_project_id)
        decision = check_permission(
            authz,
            permission,
            gcp_project_id=gcp_project_id,
            sid=sid,
        )
        if not decision.get("allowed", False):
            raise HTTPException(
                status_code=403,
                detail=str(
                    decision.get("reason")
                    or f"Access denied: missing permission '{permission}'."
                ),
            )
        return sess, authz

    def require_operator_session(request: Request) -> _DashboardSession:
        sess = require_csrf_session(request)
        authz = _resolve_session_authz(sess)
        if authz.get("legacy_role") != "operator":
            raise HTTPException(
                status_code=403,
                detail="Operator role required for mutating backup/recovery actions.",
            )
        return sess

    def _reject_if_secret(payload: dict[str, Any]) -> None:
        err = contains_secret_material(payload)
        if err:
            raise HTTPException(status_code=400, detail=err)

    # ------------------------------------------------------------------
    # Static Frontend Shell & Allow-listed Assets (mtime-cached + immutable ?v= cache)
    # ------------------------------------------------------------------

    _asset_ver_cache: dict[str, tuple[float, str]] = {}
    _index_html_cache: dict[str, Any] = {"sig": "", "html": ""}

    def _asset_version(asset_name: str) -> str:
        fp = (STATIC_DIR / asset_name).resolve()
        if fp.is_relative_to(STATIC_DIR) and fp.is_file():
            mtime = fp.stat().st_mtime
            cached = _asset_ver_cache.get(asset_name)
            if cached and cached[0] == mtime:
                return cached[1]
            digest = hashlib.sha256(fp.read_bytes()).hexdigest()[:10]
            _asset_ver_cache[asset_name] = (mtime, digest)
            return digest
        return "1"

    @api.get("/")
    async def serve_index(request: Request) -> Response:
        index_path = (STATIC_DIR / "index.html").resolve()
        if not index_path.is_relative_to(STATIC_DIR) or not index_path.is_file():
            raise HTTPException(status_code=404, detail="Dashboard UI not found.")
        css_v = _asset_version("styles.css")
        js_v = _asset_version("app.js")
        cache_sig = f"{index_path.stat().st_mtime}:{css_v}:{js_v}"
        if _index_html_cache["sig"] == cache_sig and _index_html_cache["html"]:
            html_body = _index_html_cache["html"]
        else:
            html_body = (
                index_path.read_text(encoding="utf-8")
                .replace('href="/static/styles.css"', f'href="/static/styles.css?v={css_v}"')
                .replace('src="/static/app.js"', f'src="/static/app.js?v={js_v}"')
            )
            _index_html_cache["sig"] = cache_sig
            _index_html_cache["html"] = html_body
        resp = HTMLResponse(
            content=html_body,
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
            },
        )
        existing = session_store.get(_read_session_cookie(request))
        if is_cloud_iap_auth_mode():
            email, sub, role = _authenticate_cloud_iap(request)
            if (
                existing is None
                or existing.user_email != email
                or existing.auth_mode != "cloud_iap"
            ):
                new_sess = session_store.create(
                    user_email=email, user_sub=sub, role=role, auth_mode="cloud_iap"
                )
                seeded = dismissed_store.add(
                    email, dismissed_store.get(email) | _read_dismissed_cookie(request)
                )
                new_sess.tool_state["dismissed_alert_keys"] = seeded
                _set_session_cookie(resp, request, new_sess.session_id)
                _set_request_actor(
                    request,
                    email=email,
                    sub=sub,
                    role=role,
                    auth_mode="cloud_iap",
                    session_id=new_sess.session_id,
                )
                logger.info(
                    "serve_index: reused_session=False seeded_dismissed=%d",
                    len(seeded),
                )
            else:
                _set_request_actor(
                    request,
                    email=existing.user_email,
                    sub=sub or existing.user_sub,
                    role=role,
                    auth_mode="cloud_iap",
                    session_id=existing.session_id,
                )
            return resp
        if existing is None:
            # TODO(security): Local loopback auto-session for developer Cloudtop only.
            # Disabled automatically whenever K_SERVICE or DASHBOARD_AUTH_MODE=cloud_iap is set.
            new_sess = session_store.create(
                user_email="local-operator",
                role="operator",
                auth_mode="local_loopback",
            )
            seeded = dismissed_store.add(
                "local-operator",
                dismissed_store.get("local-operator") | _read_dismissed_cookie(request),
            )
            new_sess.tool_state["dismissed_alert_keys"] = seeded
            _set_session_cookie(resp, request, new_sess.session_id)
            _set_request_actor(
                request,
                email=new_sess.user_email,
                role=new_sess.role,
                auth_mode=new_sess.auth_mode,
                session_id=new_sess.session_id,
            )
        else:
            _set_request_actor(
                request,
                email=existing.user_email,
                role=existing.role,
                auth_mode=existing.auth_mode,
                session_id=existing.session_id,
            )
        return resp

    @api.get("/static/{asset_name}")
    async def serve_static_asset(asset_name: str, request: Request) -> Response:
        media_type = ALLOWED_STATIC_FILES.get(asset_name)
        if media_type is None:
            raise HTTPException(status_code=404, detail="Static asset not found.")
        candidate = (STATIC_DIR / asset_name).resolve()
        if not candidate.is_relative_to(STATIC_DIR) or not candidate.is_file():
            raise HTTPException(status_code=404, detail="Static asset not found.")
        ver = _asset_version(asset_name)
        has_version_qs = bool(request.query_params.get("v"))
        cache_hdr = (
            "public, max-age=86400, immutable"
            if has_version_qs
            else "no-cache, must-revalidate"
        )
        return FileResponse(
            candidate,
            media_type=media_type,
            headers={"Cache-Control": cache_hdr, "ETag": f'"{ver}"'},
        )

    # ------------------------------------------------------------------
    # Health, Security Posture & Session Auth Endpoints
    # ------------------------------------------------------------------

    @api.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "sap-hana-backup-dashboard"}

    @api.get("/api/security/posture")
    async def security_posture(request: Request) -> dict[str, Any]:
        sess = require_session(request)
        authz = _resolve_session_authz(sess)
        return {
            "status": "success",
            "posture": get_security_posture(),
            "user_masked": _mask_email(sess.user_email),
            "role": sess.role,
            "roles": authz["roles"],
            "role_labels": authz["role_labels"],
            "permissions": authz["permissions"],
            "allowed_sids": authz["allowed_sids"],
            "rbac_source": authz.get("rbac_source", get_rbac_source_mode()),
            "authz_origin": authz.get("authz_origin", ""),
        }

    @api.get("/api/auth/session")
    async def auth_session(request: Request, response: Response) -> dict[str, Any]:
        sess = require_session(request)
        authz = _resolve_session_authz(sess)
        expires_utc = datetime.datetime.fromtimestamp(
            sess.expires_at, tz=datetime.UTC
        ).strftime("%Y-%m-%d %H:%M:%S UTC")
        cookie_keys = _read_dismissed_cookie(request)
        user_keys = dismissed_store.get(sess.user_email)
        sess_keys = set(sess.tool_state.get("dismissed_alert_keys") or set())
        dismissed_set = dismissed_store.add(
            sess.user_email, user_keys | sess_keys | cookie_keys
        )
        sess.tool_state["dismissed_alert_keys"] = dismissed_set
        if dismissed_set and dismissed_set != cookie_keys:
            _set_dismissed_cookie(response, request, dismissed_set)
        dismissed_keys = sorted(dismissed_set)
        return {
            "authenticated": True,
            "csrf_token": sess.csrf_token,
            "expires_at_utc": expires_utc,
            "mode": sess.auth_mode,
            "role": sess.role,
            "roles": authz["roles"],
            "role_labels": authz["role_labels"],
            "permissions": authz["permissions"],
            "allowed_sids": authz["allowed_sids"],
            "rbac_source": authz.get("rbac_source", get_rbac_source_mode()),
            "authz_origin": authz.get("authz_origin", ""),
            "user_masked": _mask_email(sess.user_email),
            "posture": get_security_posture(),
            "default_project_id": _resolve_default_project_id(),
            "default_region": _resolve_default_region(),
            "dismissed_alert_keys": dismissed_keys,
        }

    @api.post("/api/alerts/dismiss")
    async def api_dismiss_alerts(
        request: Request,
        response: Response,
        req: DismissAlertsRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        incoming = {
            str(raw_k).strip()[:160] for raw_k in req.keys if str(raw_k).strip()
        }
        existing = dismissed_store.add(
            sess.user_email,
            dismissed_store.get(sess.user_email)
            | set(sess.tool_state.get("dismissed_alert_keys") or set())
            | _read_dismissed_cookie(request)
            | incoming,
        )
        sess.tool_state["dismissed_alert_keys"] = existing
        _set_dismissed_cookie(response, request, existing)
        logger.info("alerts_dismissed: saved_count=%d", len(existing))
        return {
            "status": "ok",
            "dismissed_alert_keys": sorted(existing),
        }

    @api.post("/api/auth/login")
    async def auth_login(request: Request, response: Response) -> dict[str, Any]:
        if is_cloud_iap_auth_mode():
            email, sub, role = _authenticate_cloud_iap(request)
            sess = session_store.create(
                user_email=email, user_sub=sub, role=role, auth_mode="cloud_iap"
            )
            dismissed_set = dismissed_store.add(
                email, dismissed_store.get(email) | _read_dismissed_cookie(request)
            )
            sess.tool_state["dismissed_alert_keys"] = dismissed_set
            _set_session_cookie(response, request, sess.session_id)
            _set_request_actor(
                request,
                email=email,
                sub=sub,
                role=role,
                auth_mode="cloud_iap",
                session_id=sess.session_id,
            )
            if dismissed_set:
                _set_dismissed_cookie(response, request, dismissed_set)
            expires_utc = datetime.datetime.fromtimestamp(
                sess.expires_at, tz=datetime.UTC
            ).strftime("%Y-%m-%d %H:%M:%S UTC")
            authz = _resolve_session_authz(sess)
            return {
                "authenticated": True,
                "csrf_token": sess.csrf_token,
                "expires_at_utc": expires_utc,
                "mode": "cloud_iap",
                "role": sess.role,
                "roles": authz["roles"],
                "role_labels": authz["role_labels"],
                "permissions": authz["permissions"],
                "allowed_sids": authz["allowed_sids"],
                "user_masked": _mask_email(email),
                "default_project_id": _resolve_default_project_id(),
                "default_region": _resolve_default_region(),
                "dismissed_alert_keys": sorted(dismissed_set),
            }
        # Allow re-authenticating on loopback after explicit logout.
        # Verify loopback client and same-origin headers to prevent login CSRF.
        host_ip = _client_ip(request)
        if host_ip not in {"127.0.0.1", "::1", "testclient"}:
            raise HTTPException(status_code=403, detail="Loopback access only.")
        fetch_site = request.headers.get("sec-fetch-site", "").lower()
        if fetch_site == "cross-site":
            raise HTTPException(status_code=403, detail="Cross-site login rejected.")
        origin = request.headers.get("origin", "")
        host_hdr = request.headers.get("host", "")
        if origin and host_hdr:
            expected_origins = {f"http://{host_hdr}", f"https://{host_hdr}"}
            if origin not in expected_origins:
                raise HTTPException(status_code=403, detail="Origin mismatch.")
        sess = session_store.create(
            user_email="local-operator", role="operator", auth_mode="local_loopback"
        )
        _set_session_cookie(response, request, sess.session_id)
        _set_request_actor(
            request,
            email=sess.user_email,
            role=sess.role,
            auth_mode=sess.auth_mode,
            session_id=sess.session_id,
        )
        expires_utc = datetime.datetime.fromtimestamp(
            sess.expires_at, tz=datetime.UTC
        ).strftime("%Y-%m-%d %H:%M:%S UTC")
        authz = _resolve_session_authz(sess)
        return {
            "authenticated": True,
            "csrf_token": sess.csrf_token,
            "expires_at_utc": expires_utc,
            "mode": "local_loopback",
            "role": sess.role,
            "roles": authz["roles"],
            "role_labels": authz["role_labels"],
            "permissions": authz["permissions"],
            "allowed_sids": authz["allowed_sids"],
            "rbac_source": authz.get("rbac_source", get_rbac_source_mode()),
            "authz_origin": authz.get("authz_origin", ""),
            "user_masked": _mask_email(sess.user_email),
            "default_project_id": _resolve_default_project_id(),
            "default_region": _resolve_default_region(),
        }

    @api.post("/api/auth/logout")
    async def auth_logout(request: Request, response: Response) -> dict[str, Any]:
        sess = require_csrf_session(request)
        session_store.delete(sess.session_id)
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        response.delete_cookie(key=HOST_SESSION_COOKIE_NAME, path="/")
        return {"authenticated": False, "status": "logged_out"}

    @api.get("/api/audit/logs")
    async def api_audit_logs(
        request: Request,
        gcp_project_id: str = "",
        sid: str = "",
        category: str = "",
        actor_email: str = "",
        lookback_hours: int = 24,
        limit: int = 50,
    ) -> dict[str, Any]:
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        try:
            return await asyncio.to_thread(
                fetch_console_audit_logs,
                gcp_project_id=proj,
                sid=sid,
                category=category,
                actor_email=actor_email,
                lookback_hours=lookback_hours,
                limit=limit,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Fleet Discovery, SID->VM Resolution & Reusable Profiles
    # ------------------------------------------------------------------

    @api.get("/api/fleet/profiles")
    async def api_fleet_profiles(request: Request) -> dict[str, Any]:
        require_session(request)
        return {"status": "success", "profiles": list_backup_profiles()}

    @api.post("/api/fleet/resolve-sid")
    async def api_fleet_resolve_sid(
        request: Request,
        req: SidResolveRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        return await asyncio.to_thread(
            resolve_vms_by_sid,
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
            force_refresh=req.force_refresh,
            dry_run=req.dry_run,
            tool_context=ctx,  # type: ignore[arg-type]
        )

    @api.post("/api/fleet/discover")
    async def api_fleet_discover(
        request: Request,
        req: FleetDiscoverRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        return await asyncio.to_thread(
            discover_sap_hana_fleet,
            gcp_project_id=req.gcp_project_id,
            sid_filter=req.sid_filter,
            force_refresh=req.force_refresh,
            dry_run=req.dry_run,
            tool_context=ctx,  # type: ignore[arg-type]
        )

    @api.post("/api/backup/fleet/plan")
    async def api_fleet_backup_plan(
        request: Request,
        req: FleetPlanRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        return await asyncio.to_thread(
            plan_fleet_backup_setup,
            gcp_project_id=req.gcp_project_id,
            sids_csv=req.sids_csv,
            bucket_name=req.bucket_name,
            profile_name=req.profile_name,
            timezone=req.timezone,
            alert_notification_channel=req.alert_notification_channel,
            hdbuserstore_key=req.hdbuserstore_key,
            create_bucket_if_missing=req.create_bucket_if_missing,
            bucket_location=req.bucket_location,
            stagger_minutes_between_sids=req.stagger_minutes_between_sids,
            dry_run=req.dry_run,
            tool_context=ctx,  # type: ignore[arg-type]
            weekly_bucket_name=req.weekly_bucket_name,
            monthly_bucket_name=req.monthly_bucket_name,
            monthly_schedule_cron=req.monthly_schedule_cron,
            monthly_full_retention_count=req.monthly_full_retention_count,
            weekly_storage_class=req.weekly_storage_class,
            monthly_storage_class=req.monthly_storage_class,
        )

    # ------------------------------------------------------------------
    # Tab 1: Fleet & All-Database Backup Status
    # ------------------------------------------------------------------

    @api.post("/api/status/databases")
    async def api_databases_status(
        request: Request,
        req: DatabaseStatusRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        raw_status = await asyncio.to_thread(
            get_all_databases_backup_status,
            gcp_project_id=req.gcp_project_id,
            vm_hostname=req.vm_hostname,
            secondary_vm_hostname=req.secondary_vm_hostname,
            hdbuserstore_key=req.hdbuserstore_key,
            dry_run=req.dry_run,
            tool_context=ctx,  # type: ignore[arg-type]
            sid_filter=req.sid_filter,
        )
        return _merge_saved_configs_into_backup_status(
            raw_status,
            config_store.list_all(),
            gcp_project_id=req.gcp_project_id,
            sid_filter=req.sid_filter,
            vm_hostname=req.vm_hostname,
        )

    # ------------------------------------------------------------------
    # Tab 2A: Configure SAP HANA Database Backup
    # ------------------------------------------------------------------

    @api.post("/api/backup/db/discover")
    async def api_db_discover(
        request: Request,
        req: DiscoverAndBucketRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        if req.vm_hostname:
            topology = await asyncio.to_thread(
                discover_hana_topology,
                gcp_project_id=req.gcp_project_id,
                vm_hostname=req.vm_hostname,
                secondary_vm_hostname=req.secondary_vm_hostname,
                dry_run=req.dry_run,
                mock_cluster_state=req.mock_cluster_state,
                tool_context=ctx,  # type: ignore[arg-type]
            )
        else:
            topology = await asyncio.to_thread(
                discover_sap_hana_fleet,
                gcp_project_id=req.gcp_project_id,
                sid_filter=req.sid_filter,
                force_refresh=False,
                dry_run=req.dry_run,
                tool_context=ctx,  # type: ignore[arg-type]
            )
        bucket = await asyncio.to_thread(
            check_gcs_bucket,
            gcp_project_id=req.gcp_project_id,
            bucket_name=req.bucket_name,
            dry_run=req.dry_run,
            mock_bucket_exists=req.mock_bucket_exists,
            tool_context=ctx,  # type: ignore[arg-type]
        )
        return {
            "status": "error"
            if topology.get("status") in {"error", "not_found"}
            or bucket.get("status") == "error"
            else "success",
            "topology": topology,
            "bucket": bucket,
        }

    @api.post("/api/backup/db/plan")
    async def api_db_plan(
        request: Request,
        req: DbPlanRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        # Auto-check primary + any distinct weekly/monthly buckets if not yet checked in session
        topo = (ctx.state.get("topologies") or {}).get(req.sid.upper())
        if topo and topo.get("gcp_project_id"):
            proj = str(topo["gcp_project_id"])
            checked = ctx.state.get("bucket_checks") or {}
            for raw_bkt in (
                req.bucket_name,
                req.weekly_bucket_name,
                req.monthly_bucket_name,
            ):
                b_clean = raw_bkt.strip().removeprefix("gs://").rstrip("/")
                if b_clean and b_clean not in checked:
                    await asyncio.to_thread(
                        check_gcs_bucket,
                        gcp_project_id=proj,
                        bucket_name=b_clean,
                        dry_run=req.dry_run,
                        mock_bucket_exists=not req.create_bucket_if_missing,
                        tool_context=ctx,  # type: ignore[arg-type]
                    )
        return await asyncio.to_thread(
            plan_backup_setup,
            sid=req.sid,
            bucket_name=req.bucket_name,
            backup_strategy=req.backup_strategy,
            daily_schedule_cron=req.daily_schedule_cron,
            weekly_schedule_cron=req.weekly_schedule_cron,
            timezone=req.timezone,
            weekly_full_retention_count=req.weekly_full_retention_count,
            daily_full_retention_count=req.daily_full_retention_count,
            log_retention_days=req.log_retention_days,
            alert_notification_channel=req.alert_notification_channel,
            scheduler_target=req.scheduler_target,
            hdbuserstore_key=req.hdbuserstore_key,
            folder_prefix=req.folder_prefix,
            create_bucket_if_missing=req.create_bucket_if_missing,
            bucket_location=req.bucket_location,
            bucket_storage_class=req.bucket_storage_class,
            tool_context=ctx,  # type: ignore[arg-type]
            monthly_schedule_cron=req.monthly_schedule_cron,
            monthly_full_retention_count=req.monthly_full_retention_count,
            weekly_bucket_name=req.weekly_bucket_name,
            monthly_bucket_name=req.monthly_bucket_name,
            weekly_storage_class=req.weekly_storage_class,
            monthly_storage_class=req.monthly_storage_class,
            db_engine=req.db_engine,
            staging_dir=req.staging_dir,
            disk_retention_count=req.disk_retention_count,
            max_disk_usage_pct=req.max_disk_usage_pct,
        )

    # ------------------------------------------------------------------
    # Saved Configurations & Unified Configure/Update Flow (Tab 1)
    # ------------------------------------------------------------------

    @api.get("/api/storage/buckets")
    async def api_list_project_buckets(
        request: Request,
        gcp_project_id: str = "",
    ) -> dict[str, Any]:
        """List existing GCS buckets in the target GCP project for Tab 1 bucket quick-pick."""
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        if not proj or not re.match(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$", proj):
            return {"status": "error", "buckets": [], "error": "Invalid GCP project ID."}
        if os.environ.get("PYTEST_CURRENT_TEST"):
            return {"status": "success", "gcp_project_id": proj, "buckets": []}

        def _fetch_buckets() -> list[dict[str, str]]:
            from google.cloud import storage

            client = storage.Client(project=proj)
            out: list[dict[str, str]] = []
            for b in client.list_buckets(project=proj, max_results=60):
                bname = str(getattr(b, "name", "") or "").strip()
                if not bname:
                    continue
                if any(
                    skip in bname.lower()
                    for skip in ("_cloudbuild", "cloudbuild-logs", "blueprint-config")
                ):
                    continue
                out.append(
                    {
                        "name": bname,
                        "location": str(getattr(b, "location", "") or "US"),
                        "storage_class": str(
                            getattr(b, "storage_class", "") or "STANDARD"
                        ),
                    }
                )
            out.sort(
                key=lambda item: (
                    0
                    if any(
                        tok in item["name"].lower()
                        for tok in ("backup", "hana", "sap", "db")
                    )
                    else 1,
                    item["name"],
                )
            )
            return out

        try:
            buckets = await asyncio.to_thread(_fetch_buckets)
            return {"status": "success", "gcp_project_id": proj, "buckets": buckets}
        except Exception as exc:
            logger.warning("List project buckets failed (%s)", type(exc).__name__)
            return {"status": "fallback", "gcp_project_id": proj, "buckets": []}

    @api.get("/api/storage/snapshots")
    async def api_list_project_snapshots(
        request: Request,
        gcp_project_id: str = "",
        sid: str = "",
        vm_hostname: str = "",
        secondary_vm_hostname: str = "",
        data_disk_name: str = "",
    ) -> dict[str, Any]:
        """List recent GCE Disk Snapshots in the target GCP project and rank/identify the latest snapshots for a specific SAP system & SID."""
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        if not proj or not re.match(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$", proj):
            return {
                "status": "error",
                "snapshots": [],
                "matched_snapshots": [],
                "other_snapshots": [],
                "recommended_latest_snapshot": None,
                "error": "Invalid GCP project ID.",
            }
        sid_u = sid.strip().upper()
        if sid_u and not re.match(r"^[A-Za-z][A-Za-z0-9]{2}$", sid_u):
            return {
                "status": "error",
                "snapshots": [],
                "matched_snapshots": [],
                "other_snapshots": [],
                "recommended_latest_snapshot": None,
                "error": "Invalid SAP SID.",
            }

        saved_cfg: dict[str, Any] | None = None
        if sid_u:
            saved_rec = config_store.get(proj, sid_u, "hana") or config_store.get(
                proj, sid_u
            )
            if isinstance(saved_rec, dict):
                saved_cfg = saved_rec.get("config") or None

        disks_list = [data_disk_name.strip().lower()] if data_disk_name.strip() else []
        try:
            return await asyncio.to_thread(
                discover_sid_disk_snapshots,
                gcp_project_id=proj,
                sid=sid_u,
                vm_hostname=vm_hostname.strip().lower(),
                secondary_vm_hostname=secondary_vm_hostname.strip().lower(),
                data_disk_names=disks_list or None,
                saved_config=saved_cfg,
            )
        except Exception as exc:
            logger.warning("List project snapshots failed (%s)", type(exc).__name__)
            return {
                "status": "fallback",
                "gcp_project_id": proj,
                "sid": sid_u,
                "snapshots": [],
                "matched_snapshots": [],
                "other_snapshots": [],
                "recommended_latest_snapshot": None,
            }

    @api.get("/api/configs")
    async def api_list_configs(
        request: Request,
        gcp_project_id: str = "",
        force_sync: bool = False,
    ) -> dict[str, Any]:
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        if proj:
            await asyncio.to_thread(
                config_store.sync_from_cloud_logging,
                proj,
                force=force_sync,
            )
        return {
            "status": "success",
            "gcp_project_id": proj,
            "log_name": f"projects/{proj}/logs/{DEFAULT_SAVED_CONFIG_LOG_NAME}"
            if proj
            else DEFAULT_SAVED_CONFIG_LOG_NAME,
            "configs": config_store.list_all(),
        }

    @api.post("/api/configs/save")
    async def api_save_config(
        request: Request,
        req: SaveConfigRequest,
    ) -> dict[str, Any]:
        """Save configuration durably, log into/discover all DBs (e.g., SYSTEMDB + tenant DBs), and sync Tab 2 Backup Status."""
        sess, _ = require_permission(
            request,
            "config.save",
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
        )
        payload = req.model_dump()
        _reject_if_secret(payload)
        sid_u = req.sid.strip().upper()
        audit_id = str(getattr(request.state, "audit_id", ""))
        ctx = _tool_ctx_with_audit(request, sess)
        buckets = []
        for raw_b in (
            req.bucket_name,
            req.weekly_bucket_name,
            req.monthly_bucket_name,
        ):
            clean_b = raw_b.strip().removeprefix("gs://").rstrip("/")
            if clean_b and clean_b not in buckets:
                buckets.append(clean_b)
        payload["sid"] = sid_u
        if buckets:
            payload["bucket_name"] = buckets[0]

        # 1. Log into / discover all databases (for HANA: SYSTEMDB + all active tenant DBs)
        disc_info = await asyncio.to_thread(
            _discover_databases_for_saved_config,
            gcp_project_id=req.gcp_project_id,
            sid=sid_u,
            db_engine=req.db_engine,
            vm_hostname=req.vm_hostname,
            secondary_vm_hostname=req.secondary_vm_hostname,
            tool_context=ctx,
            initiated_by=sess.user_email,
            audit_id=audit_id,
        )
        discovered_dbs: list[str] = list(disc_info.get("discovered_databases") or [])
        if disc_info.get("primary_node") and not payload.get("vm_hostname"):
            payload["vm_hostname"] = disc_info["primary_node"]
        if disc_info.get("secondary_node") and not payload.get("secondary_vm_hostname"):
            payload["secondary_vm_hostname"] = disc_info["secondary_node"]

        # 2. Persist configuration + discovered databases durably to Cloud Logging
        rec = await asyncio.to_thread(
            config_store.upsert,
            gcp_project_id=req.gcp_project_id,
            sid=sid_u,
            db_engine=req.db_engine,
            config=payload,
            plan_hash="",
            status="saved",
            tenants=discovered_dbs,
            all_target_buckets=buckets,
            saved_by=sess.user_email,
            audit_id=audit_id,
        )

        # 3. Build unified Tab 2 Backup Status payload containing all discovered & saved DB entries
        backup_status = await asyncio.to_thread(
            _build_backup_status_with_saved,
            gcp_project_id=req.gcp_project_id,
            config_store=config_store,
            tool_context=ctx,
            dry_run=False,
        )
        return {
            "status": "saved",
            "record": rec,
            "discovered_databases": discovered_dbs,
            "discovery_source": disc_info.get("discovery_source", "saved_config_default"),
            "telemetry_refresh_dispatched": bool(
                disc_info.get("telemetry_refresh_dispatched")
            ),
            "backup_status": backup_status,
            "saved_configs": config_store.list_all(),
        }

    @api.post("/api/configs/delete")
    async def api_delete_config(
        request: Request,
        req: DeleteConfigRequest,
    ) -> dict[str, Any]:
        """Delete a saved configuration (writes tombstone to Cloud Logging so it stays removed)."""
        sess, _ = require_permission(
            request,
            "config.delete",
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
        )
        _reject_if_secret(req.model_dump())
        existed = await asyncio.to_thread(
            config_store.delete,
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
            db_engine=req.db_engine,
            deleted_by=sess.user_email,
            audit_id=str(getattr(request.state, "audit_id", "")),
        )
        return {
            "status": "deleted",
            "existed": existed,
            "saved_configs": config_store.list_all(),
        }

    @api.post("/api/configs/bulk-delete")
    async def api_bulk_delete_configs(
        request: Request,
        req: BulkDeleteConfigsRequest,
    ) -> dict[str, Any]:
        """Delete multiple saved database configurations in a single audited request."""
        sess, authz = require_permission(request, "config.delete")
        for item in req.items:
            dec = check_permission(
                authz,
                "config.delete",
                gcp_project_id=item.gcp_project_id,
                sid=item.sid,
            )
            if not dec.get("allowed", False):
                raise HTTPException(status_code=403, detail=str(dec.get("reason")))
        _reject_if_secret(req.model_dump())
        audit_id = str(getattr(request.state, "audit_id", ""))
        deleted_count = 0
        for item in req.items:
            existed = await asyncio.to_thread(
                config_store.delete,
                gcp_project_id=item.gcp_project_id,
                sid=item.sid,
                db_engine=item.db_engine,
                deleted_by=sess.user_email,
                audit_id=audit_id,
            )
            if existed:
                deleted_count += 1
        return {
            "status": "deleted",
            "deleted_count": deleted_count,
            "saved_configs": config_store.list_all(),
        }

    @api.post("/api/backup/db/configure-plan")
    async def api_db_configure_and_plan(
        request: Request,
        req: ConfigureAndPlanRequest,
    ) -> dict[str, Any]:
        """All-in-one Tab 1 flow: resolve/discover SID topology, check all buckets, generate plan, compute update diff, and save config."""
        sess, _ = require_permission(
            request,
            "config.plan",
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
        )
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        sid_u = req.sid.strip().upper()

        # 1. Resolve VMs from SID (when vm_hostname blank) OR discover explicit VM(s).
        # For non-HANA DB engines (MaxDB, SAP ASE, Oracle, IBM Db2, SQL Server), bypass
        # HANA-specific hdbnsutil/TLS probes and use telemetry or explicit VM metadata.
        if req.db_engine != "hana":
            topos = dict(ctx.state.get("topologies") or {})
            existing_topo = topos.get(sid_u)
            if existing_topo and (
                not req.vm_hostname
                or str(existing_topo.get("primary_node", "")).lower()
                == req.vm_hostname.lower()
            ):
                topo_out = existing_topo
            else:
                host_v = req.vm_hostname.strip().lower() or (
                    f"{req.db_engine}-{sid_u.lower()}-01" if req.dry_run else ""
                )
                if not host_v:
                    return {
                        "status": "error",
                        "error": (
                            f"VM hostname is required to configure {req.db_engine.upper()} SID '{sid_u}' "
                            "when not yet reported by the outbound VM telemetry collector."
                        ),
                    }
                def_reg = _resolve_default_region().lower()
                default_zone = (
                    f"{def_reg}-a"
                    if re.match(r"^[a-z]+-[a-z0-9]+$", def_reg)
                    else "us-central1-a"
                )
                sec_list = (
                    [
                        {
                            "hostname": req.secondary_vm_hostname.lower(),
                            "zone": default_zone,
                        }
                    ]
                    if req.secondary_vm_hostname
                    else []
                )
                topo_out = {
                    "sid": sid_u,
                    "gcp_project_id": req.gcp_project_id,
                    "instance_number": "00",
                    "tenants": [sid_u],
                    "deployment_type": "HA" if sec_list else "STANDALONE",
                    "cluster_health": "HEALTHY",
                    "hsr_mode": "none",
                    "hsr_status": "STANDALONE",
                    "primary_node": host_v,
                    "primary_zone": default_zone,
                    "secondary_nodes": sec_list,
                    "hana_data_disks": [],
                    "sap_agent_version": "vm_agent_universal",
                    "source": "mock_fixture"
                    if req.dry_run
                    else "outbound_telemetry_hub",
                    "diagnostics": [
                        f"Configured universal Option D target for {req.db_engine.upper()} SID {sid_u} on {host_v}."
                    ],
                }
                topos[sid_u] = topo_out
                ctx.state["topologies"] = topos
        elif req.vm_hostname:
            disc = await asyncio.to_thread(
                discover_hana_topology,
                gcp_project_id=req.gcp_project_id,
                vm_hostname=req.vm_hostname,
                secondary_vm_hostname=req.secondary_vm_hostname,
                dry_run=req.dry_run,
                mock_cluster_state="healthy",
                tool_context=ctx,  # type: ignore[arg-type]
            )
            if disc.get("status") == "error":
                return disc
            # In dry-run explicit VM mode, align topology key if user requested a specific SID
            topos = ctx.state.get("topologies", {})
            if sid_u not in topos and req.dry_run and topos:
                first_topo = dict(next(iter(topos.values())))
                first_topo["sid"] = sid_u
                first_topo["tenants"] = [
                    "SYSTEMDB",
                    sid_u,
                    *[
                        t
                        for t in first_topo.get("tenants", [])
                        if t not in {"SYSTEMDB", sid_u}
                    ][:1],
                ]
                topos[sid_u] = first_topo
                ctx.state["topologies"] = topos
            topo_out = topos.get(sid_u)
        else:
            resolved = await asyncio.to_thread(
                resolve_vms_by_sid,
                gcp_project_id=req.gcp_project_id,
                sid=sid_u,
                force_refresh=False,
                dry_run=req.dry_run,
                tool_context=ctx,  # type: ignore[arg-type]
            )
            if resolved.get("status") != "success":
                return resolved
            topo_out = resolved.get("topology")

        # 2. Check primary + any distinct weekly/monthly buckets
        checked_buckets: dict[str, Any] = {}
        for raw_bkt in (
            req.bucket_name,
            req.weekly_bucket_name,
            req.monthly_bucket_name,
        ):
            b_clean = raw_bkt.strip().removeprefix("gs://").rstrip("/")
            if not b_clean or b_clean in checked_buckets:
                continue
            b_res = await asyncio.to_thread(
                check_gcs_bucket,
                gcp_project_id=req.gcp_project_id,
                bucket_name=b_clean,
                dry_run=req.dry_run,
                mock_bucket_exists=not req.create_bucket_if_missing,
                tool_context=ctx,  # type: ignore[arg-type]
            )
            if b_res.get("status") == "error":
                return b_res
            checked_buckets[b_clean] = b_res

        # 3. Generate deterministic plan
        plan_res = await asyncio.to_thread(
            plan_backup_setup,
            sid=sid_u,
            bucket_name=req.bucket_name,
            backup_strategy=req.backup_strategy,
            daily_schedule_cron=req.daily_schedule_cron,
            weekly_schedule_cron=req.weekly_schedule_cron,
            timezone=req.timezone,
            weekly_full_retention_count=req.weekly_full_retention_count,
            daily_full_retention_count=req.daily_full_retention_count,
            log_retention_days=req.log_retention_days,
            alert_notification_channel=req.alert_notification_channel,
            scheduler_target=req.scheduler_target,
            hdbuserstore_key=req.hdbuserstore_key,
            folder_prefix=req.folder_prefix,
            create_bucket_if_missing=req.create_bucket_if_missing,
            bucket_location=req.bucket_location,
            bucket_storage_class=req.bucket_storage_class,
            tool_context=ctx,  # type: ignore[arg-type]
            monthly_schedule_cron=req.monthly_schedule_cron,
            monthly_full_retention_count=req.monthly_full_retention_count,
            weekly_bucket_name=req.weekly_bucket_name,
            monthly_bucket_name=req.monthly_bucket_name,
            weekly_storage_class=req.weekly_storage_class,
            monthly_storage_class=req.monthly_storage_class,
            db_engine=req.db_engine,
            staging_dir=req.staging_dir,
            disk_retention_count=req.disk_retention_count,
            max_disk_usage_pct=req.max_disk_usage_pct,
        )
        if plan_res.get("status") != "success":
            return plan_res

        plan_obj = plan_res["plan"]
        new_cfg = plan_obj["config"]
        prev_record = config_store.get(req.gcp_project_id, sid_u, req.db_engine)
        prev_cfg = prev_record.get("config") if prev_record else None
        changes = _compute_config_diff(prev_cfg, new_cfg)
        component_updates = _build_component_update_matrix(prev_cfg, plan_obj)
        is_update = prev_record is not None

        # Remember previously targeted buckets so live apply prunes stale SID lifecycle rules if buckets changed
        if prev_record:
            prev_bkts_map = dict(ctx.state.get("previous_target_buckets") or {})
            prev_bkts_map[sid_u] = list(prev_record.get("all_target_buckets") or [])
            ctx.state["previous_target_buckets"] = prev_bkts_map

        config_store.upsert(
            gcp_project_id=req.gcp_project_id,
            sid=sid_u,
            db_engine=req.db_engine,
            config=new_cfg,
            plan_hash=plan_res["plan_hash"],
            status="updated_draft" if is_update else "planned",
            tenants=plan_obj.get("discovered_databases", {}).get("tenants", []),
            all_target_buckets=plan_obj.get("all_target_buckets", [req.bucket_name]),
            saved_by=sess.user_email,
            audit_id=str(getattr(request.state, "audit_id", "")),
        )

        backup_status = await asyncio.to_thread(
            _build_backup_status_with_saved,
            gcp_project_id=req.gcp_project_id,
            config_store=config_store,
            tool_context=ctx,
            dry_run=req.dry_run,
        )

        return {
            **plan_res,
            "is_update": is_update,
            "changes": changes,
            "component_updates": component_updates,
            "topology": topo_out,
            "checked_buckets": checked_buckets,
            "backup_status": backup_status,
            "saved_configs": config_store.list_all(),
        }

    @api.post("/api/backup/db/apply")
    async def api_db_apply(
        request: Request,
        req: DbApplyRequest,
    ) -> dict[str, Any]:
        sess, _ = require_permission(
            request,
            "config.apply",
            sid=req.sid,
        )
        args = req.model_dump()
        _reject_if_secret(args)
        ctx = _tool_ctx_with_audit(request, sess)
        blocked = await backup_guardrail_callback(
            _ToolShim("apply_backup_setup"),  # type: ignore[arg-type]
            args,
            ctx,  # type: ignore[arg-type]
        )
        if blocked is not None:
            return blocked
        apply_res = await asyncio.to_thread(
            apply_backup_setup,
            sid=req.sid,
            plan_hash=req.plan_hash,
            dry_run=req.dry_run,
            user_confirmed=req.user_confirmed,
            bucket_creation_confirmed=req.bucket_creation_confirmed,
            tool_context=ctx,  # type: ignore[arg-type]
        )
        sid_u = req.sid.strip().upper()
        plan_obj = (ctx.state.get("plans") or {}).get(sid_u)
        if plan_obj and apply_res.get("status") in {
            "live_apply_completed",
            "dry_run_preview",
        }:
            proj = str(plan_obj.get("gcp_project_id", ""))
            st_label = (
                "applied"
                if apply_res.get("status") == "live_apply_completed"
                else "previewed"
            )
            if proj:
                cfg_dict = plan_obj.get("config", {}) or {}
                config_store.upsert(
                    gcp_project_id=proj,
                    sid=sid_u,
                    db_engine=str(cfg_dict.get("db_engine") or "hana"),
                    config=cfg_dict,
                    plan_hash=req.plan_hash,
                    status=st_label,
                    tenants=plan_obj.get("discovered_databases", {}).get("tenants", []),
                    all_target_buckets=plan_obj.get("all_target_buckets", []),
                    saved_by=sess.user_email,
                    audit_id=str(getattr(request.state, "audit_id", "")),
                )
        apply_res["saved_configs"] = config_store.list_all()
        proj_for_status = str((plan_obj or {}).get("gcp_project_id", ""))
        if proj_for_status:
            apply_res["backup_status"] = await asyncio.to_thread(
                _build_backup_status_with_saved,
                gcp_project_id=proj_for_status,
                config_store=config_store,
                tool_context=ctx,
                dry_run=req.dry_run,
            )
        return apply_res

    @api.post("/api/backup/db/trigger")
    async def api_db_trigger(
        request: Request,
        req: DbTriggerRequest,
    ) -> dict[str, Any]:
        sess, _ = require_permission(
            request,
            "backup.trigger",
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
        )
        args = req.model_dump()
        _reject_if_secret(args)
        ctx = _tool_ctx_with_audit(request, sess, req.gcp_project_id)
        blocked = await backup_guardrail_callback(
            _ToolShim("trigger_hana_backup"),  # type: ignore[arg-type]
            args,
            ctx,  # type: ignore[arg-type]
        )
        if blocked is not None:
            return blocked
        custom_hooks_plan: dict[str, Any] | None = None
        if req.pre_hook_ids or req.post_hook_ids:
            try:
                custom_hooks_plan = resolve_and_validate_hooks_for_execution(
                    gcp_project_id=req.gcp_project_id,
                    activity="backup",
                    sid=req.sid,
                    pre_hook_ids=req.pre_hook_ids,
                    post_hook_ids=req.post_hook_ids,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            ctx.state["_custom_hooks_plan"] = custom_hooks_plan
        saved_rec = config_store.get(req.gcp_project_id, req.sid, req.db_engine) or {}
        saved_cfg = saved_rec.get("config") or {}
        eff_bucket = req.bucket_name or str(saved_cfg.get("bucket_name") or "")
        eff_prefix = str(saved_cfg.get("folder_prefix") or "")
        eff_engine = req.db_engine or str(saved_cfg.get("db_engine") or "")
        res = await asyncio.to_thread(
            trigger_hana_backup,
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
            target_databases=req.target_databases,
            backup_type=req.backup_type,
            hdbuserstore_key=req.hdbuserstore_key,
            dry_run=req.dry_run,
            user_confirmed=req.user_confirmed,
            tool_context=ctx,  # type: ignore[arg-type]
            bucket_name=eff_bucket,
            folder_prefix=eff_prefix,
            staging_dir=req.staging_dir,
            disk_retention_count=req.disk_retention_count,
            max_disk_usage_pct=req.max_disk_usage_pct,
            db_engine=eff_engine,
        )
        if custom_hooks_plan is not None and isinstance(res, dict):
            res["custom_hooks_plan"] = custom_hooks_plan
        return res

    @api.post("/api/backup/jobs")
    async def api_backup_jobs(
        request: Request,
        req: BackupJobsQueryRequest,
    ) -> dict[str, Any]:
        require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                fetch_backup_jobs_from_cloud_logging,
                gcp_project_id=req.gcp_project_id,
                sid=req.sid,
                message_id=req.message_id,
                since_utc=req.since_utc,
                target_databases=req.target_databases,
                include_live_logs=req.include_live_logs,
                lookback_minutes=req.lookback_minutes,
                limit=req.limit,
            )
        except Exception as exc:
            logger.warning("Backup jobs lookup failed: %s", type(exc).__name__)
            return {
                "status": "error",
                "gcp_project_id": req.gcp_project_id,
                "error": f"Unable to query backup job logs: {type(exc).__name__}",
                "jobs": [],
            }

    # ------------------------------------------------------------------
    # Tab 2B: Configure GCE VM / Disk Snapshot Backup
    # ------------------------------------------------------------------

    @api.post("/api/backup/vm/plan")
    async def api_vm_plan(
        request: Request,
        req: VmPlanRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        return await asyncio.to_thread(
            plan_vm_backup_setup,
            gcp_project_id=req.gcp_project_id,
            vm_hostname=req.vm_hostname,
            zone=req.zone,
            disks_csv=req.disks_csv,
            schedule_frequency=req.schedule_frequency,
            start_time_utc=req.start_time_utc,
            retention_days=req.retention_days,
            storage_location=req.storage_location,
            include_data_disks=req.include_data_disks,
            dry_run=req.dry_run,
            tool_context=ctx,  # type: ignore[arg-type]
        )

    @api.post("/api/backup/vm/apply")
    async def api_vm_apply(
        request: Request,
        req: VmApplyRequest,
    ) -> dict[str, Any]:
        sess, _ = require_permission(request, "vm_backup.apply")
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        return await asyncio.to_thread(
            apply_vm_backup_setup,
            vm_hostname=req.vm_hostname,
            plan_hash=req.plan_hash,
            dry_run=req.dry_run,
            user_confirmed=req.user_confirmed,
            tool_context=ctx,  # type: ignore[arg-type]
        )

    # ------------------------------------------------------------------
    # Tab 4: Automated Failed Backup Detection, HANA Log RCA & Guided Retry
    # ------------------------------------------------------------------

    _AUTO_ARCHIVED_INCIDENT_KEYS: set[str] = set()
    _RCA_ACTIVE_WINDOW_DAYS = 10

    def _parse_incident_utc(raw_ts: str) -> datetime.datetime | None:
        s = str(raw_ts or "").strip()
        if not s:
            return None
        s = s.replace(" UTC", "").replace("Z", "")
        if "T" not in s and " " in s:
            s = s.replace(" ", "T", 1)
        try:
            dt = datetime.datetime.fromisoformat(s)
            return dt if dt.tzinfo else dt.replace(tzinfo=datetime.UTC)
        except ValueError:
            return None

    def _filter_recent_failed_and_auto_archive(
        gcp_project_id: str,
        raw_items: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], int]:
        """Keep ONLY active failed/error incidents from the last 10 days; auto-archive older or recovered ones."""
        now_dt = datetime.datetime.now(datetime.UTC)
        cutoff = now_dt - datetime.timedelta(days=_RCA_ACTIVE_WINDOW_DAYS)
        kept: list[dict[str, Any]] = []
        to_archive: list[tuple[dict[str, Any], str]] = []

        for item in raw_items:
            if not isinstance(item, dict):
                continue
            st = str(item.get("state") or "failed").strip().lower()
            # Never show successful / completed incidents in Failure RCA
            if st in {"successful", "succeeded", "completed", "ok", "healthy"}:
                continue
            is_latest_failed = bool(item.get("is_latest_failed", True))
            ts_str = str(
                item.get("start_time_utc")
                or item.get("failed_at_utc")
                or item.get("timestamp_utc")
                or ""
            )
            dt_item = _parse_incident_utc(ts_str)
            is_older_than_10d = bool(dt_item is not None and dt_item < cutoff)

            if is_older_than_10d:
                to_archive.append(
                    (
                        item,
                        f"Auto-archived: older than {_RCA_ACTIVE_WINDOW_DAYS}-day active incident window.",
                    )
                )
                continue
            if not is_latest_failed:
                to_archive.append(
                    (
                        item,
                        "Auto-archived: superseded by a subsequent successful backup/restore.",
                    )
                )
                continue
            kept.append(item)

        archived_now = 0
        if to_archive and gcp_project_id and not os.environ.get("PYTEST_CURRENT_TEST"):
            try:
                existing_archives = fetch_rca_archives(
                    gcp_project_id=gcp_project_id, limit=100
                )
                existing_bids = {
                    f"{str(a.get('sid') or '').upper()}:{str(a.get('backup_id') or '').strip()}"
                    for a in (existing_archives.get("archives") or [])
                    if isinstance(a, dict) and a.get("backup_id")
                }
            except Exception:
                existing_bids = set()

            for item, reason_note in to_archive:
                sid_u = str(item.get("sid") or "").strip().upper()
                bid = str(
                    item.get("restore_job_id") or item.get("backup_id") or ""
                ).strip()
                if not sid_u or not bid:
                    continue
                dedupe_key = f"{gcp_project_id}:{sid_u}:{bid}"
                if (
                    dedupe_key in _AUTO_ARCHIVED_INCIDENT_KEYS
                    or f"{sid_u}:{bid}" in existing_bids
                ):
                    _AUTO_ARCHIVED_INCIDENT_KEYS.add(dedupe_key)
                    continue
                raw_rca = item.get("rca")
                rca_obj: dict[str, Any] = raw_rca if isinstance(raw_rca, dict) else {}
                try:
                    save_rca_archive(
                        gcp_project_id=gcp_project_id,
                        sid=sid_u,
                        database=str(item.get("database") or sid_u),
                        engine_id=str(item.get("engine_id") or "hana"),
                        database_type=str(item.get("database_type") or "SAP HANA"),
                        backup_type=str(item.get("backup_type") or "backint_full"),
                        backup_id=bid,
                        primary_node=str(item.get("primary_node") or ""),
                        failed_at_utc=str(item.get("start_time_utc") or ""),
                        root_cause_category=str(
                            rca_obj.get("root_cause_category")
                            or "UNKNOWN_BACKUP_FAILURE"
                        ),
                        severity=str(rca_obj.get("severity") or "MEDIUM"),
                        confidence_pct=int(rca_obj.get("confidence_pct") or 80),
                        summary=str(
                            rca_obj.get("summary")
                            or item.get("catalog_message")
                            or f"Archived incident {bid}"
                        )[:600],
                        resolution_status="resolved",
                        resolution_note=reason_note,
                        action_taken="auto_archived",
                        archived_by="system:auto-archive",
                        archived_by_role="SYSTEM",
                    )
                    _AUTO_ARCHIVED_INCIDENT_KEYS.add(dedupe_key)
                    archived_now += 1
                except Exception:
                    pass
        return kept, archived_now

    @api.post("/api/rca/failed-backups")
    async def api_rca_failed_backups(
        request: Request,
        req: FailedBackupsRcaRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        res = await asyncio.to_thread(
            scan_failed_backups_with_rca,
            gcp_project_id=req.gcp_project_id,
            sid_filter=req.sid_filter,
            vm_hostname=req.vm_hostname,
            hdbuserstore_key=req.hdbuserstore_key,
            dry_run=req.dry_run,
            tool_context=ctx,  # type: ignore[arg-type]
        )
        if res.get("status") == "success":
            raw_failed = list(res.get("failed_backups") or [])
            eff_proj = str(
                res.get("gcp_project_id") or req.gcp_project_id or ""
            ).strip()
            kept_failed, auto_archived_count = await asyncio.to_thread(
                _filter_recent_failed_and_auto_archive, eff_proj, raw_failed
            )
            restore_cnt = sum(1 for f in kept_failed if is_restore_incident(f))
            res["failed_backups"] = kept_failed
            res["failed_count"] = len(kept_failed)
            res["active_failure_count"] = len(kept_failed)
            res["failed_restore_count"] = restore_cnt
            res["failed_backup_count"] = len(kept_failed) - restore_cnt
            res["window_days"] = _RCA_ACTIVE_WINDOW_DAYS
            res["auto_archived_count"] = auto_archived_count
            sess.tool_state["last_failed_backups_scan"] = kept_failed
        return res

    @api.post("/api/rca/investigate")
    async def api_rca_investigate(
        request: Request,
        req: RcaInvestigateRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())

        sid_u = req.sid.strip().upper()
        db_u = (req.database or sid_u).strip().upper()
        failed_record = dict(req.failed_backup or {})
        req_rjid = str(
            failed_record.get("restore_job_id") or failed_record.get("backup_id") or ""
        ).strip()
        if not failed_record.get("catalog_message") and not failed_record.get("rca"):
            for item in sess.tool_state.get("last_failed_backups_scan") or []:
                item_id = str(
                    item.get("restore_job_id") or item.get("backup_id") or ""
                ).strip()
                if req_rjid and item_id == req_rjid:
                    failed_record = dict(item)
                    db_u = str(item.get("database") or db_u).upper()
                    break
                if str(item.get("sid", "")).upper() == sid_u and (
                    not req.database or str(item.get("database", "")).upper() == db_u
                ):
                    failed_record = dict(item)
                    db_u = str(item.get("database") or db_u).upper()
                    break
        failed_record.setdefault("gcp_project_id", req.gcp_project_id)
        failed_record.setdefault("sid", sid_u)
        failed_record.setdefault("database", db_u)
        failed_record.setdefault("database_type", "SAP HANA")

        inc_kind = "restore" if is_restore_incident(failed_record) else "backup"
        bid = str(
            failed_record.get("restore_job_id")
            or failed_record.get("backup_id")
            or ""
        )
        cache_key = f"{req.gcp_project_id}:{inc_kind}:{sid_u}:{db_u}:{bid}:{req.reasoning_mode}"
        inv_cache: dict[str, dict[str, Any]] = dict(
            sess.tool_state.get("rca_investigations") or {}
        )
        if not req.force_refresh and cache_key in inv_cache:
            cached = dict(inv_cache[cache_key])
            cached["cached"] = True
            return cached

        saved_rec = (
            {}
            if failed_record.get("simulated")
            else (config_store.get(req.gcp_project_id, sid_u) or {})
        )
        saved_cfg = saved_rec.get("config") or {}
        effective_dry_run = bool(req.dry_run or failed_record.get("simulated"))
        result = await asyncio.to_thread(
            investigate_failed_backup_structured,
            failed_backup=failed_record,
            gcp_project_id=req.gcp_project_id,
            saved_config=saved_cfg,
            reasoning_mode=req.reasoning_mode,
            dry_run=effective_dry_run,
            model_name=GEMINI_MODEL,
        )
        if result.get("status") == "success":
            inv_cache[cache_key] = result
            # Also store latest bundle per project:kind:sid:db so /api/rca/ai-pilot automatically sees it
            inv_cache[f"{req.gcp_project_id}:{inc_kind}:{sid_u}:{db_u}:{bid}:latest"] = result
            inv_cache[f"{req.gcp_project_id}:{inc_kind}:{sid_u}:{db_u}:latest"] = result
            inv_cache[f"{req.gcp_project_id}:{sid_u}:{db_u}:latest"] = result
            if len(inv_cache) > 60:
                oldest = next(iter(inv_cache))
                inv_cache.pop(oldest, None)
            sess.tool_state["rca_investigations"] = inv_cache
            result["cached"] = False
        return result

    @api.get("/api/rca/scenarios")
    async def api_rca_scenarios(request: Request) -> dict[str, Any]:
        require_session(request)
        scenarios = get_real_world_rca_scenarios()
        return {
            "status": "success",
            "count": len(scenarios),
            "scenarios": scenarios,
        }

    @api.post("/api/rca/scenarios/simulate")
    async def api_rca_scenario_simulate(request: Request) -> dict[str, Any]:
        sess = require_csrf_session(request)
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        _reject_if_secret(body)
        scenario_id = str(body.get("scenario_id") or "").strip().lower()
        sid_override = str(body.get("sid") or "").strip().upper()
        gcp_project_id = str(body.get("gcp_project_id") or "").strip()
        reasoning_mode = str(body.get("reasoning_mode") or "fast").strip().lower()
        if reasoning_mode not in {"fast", "deep"}:
            reasoning_mode = "fast"

        incident = build_simulated_rca_incident(
            scenario_id,
            sid_override=sid_override,
            gcp_project_id=gcp_project_id,
        )
        if incident is None:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown RCA scenario '{scenario_id}'.",
            )

        bundle = await asyncio.to_thread(
            investigate_failed_backup_structured,
            failed_backup=incident,
            gcp_project_id=str(incident["gcp_project_id"]),
            saved_config={},
            reasoning_mode=reasoning_mode,
            dry_run=True,
            model_name=GEMINI_MODEL,
        )
        if bundle.get("status") == "success":
            inv_cache: dict[str, dict[str, Any]] = dict(
                sess.tool_state.get("rca_investigations") or {}
            )
            inc_kind = "restore" if is_restore_incident(incident) else "backup"
            sid_u = str(incident["sid"]).upper()
            db_u = str(incident["database"]).upper()
            bid = str(incident.get("restore_job_id") or incident.get("backup_id") or "")
            proj = str(incident["gcp_project_id"])
            inv_cache[f"{proj}:{inc_kind}:{sid_u}:{db_u}:{bid}:{reasoning_mode}"] = bundle
            inv_cache[f"{proj}:{inc_kind}:{sid_u}:{db_u}:{bid}:latest"] = bundle
            inv_cache[f"{proj}:{inc_kind}:{sid_u}:{db_u}:latest"] = bundle
            inv_cache[f"{proj}:{sid_u}:{db_u}:latest"] = bundle
            sess.tool_state["rca_investigations"] = inv_cache
        return {
            "status": "success",
            "incident": incident,
            "bundle": bundle,
        }

    @api.post("/api/rca/fleet-synthesis")
    async def api_rca_fleet_synthesis(
        request: Request,
        req: RcaFleetSynthesisRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        items = list(
            req.failed_backups or sess.tool_state.get("last_failed_backups_scan") or []
        )
        return await asyncio.to_thread(
            synthesize_fleet_failures_with_gemini,
            gcp_project_id=req.gcp_project_id,
            failed_backups=items,
            dry_run=req.dry_run,
            model_name=GEMINI_MODEL,
        )

    @api.post("/api/rca/action")
    async def api_rca_zero_ssh_action(
        request: Request,
        req: RcaActionRequest,
    ) -> dict[str, Any]:
        req_perm = RCA_ACTION_REQUIRED_PERMISSION.get(
            req.action, "rca.remediate.backup"
        )
        sess, _ = require_permission(
            request,
            req_perm,
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
        )
        _reject_if_secret(req.model_dump())
        sid_u = req.sid.strip().upper()
        audit_id = str(getattr(request.state, "audit_id", ""))
        saved_rec = config_store.get(req.gcp_project_id, sid_u) or {}
        saved_cfg = saved_rec.get("config") or {}

        if req.action == "purge_verified_staging":
            if not req.user_confirmed and not req.dry_run:
                return {
                    "status": "approval_required",
                    "action": req.action,
                    "sid": sid_u,
                    "message": (
                        f"Explicit human confirmation required before dispatching "
                        f"purge_verified_staging for {sid_u}."
                    ),
                }
            eff_staging = (
                req.staging_dir.strip()
                or str(saved_cfg.get("staging_dir") or "").strip()
                or f"/backup/staging/{sid_u}"
            )
            if (
                not eff_staging.startswith("/")
                or ".." in eff_staging
                or eff_staging.rstrip("/")
                in {
                    "",
                    "/",
                    "/etc",
                    "/usr",
                    "/bin",
                    "/sbin",
                    "/var",
                    "/boot",
                    "/root",
                    "/proc",
                    "/sys",
                }
            ):
                raise HTTPException(
                    status_code=400,
                    detail="Invalid or unsafe staging_dir for purge_verified_staging.",
                )
            eff_bucket = (
                req.bucket_name.strip().removeprefix("gs://").split("/")[0]
                or str(saved_cfg.get("bucket_name") or "").strip()
            )
            eff_prefix = (
                req.folder_prefix.strip()
                or str(saved_cfg.get("folder_prefix") or "").strip()
            )
            payload: dict[str, Any] = {
                "staging_dir": eff_staging,
                "bucket_name": eff_bucket,
                "folder_prefix": eff_prefix,
                "disk_retention_count": req.disk_retention_count,
                "audit_id": audit_id,
                "triggered_by": sess.user_email,
            }
            if req.dry_run:
                return {
                    "status": "dry_run_preview",
                    "action": req.action,
                    "sid": sid_u,
                    "engine_id": req.engine_id,
                    "params": payload,
                    "message": (
                        f"Dry-run preview: would dispatch Zero-SSH `purge_verified_staging` "
                        f"for {sid_u} on `{eff_staging}` (keeping {req.disk_retention_count} GCS-verified copies)."
                    ),
                }
            try:
                return await asyncio.to_thread(
                    dispatch_hub_action_pubsub,
                    gcp_project_id=req.gcp_project_id,
                    sid=sid_u,
                    engine_id=req.engine_id,
                    action="purge_verified_staging",
                    payload=payload,
                )
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except Exception as exc:
                return {
                    "status": "error",
                    "action": req.action,
                    "sid": sid_u,
                    "error": f"Failed to dispatch purge_verified_staging: {exc}",
                }

        _restore_fix_actions = {
            "run_restore_step_preflight",
            "run_hsr_restore_disable_primary",
            "run_restore_step_post_backup",
            "run_restore_step_verify_primary_hsr",
            "run_hsr_restore_rejoin_secondary",
            "run_restore_step_check_hsr_sync",
            "run_restore_step_exit_maint",
            "run_restore_step_final_validate",
        }
        _mutating_restore_fix_actions = {
            "run_hsr_restore_disable_primary",
            "run_restore_step_post_backup",
            "run_restore_step_verify_primary_hsr",
            "run_hsr_restore_rejoin_secondary",
            "run_restore_step_exit_maint",
        }
        if req.action in _restore_fix_actions:
            if (
                req.action in _mutating_restore_fix_actions
                and not req.user_confirmed
                and not req.dry_run
            ):
                return {
                    "status": "approval_required",
                    "action": req.action,
                    "sid": sid_u,
                    "message": (
                        f"Explicit human confirmation required before dispatching "
                        f"Zero-SSH restore remediation `{req.action}` for {sid_u}."
                    ),
                }

            primary_host = (
                req.target_vm_hostname.strip().lower()
                or str(saved_cfg.get("primary_vm_hostname") or "").strip().lower()
                or str(saved_cfg.get("vm_hostname") or "").strip().lower()
            )
            secondary_host = (
                req.secondary_vm_hostname.strip().lower()
                or str(saved_cfg.get("secondary_vm_hostname") or "").strip().lower()
            )
            dispatch_host = (
                secondary_host
                if req.action == "run_hsr_restore_rejoin_secondary" and secondary_host
                else primary_host
            )
            if not dispatch_host:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"Could not determine target VM hostname for `{req.action}` on SID {sid_u}. "
                        "Provide target_vm_hostname or save a configuration for this SID first."
                    ),
                )

            eff_tenant = (req.target_tenant_db.strip() or sid_u).upper()
            eff_inst = (
                req.instance_number.strip()
                or str(saved_cfg.get("instance_number") or "00").strip()
                or "00"
            )
            eff_os = (req.os_distro or "sles").strip().lower()
            eff_dep = (
                req.deployment_mode.strip()
                or ("ha_hsr_pacemaker" if secondary_host else "standalone")
            )
            eff_rjid = (
                req.restore_job_id.strip()
                or f"rcafix-{sid_u.lower()}-{int(time.time())}"
            )
            eff_repl_mode = req.hsr_replication_mode.strip() or "sync"
            stage_titles = {
                "run_restore_step_preflight": "RCA Fix: Pre-Flight Recovery Validation",
                "run_hsr_restore_disable_primary": "RCA Fix: Safely Disable Primary HSR (Start -> sr_disable -> Stop)",
                "run_restore_step_post_backup": "RCA Fix: Post-Restore Full Backups (SYSTEMDB + Tenant)",
                "run_restore_step_verify_primary_hsr": "RCA Fix: Verify / Re-Enable Primary HSR",
                "run_hsr_restore_rejoin_secondary": "RCA Fix: Re-Register & Start Secondary Node",
                "run_restore_step_check_hsr_sync": "RCA Fix: Check HSR ACTIVE Synchronization",
                "run_restore_step_exit_maint": "RCA Fix: Cleanup Pacemaker & Exit Maintenance Mode",
                "run_restore_step_final_validate": "RCA Fix: Final HANA & Cluster Health Validation",
            }
            extra_params: dict[str, Any] = {
                "instance_number": eff_inst,
                "restore_job_id": eff_rjid,
                "stage_id": f"rca_fix_{req.action}",
                "stage_index": 1,
                "stage_total": 1,
                "stage_title": stage_titles.get(req.action, f"RCA Fix: {req.action}"),
                "target_tenant_db": eff_tenant,
                "restore_target_type": "full_system",
                "deployment_mode": eff_dep,
                "os_distro": eff_os,
                "primary_node": primary_host or dispatch_host,
                "secondary_node": secondary_host,
                "hsr_replication_mode": eff_repl_mode,
                "initiated_by": sess.user_email,
                "triggered_by": sess.user_email,
                "audit_id": audit_id,
            }
            if req.dry_run:
                return {
                    "status": "dry_run_preview",
                    "action": req.action,
                    "sid": sid_u,
                    "target_vm_hostname": dispatch_host,
                    "restore_job_id": eff_rjid,
                    "params": extra_params,
                    "message": (
                        f"Dry-run preview: would dispatch Zero-SSH `{req.action}` "
                        f"for {sid_u}/{eff_tenant} to `{dispatch_host}` (job {eff_rjid})."
                    ),
                }
            try:
                pub_res = await asyncio.to_thread(
                    publish_backup_action_pubsub,
                    gcp_project_id=req.gcp_project_id,
                    sid=sid_u,
                    action=req.action,
                    payload=extra_params,
                    target_vm_hostname=dispatch_host,
                    initiated_by=sess.user_email,
                    audit_id=audit_id,
                )
                await asyncio.to_thread(
                    write_restore_orchestration_event,
                    gcp_project_id=req.gcp_project_id,
                    payload={
                        "event_type": "restore_stage_dispatched",
                        "restore_job_id": eff_rjid,
                        "sid": sid_u,
                        "target_tenant_db": eff_tenant,
                        "initiated_by": sess.user_email,
                        "audit_id": audit_id,
                        "stage_index": 1,
                        "stage_total": 1,
                        "stage_id": extra_params["stage_id"],
                        "stage_title": extra_params["stage_title"],
                        "action": req.action,
                        "target_vm_hostname": dispatch_host,
                        "pubsub_message_id": pub_res.get("message_id", ""),
                        "dispatched_at_utc": datetime.datetime.now(
                            datetime.UTC
                        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "message": (
                            f"Dispatched RCA restore fix `{req.action}` to `{dispatch_host}` "
                            f"(msg {pub_res.get('message_id', '')})."
                        ),
                    },
                )
                return {
                    "status": "dispatched",
                    "transport": "zero_ssh_pubsub",
                    "action": req.action,
                    "sid": sid_u,
                    "target_tenant_db": eff_tenant,
                    "target_vm_hostname": dispatch_host,
                    "restore_job_id": eff_rjid,
                    "pubsub_message_id": pub_res.get("message_id", ""),
                    "message": (
                        f"Dispatched Zero-SSH `{req.action}` to `{dispatch_host}` for {sid_u}/{eff_tenant} "
                        f"(job `{eff_rjid}`, Pub/Sub msg `{pub_res.get('message_id', '')}`). "
                        "Track live execution in Cloud Logging `sap_restore_jobs` or re-run Tab 3 recovery once complete."
                    ),
                }
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except Exception as exc:
                return {
                    "status": "error",
                    "action": req.action,
                    "sid": sid_u,
                    "target_vm_hostname": dispatch_host,
                    "error": f"Failed to dispatch {req.action}: {exc}",
                }

        # Read-only Zero-SSH telemetry refresh
        payload = {
            "audit_id": audit_id,
            "triggered_by": sess.user_email,
        }
        if req.dry_run:
            return {
                "status": "dry_run_preview",
                "action": "refresh_telemetry",
                "sid": sid_u,
                "engine_id": req.engine_id,
                "message": f"Dry-run preview: would dispatch read-only `refresh_telemetry` for {sid_u}.",
            }
        try:
            return await asyncio.to_thread(
                dispatch_hub_action_pubsub,
                gcp_project_id=req.gcp_project_id,
                sid=sid_u,
                engine_id=req.engine_id,
                action="refresh_telemetry",
                payload=payload,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            return {
                "status": "error",
                "action": "refresh_telemetry",
                "sid": sid_u,
                "error": f"Failed to dispatch refresh_telemetry: {exc}",
            }

    @api.post("/api/rca/archives")
    async def api_rca_archive_save(
        request: Request,
        req: RcaArchiveCreateRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                save_rca_archive,
                gcp_project_id=req.gcp_project_id,
                sid=req.sid,
                database=req.database,
                engine_id=req.engine_id,
                database_type=req.database_type,
                backup_type=req.backup_type,
                backup_id=req.backup_id,
                primary_node=req.primary_node,
                failed_at_utc=req.failed_at_utc,
                root_cause_category=req.root_cause_category,
                severity=req.severity,
                confidence_pct=req.confidence_pct,
                retry_verdict=req.retry_verdict,
                summary=req.summary,
                resolution_status=req.resolution_status,
                resolution_note=req.resolution_note,
                action_taken=req.action_taken,
                archived_by=sess.user_email,
                archived_by_role=sess.role,
                audit_id=str(getattr(request.state, "audit_id", "")),
                verification_probes=req.verification_probes,
                causal_timeline=req.causal_timeline,
                hypotheses=req.hypotheses,
                recommended_actions=req.recommended_actions,
                evidence_items=req.evidence_items,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.get("/api/rca/archives")
    async def api_rca_archive_list(
        request: Request,
        gcp_project_id: str = "",
        sid: str = "",
        resolution_status: str = "",
        lookback_days: int = 90,
        limit: int = 40,
    ) -> dict[str, Any]:
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        try:
            return await asyncio.to_thread(
                fetch_rca_archives,
                gcp_project_id=proj,
                sid=sid,
                resolution_status=resolution_status,
                lookback_days=lookback_days,
                limit=limit,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/rca/ai-pilot")
    async def api_rca_ai_pilot(
        request: Request,
        req: AiPilotRcaRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())

        sid_u = req.sid.strip().upper()
        db_u = req.database.strip().upper()

        # Prefer server-cached failed record if client sent minimal payload
        failed_record = dict(req.failed_backup or {})
        req_rjid = str(
            failed_record.get("restore_job_id") or failed_record.get("backup_id") or ""
        ).strip()
        if not failed_record.get("catalog_message") and not failed_record.get("rca"):
            for item in sess.tool_state.get("last_failed_backups_scan") or []:
                item_id = str(
                    item.get("restore_job_id") or item.get("backup_id") or ""
                ).strip()
                if req_rjid and item_id == req_rjid:
                    failed_record = dict(item)
                    break
                if (
                    str(item.get("sid", "")).upper() == sid_u
                    and str(item.get("database", "")).upper() == db_u
                ):
                    failed_record = dict(item)
                    break
        failed_record.setdefault("gcp_project_id", req.gcp_project_id)
        failed_record.setdefault("sid", sid_u)
        failed_record.setdefault("database", db_u)
        failed_record.setdefault("database_type", "SAP HANA")

        inc_kind = "restore" if is_restore_incident(failed_record) else "backup"
        bid = str(
            failed_record.get("restore_job_id")
            or failed_record.get("backup_id")
            or ""
        )
        conv_key = f"{req.gcp_project_id}:{inc_kind}:{sid_u}:{db_u}:{bid or 'latest'}"

        history_map: dict[str, list[dict[str, str]]] = dict(
            sess.tool_state.get("ai_pilot_history") or {}
        )
        if req.reset_history:
            history_map.pop(conv_key, None)
            sess.tool_state["ai_pilot_history"] = history_map

        inv_cache: dict[str, dict[str, Any]] = (
            sess.tool_state.get("rca_investigations") or {}
        )
        inv_bundle = (
            inv_cache.get(f"{req.gcp_project_id}:{inc_kind}:{sid_u}:{db_u}:{bid}:latest")
            or inv_cache.get(f"{req.gcp_project_id}:{inc_kind}:{sid_u}:{db_u}:latest")
            or inv_cache.get(f"{req.gcp_project_id}:{sid_u}:{db_u}:latest")
        )

        prior_history = list(history_map.get(conv_key) or [])
        result = await asyncio.to_thread(
            analyze_failed_backup_with_gemini,
            failed_backup=failed_record,
            question=req.question,
            history=prior_history,
            dry_run=req.dry_run,
            model_name=GEMINI_MODEL,
            investigation_bundle=inv_bundle,
        )
        if result.get("status") == "success":
            updated_hist = [
                *prior_history,
                {"role": "user", "text": str(result.get("question", req.question))},
                {"role": "model", "text": str(result.get("reply", ""))},
            ][-12:]
            history_map[conv_key] = updated_hist
            sess.tool_state["ai_pilot_history"] = history_map
            result["history_length"] = len(updated_hist)
        return result

    @api.post("/api/troubleshoot/rca")
    async def api_troubleshoot_rca(
        request: Request,
        req: TroubleshootRcaRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        ctx = _SessionToolContext(sess.tool_state)
        return await asyncio.to_thread(
            troubleshoot_backup_failure,
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
            vm_hostname=req.vm_hostname,
            secondary_vm_hostname=req.secondary_vm_hostname,
            backup_type=req.backup_type,
            error_log_snippet=req.error_log_snippet,
            hana_log_usage_pct=req.hana_log_usage_pct,
            dry_run=req.dry_run,
            mock_failure_scenario=req.mock_failure_scenario,
            tool_context=ctx,  # type: ignore[arg-type]
        )

    @api.post("/api/troubleshoot/retry")
    async def api_troubleshoot_retry(
        request: Request,
        req: TroubleshootRetryRequest,
    ) -> dict[str, Any]:
        sess, _ = require_permission(
            request,
            "backup.retry",
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
        )
        args = req.model_dump()
        _reject_if_secret(args)
        ctx = _tool_ctx_with_audit(request, sess, req.gcp_project_id)
        blocked = await backup_guardrail_callback(
            _ToolShim("retry_backup"),  # type: ignore[arg-type]
            args,
            ctx,  # type: ignore[arg-type]
        )
        if blocked is not None:
            return blocked
        saved_rec = config_store.get(req.gcp_project_id, req.sid, req.db_engine) or {}
        saved_cfg = saved_rec.get("config") or {}
        eff_bucket = req.bucket_name or str(saved_cfg.get("bucket_name") or "")
        eff_prefix = str(saved_cfg.get("folder_prefix") or "")
        eff_engine = req.db_engine or str(saved_cfg.get("db_engine") or "")
        return await asyncio.to_thread(
            retry_backup,
            gcp_project_id=req.gcp_project_id,
            sid=req.sid,
            target_vm_hostname=req.target_vm_hostname,
            zone=req.zone,
            backup_type=req.backup_type,
            instance_number=req.instance_number,
            hdbuserstore_key=req.hdbuserstore_key,
            data_disk_name=req.data_disk_name,
            abandon_prepared_snapshot=req.abandon_prepared_snapshot,
            dry_run=req.dry_run,
            user_confirmed=req.user_confirmed,
            target_databases=req.target_databases,
            tool_context=ctx,  # type: ignore[arg-type]
            bucket_name=eff_bucket,
            folder_prefix=eff_prefix,
            staging_dir=req.staging_dir,
            disk_retention_count=req.disk_retention_count,
            max_disk_usage_pct=req.max_disk_usage_pct,
            db_engine=eff_engine,
        )

    # ------------------------------------------------------------------
    # Tab 3: Restore & Recovery Dashboard
    # ------------------------------------------------------------------

    _VALIDATED_RESTORE_PLANS: dict[str, dict[str, Any]] = {}
    _VALIDATED_RESTORE_PLAN_LOG = "sap_validated_restore_plans"

    def _persist_validated_restore_plan(
        gcp_project_id: str, plan_hash: str, plan_entry: dict[str, Any]
    ) -> None:
        if not plan_hash or not isinstance(plan_entry, dict):
            return
        _VALIDATED_RESTORE_PLANS[plan_hash] = dict(plan_entry)
        proj = str(gcp_project_id or "").strip()
        if not proj or os.environ.get("PYTEST_CURRENT_TEST"):
            return
        try:
            from app.audit_log import sanitize_audit_value
            from app.telemetry_hub import _get_authorized_session

            session = _get_authorized_session()
            session.post(
                "https://logging.googleapis.com/v2/entries:write",
                json={
                    "logName": f"projects/{proj}/logs/{_VALIDATED_RESTORE_PLAN_LOG}",
                    "resource": {"type": "global", "labels": {"project_id": proj}},
                    "entries": [
                        {
                            "severity": "INFO",
                            "jsonPayload": {
                                "restore_plan_hash": plan_hash,
                                "plan_entry": sanitize_audit_value(plan_entry),
                            },
                        }
                    ],
                },
                timeout=8,
            )
        except Exception:
            pass

    def _rehydrate_validated_restore_plan(
        sess: _DashboardSession, plan_hash: str, gcp_project_id: str = ""
    ) -> dict[str, Any]:
        plans_map = sess.tool_state.setdefault("restore_plans", {})
        if isinstance(plans_map, dict) and isinstance(plans_map.get(plan_hash), dict):
            return plans_map[plan_hash]
        cached = _VALIDATED_RESTORE_PLANS.get(plan_hash)
        if isinstance(cached, dict):
            plans_map[plan_hash] = dict(cached)
            return plans_map[plan_hash]
        proj = str(gcp_project_id or _resolve_default_project_id() or "").strip()
        if proj and plan_hash and not os.environ.get("PYTEST_CURRENT_TEST"):
            try:
                from app.telemetry_hub import _get_authorized_session

                session = _get_authorized_session()
                resp = session.post(
                    "https://logging.googleapis.com/v2/entries:list",
                    json={
                        "resourceNames": [f"projects/{proj}"],
                        "filter": (
                            f'logName="projects/{proj}/logs/{_VALIDATED_RESTORE_PLAN_LOG}" '
                            f'AND jsonPayload.restore_plan_hash="{plan_hash}"'
                        ),
                        "orderBy": "timestamp desc",
                        "pageSize": 1,
                    },
                    timeout=8,
                )
                if resp.status_code == 200:
                    for entry in resp.json().get("entries") or []:
                        jp = entry.get("jsonPayload") or {}
                        pe = jp.get("plan_entry")
                        if isinstance(pe, dict):
                            _VALIDATED_RESTORE_PLANS[plan_hash] = pe
                            plans_map[plan_hash] = dict(pe)
                            return plans_map[plan_hash]
            except Exception:
                pass
        return {}

    @api.post("/api/restore/validate")
    async def api_restore_validate(
        request: Request,
        req: RestoreValidateRequest,
    ) -> dict[str, Any]:
        sess, _ = require_permission(
            request,
            "restore.validate",
            gcp_project_id=req.target_gcp_project or req.source_gcp_project,
            sid=req.target_sid or req.source_sid,
        )
        _reject_if_secret(req.model_dump())
        ctx = _tool_ctx_with_audit(
            request, sess, req.target_gcp_project or req.source_gcp_project
        )
        custom_hooks_plan: dict[str, Any] | None = None
        if req.pre_hook_ids or req.post_hook_ids:
            try:
                custom_hooks_plan = resolve_and_validate_hooks_for_execution(
                    gcp_project_id=req.target_gcp_project or req.source_gcp_project,
                    activity="restore",
                    sid=req.target_sid or req.source_sid,
                    pre_hook_ids=req.pre_hook_ids,
                    post_hook_ids=req.post_hook_ids,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        res = await asyncio.to_thread(
            validate_restore_request,
            restore_scope=req.restore_scope,
            source_sid=req.source_sid,
            source_vm_hostname=req.source_vm_hostname,
            source_gcp_project=req.source_gcp_project,
            target_sid=req.target_sid,
            target_vm_hostname=req.target_vm_hostname,
            target_gcp_project=req.target_gcp_project,
            db_operation_mode=req.db_operation_mode,
            vm_operation_mode=req.vm_operation_mode,
            recovery_timestamp_utc=req.recovery_timestamp_utc,
            tool_context=ctx,  # type: ignore[arg-type]
            restore_target_type=req.restore_target_type,
            target_tenant_db=req.target_tenant_db,
            recovery_method=req.recovery_method,
            specific_backup_id=req.specific_backup_id,
            target_deployment_type=req.target_deployment_type,
            os_distro=req.os_distro,
            secondary_vm_hostname=req.secondary_vm_hostname,
            instance_number=req.instance_number,
            hsr_replication_mode=req.hsr_replication_mode,
            execution_mode=req.execution_mode,
            restore_backup_source=req.restore_backup_source,
            source_snapshot_name=req.source_snapshot_name,
            source_snapshot_group_name=req.source_snapshot_group_name,
            data_disk_name=req.data_disk_name,
            data_disk_zone=req.data_disk_zone,
            new_disk_name=req.new_disk_name,
            new_disk_type=req.new_disk_type,
        )
        if isinstance(res, dict):
            plan_hash = str(res.get("restore_plan_hash") or "")
            plans_map = sess.tool_state.get("restore_plans")
            if custom_hooks_plan is not None:
                res["custom_hooks_plan"] = custom_hooks_plan
                if (
                    plan_hash
                    and isinstance(plans_map, dict)
                    and isinstance(plans_map.get(plan_hash), dict)
                ):
                    plans_map[plan_hash]["custom_hooks_plan"] = custom_hooks_plan
            if (
                plan_hash
                and isinstance(plans_map, dict)
                and isinstance(plans_map.get(plan_hash), dict)
            ):
                await asyncio.to_thread(
                    _persist_validated_restore_plan,
                    req.target_gcp_project or req.source_gcp_project,
                    plan_hash,
                    plans_map[plan_hash],
                )
        return res

    async def _monitor_hsr_restore_background(
        gcp_project_id: str,
        restore_job_id: str,
        sid: str,
        archive_meta: dict[str, Any] | None = None,
    ) -> None:
        """Background server-side stage advancer for multi-stage HSR + Pacemaker automated restores."""
        meta = dict(archive_meta or {})
        started_mono = float(meta.get("started_monotonic") or time.monotonic())
        for _ in range(540):  # up to 45 minutes at 5s interval
            await asyncio.sleep(5)
            try:
                status = await asyncio.to_thread(
                    fetch_and_advance_restore_job,
                    gcp_project_id=gcp_project_id,
                    restore_job_id=restore_job_id,
                    sid=sid,
                    auto_advance=True,
                    include_live_logs=False,
                )
                if status.get("overall_state") in {"succeeded", "failed"}:
                    try:
                        full_st = await asyncio.to_thread(
                            fetch_and_advance_restore_job,
                            gcp_project_id=gcp_project_id,
                            restore_job_id=restore_job_id,
                            sid=sid,
                            auto_advance=False,
                            include_live_logs=True,
                        )
                        ll = full_st.get("live_logs") or {}
                        hana_lines = list(ll.get("backup_log_lines") or []) + [
                            f"[backint] {ln}"
                            for ln in (ll.get("backint_log_lines") or [])
                        ]
                        elapsed_s = max(1, round(time.monotonic() - started_mono))
                        eff_sid = sid or str(full_st.get("sid") or "")
                        eff_tenant = str(
                            full_st.get("target_tenant_db")
                            or meta.get("target_tenant_db")
                            or eff_sid
                        )
                        eff_outcome = str(full_st.get("overall_state") or "failed")
                        eff_stages = list(full_st.get("stages") or [])
                        if eff_outcome == "succeeded":
                            banner = (
                                f"Automated Backint restore completed cleanly for "
                                f"{eff_sid}/{eff_tenant} in {elapsed_s}s."
                            )
                        else:
                            failed_st = next(
                                (
                                    s
                                    for s in eff_stages
                                    if str(s.get("state") or "").lower() == "failed"
                                ),
                                None,
                            )
                            banner = (
                                f"Automated restore halted on "
                                f"{(failed_st or {}).get('title') or 'stage'}: "
                                f"{(failed_st or {}).get('message') or 'Inspect VM worker log.'}"
                            )
                        await asyncio.to_thread(
                            save_restore_screen_archive,
                            gcp_project_id=gcp_project_id,
                            restore_job_id=restore_job_id,
                            sid=eff_sid,
                            target_tenant_db=eff_tenant,
                            overall_state=eff_outcome,
                            archived_by=str(meta.get("archived_by") or ""),
                            archived_by_role=str(meta.get("archived_by_role") or ""),
                            audit_id=str(meta.get("audit_id") or ""),
                            restore_plan_hash=str(meta.get("restore_plan_hash") or ""),
                            deployment_mode=str(
                                full_st.get("deployment_mode")
                                or meta.get("deployment_mode")
                                or ""
                            ),
                            execution_mode=str(
                                meta.get("execution_mode") or "automated"
                            ),
                            recovery_method=str(meta.get("recovery_method") or ""),
                            recovery_method_label=str(
                                meta.get("recovery_method_label") or ""
                            ),
                            primary_node=str(meta.get("primary_node") or ""),
                            secondary_node=str(meta.get("secondary_node") or ""),
                            os_distro=str(meta.get("os_distro") or ""),
                            instance_number=str(meta.get("instance_number") or ""),
                            elapsed_seconds=elapsed_s,
                            progress_pct=int(full_st.get("progress_pct") or 100),
                            stages_completed=int(full_st.get("stages_completed") or 0),
                            stage_total=int(full_st.get("stage_total") or 1),
                            summary_banner=banner,
                            stages=eff_stages,
                            worker_log_lines=list(
                                full_st.get("worker_log_lines") or []
                            ),
                            hana_log_lines=hana_lines,
                            source_trigger="background_monitor",
                        )
                    except Exception as arch_exc:
                        logger.warning(
                            "Background restore archive skipped (%s): %s",
                            restore_job_id,
                            type(arch_exc).__name__,
                        )
                    return
            except Exception as exc:
                logger.warning(
                    "Background restore monitor warning (%s): %s",
                    restore_job_id,
                    type(exc).__name__,
                )

    def _build_restore_archive_meta(
        request: Request,
        sess: _DashboardSession,
        plan_hash: str,
        dispatch_res: dict[str, Any],
    ) -> dict[str, Any]:
        plan_entry = (sess.tool_state.get("restore_plans") or {}).get(plan_hash) or {}
        rb = plan_entry.get("backint_restore_runbook") or {}
        req_d = plan_entry.get("restore_request") or {}
        return {
            "started_monotonic": time.monotonic(),
            "archived_by": sess.user_email,
            "archived_by_role": sess.role,
            "audit_id": str(getattr(request.state, "audit_id", "")),
            "restore_plan_hash": plan_hash,
            "deployment_mode": str(
                dispatch_res.get("deployment_mode") or rb.get("deployment_mode") or ""
            ),
            "execution_mode": str(dispatch_res.get("execution_mode") or "automated"),
            "target_tenant_db": str(
                dispatch_res.get("target_tenant_db") or rb.get("target_tenant_db") or ""
            ),
            "recovery_method": str(rb.get("recovery_method") or ""),
            "recovery_method_label": str(rb.get("recovery_method_label") or ""),
            "primary_node": str(
                rb.get("primary_node") or req_d.get("target_vm_hostname") or ""
            ),
            "secondary_node": str(rb.get("secondary_node") or ""),
            "os_distro": str(rb.get("os_distro") or ""),
            "instance_number": str(rb.get("instance_number") or ""),
        }

    @api.post("/api/restore/execute")
    async def api_restore_execute(
        request: Request,
        req: RestoreExecuteRequest,
    ) -> dict[str, Any]:
        is_live_auto = req.execution_mode == "automated" and not req.dry_run
        req_perm = "restore.execute" if is_live_auto else "restore.validate"
        sess = require_csrf_session(request)
        plan_entry = await asyncio.to_thread(
            _rehydrate_validated_restore_plan, sess, req.restore_plan_hash
        )
        plan_req = plan_entry.get("restore_request") or {}
        tgt_proj = str(plan_req.get("target_gcp_project") or "")
        tgt_sid = str(plan_req.get("target_sid") or req.confirm_target_sid or "")
        sess, _ = require_permission(
            request,
            req_perm,
            gcp_project_id=tgt_proj,
            sid=tgt_sid,
        )
        _reject_if_secret(req.model_dump())
        ctx = _tool_ctx_with_audit(request, sess, tgt_proj)
        blocked = await backup_guardrail_callback(
            _ToolShim("execute_hana_restore"),  # type: ignore[arg-type]
            req.model_dump(),
            ctx,  # type: ignore[arg-type]
        )
        if blocked is not None:
            return blocked
        custom_hooks_plan: dict[str, Any] | None = None
        if req.pre_hook_ids or req.post_hook_ids:
            try:
                custom_hooks_plan = resolve_and_validate_hooks_for_execution(
                    gcp_project_id=tgt_proj or _resolve_default_project_id(),
                    activity="restore",
                    sid=tgt_sid,
                    pre_hook_ids=req.pre_hook_ids,
                    post_hook_ids=req.post_hook_ids,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            ctx.state["_custom_hooks_plan"] = custom_hooks_plan
        res = await asyncio.to_thread(
            execute_hana_restore,
            restore_plan_hash=req.restore_plan_hash,
            execution_mode=req.execution_mode,
            user_confirmed=req.user_confirmed,
            apps_stopped_confirmed=req.apps_stopped_confirmed,
            confirm_target_sid=req.confirm_target_sid,
            dry_run=req.dry_run,
            tool_context=ctx,  # type: ignore[arg-type]
        )
        if custom_hooks_plan is not None and isinstance(res, dict):
            res["custom_hooks_plan"] = custom_hooks_plan
        if (
            res.get("status") == "dispatched_automated_restore"
            and int(res.get("stage_total") or 1) > 1
            and res.get("restore_job_id")
            and res.get("gcp_project_id")
        ):
            bg_task = asyncio.create_task(
                _monitor_hsr_restore_background(
                    str(res["gcp_project_id"]),
                    str(res["restore_job_id"]),
                    str(res.get("target_sid") or ""),
                    archive_meta=_build_restore_archive_meta(
                        request, sess, req.restore_plan_hash, res
                    ),
                )
            )
            bg_restore_tasks.add(bg_task)
            bg_task.add_done_callback(bg_restore_tasks.discard)
        return res

    @api.post("/api/restore/execute-steps")
    async def api_restore_execute_steps(
        request: Request,
        req: RestoreExecuteStepsRequest,
    ) -> dict[str, Any]:
        req_perm = "restore.validate" if req.dry_run else "restore.execute"
        sess = require_csrf_session(request)
        plan_entry = await asyncio.to_thread(
            _rehydrate_validated_restore_plan, sess, req.restore_plan_hash
        )
        plan_req = plan_entry.get("restore_request") or {}
        tgt_proj = str(plan_req.get("target_gcp_project") or "")
        tgt_sid = str(plan_req.get("target_sid") or req.confirm_target_sid or "")
        sess, _ = require_permission(
            request,
            req_perm,
            gcp_project_id=tgt_proj,
            sid=tgt_sid,
        )
        _reject_if_secret(req.model_dump())
        ctx = _tool_ctx_with_audit(request, sess, tgt_proj)
        blocked = await backup_guardrail_callback(
            _ToolShim("execute_hana_restore_steps"),  # type: ignore[arg-type]
            req.model_dump(),
            ctx,  # type: ignore[arg-type]
        )
        if blocked is not None:
            return blocked
        res = await asyncio.to_thread(
            execute_hana_restore_steps,
            restore_plan_hash=req.restore_plan_hash,
            step_ids=req.step_ids,
            user_confirmed=req.user_confirmed,
            apps_stopped_confirmed=req.apps_stopped_confirmed,
            confirm_target_sid=req.confirm_target_sid,
            dry_run=req.dry_run,
            tool_context=ctx,  # type: ignore[arg-type]
        )
        if (
            res.get("status") == "dispatched_automated_restore"
            and int(res.get("stage_total") or 1) > 1
            and res.get("restore_job_id")
            and res.get("gcp_project_id")
        ):
            bg_task = asyncio.create_task(
                _monitor_hsr_restore_background(
                    str(res["gcp_project_id"]),
                    str(res["restore_job_id"]),
                    str(res.get("target_sid") or ""),
                    archive_meta=_build_restore_archive_meta(
                        request, sess, req.restore_plan_hash, res
                    ),
                )
            )
            bg_restore_tasks.add(bg_task)
            bg_task.add_done_callback(bg_restore_tasks.discard)
        return res

    @api.post("/api/restore/jobs")
    async def api_restore_jobs(
        request: Request,
        req: RestoreJobStatusRequest,
    ) -> dict[str, Any]:
        require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        return await asyncio.to_thread(
            get_restore_job_status,
            gcp_project_id=req.gcp_project_id,
            restore_job_id=req.restore_job_id,
            sid=req.sid,
            auto_advance=req.auto_advance,
            include_live_logs=req.include_live_logs,
        )

    _ARCHIVES_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
    _ARCHIVES_CACHE_TTL_SEC = 30.0

    @api.post("/api/restore/archives")
    async def api_restore_archive_save(
        request: Request,
        req: RestoreArchiveCreateRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        _ARCHIVES_CACHE.clear()
        try:
            return await asyncio.to_thread(
                save_restore_screen_archive,
                gcp_project_id=req.gcp_project_id,
                restore_job_id=req.restore_job_id,
                sid=req.sid,
                target_tenant_db=req.target_tenant_db,
                overall_state=req.overall_state,
                archived_by=sess.user_email,
                archived_by_role=sess.role,
                audit_id=str(getattr(request.state, "audit_id", "")),
                restore_plan_hash=req.restore_plan_hash,
                deployment_mode=req.deployment_mode,
                execution_mode=req.execution_mode,
                recovery_method=req.recovery_method,
                recovery_method_label=req.recovery_method_label,
                primary_node=req.primary_node,
                secondary_node=req.secondary_node,
                os_distro=req.os_distro,
                instance_number=req.instance_number,
                elapsed_seconds=req.elapsed_seconds,
                progress_pct=req.progress_pct,
                stages_completed=req.stages_completed,
                stage_total=req.stage_total,
                summary_banner=req.summary_banner,
                stages=req.stages,
                worker_log_lines=req.worker_log_lines,
                hana_log_lines=req.hana_log_lines,
                plan_summary=req.plan_summary,
                source_trigger="console_ui",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.get("/api/restore/archives")
    async def api_restore_archive_list(
        request: Request,
        gcp_project_id: str = "",
        sid: str = "",
        outcome: str = "",
        lookback_days: int = 90,
        limit: int = 30,
        force_sync: bool = False,
    ) -> dict[str, Any]:
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        cache_key = f"{proj}|{sid}|{outcome}|{lookback_days}|{limit}"
        now_m = time.monotonic()
        if not force_sync and cache_key in _ARCHIVES_CACHE:
            ts_m, cached_res = _ARCHIVES_CACHE[cache_key]
            if (now_m - ts_m) < _ARCHIVES_CACHE_TTL_SEC:
                return cached_res
        try:
            res = await asyncio.to_thread(
                fetch_restore_screen_archives,
                gcp_project_id=proj,
                sid=sid,
                outcome=outcome,
                lookback_days=lookback_days,
                limit=limit,
            )
            _ARCHIVES_CACHE[cache_key] = (time.monotonic(), res)
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Enterprise Agentic AI Hub: Skills Catalog, Governance & Engines
    # ------------------------------------------------------------------

    @api.get("/api/enterprise/skills")
    async def api_enterprise_skills(
        request: Request,
        gcp_project_id: str = "",
    ) -> dict[str, Any]:
        sess = require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        authz = _resolve_session_authz(sess, proj)
        actor_perms = set(authz.get("permissions") or [])
        skill_items: list[dict[str, Any]] = []
        total_skill_tokens = 0
        for sk in SKILLS:
            fm = getattr(sk, "frontmatter", None)
            meta = getattr(fm, "metadata", None) or {}
            if not isinstance(meta, dict):
                meta = {}
            tools_list = [
                str(t).strip()
                for t in (meta.get("adk_additional_tools") or [])
                if str(t).strip()
            ]
            tiers = [classify_action_autonomy(t)["tier"] for t in tools_list]
            max_tier = max(tiers, default="L0")
            tok_meta = compute_skill_token_telemetry(
                SKILLS_DIR, sk, actor_permissions=actor_perms
            )
            total_skill_tokens += int(tok_meta["skill_md_tokens"])
            skill_items.append(
                {
                    "name": str(getattr(sk, "name", "")),
                    "description": str(getattr(sk, "description", "")).strip(),
                    "domain": str(meta.get("domain") or "sap-hana-gcp"),
                    "version": str(meta.get("version") or "1.0.0"),
                    "tools": [
                        {
                            "name": t,
                            "tier": classify_action_autonomy(t)["tier"],
                            "label": classify_action_autonomy(t)["label"],
                            "permitted": t in tok_meta["permitted_tools_for_actor"],
                        }
                        for t in tools_list
                    ],
                    "max_autonomy_tier": max_tier,
                    "token_telemetry": tok_meta,
                }
            )
        return {
            "status": "ok",
            "model": GEMINI_MODEL,
            "model_tiers": MODEL_TIER_CONFIG,
            "skill_count": len(skill_items),
            "tool_count": len(DOMAIN_TOOLS),
            "total_skill_tokens": total_skill_tokens,
            "discovery_mode": "LAZY",
            "skills": skill_items,
            "autonomy_tiers": list(AUTONOMY_TIER_META.values()),
        }

    @api.get("/api/enterprise/ai-finops")
    async def api_enterprise_ai_finops_get(
        request: Request,
        gcp_project_id: str = "",
        force_sync: bool = False,
    ) -> dict[str, Any]:
        sess = require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        return await asyncio.to_thread(
            get_ai_finops_summary,
            proj,
            actor_email=sess.user_email,
            force_sync=force_sync,
        )

    @api.post("/api/enterprise/ai-finops/policy")
    async def api_enterprise_ai_finops_policy_save(
        request: Request,
        req: TokenBudgetUpdateRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "governance.write", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        updates = req.model_dump(exclude={"gcp_project_id"})
        return await asyncio.to_thread(
            save_token_budget_policy,
            gcp_project_id=proj,
            actor=sess.user_email,
            updates=updates,
        )

    # ------------------------------------------------------------------
    # Enterprise Backup Suite: SLA Templates, Drift, 3-2-1-1-0, Legal Holds,
    # Maintenance Blackout Windows & Signed Compliance Evidence Packs (0-Token)
    # ------------------------------------------------------------------

    @api.get("/api/enterprise/sla-templates")
    async def api_enterprise_sla_templates(request: Request) -> dict[str, Any]:
        require_session(request)
        return {
            "status": "ok",
            "templates": list_sla_policy_templates(),
        }

    @api.post("/api/enterprise/sla-templates/drift")
    async def api_enterprise_sla_drift(
        request: Request,
        req: EnterpriseDriftRequest,
    ) -> dict[str, Any]:
        require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        saved = config_store.list_all()
        return await asyncio.to_thread(
            detect_fleet_policy_drift,
            gcp_project_id=proj,
            saved_configs=saved,
            default_template_id=req.default_template_id,
        )

    @api.post("/api/enterprise/32110-audit")
    async def api_enterprise_32110_audit(
        request: Request,
        req: CompliancePackRequest,
    ) -> dict[str, Any]:
        require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        saved = config_store.list_all()
        cyber = await asyncio.to_thread(
            scan_cyber_resilience_posture_engine, gcp_project_id=proj, sid=""
        )
        return await asyncio.to_thread(
            evaluate_32110_resilience,
            gcp_project_id=proj,
            saved_configs=saved,
            cyber_scan_result=cyber,
        )

    @api.get("/api/enterprise/legal-holds")
    async def api_enterprise_legal_holds_list(
        request: Request,
        gcp_project_id: str = "",
        force_sync: bool = False,
    ) -> dict[str, Any]:
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        holds = await asyncio.to_thread(list_legal_holds, proj, force_sync=force_sync)
        return {"status": "ok", "gcp_project_id": proj, "holds": holds}

    @api.post("/api/enterprise/legal-holds")
    async def api_enterprise_legal_holds_create(
        request: Request,
        req: LegalHoldCreateRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "governance.write", gcp_project_id=proj, sid=req.sid
        )
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                create_legal_hold,
                gcp_project_id=proj,
                sid=req.sid,
                recovery_point_name=req.recovery_point_name,
                recovery_point_type=req.recovery_point_type,
                case_reference=req.case_reference,
                reason=req.reason,
                actor=sess.user_email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/legal-holds/release")
    async def api_enterprise_legal_holds_release(
        request: Request,
        req: LegalHoldReleaseRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "governance.write", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                release_legal_hold,
                gcp_project_id=proj,
                hold_id=req.hold_id,
                actor=sess.user_email,
            )
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.get("/api/enterprise/maintenance-windows")
    async def api_enterprise_maint_list(
        request: Request,
        gcp_project_id: str = "",
        force_sync: bool = False,
    ) -> dict[str, Any]:
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        windows = await asyncio.to_thread(
            list_maintenance_windows, proj, force_sync=force_sync
        )
        return {"status": "ok", "gcp_project_id": proj, "windows": windows}

    @api.post("/api/enterprise/maintenance-windows")
    async def api_enterprise_maint_create(
        request: Request,
        req: MaintenanceWindowCreateRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "config.save", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                create_maintenance_window,
                gcp_project_id=proj,
                sids=req.sids,
                start_utc=req.start_utc,
                end_utc=req.end_utc,
                reason=req.reason,
                change_ticket=req.change_ticket,
                actor=sess.user_email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/maintenance-windows/delete")
    async def api_enterprise_maint_delete(
        request: Request,
        req: MaintenanceWindowDeleteRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "config.save", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                delete_maintenance_window,
                gcp_project_id=proj,
                window_id=req.window_id,
                actor=sess.user_email,
            )
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/compliance-pack")
    async def api_enterprise_compliance_pack(
        request: Request,
        req: CompliancePackRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        saved = config_store.list_all()
        gov_pol = await asyncio.to_thread(get_governance_policy, proj)
        rbac_sync = await asyncio.to_thread(get_gcp_iam_sync_status, proj)
        finops_sum = await asyncio.to_thread(
            get_ai_finops_summary, proj, actor_email=sess.user_email
        )
        return await asyncio.to_thread(
            generate_compliance_evidence_pack,
            gcp_project_id=proj,
            actor=sess.user_email,
            saved_configs=saved,
            security_posture=get_security_posture(),
            governance_policy=gov_pol,
            rbac_sync=rbac_sync,
            ai_finops_summary=finops_sum,
        )

    # ------------------------------------------------------------------
    # Zero-SSH Custom Pre/Post Hook Scripts (Backup & Restore Flexibility)
    # ------------------------------------------------------------------

    @api.get("/api/enterprise/hooks")
    async def api_enterprise_hooks_list(
        request: Request,
        gcp_project_id: str = "",
        activity: str = "",
        phase: str = "",
        sid: str = "",
        force_sync: bool = False,
    ) -> dict[str, Any]:
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        hooks = await asyncio.to_thread(
            list_custom_hooks,
            proj,
            activity=activity,
            phase=phase,
            sid=sid,
            force_sync=force_sync,
        )
        return {
            "status": "ok",
            "gcp_project_id": proj,
            "hooks": hooks,
            "blueprints": BUILTIN_HOOK_BLUEPRINTS,
        }

    @api.post("/api/enterprise/hooks")
    async def api_enterprise_hooks_upsert(
        request: Request,
        req: CustomHookUpsertRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "config.save", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                upsert_custom_hook,
                gcp_project_id=proj,
                hook_id=req.hook_id,
                name=req.name,
                activity=req.activity,
                phase=req.phase,
                script_path=req.script_path,
                sha256=req.sha256,
                run_as_user=req.run_as_user,
                on_failure=req.on_failure,
                timeout_seconds=req.timeout_seconds,
                sids=req.sids,
                safe_env=req.safe_env,
                description=req.description,
                actor=sess.user_email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/hooks/delete")
    async def api_enterprise_hooks_delete(
        request: Request,
        req: CustomHookDeleteRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "config.save", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                delete_custom_hook,
                gcp_project_id=proj,
                hook_id=req.hook_id,
                actor=sess.user_email,
            )
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/hooks/run")
    async def api_enterprise_hooks_run(
        request: Request,
        req: CustomHookRunRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        req_perm = "restore.execute" if req.activity == "restore" else "backup.trigger"
        sess, _ = require_permission(
            request, req_perm, gcp_project_id=proj, sid=req.sid
        )
        _reject_if_secret(req.model_dump())
        try:
            plan = await asyncio.to_thread(
                resolve_and_validate_hooks_for_execution,
                gcp_project_id=proj,
                activity=req.activity,
                sid=req.sid,
                pre_hook_ids=[req.hook_id] if req.phase == "pre" else [],
                post_hook_ids=[req.hook_id] if req.phase == "post" else [],
                runtime_env_overrides=req.runtime_env,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        hooks_list = plan["pre_hooks"] if req.phase == "pre" else plan["post_hooks"]
        hook_spec = hooks_list[0]
        if req.dry_run or not req.user_confirmed:
            return {
                "status": "dry_run_preview" if req.dry_run else "approval_required",
                "gcp_project_id": proj,
                "sid": req.sid.upper(),
                "hook": hook_spec,
                "message": (
                    f"Dry-run preview for '{hook_spec['name']}' ({hook_spec['script_path']}) on SID '{req.sid.upper()}'. "
                    "Confirm to dispatch via Zero-SSH Pub/Sub."
                ),
            }

        pub_res = await asyncio.to_thread(
            publish_backup_action_pubsub,
            gcp_project_id=proj,
            sid=req.sid.upper(),
            action="run_custom_hook",
            payload={
                "hook": hook_spec,
                "activity": req.activity,
                "phase": req.phase,
            },
            initiated_by=sess.user_email,
            audit_id=str(getattr(request.state, "audit_id", "")),
        )
        return {
            "status": "dispatched_zero_ssh_hook",
            "gcp_project_id": proj,
            "sid": req.sid.upper(),
            "hook": hook_spec,
            "pubsub": pub_res,
        }

    @api.get("/api/enterprise/governance")
    async def api_enterprise_governance_get(
        request: Request,
        gcp_project_id: str = "",
        force_sync: bool = False,
    ) -> dict[str, Any]:
        sess = require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        policy = await asyncio.to_thread(
            get_governance_policy, proj, force_sync=force_sync
        )
        approvals = await asyncio.to_thread(
            list_dual_approval_requests,
            proj,
            only_recent_pending=True,
            viewer_email=sess.user_email,
            only_actionable_for_viewer=True,
        )
        return {
            "status": "ok",
            "gcp_project_id": proj,
            "policy": policy,
            "approvals": approvals,
            "autonomy_tiers": list(AUTONOMY_TIER_META.values()),
        }

    @api.post("/api/enterprise/governance")
    async def api_enterprise_governance_save(
        request: Request,
        req: GovernanceUpdateRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "governance.write", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        updates = req.model_dump(exclude={"gcp_project_id"})
        res = await asyncio.to_thread(
            save_governance_policy,
            gcp_project_id=proj,
            updates=updates,
            actor=sess.user_email,
        )
        return res

    @api.post("/api/enterprise/approvals")
    async def api_enterprise_approval_create(
        request: Request,
        req: DualApprovalCreateRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request,
            "restore.approval.request",
            gcp_project_id=proj,
            sid=req.target_sid,
        )
        _reject_if_secret(req.model_dump())
        rec = await asyncio.to_thread(
            create_dual_approval_request,
            gcp_project_id=proj,
            action_name=req.action_name,
            target_sid=req.target_sid,
            target_summary=req.target_summary,
            plan_hash=req.plan_hash,
            requester=sess.user_email,
            change_ticket=req.change_ticket,
        )
        return {
            "status": "pending",
            "approval": rec,
            "approvals": list_dual_approval_requests(
                proj,
                only_recent_pending=True,
                viewer_email=sess.user_email,
                only_actionable_for_viewer=True,
            ),
        }

    @api.post("/api/enterprise/approvals/review")
    async def api_enterprise_approval_review(
        request: Request,
        req: DualApprovalReviewRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "restore.approval.review", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        try:
            rec = await asyncio.to_thread(
                review_dual_approval_request,
                gcp_project_id=proj,
                approval_id=req.approval_id,
                approver=sess.user_email,
                decision=req.decision,
                note=req.note,
                mfa_code=req.mfa_code,
                mfa_challenge_id=req.mfa_challenge_id,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "status": rec["status"],
            "approval": rec,
            "approvals": list_dual_approval_requests(
                proj,
                only_recent_pending=True,
                viewer_email=sess.user_email,
                only_actionable_for_viewer=True,
            ),
        }

    @api.get("/api/enterprise/approvals/pending-for-me")
    async def api_enterprise_approvals_pending_for_me(
        request: Request,
        gcp_project_id: str = "",
    ) -> dict[str, Any]:
        sess = require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        pending_for_me = await asyncio.to_thread(
            list_dual_approval_requests,
            proj,
            only_recent_pending=True,
            viewer_email=sess.user_email,
            only_actionable_for_viewer=True,
        )
        return {
            "status": "ok",
            "viewer": sess.user_email,
            "count": len(pending_for_me),
            "approvals": pending_for_me,
        }

    @api.get("/api/enterprise/approvals/{approval_id}/status")
    async def api_enterprise_approval_status(
        request: Request,
        approval_id: str,
        gcp_project_id: str = "",
    ) -> dict[str, Any]:
        require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        rec = await asyncio.to_thread(
            get_approval_request,
            proj,
            approval_id,
            force_sync=not bool(os.environ.get("PYTEST_CURRENT_TEST")),
        )
        if not rec:
            raise HTTPException(
                status_code=404, detail=f"Approval '{approval_id}' not found."
            )
        return {
            "status": "ok",
            "approval_id": rec.get("approval_id", ""),
            "approval_status": rec.get("status", "pending"),
            "approver": rec.get("approver", ""),
            "reviewed_at_utc": rec.get("reviewed_at_utc", ""),
            "consumed": bool(rec.get("consumed", False)),
            "authorized_approvers": rec.get("authorized_approvers", []),
        }

    @api.get(
        "/api/enterprise/governance/approvals/email-action",
        response_class=HTMLResponse,
    )
    async def api_enterprise_approval_email_action_page(
        request: Request,
        approval_id: str = "",
        project: str = "",
        decision: str = "approved",
    ) -> HTMLResponse:
        import html as _html

        sess = require_session(request)
        proj = project.strip() or _resolve_default_project_id()
        aid = approval_id.strip()
        dec = "rejected" if str(decision or "").strip().lower() == "rejected" else "approved"
        rec = await asyncio.to_thread(
            get_approval_request,
            proj,
            aid,
            force_sync=not bool(os.environ.get("PYTEST_CURRENT_TEST")),
        )
        dash_href = "/?tab=aihub&sub=governance"

        def _render_card(title: str, body_html: str) -> HTMLResponse:
            page = (
                "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                f"<title>{_html.escape(title)} — SAP Backup AI</title>"
                "<link rel='stylesheet' href='/static/styles.css'>"
                "</head><body class='app-body'><main class='main-shell'>"
                "<article class='card'>"
                f"<h1 class='card-title'>{_html.escape(title)}</h1>"
                f"{body_html}"
                f"<p><a class='btn btn-ghost btn-sm' href='{dash_href}'>Open SAP Backup AI Dashboard</a></p>"
                "</article></main></body></html>"
            )
            return HTMLResponse(content=page, status_code=200)

        if not rec:
            return _render_card(
                "Restore Approval Not Found",
                f"<p class='muted-text'>Approval ID <code>{_html.escape(aid)}</code> was not found or has expired.</p>",
            )

        auth_approvers = [
            str(e).strip().lower() for e in (rec.get("authorized_approvers") or []) if e
        ]
        actor_low = sess.user_email.strip().lower()
        st = str(rec.get("status") or "pending").lower()
        sid_u = str(rec.get("target_sid") or "")
        requester = str(rec.get("requester") or "")
        plan_hash = str(rec.get("plan_hash") or "")

        if st != "pending":
            return _render_card(
                f"Restore Approval Already {st.upper()}",
                f"<p>Approval <code>{_html.escape(aid)}</code> for SID <strong>{_html.escape(sid_u)}</strong> "
                f"is already <strong>{_html.escape(st.upper())}</strong>"
                + (
                    f" by <code>{_html.escape(str(rec.get('approver') or ''))}</code>."
                    if rec.get("approver")
                    else "."
                )
                + "</p>",
            )

        if auth_approvers and actor_low not in auth_approvers:
            return _render_card(
                "Not Authorized to Approve",
                f"<p class='muted-text'>Signed in as <code>{_html.escape(sess.user_email)}</code>. "
                f"Only the configured Owner or Sub-Owner for SID <strong>{_html.escape(sid_u)}</strong> "
                f"(<code>{_html.escape(', '.join(auth_approvers))}</code>) can approve or reject this restore.</p>",
            )

        verb = "Approve" if dec == "approved" else "Reject"
        btn_cls = "btn btn-primary" if dec == "approved" else "btn btn-danger"
        other_dec = "rejected" if dec == "approved" else "approved"
        other_verb = "Reject Instead" if dec == "approved" else "Approve Instead"
        body = (
            f"<p>Signed in as <code>{_html.escape(sess.user_email)}</code> (verified via Cloud IAP).</p>"
            "<div class='stack-list'>"
            f"<div><strong>Approval ID:</strong> <code>{_html.escape(aid)}</code></div>"
            f"<div><strong>Target SID:</strong> <code>{_html.escape(sid_u)}</code></div>"
            f"<div><strong>Requested By:</strong> <code>{_html.escape(requester)}</code></div>"
            f"<div><strong>Restore Plan Hash:</strong> <code>{_html.escape(plan_hash)}</code></div>"
            "</div>"
            "<form method='POST' action='/api/enterprise/governance/approvals/email-action' class='form-actions'>"
            f"<input type='hidden' name='csrf_token' value='{_html.escape(sess.csrf_token)}'>"
            f"<input type='hidden' name='approval_id' value='{_html.escape(aid)}'>"
            f"<input type='hidden' name='project' value='{_html.escape(proj)}'>"
            f"<input type='hidden' name='decision' value='{_html.escape(dec)}'>"
            f"<button type='submit' class='{btn_cls}'>Confirm {verb} Restore</button>"
            f"<a class='btn btn-ghost' href='/api/enterprise/governance/approvals/email-action?approval_id={_html.escape(aid)}&amp;project={_html.escape(proj)}&amp;decision={other_dec}'>{other_verb}</a>"
            "</form>"
        )
        return _render_card(f"Confirm Restore {verb} — SID {sid_u}", body)

    @api.post(
        "/api/enterprise/governance/approvals/email-action",
        response_class=HTMLResponse,
    )
    async def api_enterprise_approval_email_action_submit(
        request: Request,
    ) -> HTMLResponse:
        import html as _html
        from urllib.parse import parse_qs

        sess = require_session(request)
        raw_body = (await request.body()).decode("utf-8", errors="ignore")
        form = {k: v[0] for k, v in parse_qs(raw_body, keep_blank_values=True).items() if v}
        csrf = str(form.get("csrf_token") or "").strip()
        if not csrf or not secrets.compare_digest(csrf, sess.csrf_token):
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")
        aid = str(form.get("approval_id") or "").strip()
        proj = str(form.get("project") or "").strip() or _resolve_default_project_id()
        dec: Literal["approved", "rejected"] = (
            "rejected"
            if str(form.get("decision") or "").strip().lower() == "rejected"
            else "approved"
        )
        try:
            rec = await asyncio.to_thread(
                review_dual_approval_request,
                gcp_project_id=proj,
                approval_id=aid,
                approver=sess.user_email,
                decision=dec,
                note=f"Confirmed via Cloud IAP email action link ({dec}).",
            )
            title = f"Restore Approval {str(rec.get('status') or dec).upper()}"
            msg = (
                f"<p>Approval <code>{_html.escape(aid)}</code> for SID "
                f"<strong>{_html.escape(str(rec.get('target_sid') or ''))}</strong> has been "
                f"<strong>{_html.escape(str(rec.get('status') or dec).upper())}</strong> by "
                f"<code>{_html.escape(sess.user_email)}</code>.</p>"
                "<p class='muted-text'>You can now return to the Restore tab and click <strong>Check Approval &amp; Proceed</strong>.</p>"
            )
        except (PermissionError, KeyError, ValueError) as exc:
            title = "Could Not Process Restore Approval"
            msg = f"<p class='muted-text'>{_html.escape(str(exc))}</p>"

        page = (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{_html.escape(title)} — SAP Backup AI</title>"
            "<link rel='stylesheet' href='/static/styles.css'>"
            "</head><body class='app-body'><main class='main-shell'>"
            "<article class='card'>"
            f"<h1 class='card-title'>{_html.escape(title)}</h1>"
            f"{msg}"
            "<p><a class='btn btn-primary btn-sm' href='/?tab=restore'>Go to Restore Tab</a> "
            "<a class='btn btn-ghost btn-sm' href='/?tab=aihub&amp;sub=governance'>Open Approval Queue</a></p>"
            "</article></main></body></html>"
        )
        return HTMLResponse(content=page, status_code=200)

    @api.get("/api/enterprise/mfa/status")
    async def api_enterprise_mfa_status(request: Request) -> dict[str, Any]:
        sess = require_session(request)
        from app.mfa import get_actor_mfa_status

        return {
            "status": "ok",
            "mfa": get_actor_mfa_status(sess.user_email),
        }

    @api.post("/api/enterprise/mfa/enroll")
    async def api_enterprise_mfa_enroll(
        request: Request,
        req: MfaEnrollRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        from app.mfa import begin_totp_enrollment

        try:
            return await asyncio.to_thread(
                begin_totp_enrollment,
                actor=sess.user_email,
                gcp_project_id=proj,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/mfa/confirm")
    async def api_enterprise_mfa_confirm(
        request: Request,
        req: MfaConfirmRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        from app.mfa import confirm_totp_enrollment

        try:
            return await asyncio.to_thread(
                confirm_totp_enrollment,
                actor=sess.user_email,
                code=req.code,
                gcp_project_id=proj,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/mfa/challenge")
    async def api_enterprise_mfa_challenge(
        request: Request,
        req: MfaChallengeRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        from app.mfa import issue_mfa_challenge

        return await asyncio.to_thread(
            issue_mfa_challenge,
            gcp_project_id=proj,
            actor=sess.user_email,
            purpose=req.purpose,
            target_sid=req.target_sid,
            plan_hash=req.plan_hash,
        )

    @api.get("/api/enterprise/sid-owners")
    async def api_enterprise_sid_owners_list(
        request: Request,
        gcp_project_id: str = "",
        force_sync: bool = False,
    ) -> dict[str, Any]:
        sess = require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        from app.mfa import (
            get_email_delivery_status,
            list_sid_owners,
            resolve_organization_domain,
        )

        owners = await asyncio.to_thread(list_sid_owners, proj, force_sync=force_sync)
        org_domain = resolve_organization_domain(
            gcp_project_id=proj, actor_email=sess.user_email
        )
        return {
            "status": "ok",
            "gcp_project_id": proj,
            "organization_domain": org_domain,
            "email_delivery": get_email_delivery_status(),
            "sid_owners": owners,
        }

    @api.post("/api/enterprise/sid-owners")
    async def api_enterprise_sid_owners_upsert(
        request: Request,
        req: SidOwnersUpsertRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "governance.write", gcp_project_id=proj, sid=req.sid
        )
        _reject_if_secret(req.model_dump())
        from app.mfa import list_sid_owners, upsert_sid_owners

        try:
            res = await asyncio.to_thread(
                upsert_sid_owners,
                gcp_project_id=proj,
                sid=req.sid,
                owner_email=req.owner_email,
                subowner_email=req.subowner_email,
                actor=sess.user_email,
                organization_domain=req.organization_domain,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            **res,
            "sid_owners_list": list_sid_owners(proj),
        }

    @api.delete("/api/enterprise/sid-owners/{sid}")
    async def api_enterprise_sid_owners_delete(
        request: Request,
        sid: str,
        gcp_project_id: str = "",
    ) -> dict[str, Any]:
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "governance.write", gcp_project_id=proj, sid=sid
        )
        from app.mfa import delete_sid_owners, list_sid_owners

        try:
            res = await asyncio.to_thread(
                delete_sid_owners,
                gcp_project_id=proj,
                sid=sid,
                actor=sess.user_email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            **res,
            "sid_owners_list": list_sid_owners(proj),
        }

    @api.post("/api/enterprise/mfa/send-restore-code")
    async def api_enterprise_mfa_send_restore_code(
        request: Request,
        req: RestoreMfaEmailDispatchRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request,
            "restore.approval.request",
            gcp_project_id=proj,
            sid=req.target_sid,
        )
        _reject_if_secret(req.model_dump())
        from app.mfa import dispatch_sid_owner_restore_mfa

        try:
            return await asyncio.to_thread(
                dispatch_sid_owner_restore_mfa,
                gcp_project_id=proj,
                target_sid=req.target_sid,
                plan_hash=req.restore_plan_hash,
                requester=sess.user_email,
                recovery_summary=req.recovery_summary,
                change_ticket=req.change_ticket,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/sla-audit")
    async def api_enterprise_sla_audit(
        request: Request,
        req: EnterpriseAuditRequest,
    ) -> dict[str, Any]:
        require_csrf_session(request)
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        saved = [
            c
            for c in config_store.list_all()
            if not proj or c.get("gcp_project_id") == proj
        ]
        sid_u = req.sid.strip().upper()
        if sid_u:
            saved = [c for c in saved if str(c.get("sid") or "").upper() == sid_u]
        dbs = list(req.databases or [])
        if sid_u and dbs:
            dbs = [d for d in dbs if str(d.get("sid") or "").upper() == sid_u]
        return await asyncio.to_thread(
            evaluate_fleet_sla_and_collisions,
            gcp_project_id=proj,
            saved_configs=saved,
            databases=dbs,
        )

    @api.post("/api/enterprise/cyber-scan")
    async def api_enterprise_cyber_scan(
        request: Request,
        req: EnterpriseAuditRequest,
    ) -> dict[str, Any]:
        require_csrf_session(request)
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        saved = [
            c
            for c in config_store.list_all()
            if not proj or c.get("gcp_project_id") == proj
        ]
        sid_u = req.sid.strip().upper()
        vm_hint = ""
        sec_hint = ""
        for rec in saved:
            if not sid_u or str(rec.get("sid") or "").upper() == sid_u:
                cfg = rec.get("config") or {}
                vm_hint = str(cfg.get("vm_hostname") or "")
                sec_hint = str(cfg.get("secondary_vm_hostname") or "")
                if not sid_u:
                    sid_u = str(rec.get("sid") or "").upper()
                break
        snap_disc = None
        if proj and not os.environ.get("PYTEST_CURRENT_TEST"):
            snap_disc = await asyncio.to_thread(
                discover_sid_disk_snapshots,
                gcp_project_id=proj,
                sid=sid_u,
                vm_hostname=vm_hint,
                secondary_vm_hostname=sec_hint,
            )
        return await asyncio.to_thread(
            scan_cyber_resilience_posture_engine,
            gcp_project_id=proj,
            sid=sid_u,
            saved_configs=saved,
            snapshots_discovery=snap_disc,
        )

    @api.post("/api/enterprise/dr-drill-plan")
    async def api_enterprise_dr_drill_plan(
        request: Request,
        req: EnterpriseDrDrillPlanRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        require_permission(
            request,
            "dr_drill.plan",
            gcp_project_id=proj,
            sid=req.sid,
        )
        _reject_if_secret(req.model_dump())
        sid_u = req.sid.strip().upper()
        vm_hint = req.vm_hostname.strip()
        sec_hint = ""
        saved_rec = config_store.get(proj, sid_u, "hana") or config_store.get(proj, sid_u)
        if saved_rec:
            cfg = saved_rec.get("config") or {}
            vm_hint = vm_hint or str(cfg.get("vm_hostname") or "")
            sec_hint = str(cfg.get("secondary_vm_hostname") or "")
        snap_disc = None
        if (
            proj
            and (not req.source_snapshot_name.strip() or req.source_snapshot_name.strip().lower() == "latest")
            and not os.environ.get("PYTEST_CURRENT_TEST")
        ):
            snap_disc = await asyncio.to_thread(
                discover_sid_disk_snapshots,
                gcp_project_id=proj,
                sid=sid_u,
                vm_hostname=vm_hint,
                secondary_vm_hostname=sec_hint,
            )
        return await asyncio.to_thread(
            build_sandbox_dr_drill_plan,
            gcp_project_id=proj,
            sid=sid_u,
            drill_vpc=req.drill_vpc,
            drill_subnet=req.drill_subnet,
            drill_zone=req.drill_zone,
            vm_hostname=vm_hint,
            source_snapshot_name=req.source_snapshot_name,
            production_subnet=req.production_subnet,
            ttl_minutes=req.ttl_minutes,
            snapshots_discovery=snap_disc,
        )

    @api.post("/api/enterprise/finops-audit")
    async def api_enterprise_finops_audit(
        request: Request,
        req: EnterpriseAuditRequest,
    ) -> dict[str, Any]:
        require_csrf_session(request)
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        saved = [
            c
            for c in config_store.list_all()
            if not proj or c.get("gcp_project_id") == proj
        ]
        sid_u = req.sid.strip().upper()
        vm_hint = ""
        sec_hint = ""
        for rec in saved:
            if not sid_u or str(rec.get("sid") or "").upper() == sid_u:
                cfg = rec.get("config") or {}
                vm_hint = str(cfg.get("vm_hostname") or "")
                sec_hint = str(cfg.get("secondary_vm_hostname") or "")
                break
        snap_disc = None
        if proj and not os.environ.get("PYTEST_CURRENT_TEST"):
            snap_disc = await asyncio.to_thread(
                discover_sid_disk_snapshots,
                gcp_project_id=proj,
                sid=sid_u,
                vm_hostname=vm_hint,
                secondary_vm_hostname=sec_hint,
            )
        return await asyncio.to_thread(
            analyze_backup_finops_engine,
            gcp_project_id=proj,
            sid=sid_u,
            saved_configs=saved,
            snapshots_discovery=snap_disc,
        )

    # ------------------------------------------------------------------
    # Enterprise Fine-Grained RBAC Management & Policy Decision APIs
    # ------------------------------------------------------------------

    @api.get("/api/enterprise/rbac/roles")
    async def api_enterprise_rbac_roles(
        request: Request,
        gcp_project_id: str = "",
        force_sync: bool = False,
    ) -> dict[str, Any]:
        sess = require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        sync_status = await asyncio.to_thread(
            get_gcp_iam_sync_status, proj, force_sync=force_sync
        )
        authz = _resolve_session_authz(sess, proj)
        return {
            "status": "ok",
            "gcp_project_id": proj,
            "rbac_source": sync_status["rbac_source"],
            "gcp_iam_sync": sync_status,
            "roles": list_roles_with_gcp_iam_metadata(proj, sync_status=sync_status),
            "all_permissions": sorted(ROLE_PERMISSIONS["platform_super_admin"]),
            "actor_authz": authz,
        }

    @api.get("/api/enterprise/rbac/bindings")
    async def api_enterprise_rbac_bindings_list(
        request: Request,
        gcp_project_id: str = "",
        force_sync: bool = False,
    ) -> dict[str, Any]:
        sess = require_session(request)
        proj = gcp_project_id.strip() or _resolve_default_project_id()
        sync_status = await asyncio.to_thread(
            get_gcp_iam_sync_status, proj, force_sync=force_sync
        )
        authz = _resolve_session_authz(sess, proj)
        bindings = await asyncio.to_thread(
            list_role_bindings, proj, force_sync=False
        )
        return {
            "status": "ok",
            "gcp_project_id": proj,
            "rbac_source": sync_status["rbac_source"],
            "gcp_iam_sync": sync_status,
            "bindings": bindings,
            "actor_authz": authz,
        }

    @api.post("/api/enterprise/rbac/iam-snippet")
    async def api_enterprise_rbac_iam_snippet(
        request: Request,
        req: RbacIamSnippetRequest,
    ) -> dict[str, Any]:
        require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        try:
            snippet = generate_gcp_iam_grant_commands(
                gcp_project_id=proj,
                subject=req.subject,
                role_id=req.role_id,
                subject_type=req.subject_type,
                sids=req.sids,
                expires_at_utc=req.expires_at_utc,
            )
            return {
                "status": "ok",
                "rbac_source": get_rbac_source_mode(),
                "write_through_enabled": is_gcp_iam_write_enabled(),
                "snippet": snippet,
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/rbac/bindings")
    async def api_enterprise_rbac_binding_upsert(
        request: Request,
        req: RbacBindingUpsertRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "rbac.manage", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                upsert_role_binding,
                gcp_project_id=proj,
                subject=req.subject,
                roles=req.roles,
                actor=sess.user_email,
                subject_type=req.subject_type,
                projects=req.projects,
                sids=req.sids,
                expires_at_utc=req.expires_at_utc,
                note=req.note,
                binding_id=req.binding_id,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/rbac/bindings/revoke")
    async def api_enterprise_rbac_binding_revoke(
        request: Request,
        req: RbacBindingRevokeRequest,
    ) -> dict[str, Any]:
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        sess, _ = require_permission(
            request, "rbac.manage", gcp_project_id=proj
        )
        _reject_if_secret(req.model_dump())
        try:
            return await asyncio.to_thread(
                revoke_role_binding,
                gcp_project_id=proj,
                binding_id=req.binding_id,
                actor=sess.user_email,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (KeyError, ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/enterprise/rbac/check")
    async def api_enterprise_rbac_check(
        request: Request,
        req: RbacCheckRequest,
    ) -> dict[str, Any]:
        require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        proj = req.gcp_project_id.strip() or _resolve_default_project_id()
        target_authz = await asyncio.to_thread(
            resolve_actor_authorization,
            actor_email=req.subject_email,
            gcp_project_id=proj,
            bootstrap_super_emails=_resolve_operator_emails(),
            is_local_dev=req.subject_email.strip().lower() == "local-operator",
        )
        decision = check_permission(
            target_authz,
            req.permission,
            gcp_project_id=proj,
            sid=req.sid,
        )
        return {
            "status": "ok",
            "rbac_source": get_rbac_source_mode(),
            "decision": decision,
            "subject_authz": target_authz,
        }

    # ------------------------------------------------------------------
    # Embedded Agentic AI Operations Copilot (Skill-Based ADK root_agent)
    # ------------------------------------------------------------------

    @api.post("/api/agent/chat/reset")
    async def api_agent_chat_reset(request: Request) -> dict[str, Any]:
        sess = require_csrf_session(request)
        sess.adk_session_id = secrets.token_hex(12)
        sess.tool_state["_copilot_turn_count"] = 0
        sess.tool_state["_copilot_carryover"] = ""
        return {
            "status": "ok",
            "adk_session_id": sess.adk_session_id,
            "message": "Started fresh compacted Copilot thread (0 history tokens).",
        }

    @api.post("/api/agent/chat")
    async def api_agent_chat(
        request: Request,
        req: AgentChatRequest,
    ) -> dict[str, Any]:
        sess = require_csrf_session(request)
        _reject_if_secret(req.model_dump())
        t0 = time.monotonic()
        proj_ctx = req.gcp_project_id.strip() or _resolve_default_project_id()
        sid_ctx = req.sid.strip().upper()
        authz = _resolve_session_authz(sess, proj_ctx)

        policy = await asyncio.to_thread(get_token_budget_policy, proj_ctx)
        budget_gate = await asyncio.to_thread(
            check_token_budget_gate,
            gcp_project_id=proj_ctx,
            actor_email=sess.user_email,
        )
        route = route_model_tier(
            message=req.message,
            requested_mode=req.model_mode,
            explicit_action=req.fast_action,
            budget_gate=budget_gate,
            policy=policy,
        )

        # TIER 0 ZERO-TOKEN DETERMINISTIC FAST PATH ($0.00 / <300ms)
        if route["tier"] == "tier0_deterministic":
            t0_intent = route.get("tier0_intent")
            if t0_intent:
                t0_res = await asyncio.to_thread(
                    execute_tier0_fast_path,
                    intent=t0_intent,
                    gcp_project_id=proj_ctx,
                    sid=sid_ctx,
                    authz=authz,
                    databases=req.databases,
                    ttl_seconds=int(policy.get("deterministic_cache_ttl_seconds") or 60),
                    force_refresh=req.force_refresh,
                )
                usage_rec = await asyncio.to_thread(
                    record_token_usage,
                    gcp_project_id=proj_ctx,
                    actor_email=sess.user_email,
                    model_tier="tier0_deterministic",
                    model_name="deterministic-python",
                    prompt_tokens=0,
                    cached_tokens=0,
                    output_tokens=0,
                    sid=sid_ctx,
                    skills_loaded=t0_res.get("skills_loaded") or [],
                    tools_called=t0_res.get("tools_called") or [],
                    zero_token_fast_path=True,
                    cache_hit=bool(t0_res.get("cache_hit", False)),
                    latency_ms=int(t0_res.get("latency_ms") or 0),
                )
                return {
                    "status": t0_res.get("status", "success"),
                    "reply": t0_res.get("reply", ""),
                    "skills_loaded": t0_res.get("skills_loaded") or [],
                    "tools_called": t0_res.get("tools_called") or [],
                    "tool_tiers": [
                        classify_action_autonomy(t)
                        for t in (t0_res.get("tools_called") or [])
                    ],
                    "structured_data": t0_res.get("structured_data"),
                    "ai_explain_prompt": t0_res.get("ai_explain_prompt", ""),
                    "routing": {
                        **route,
                        "budget_status": budget_gate["budget_status"],
                        "cache_hit": bool(t0_res.get("cache_hit", False)),
                    },
                    "usage": usage_rec,
                }

            # Zero-token mode or budget cap reached without a matched deterministic intent
            msg = (
                f"**Zero-Token Deterministic Mode Active** ({route['reason']})\n"
                "- All zero-token audits (**SLA & Collisions**, **Cyber-Resilience**, **Latest SID Snapshots**, **Backup FinOps**, and **Backup Status**) remain 100% operational at **$0.00 AI cost**.\n"
                "- Click any **Instant Zero-Token Action** button above, or switch Model Mode to **Auto-Route / Fast** (if within budget)."
            )
            usage_rec = await asyncio.to_thread(
                record_token_usage,
                gcp_project_id=proj_ctx,
                actor_email=sess.user_email,
                model_tier="tier0_deterministic",
                model_name="deterministic-python",
                sid=sid_ctx,
                zero_token_fast_path=True,
                latency_ms=int((time.monotonic() - t0) * 1000),
            )
            return {
                "status": "budget_limited" if route.get("budget_downgraded") else "success",
                "reply": msg,
                "skills_loaded": [],
                "tools_called": [],
                "tool_tiers": [],
                "routing": {**route, "budget_status": budget_gate["budget_status"]},
                "usage": usage_rec,
            }

        # TIER 1 (FAST) / TIER 2 (REASONING) — GCP IAM Role-Scoped LAZY ADK Execution
        max_hist = int(policy.get("max_history_turns") or 4)
        cur_turns = int(sess.tool_state.get("_copilot_turn_count") or 0)
        compacted_this_turn = False
        if cur_turns >= max_hist:
            sess.adk_session_id = secrets.token_hex(12)
            sess.tool_state["_copilot_turn_count"] = 0
            compacted_this_turn = True

        user_id = "dashboard-operator"
        adk_sess = await adk_session_service.get_session(
            app_name="app",
            user_id=user_id,
            session_id=sess.adk_session_id,
        )
        max_tool_calls = int(policy.get("max_tool_calls_per_turn") or 4)
        if adk_sess is None:
            adk_sess = await adk_session_service.create_session(
                app_name="app",
                user_id=user_id,
                session_id=sess.adk_session_id,
                state={
                    "_actor_authz": authz,
                    "verified_actor": sess.user_email,
                    "_max_tool_calls_per_turn": max_tool_calls,
                    "_turn_tool_calls": 0,
                },
            )
        else:
            adk_sess.state["_actor_authz"] = authz
            adk_sess.state["verified_actor"] = sess.user_email
            adk_sess.state["_max_tool_calls_per_turn"] = max_tool_calls
            adk_sess.state["_turn_tool_calls"] = 0

        # Place dynamic metadata at the END of the user message to maximize Vertex AI prefix cache hits!
        ctx_bits = [
            f"actor_roles={','.join(authz.get('roles') or ['backup_viewer'])}",
            f"allowed_sids={','.join(authz.get('allowed_sids') or ['*'])}",
        ]
        if proj_ctx:
            ctx_bits.insert(0, f"gcp_project_id={proj_ctx}")
        if sid_ctx:
            ctx_bits.append(f"sid={sid_ctx}")
        carryover = str(sess.tool_state.get("_copilot_carryover") or "").strip()
        carry_note = f"\n[Prior Thread Summary: {carryover[:240]}]" if (compacted_this_turn and carryover) else ""
        prompt_text = f"{req.message}{carry_note}\n\n[Active Console Context: {', '.join(ctx_bits)}]"

        content = genai_types.Content(
            role="user",
            parts=[genai_types.Part.from_text(text=prompt_text)],
        )

        scoped_agent, scope_meta = build_scoped_copilot_agent(
            actor_authz=authz,
            model_name=route["model"],
            max_output_tokens=int(route.get("max_output_tokens") or 1024),
            enable_role_scoped_lazy=bool(
                policy.get("enable_role_scoped_lazy_tools", True)
            ),
        )
        scoped_runner = Runner(
            agent=scoped_agent,
            app_name="app",
            session_service=adk_session_service,
        )

        reply_chunks: list[str] = []
        skills_loaded: list[str] = []
        tools_called: list[str] = []
        prompt_tokens = 0
        cached_tokens = 0
        output_tokens = 0

        try:
            async for event in scoped_runner.run_async(
                user_id=user_id,
                session_id=sess.adk_session_id,
                new_message=content,
            ):
                um = getattr(event, "usage_metadata", None)
                if um is not None:
                    prompt_tokens += int(getattr(um, "prompt_token_count", 0) or 0)
                    cached_tokens += int(
                        getattr(um, "cached_content_token_count", 0) or 0
                    )
                    output_tokens += int(getattr(um, "candidates_token_count", 0) or 0)
                ev_content = getattr(event, "content", None)
                if not ev_content or not getattr(ev_content, "parts", None):
                    continue
                for part in ev_content.parts:
                    fc = getattr(part, "function_call", None)
                    if fc is not None:
                        fname = str(getattr(fc, "name", ""))
                        if fname and fname not in tools_called:
                            tools_called.append(fname)
                        if fname == "load_skill":
                            fargs = getattr(fc, "args", None) or {}
                            sname = str(
                                fargs.get("skill_name") or fargs.get("name") or ""
                            )
                            if sname and sname not in skills_loaded:
                                skills_loaded.append(sname)
                    txt = getattr(part, "text", None)
                    if txt and getattr(event, "author", "") != "user":
                        reply_chunks.append(txt)
        except Exception:
            logger.exception("ADK copilot invocation failed")
            return {
                "status": "error",
                "error": (
                    "SAP Backup AI could not reach Gemini / Vertex AI. Verify GCP ADC "
                    "credentials (`gcloud auth application-default login`) or .env configuration."
                ),
                "skills_loaded": skills_loaded,
                "tools_called": tools_called,
                "tool_tiers": [classify_action_autonomy(t) for t in tools_called],
                "routing": {**route, **scope_meta},
            }

        reply_str = "\n\n".join(c.strip() for c in reply_chunks if c.strip()) or "No text response produced."
        # Fallback conservative token estimate only if SDK omitted usage_metadata
        if prompt_tokens == 0 and output_tokens == 0:
            prompt_tokens = max(250, len(prompt_text) // 4 + 450)
            output_tokens = max(40, len(reply_str) // 4)

        sess.tool_state["_copilot_turn_count"] = int(
            sess.tool_state.get("_copilot_turn_count") or 0
        ) + 1
        sess.tool_state["_copilot_carryover"] = (
            f"Last SID={sid_ctx or 'ALL'}, skills={','.join(skills_loaded)}, "
            f"summary={reply_str[:160]}"
        )

        usage_rec = await asyncio.to_thread(
            record_token_usage,
            gcp_project_id=proj_ctx,
            actor_email=sess.user_email,
            model_tier=route["tier"],
            model_name=route["model"],
            prompt_tokens=prompt_tokens,
            cached_tokens=cached_tokens,
            output_tokens=output_tokens,
            sid=sid_ctx,
            skills_loaded=skills_loaded,
            tools_called=tools_called,
            zero_token_fast_path=False,
            cache_hit=cached_tokens > 0,
            latency_ms=int((time.monotonic() - t0) * 1000),
        )

        return {
            "status": "success",
            "reply": reply_str,
            "skills_loaded": skills_loaded,
            "tools_called": tools_called,
            "tool_tiers": [classify_action_autonomy(t) for t in tools_called],
            "routing": {
                **route,
                **scope_meta,
                "budget_status": budget_gate["budget_status"],
                "context_compacted": compacted_this_turn,
            },
            "usage": usage_rec,
        }

    @api.on_event("startup")
    async def _prewarm_caches_on_startup() -> None:
        if os.environ.get("PYTEST_CURRENT_TEST"):
            return
        proj = _resolve_default_project_id()
        if not proj:
            return

        async def _warm() -> None:
            from app.mfa import list_sid_owners

            await asyncio.gather(
                asyncio.to_thread(
                    config_store.sync_from_cloud_logging, proj, force=False
                ),
                asyncio.to_thread(get_governance_policy, proj, force_sync=False),
                asyncio.to_thread(
                    list_dual_approval_requests, proj, only_recent_pending=True
                ),
                asyncio.to_thread(list_sid_owners, proj, force_sync=False),
                return_exceptions=True,
            )

        warm_task = asyncio.create_task(_warm())
        bg_restore_tasks.add(warm_task)
        warm_task.add_done_callback(bg_restore_tasks.discard)

    return api


app = create_dashboard_app()


def main() -> None:
    """Start the dashboard server strictly bound to loopback (127.0.0.1)."""
    port = int(os.environ.get("DASHBOARD_PORT", "8090"))
    uvicorn.run(
        "dashboard.server:app",
        host="127.0.0.1",
        port=port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
