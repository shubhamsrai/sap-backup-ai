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

"""Zero-SSH Enterprise Custom Pre/Post Hook Scripts Registry & Validator.

Allows SAP DBAs & Basis teams to run approved ad-hoc or lifecycle-bound custom scripts
during Backup or Restore activities WITHOUT opening SSH or introducing arbitrary RCE:
  1. Strict Script Path Allow-List: Scripts must live under root-owned directories
     (`/opt/sap-backup-hooks/` or `/usr/local/sap-hooks/`) with `.sh`, `.py`, or `.sql`
     extensions (zero `..`, zero shell metacharacters).
  2. Optional SHA-256 Checksum Pinning: VM Pub/Sub worker verifies `sha256sum` before run.
  3. Safe Environment Variables Only: Structured `KEY=VALUE` params (blocks `PATH`,
     `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `PYTHONPATH`, etc.).
  4. Lifecycle Policy: `activity` (`backup`/`restore`/`both`), `phase` (`pre`/`post`),
     `on_failure` (`abort`/`warn_continue`), `timeout_seconds` (`10..1800`), `run_as_user`,
     and per-SID scoping.
  5. Separation of Duties (GCP IAM RBAC):
     - Registering/editing hooks requires `config.save` (`sapBackupArchitect` / `sapSecurityGovernanceAdmin`).
     - Running backup hooks requires `backup.trigger` (`sapBackupOperator`).
     - Running restore hooks requires `restore.execute` (`sapRecoveryOperator`).
"""

from __future__ import annotations

import datetime
import logging
import os
import re
import secrets
import threading
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.audit_log import sanitize_audit_value
from app.guardrails import contains_secret_material
from app.models import PROJECT_ID_RE, SID_RE

logger = logging.getLogger("sap_custom_hooks")

CUSTOM_HOOKS_LOG = "sap_custom_hooks"

HookActivity = Literal["backup", "restore", "both"]
HookPhase = Literal["pre", "post"]
HookOnFailure = Literal["abort", "warn_continue"]
HookRunAs = Literal["root", "sidadm", "sapadm"]

_ALLOWED_SCRIPT_PATH_RE = re.compile(
    r"^/(?:opt/sap-backup-hooks|usr/local/sap-hooks)/[A-Za-z0-9][A-Za-z0-9._/-]{0,120}\.(?:sh|py|sql)$"
)
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_SAFE_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,40}$")
_SAFE_ENV_VAL_RE = re.compile(r"^[A-Za-z0-9._:/,@ -]{0,120}$")
_FORBIDDEN_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "IFS",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "BASH_ENV",
        "ENV",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RUBYOPT",
        "SHELLOPTS",
    }
)

# Enterprise SAP Hook Starter Blueprints (1-click registration templates)
BUILTIN_HOOK_BLUEPRINTS: list[dict[str, Any]] = [
    {
        "blueprint_id": "pre_restore_stop_sap_apps",
        "name": "Pre-Restore: Stop SAP ASCS & PAS Instances",
        "activity": "restore",
        "phase": "pre",
        "script_path": "/opt/sap-backup-hooks/pre_restore_stop_sap_apps.sh",
        "run_as_user": "sidadm",
        "on_failure": "abort",
        "timeout_seconds": 300,
        "description": "Gracefully stops SAP Application Servers (sapcontrol -function StopSystem) and verifies zero active app connections before database restore begins.",
    },
    {
        "blueprint_id": "post_restore_qas_scrub_bdls",
        "name": "Post-Restore: QAS/DEV RFC Scrub & Smoke Check",
        "activity": "restore",
        "phase": "post",
        "script_path": "/opt/sap-backup-hooks/post_restore_qas_scrub.sql",
        "run_as_user": "sidadm",
        "on_failure": "warn_continue",
        "timeout_seconds": 600,
        "description": "Runs post-refresh SQL scrubbing (RFC destinations, outbound mail/spool locks, batch jobs) and validates SYSTEMDB + Tenant connectivity after restore.",
    },
    {
        "blueprint_id": "pre_backup_suspend_batch",
        "name": "Pre-Backup: Suspend Heavy SAP Batch Jobs",
        "activity": "backup",
        "phase": "pre",
        "script_path": "/opt/sap-backup-hooks/pre_backup_suspend_batch.sh",
        "run_as_user": "sidadm",
        "on_failure": "warn_continue",
        "timeout_seconds": 180,
        "description": "Pauses high-I/O background jobs and verifies /hana/backup mount headroom before starting Backint or Disk Snapshot backup.",
    },
    {
        "blueprint_id": "post_backup_notify_itsm",
        "name": "Post-Backup: Manifest Verification & ITSM Webhook",
        "activity": "backup",
        "phase": "post",
        "script_path": "/opt/sap-backup-hooks/post_backup_notify.py",
        "run_as_user": "root",
        "on_failure": "warn_continue",
        "timeout_seconds": 120,
        "description": "Publishes verified backup catalog metadata and checksum manifest to corporate CMDB / ServiceNow webhook after backup completion.",
    },
]


class CustomHookScript(BaseModel):
    """Approved Zero-SSH custom pre/post hook script definition."""

    hook_id: str = ""
    gcp_project_id: str = ""
    name: str = Field(..., min_length=3, max_length=120)
    activity: HookActivity = "both"
    phase: HookPhase = "pre"
    script_path: str = Field(..., min_length=10, max_length=180)
    sha256: str = Field(default="", max_length=64)
    run_as_user: HookRunAs = "sidadm"
    on_failure: HookOnFailure = "abort"
    timeout_seconds: int = Field(default=300, ge=10, le=1800)
    sids: list[str] = Field(default_factory=lambda: ["*"])
    safe_env: dict[str, str] = Field(default_factory=dict)
    description: str = Field(default="", max_length=300)
    enabled: bool = True
    created_by: str = ""
    created_at_utc: str = ""
    deleted: bool = False


_HOOKS_LOCK = threading.Lock()
_HOOKS_CACHE: dict[str, dict[str, dict[str, Any]]] = {}


def reset_in_memory_custom_hooks() -> None:
    """Clear in-memory custom hooks cache (isolated unit tests)."""
    with _HOOKS_LOCK:
        _HOOKS_CACHE.clear()


def validate_hook_script_path(script_path: str) -> str:
    """Strictly validate script path against root-owned allow-listed directories (zero RCE/traversal)."""
    cleaned = str(script_path or "").strip()
    if ".." in cleaned or "//" in cleaned:
        raise ValueError(
            "Invalid script_path: path traversal ('..') or double slashes are prohibited."
        )
    if not _ALLOWED_SCRIPT_PATH_RE.match(cleaned):
        raise ValueError(
            "Invalid script_path. Scripts must reside under '/opt/sap-backup-hooks/' or "
            "'/usr/local/sap-hooks/' with a '.sh', '.py', or '.sql' extension and no shell metacharacters."
        )
    return cleaned


def validate_safe_env_params(env_map: dict[str, str] | None) -> dict[str, str]:
    """Validate structured KEY=VALUE env parameters (zero shell injection, zero secrets)."""
    if not env_map:
        return {}
    if len(env_map) > 16:
        raise ValueError("At most 16 environment parameters are permitted per custom hook.")
    secret_err = contains_secret_material(env_map)
    if secret_err:
        raise ValueError(secret_err)
    clean: dict[str, str] = {}
    for k, v in env_map.items():
        ks = str(k or "").strip().upper()
        vs = str(v or "").strip()
        if not _SAFE_ENV_KEY_RE.match(ks):
            raise ValueError(
                f"Invalid env key '{k}'. Use uppercase alphanumeric + underscores (e.g. TARGET_CLIENT)."
            )
        if ks in _FORBIDDEN_ENV_KEYS:
            raise ValueError(f"Environment variable '{ks}' is blocked by security policy.")
        if not _SAFE_ENV_VAL_RE.match(vs):
            raise ValueError(
                f"Invalid env value for '{ks}'. Shell metacharacters are not permitted."
            )
        clean[ks] = vs
    return clean


def _write_hook_log(
    *, gcp_project_id: str, payload: dict[str, Any], timeout_s: int = 8
) -> bool:
    proj = str(gcp_project_id or "").strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:write",
            json={
                "logName": f"projects/{proj}/logs/{CUSTOM_HOOKS_LOG}",
                "resource": {"type": "global", "labels": {"project_id": proj}},
                "entries": [
                    {
                        "severity": "INFO",
                        "jsonPayload": sanitize_audit_value(payload),
                    }
                ],
            },
            timeout=timeout_s,
        )
        return resp.status_code == 200
    except Exception:
        return False


def _read_hook_logs(
    *, gcp_project_id: str, limit: int = 120, timeout_s: int = 8
) -> list[dict[str, Any]]:
    proj = str(gcp_project_id or "").strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return []
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return []
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:list",
            json={
                "resourceNames": [f"projects/{proj}"],
                "filter": f'logName="projects/{proj}/logs/{CUSTOM_HOOKS_LOG}"',
                "orderBy": "timestamp desc",
                "pageSize": max(1, min(200, limit)),
            },
            timeout=timeout_s,
        )
        if resp.status_code != 200:
            return []
        out: list[dict[str, Any]] = []
        for entry in resp.json().get("entries") or []:
            jp = entry.get("jsonPayload")
            if isinstance(jp, dict):
                out.append(jp)
        return out
    except Exception:
        return []


def _load_hooks(gcp_project_id: str, *, force_sync: bool = False) -> dict[str, dict[str, Any]]:
    proj = str(gcp_project_id or "").strip() or "_default"
    with _HOOKS_LOCK:
        cached = dict(_HOOKS_CACHE.get(proj) or {})
    if proj != "_default" and (force_sync or not cached):
        entries = _read_hook_logs(gcp_project_id=proj, limit=120)
        rebuilt: dict[str, dict[str, Any]] = {}
        for item in entries:
            hid = str(item.get("hook_id") or "").strip()
            if hid and hid not in rebuilt:
                rebuilt[hid] = item
        if rebuilt:
            with _HOOKS_LOCK:
                merged = rebuilt if force_sync else {**rebuilt, **(_HOOKS_CACHE.get(proj) or {})}
                _HOOKS_CACHE[proj] = merged
                cached = dict(merged)
    return cached


def list_custom_hooks(
    gcp_project_id: str = "",
    *,
    activity: str = "",
    phase: str = "",
    sid: str = "",
    force_sync: bool = False,
) -> list[dict[str, Any]]:
    """List approved custom hook scripts filtered optionally by activity, phase, or SID."""
    records = list(_load_hooks(gcp_project_id, force_sync=force_sync).values())
    act_f = str(activity or "").strip().lower()
    phase_f = str(phase or "").strip().lower()
    sid_f = str(sid or "").strip().upper()

    out: list[dict[str, Any]] = []
    for r in records:
        if r.get("deleted") or not r.get("enabled", True):
            continue
        if act_f and r.get("activity") not in {act_f, "both"}:
            continue
        if phase_f and r.get("phase") != phase_f:
            continue
        if sid_f:
            r_sids = [str(s).upper() for s in (r.get("sids") or ["*"])]
            if "*" not in r_sids and sid_f not in r_sids:
                continue
        out.append(dict(r))
    out.sort(key=lambda x: (str(x.get("activity")), str(x.get("phase")), str(x.get("name"))))
    return out


def upsert_custom_hook(
    *,
    gcp_project_id: str,
    name: str,
    activity: HookActivity,
    phase: HookPhase,
    script_path: str,
    actor: str,
    sha256: str = "",
    run_as_user: HookRunAs = "sidadm",
    on_failure: HookOnFailure = "abort",
    timeout_seconds: int = 300,
    sids: list[str] | None = None,
    safe_env: dict[str, str] | None = None,
    description: str = "",
    hook_id: str = "",
) -> dict[str, Any]:
    """Register or update an approved Zero-SSH custom pre/post hook script."""
    proj = str(gcp_project_id or "").strip() or "_default"
    clean_path = validate_hook_script_path(script_path)
    clean_sha = str(sha256 or "").strip().lower()
    if clean_sha and not _SHA256_RE.match(clean_sha):
        raise ValueError("Invalid sha256 checksum. Provide a 64-character hex SHA-256 digest or leave blank.")
    clean_env = validate_safe_env_params(safe_env)

    norm_sids: list[str] = []
    for item in sids or ["*"]:
        s = str(item or "").strip().upper()
        if not s:
            continue
        if s == "*":
            norm_sids = ["*"]
            break
        if not SID_RE.match(s):
            raise ValueError(f"Invalid SAP SID '{item}' in hook scope.")
        if s not in norm_sids:
            norm_sids.append(s)
    if not norm_sids:
        norm_sids = ["*"]

    hid = str(hook_id or "").strip() or f"hk-{secrets.token_hex(4)}"
    rec = CustomHookScript(
        hook_id=hid,
        gcp_project_id="" if proj == "_default" else proj,
        name=str(name or "").strip()[:120],
        activity=activity,
        phase=phase,
        script_path=clean_path,
        sha256=clean_sha,
        run_as_user=run_as_user,
        on_failure=on_failure,
        timeout_seconds=int(timeout_seconds),
        sids=norm_sids,
        safe_env=clean_env,
        description=str(description or "").strip()[:300],
        enabled=True,
        created_by=str(actor or "architect").strip()[:120],
        created_at_utc=datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        deleted=False,
    ).model_dump(mode="json")

    with _HOOKS_LOCK:
        _HOOKS_CACHE.setdefault(proj, {})[hid] = rec
    persisted = False
    if proj != "_default":
        persisted = _write_hook_log(gcp_project_id=proj, payload=rec)
    return {
        "status": "saved",
        "hook": rec,
        "persisted_to_cloud_logging": persisted,
        "hooks": list_custom_hooks(proj),
    }


def delete_custom_hook(
    *, gcp_project_id: str, hook_id: str, actor: str
) -> dict[str, Any]:
    """Soft-delete/revoke an approved custom hook script with audit trail."""
    proj = str(gcp_project_id or "").strip() or "_default"
    hid = str(hook_id or "").strip()
    hooks = _load_hooks(proj)
    rec = hooks.get(hid)
    if not rec:
        raise KeyError(f"Custom hook '{hid}' not found.")
    updated = {
        **rec,
        "enabled": False,
        "deleted": True,
        "deleted_by": str(actor or "architect").strip()[:120],
        "deleted_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }
    with _HOOKS_LOCK:
        _HOOKS_CACHE.setdefault(proj, {})[hid] = updated
    if proj != "_default":
        _write_hook_log(gcp_project_id=proj, payload=updated)
    return {
        "status": "deleted",
        "hook_id": hid,
        "hooks": list_custom_hooks(proj),
    }


def resolve_and_validate_hooks_for_execution(
    *,
    gcp_project_id: str,
    activity: Literal["backup", "restore"],
    sid: str,
    pre_hook_ids: list[str] | None = None,
    post_hook_ids: list[str] | None = None,
    runtime_env_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Validate selected pre/post hook IDs and build a hardened Zero-SSH Pub/Sub execution plan."""
    proj = str(gcp_project_id or "").strip()
    sid_clean = str(sid or "").strip().upper()
    extra_env = validate_safe_env_params(runtime_env_overrides)
    all_hooks = _load_hooks(proj)

    def _resolve_list(ids: list[str] | None, expected_phase: HookPhase) -> list[dict[str, Any]]:
        resolved: list[dict[str, Any]] = []
        for raw_id in ids or []:
            hid = str(raw_id or "").strip()
            if not hid:
                continue
            rec = all_hooks.get(hid)
            if not rec or rec.get("deleted") or not rec.get("enabled", True):
                raise ValueError(f"Custom hook '{hid}' is not registered or has been disabled.")
            if rec.get("activity") not in {activity, "both"}:
                raise ValueError(
                    f"Custom hook '{rec.get('name', hid)}' is scoped to '{rec.get('activity')}', not '{activity}'."
                )
            if rec.get("phase") != expected_phase:
                raise ValueError(
                    f"Custom hook '{rec.get('name', hid)}' is a '{rec.get('phase')}' hook, not '{expected_phase}'."
                )
            r_sids = [str(s).upper() for s in (rec.get("sids") or ["*"])]
            if sid_clean and "*" not in r_sids and sid_clean not in r_sids:
                raise ValueError(
                    f"Custom hook '{rec.get('name', hid)}' is restricted to SIDs {r_sids}, cannot run on '{sid_clean}'."
                )
            # Re-verify path integrity before dispatch
            clean_path = validate_hook_script_path(str(rec.get("script_path") or ""))
            merged_env = {
                **(rec.get("safe_env") or {}),
                **extra_env,
                "SAP_HOOK_SID": sid_clean or "ALL",
                "SAP_HOOK_ACTIVITY": activity.upper(),
                "SAP_HOOK_PHASE": expected_phase.upper(),
            }
            resolved.append(
                {
                    "hook_id": hid,
                    "name": rec.get("name", hid),
                    "phase": expected_phase,
                    "script_path": clean_path,
                    "sha256": str(rec.get("sha256") or ""),
                    "run_as_user": str(rec.get("run_as_user") or "sidadm"),
                    "on_failure": str(rec.get("on_failure") or "abort"),
                    "timeout_seconds": int(rec.get("timeout_seconds") or 300),
                    "safe_env": merged_env,
                }
            )
        return resolved

    pre_plan = _resolve_list(pre_hook_ids, "pre")
    post_plan = _resolve_list(post_hook_ids, "post")
    return {
        "activity": activity,
        "sid": sid_clean,
        "pre_hooks": pre_plan,
        "post_hooks": post_plan,
        "total_hooks": len(pre_plan) + len(post_plan),
    }
