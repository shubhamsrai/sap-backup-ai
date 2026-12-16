#!/usr/bin/env python3
# ruff: noqa: UP006, UP017, UP021, UP022, UP032, UP035, UP045, RUF005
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

"""Outbound-Only Multi-Engine SAP Backup Collector & Worker (Zero Inbound Ports).

Pure Python 3.6+ standard library — ZERO pip dependencies, runs natively on SLES 15,
RHEL 8/9, and modern Python 3.11-3.13 SAP VMs.

Security & Scalability Design:
- ZERO inbound network ports required on any SAP VM (no SSH, no inbound DB ports).
- ZERO hdbuserstore usage: authenticates locally using GCP Secret Manager via the
  VM's own service account over Private Google Access.
- Auto-discovers SID(s), DB engine (`hana`, `maxdb`, `ase`, `oracle`, `db2`), and
  backup bucket from GCE VM labels / metadata — onboarding SID #2..#100 requires
  ZERO changes to Cloud Run, Terraform, or Gemini Enterprise!
- Pluggable adapter architecture:
    * SAP HANA (`hana`): Backint + Google Cloud Agent for SAP `hanadiskbackup`
      (`-password-secret=...`) + real-time `SYS_DATABASES.M_BACKUP_CATALOG` telemetry.
    * Non-HANA (`maxdb`, `ase`, `oracle`, `db2`): Native DB backup -> local backup
      staging disk -> checksum-verified GCS upload -> safe local staging disk purge!
- Emits one canonical JSON telemetry envelope (`schema_version=3.0-unified-sap-backup`)
  to Cloud Logging (`sap_backup_telemetry`) consumed by both the Cloud Run IAP
  Dashboard and the Gemini Enterprise A2A Agent.
"""

import abc
import argparse
import base64
import datetime
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Type

try:
    import pwd
except ImportError:  # pragma: no cover
    pwd = None  # type: ignore[assignment]

SCHEMA_VERSION = "3.0-unified-sap-backup"
METADATA_BASE = "http://metadata.google.internal/computeMetadata/v1"
LOGGING_API = "https://logging.googleapis.com/v2/entries:write"
PUBSUB_API = "https://pubsub.googleapis.com/v1"
SECRET_MANAGER_API = "https://secretmanager.googleapis.com/v1"
GCS_UPLOAD_API = "https://storage.googleapis.com/upload/storage/v1/b"
GCS_STORAGE_API = "https://storage.googleapis.com/storage/v1/b"
GCS_RESUMABLE_CHUNK_BYTES = 8 * 1024 * 1024  # 8 MiB (multiple of 256 KiB)

STAGING_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,240}$")
RUN_DIR_ID_RE = re.compile(r"^[0-9]{10,20}$")
_FORBIDDEN_EXACT_DIRS = frozenset({"/", "/var", "/tmp", "/root", "/home", "/opt"})
_FORBIDDEN_PREFIX_DIRS = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/boot",
    "/lib",
    "/lib64",
    "/proc",
    "/sys",
    "/dev",
)

DEFAULT_TELEMETRY_LOG = "sap_backup_telemetry"
DEFAULT_RESTORE_JOBS_LOG = "sap_restore_jobs"
DEFAULT_STATE_DIR = "/var/lib/sap-backup-agent"

SID_RE = re.compile(r"^[A-Z][A-Z0-9]{2}$")
INST_RE = re.compile(r"^[0-9]{2}$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$")
DB_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,29}$")
SECRET_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,255}$")
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
TIMESTAMP_SQL_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
BACKUP_ID_RE = re.compile(r"^[0-9]{1,25}$")
SITE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

RESTORE_ACTIONS = frozenset(
    {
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
    }
)

CONFIG_ACTIONS = frozenset({"apply_backint_config"})

ALLOWED_ACTIONS = frozenset(
    {
        "run_backint_full",
        "run_backint_log",
        "run_hana_disk_snapshot",
        "run_native_full_stage_gcs_purge",
        "run_native_log_stage_gcs_purge",
        "purge_verified_staging",
        "refresh_telemetry",
    }
    | CONFIG_ACTIONS
    | RESTORE_ACTIONS
)

_TOKEN_CACHE: Dict[str, Any] = {"token": "", "expires_at": 0.0}
logger = logging.getLogger("sap_backup_agent")


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _strip_prefix(text: str, prefix: str) -> str:
    if text.startswith(prefix):
        return text[len(prefix) :]
    return text


def _safe_unlink(path: Path) -> None:
    try:
        if path.exists():
            path.unlink()
    except OSError:
        pass


# ---------------------------------------------------------------------------
# GCE Metadata & Authenticated GCP REST Helpers (Zero External Dependencies)
# ---------------------------------------------------------------------------


def _metadata_get(path: str, default: str = "") -> str:
    req = urllib.request.Request(
        "{}/{}".format(METADATA_BASE, path.lstrip("/")),
        headers={"Metadata-Flavor": "Google"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.read().decode("utf-8").strip()
    except Exception:
        return default


def get_vm_context() -> Dict[str, Any]:
    """Discover project, zone, hostname, instance_id, and labels from GCE metadata."""
    project_id = os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip() or _metadata_get(
        "project/project-id"
    )
    zone_full = os.environ.get("SAP_VM_ZONE", "").strip() or _metadata_get(
        "instance/zone"
    )
    zone = zone_full.rsplit("/", maxsplit=1)[-1].lower() if zone_full else "unknown"
    hostname = (
        os.environ.get("SAP_VM_HOSTNAME", "").strip()
        or _metadata_get("instance/name")
        or os.uname().nodename
    ).lower()
    instance_id = _metadata_get("instance/id", "0")

    sids_raw = (
        os.environ.get("SAP_SIDS", "").strip()
        or _metadata_get("instance/attributes/sap-sids")
        or _metadata_get("instance/attributes/sap-sid")
        or _metadata_get("instance/attributes/sap_hana_sid")
    )
    db_type = (
        os.environ.get("SAP_DB_TYPE", "").strip()
        or _metadata_get("instance/attributes/sap-db-type")
        or "hana"
    ).lower()
    inst_num = (
        os.environ.get("SAP_INSTANCE_NUMBER", "").strip()
        or _metadata_get("instance/attributes/sap-instance-number")
        or _metadata_get("instance/attributes/sap_hana_instance_number")
        or "00"
    ).zfill(2)
    backup_bucket = os.environ.get("SAP_BACKUP_BUCKET", "").strip() or _metadata_get(
        "instance/attributes/sap-backup-bucket"
    )
    staging_dir = (
        os.environ.get("SAP_BACKUP_STAGING_DIR", "").strip()
        or _metadata_get("instance/attributes/sap-staging-dir")
        or "/backup"
    )
    retention_hrs_raw = (
        os.environ.get("SAP_STAGING_RETENTION_HOURS", "").strip()
        or _metadata_get("instance/attributes/sap-staging-retention-hours")
        or "0"
    )
    try:
        staging_retention_hours = max(0, int(retention_hrs_raw))
    except ValueError:
        staging_retention_hours = 0

    sids = [
        s.strip().upper()
        for s in re.split(r"[,;\s_]+", sids_raw)
        if s.strip() and SID_RE.match(s.strip().upper())
    ]

    return {
        "gcp_project_id": project_id,
        "zone": zone,
        "vm_hostname": hostname,
        "instance_id": instance_id,
        "sids": sids,
        "engine_id": db_type,
        "instance_number": inst_num if INST_RE.match(inst_num) else "00",
        "backup_bucket": _strip_prefix(backup_bucket, "gs://").rstrip("/"),
        "staging_dir": staging_dir,
        "staging_retention_hours": staging_retention_hours,
    }


def get_access_token() -> str:
    now = time.time()
    cached = str(_TOKEN_CACHE.get("token", ""))
    exp = float(_TOKEN_CACHE.get("expires_at", 0.0))
    if cached and now < exp - 60:
        return cached
    raw = _metadata_get("instance/service-accounts/default/token")
    if not raw:
        raise RuntimeError("Could not obtain OAuth token from GCE metadata server.")
    data = json.loads(raw)
    tok = str(data["access_token"])
    _TOKEN_CACHE["token"] = tok
    _TOKEN_CACHE["expires_at"] = now + float(data.get("expires_in", 300))
    return tok


def gcp_rest_json(
    method: str,
    url: str,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 30,
) -> Dict[str, Any]:
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": "Bearer {}".format(get_access_token())}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=payload, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8").strip()
        return json.loads(raw) if raw else {}


def access_secret_local(project_id: str, secret_id: str) -> str:
    """Fetch a Secret Manager secret locally via VM SA (never logged, never stored on disk)."""
    if not SECRET_ID_RE.match(secret_id):
        raise ValueError("Invalid secret_id '{}'.".format(secret_id))
    url = "{}/projects/{}/secrets/{}/versions/latest:access".format(
        SECRET_MANAGER_API, project_id, secret_id
    )
    data = gcp_rest_json("GET", url, timeout=15)
    b64 = str((data.get("payload") or {}).get("data") or "")
    if not b64:
        raise RuntimeError("Secret '{}' returned empty payload.".format(secret_id))
    return base64.b64decode(b64).decode("utf-8").strip()


def emit_telemetry_to_cloud_logging(
    vm_ctx: Dict[str, Any],
    telemetry_payload: Dict[str, Any],
    log_name: str = DEFAULT_TELEMETRY_LOG,
    severity: str = "INFO",
) -> None:
    """Push one canonical JSON backup status & failure record to Cloud Logging."""
    proj = vm_ctx["gcp_project_id"]
    if not proj:
        raise RuntimeError("Missing gcp_project_id for Cloud Logging emission.")
    labels = {
        "sap_sid": str(telemetry_payload.get("sid", "")),
        "sap_engine": str(telemetry_payload.get("engine_id", "")),
        "vm_hostname": str(vm_ctx.get("vm_hostname", "")),
    }
    audit_id_lbl = str(telemetry_payload.get("audit_id") or "").strip()[:64]
    actor_lbl = str(telemetry_payload.get("initiated_by") or "").strip()[:128]
    if audit_id_lbl:
        labels["sap_audit_id"] = audit_id_lbl
    if actor_lbl:
        labels["sap_audit_actor"] = actor_lbl
    entry = {
        "logName": "projects/{}/logs/{}".format(proj, log_name),
        "resource": {
            "type": "gce_instance",
            "labels": {
                "project_id": proj,
                "instance_id": str(vm_ctx.get("instance_id", "0")),
                "zone": str(vm_ctx.get("zone", "")),
            },
        },
        "severity": severity,
        "labels": labels,
        "jsonPayload": telemetry_payload,
    }
    gcp_rest_json("POST", LOGGING_API, {"entries": [entry]}, timeout=20)


def disk_usage_pct(path: str) -> Optional[int]:
    try:
        target = Path(path)
        while not target.exists() and target != target.parent:
            target = target.parent
        st = shutil.disk_usage(str(target))
        if st.total <= 0:
            return None
        return max(0, min(100, round((st.used / st.total) * 100)))
    except OSError:
        return None


def disk_space_stats(path: str) -> Dict[str, Any]:
    """Return total/used/free bytes and usage percent for the filesystem hosting path."""
    target = Path(path)
    while not target.exists() and target != target.parent:
        target = target.parent
    st = shutil.disk_usage(str(target))
    pct = max(0, min(100, round((st.used / st.total) * 100))) if st.total > 0 else 0
    return {
        "mount_probe_path": str(target),
        "total_bytes": int(st.total),
        "used_bytes": int(st.used),
        "free_bytes": int(st.free),
        "used_pct": int(pct),
    }


def validate_staging_dir(raw_path: str) -> Path:
    """Validate that a local backup staging directory is a safe absolute path."""
    val = (raw_path or "/backup").strip().rstrip("/") or "/"
    if ".." in val or not STAGING_PATH_RE.match(val):
        raise ValueError(
            "Invalid staging_dir '{}': must be a clean absolute path without '..'.".format(
                raw_path
            )
        )
    if val in _FORBIDDEN_EXACT_DIRS:
        raise ValueError(
            "Unsafe staging_dir '{}': refusing to stage or purge backups in system root '{}'.".format(
                raw_path, val
            )
        )
    for bad in _FORBIDDEN_PREFIX_DIRS:
        if val == bad or val.startswith(bad + "/"):
            raise ValueError(
                "Unsafe staging_dir '{}': system path '{}' is forbidden.".format(
                    raw_path, bad
                )
            )
    return Path(val)


def _dir_size_bytes(path: Path) -> int:
    total = 0
    if path.is_file():
        try:
            return int(path.stat().st_size)
        except OSError:
            return 0
    if path.is_dir():
        for item in path.rglob("*"):
            if item.is_file():
                try:
                    total += int(item.stat().st_size)
                except OSError:
                    pass
    return total


def _list_managed_backup_runs(sid_root: Path) -> List[Tuple[float, Path, bool]]:
    """List timestamped backup run dirs under sid_root sorted oldest-first: (mtime, path, gcs_verified)."""
    runs: List[Tuple[float, Path, bool]] = []
    if not sid_root.is_dir():
        return runs
    for child in sid_root.iterdir():
        if not child.is_dir():
            continue
        if not RUN_DIR_ID_RE.match(child.name):
            continue
        is_verified = (child / ".gcs_verified").is_file() or any(
            child.glob("*.gcs_verified")
        )
        try:
            mtime = float(child.stat().st_mtime)
        except OSError:
            mtime = 0.0
        runs.append((mtime, child, is_verified))
    runs.sort(key=lambda item: (item[0], item[1].name))
    return runs


def purge_excess_disk_backups(
    sid_root: Path,
    keep_count: int,
) -> Tuple[List[str], int]:
    """Purge oldest GCS-verified backup runs in sid_root exceeding keep_count.

    Unverified backup runs are NEVER deleted so backups are never lost if a GCS upload failed.
    """
    keep = max(0, int(keep_count))
    runs = _list_managed_backup_runs(sid_root)
    verified_runs = [item for item in runs if item[2]]
    purged: List[str] = []
    freed_bytes = 0
    excess = len(verified_runs) - keep
    for idx in range(max(0, excess)):
        _, run_dir, _ = verified_runs[idx]
        sz = _dir_size_bytes(run_dir)
        try:
            shutil.rmtree(str(run_dir))
            purged.append(str(run_dir))
            freed_bytes += sz
        except OSError as exc:
            logger.warning("Failed to purge verified backup dir %s: %s", run_dir, exc)
    return purged, freed_bytes


def upload_file_to_gcs_resumable(
    *,
    local_file: Path,
    bucket: str,
    object_name: str,
    chunk_size: int = GCS_RESUMABLE_CHUNK_BYTES,
) -> Dict[str, Any]:
    """Stream local backup file to GCS via Resumable Upload (8 MiB chunks) and verify size + MD5."""
    if not BUCKET_RE.match(bucket):
        raise ValueError("Invalid GCS bucket name '{}'.".format(bucket))
    if not local_file.is_file():
        raise FileNotFoundError("Backup file not found: {}".format(local_file))

    local_size = int(local_file.stat().st_size)
    encoded_obj = urllib.parse.quote(object_name, safe="")

    # Handle 0-byte edge case via single media upload
    if local_size == 0:
        empty_md5 = base64.b64encode(hashlib.md5(b"").digest()).decode("ascii")
        empty_sha = hashlib.sha256(b"").hexdigest()
        req0 = urllib.request.Request(
            "{}/{}/o?uploadType=media&name={}".format(
                GCS_UPLOAD_API, bucket, encoded_obj
            ),
            data=b"",
            method="POST",
            headers={
                "Authorization": "Bearer {}".format(get_access_token()),
                "Content-Type": "application/octet-stream",
                "Content-Length": "0",
            },
        )
        with urllib.request.urlopen(req0, timeout=120) as resp0:
            meta = json.loads(resp0.read().decode("utf-8"))
        remote_size = int(meta.get("size", -1))
        if remote_size != 0:
            raise RuntimeError(
                "GCS upload verification mismatch for empty file gs://{}/{}".format(
                    bucket, object_name
                )
            )
        return {
            "gcs_uri": "gs://{}/{}".format(bucket, object_name),
            "size_bytes": 0,
            "md5_base64": str(meta.get("md5Hash", empty_md5)),
            "sha256": empty_sha,
            "verified": True,
        }

    # Step 1: Initiate GCS Resumable Upload session
    init_url = "{}/{}/o?uploadType=resumable&name={}".format(
        GCS_UPLOAD_API, bucket, encoded_obj
    )
    init_body = json.dumps({"name": object_name}).encode("utf-8")
    init_req = urllib.request.Request(
        init_url,
        data=init_body,
        method="POST",
        headers={
            "Authorization": "Bearer {}".format(get_access_token()),
            "Content-Type": "application/json; charset=UTF-8",
            "Content-Length": str(len(init_body)),
            "X-Upload-Content-Type": "application/octet-stream",
            "X-Upload-Content-Length": str(local_size),
        },
    )
    with urllib.request.urlopen(init_req, timeout=60) as init_resp:
        session_uri = init_resp.headers.get("Location") or init_resp.headers.get(
            "location"
        )
    if not session_uri:
        raise RuntimeError(
            "GCS resumable upload initiation did not return a Location session URI."
        )

    # Step 2: Stream file in bounded chunks (constant RAM regardless of DB backup size!)
    md5_h = hashlib.md5()
    sha256_h = hashlib.sha256()
    eff_chunk = max(256 * 1024, (int(chunk_size) // (256 * 1024)) * (256 * 1024))
    meta: Dict[str, Any] = {}
    offset = 0
    with local_file.open("rb") as fh:
        while offset < local_size:
            data = fh.read(eff_chunk)
            if not data:
                break
            md5_h.update(data)
            sha256_h.update(data)
            end_byte = offset + len(data) - 1
            put_req = urllib.request.Request(
                session_uri,
                data=data,
                method="PUT",
                headers={
                    "Authorization": "Bearer {}".format(get_access_token()),
                    "Content-Type": "application/octet-stream",
                    "Content-Length": str(len(data)),
                    "Content-Range": "bytes {}-{}/{}".format(
                        offset, end_byte, local_size
                    ),
                },
            )
            try:
                with urllib.request.urlopen(put_req, timeout=600) as put_resp:
                    raw_meta = put_resp.read().decode("utf-8").strip()
                    if raw_meta:
                        meta = json.loads(raw_meta)
            except urllib.error.HTTPError as exc:
                if exc.code == 308:
                    # 308 Resume Incomplete is the normal GCS acknowledgment for intermediate chunks
                    pass
                else:
                    err_body = ""
                    try:
                        err_body = exc.read().decode("utf-8", errors="ignore")[:300]
                    except Exception:
                        pass
                    raise RuntimeError(
                        "GCS resumable upload failed (HTTP {}) for gs://{}/{}: {}".format(
                            exc.code, bucket, object_name, err_body or exc.reason
                        )
                    ) from exc
            offset += len(data)

    local_md5_b64 = base64.b64encode(md5_h.digest()).decode("ascii")
    local_sha256 = sha256_h.hexdigest()
    remote_size = int(meta.get("size", -1))
    remote_md5 = str(meta.get("md5Hash", ""))
    if remote_size != local_size or (remote_md5 and remote_md5 != local_md5_b64):
        raise RuntimeError(
            "GCS upload verification mismatch for gs://{}/{} "
            "(local_size={}, remote_size={}, local_md5={}, remote_md5={}). "
            "Local staging file preserved!".format(
                bucket, object_name, local_size, remote_size, local_md5_b64, remote_md5
            )
        )
    return {
        "gcs_uri": "gs://{}/{}".format(bucket, object_name),
        "size_bytes": remote_size,
        "md5_base64": remote_md5 or local_md5_b64,
        "sha256": local_sha256,
        "verified": True,
    }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Pluggable Engine Adapter Interface (HANA + Non-HANA: MaxDB, ASE, Oracle, Db2)
# ---------------------------------------------------------------------------


class BackupJobResult:
    def __init__(
        self,
        *,
        sid: str,
        engine_id: str,
        database: str,
        backup_id: str,
        entry_type: str,
        state: str,
        start_time_utc: str,
        end_time_utc: str,
        destination: str,
        staging_purged: bool,
        gcs_objects: List[str],
        message: str,
        log_excerpt: List[str],
    ) -> None:
        self.sid = sid
        self.engine_id = engine_id
        self.database = database
        self.backup_id = backup_id
        self.entry_type = entry_type
        self.state = state
        self.start_time_utc = start_time_utc
        self.end_time_utc = end_time_utc
        self.destination = destination
        self.staging_purged = staging_purged
        self.gcs_objects = gcs_objects
        self.message = message
        self.log_excerpt = log_excerpt


class BaseBackupAdapter(abc.ABC):
    """Abstract plugin contract for any SAP database engine."""

    engine_id: str = ""
    db_engine: str = ""
    backup_mechanism: str = ""

    def __init__(
        self, vm_ctx: Dict[str, Any], state_dir: str = DEFAULT_STATE_DIR
    ) -> None:
        self.vm_ctx = vm_ctx
        self.state_dir = Path(state_dir)

    def _probe_gcs_bucket(self, bucket: str) -> Dict[str, Any]:
        """Verify target GCS bucket exists and is accessible BEFORE starting a native disk backup."""
        if not BUCKET_RE.match(bucket):
            raise ValueError("Invalid GCS bucket name '{}'.".format(bucket))
        url = "{}/{}?fields=name,location,storageClass".format(GCS_STORAGE_API, bucket)
        try:
            return gcp_rest_json("GET", url, timeout=20)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="ignore")[:240]
            except Exception:
                pass
            raise RuntimeError(
                "Pre-check failed: GCS bucket 'gs://{}' inaccessible (HTTP {}): {}".format(
                    bucket, exc.code, err_body or exc.reason
                )
            ) from exc

    def _upload_and_verify_gcs(
        self,
        *,
        local_file: Path,
        bucket: str,
        object_name: str,
    ) -> Dict[str, Any]:
        """Stream local backup file to GCS and verify exact size + MD5 before permitting disk purge."""
        return upload_file_to_gcs_resumable(
            local_file=local_file,
            bucket=bucket,
            object_name=object_name,
        )

    def _emit_backup_job_progress(
        self,
        *,
        sid: str,
        action: str,
        params: Dict[str, Any],
        database: str,
        message: str,
        log_excerpt: Optional[List[str]] = None,
    ) -> None:
        """Emit live step progress to sap_backup_jobs during multi-step Option D runs."""
        msg_id = str(params.get("pubsub_message_id") or "")
        if not msg_id or not self.vm_ctx.get("gcp_project_id"):
            return
        try:
            emit_telemetry_to_cloud_logging(
                self.vm_ctx,
                {
                    "schema_version": SCHEMA_VERSION,
                    "event_type": "backup_job_result",
                    "pubsub_message_id": msg_id,
                    "audit_id": str(params.get("audit_id") or ""),
                    "initiated_by": str(params.get("initiated_by") or ""),
                    "action": action,
                    "sid": sid,
                    "engine_id": self.engine_id,
                    "database": database,
                    "vm_hostname": self.vm_ctx.get("vm_hostname", ""),
                    "zone": self.vm_ctx.get("zone", ""),
                    "state": "running",
                    "start_time_utc": _utc_now().strftime("%Y-%m-%d %H:%M:%S"),
                    "end_time_utc": "",
                    "message": message[:400],
                    "log_excerpt": list(log_excerpt or [])[-20:],
                },
                log_name="sap_backup_jobs",
            )
        except Exception:
            pass

    def _run_option_d_prechecks_and_purge(
        self,
        *,
        sid: str,
        bucket: str,
        staging_base: Path,
        disk_retention_count: int,
        max_disk_usage_pct: int,
        estimated_needed_bytes: int,
        log_lines: List[str],
    ) -> Dict[str, Any]:
        """Action 1: Validate staging path & GCS bucket, proactively purge excess old disk backups, and verify disk free space."""
        safe_base = validate_staging_dir(str(staging_base))
        sid_root = safe_base / self.engine_id / sid
        sid_root.mkdir(parents=True, exist_ok=True)

        # Verify staging path writeability before touching the database
        probe_file = sid_root / ".write_probe_{}".format(os.getpid())
        try:
            probe_file.write_text("ok", encoding="utf-8")
            _safe_unlink(probe_file)
        except OSError as exc:
            raise RuntimeError(
                "Pre-check failed: staging directory '{}' is not writable: {}".format(
                    sid_root, exc
                )
            ) from exc
        log_lines.append(
            "[Pre-Check 1/3] Staging directory '{}' verified writable.".format(sid_root)
        )

        # Verify target GCS bucket is reachable BEFORE starting backup
        self._probe_gcs_bucket(bucket)
        log_lines.append(
            "[Pre-Check 2/3] GCS bucket 'gs://{}' verified reachable.".format(bucket)
        )

        # Proactively purge old GCS-verified backup runs exceeding (disk_retention_count - 1)
        existing_runs = _list_managed_backup_runs(sid_root)
        verified_before = sum(1 for item in existing_runs if item[2])
        unverified_before = len(existing_runs) - verified_before
        keep_before_new = max(0, int(disk_retention_count) - 1)
        pre_purged: List[str] = []
        pre_freed = 0
        if verified_before > keep_before_new:
            purged_a, freed_a = purge_excess_disk_backups(sid_root, keep_before_new)
            pre_purged.extend(purged_a)
            pre_freed += freed_a
            log_lines.append(
                "[Pre-Check Purge] Found {} verified old backup run(s) on disk (> pre-backup cap {}); "
                "proactively purged {} oldest run(s), freeing {:.1f} MiB.".format(
                    verified_before,
                    keep_before_new,
                    len(purged_a),
                    freed_a / (1024.0 * 1024.0),
                )
            )
        else:
            log_lines.append(
                "[Pre-Check Purge] Old disk backups within policy (verified={}, unverified={}, keep_cap={}).".format(
                    verified_before, unverified_before, disk_retention_count
                )
            )

        # Check live disk utilization & free space; reclaim additional verified runs if near threshold
        stats = disk_space_stats(str(sid_root))
        needs_reclaim = stats["used_pct"] >= max_disk_usage_pct or (
            estimated_needed_bytes > 0 and stats["free_bytes"] < estimated_needed_bytes
        )
        if needs_reclaim and keep_before_new > 0:
            purged_b, freed_b = purge_excess_disk_backups(sid_root, 0)
            if purged_b:
                pre_purged.extend(purged_b)
                pre_freed += freed_b
                stats = disk_space_stats(str(sid_root))
                log_lines.append(
                    "[Pre-Check Space Reclaim] Reclaimed {} additional verified backup run(s) "
                    "({:.1f} MiB); disk utilization now {}%.".format(
                        len(purged_b),
                        freed_b / (1024.0 * 1024.0),
                        stats["used_pct"],
                    )
                )

        if stats["used_pct"] >= max_disk_usage_pct:
            raise RuntimeError(
                "Pre-check ABORTED: Staging disk '{}' utilization is {}% (>= {}% max threshold, "
                "{:.2f} GiB free) even after purging {} old verified backup(s). "
                "Free disk space or increase staging volume before retrying.".format(
                    sid_root,
                    stats["used_pct"],
                    max_disk_usage_pct,
                    stats["free_bytes"] / (1024.0**3),
                    len(pre_purged),
                )
            )
        if estimated_needed_bytes > 0 and stats["free_bytes"] < estimated_needed_bytes:
            raise RuntimeError(
                "Pre-check ABORTED: Insufficient free disk space on '{}' "
                "(free {:.2f} GiB < estimated DB backup size {:.2f} GiB).".format(
                    sid_root,
                    stats["free_bytes"] / (1024.0**3),
                    estimated_needed_bytes / (1024.0**3),
                )
            )

        log_lines.append(
            "[Pre-Check 3/3] Local disk space OK: {}% used (< {}% limit), {:.2f} GiB free on '{}'.".format(
                stats["used_pct"],
                max_disk_usage_pct,
                stats["free_bytes"] / (1024.0**3),
                stats["mount_probe_path"],
            )
        )
        return {
            "sid_root": sid_root,
            "pre_purged_paths": pre_purged,
            "pre_bytes_freed": pre_freed,
            "disk_stats": stats,
        }

    @abc.abstractmethod
    def detect_local_sids(self) -> List[str]:
        """Return SIDs hosted locally on this VM."""

    @abc.abstractmethod
    def collect_telemetry(self, sid: str) -> Dict[str, Any]:
        """Collect live status + single latest 30d failure in canonical schema v3.0."""

    @abc.abstractmethod
    def execute_action(
        self, sid: str, action: str, params: Dict[str, Any]
    ) -> BackupJobResult:
        """Execute one strictly allow-listed backup/purge action safely."""


# ---------------------------------------------------------------------------
# Adapter 1: SAP HANA (Backint + Disk Snapshot, Zero hdbuserstore)
# ---------------------------------------------------------------------------


class HanaBackupAdapter(BaseBackupAdapter):
    engine_id = "hana"
    db_engine = "SAP HANA"
    backup_mechanism = "backint_and_snapshot"

    def detect_local_sids(self) -> List[str]:
        if self.vm_ctx.get("sids"):
            return list(self.vm_ctx["sids"])
        found: List[str] = []
        sap_root = Path("/usr/sap")
        if sap_root.is_dir():
            for child in sorted(sap_root.iterdir()):
                name = child.name.upper()
                if SID_RE.match(name) and any(child.glob("HDB[0-9][0-9]")):
                    found.append(name)
        return found

    def _detect_instance_number(self, sid: str) -> str:
        sap_dir = Path("/usr/sap") / sid
        if sap_dir.is_dir():
            for child in sorted(sap_dir.glob("HDB[0-9][0-9]")):
                cand = child.name[3:]
                if INST_RE.match(cand):
                    return cand
        return str(self.vm_ctx.get("instance_number") or "00").zfill(2)

    def _detect_hsr_role(self, sid: str) -> Tuple[str, str, str, str]:
        """Return (node_role, deployment_type, hsr_mode, hsr_status)."""
        sid_lc = sid.lower()
        try:
            proc = subprocess.run(
                [
                    "sudo",
                    "-n",
                    "-i",
                    "-u",
                    "{}adm".format(sid_lc),
                    "hdbnsutil",
                    "-sr_state",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=15,
                check=False,
            )
            out = proc.stdout or ""
            if proc.returncode != 0:
                logger.warning(
                    "hdbnsutil -sr_state returned rc=%s for %s: %s",
                    proc.returncode,
                    sid,
                    (proc.stderr or out).strip()[:200],
                )
                return "UNKNOWN", "UNKNOWN", "unknown", "UNKNOWN"
            mode_m = re.search(r"mode:\s*(\S+)", out, re.IGNORECASE)
            online_m = re.search(r"online:\s*(\S+)", out, re.IGNORECASE)
            if not mode_m:
                logger.warning(
                    "hdbnsutil -sr_state output missing mode for %s: %s",
                    sid,
                    out.strip()[:200],
                )
                return "UNKNOWN", "UNKNOWN", "unknown", "UNKNOWN"
            mode = mode_m.group(1).lower()
            online = online_m.group(1).lower() if online_m else "true"
            if mode == "primary" and online != "false":
                return "PRIMARY", "HA", "sync", "ACTIVE"
            if mode in {"sync", "syncmem", "async"}:
                return (
                    "SECONDARY",
                    "HA",
                    mode,
                    "OFFLINE" if online == "false" else "ACTIVE",
                )
            if mode == "none":
                if online == "false":
                    return "STOPPED", "HA", "none", "OFFLINE"
                return "STANDALONE", "STANDALONE", "none", "STANDALONE"
            return "SECONDARY", "HA", mode, "UNKNOWN"
        except Exception as exc:
            logger.warning("hdbnsutil -sr_state error for %s: %s", sid, exc)
            return "UNKNOWN", "UNKNOWN", "unknown", "UNKNOWN"

    def is_active_primary_for_sid(self, sid: str) -> bool:
        role, _, _, _ = self._detect_hsr_role(sid)
        return role in {"PRIMARY", "STANDALONE"}

    def _get_hana_credentials(self, sid: str, role: str) -> Tuple[str, str]:
        proj = self.vm_ctx["gcp_project_id"]
        if role == "recovery":
            rec_sec = "sap-hana-{}-recovery-operator".format(sid.lower())
            try:
                raw = access_secret_local(proj, rec_sec)
            except Exception:
                raw = access_secret_local(
                    proj, "sap-hana-{}-backup-operator".format(sid.lower())
                )
        else:
            sec_id = "sap-hana-{}-backup-{}".format(sid.lower(), role)
            raw = access_secret_local(proj, sec_id)
        if raw.startswith("{"):
            parsed = json.loads(raw)
            user = str(parsed.get("username", "")).strip()
            pwd = str(parsed.get("password", "")).strip()
        else:
            user = (
                "BACKUP_OPERATOR"
                if role in {"operator", "recovery"}
                else "BACKUP_MONITOR"
            )
            pwd = raw
        if user.upper() == "SYSTEM":
            raise PermissionError(
                "Refused SYSTEM superuser; use BACKUP_MONITOR/BACKUP_OPERATOR."
            )
        return user, pwd

    def _run_local_hdbsql_cli_fallback(
        self,
        sid: str,
        inst: str,
        port: int,
        user: str,
        pwd: str,
        sql: str,
        *,
        database_name: Optional[str] = None,
        timeout: int = 30,
    ) -> List[List[str]]:
        """Fallback to HANA's native hdbsql passing credentials strictly via stdin \\c (zero argv secrets, zero hdbuserstore)."""
        exe_dir = "/usr/sap/{}/HDB{}/exe".format(sid, inst)
        hdbsql_candidates = [
            "{}/hdbsql".format(exe_dir),
            "/usr/sap/{}/hdbclient/hdbsql".format(sid),
            "/usr/sap/{}/SYS/exe/hdb/hdbsql".format(sid),
        ]
        hdbsql_bin = next((p for p in hdbsql_candidates if Path(p).is_file()), "")
        if not hdbsql_bin:
            raise RuntimeError("hdbsql binary not found under /usr/sap/{}.".format(sid))
        sep = "\x1f"
        safe_pwd = pwd.replace("\\", "\\\\").replace('"', '\\"')
        conn_cmd = '\\c -n 127.0.0.1:{} -u {} -p "{}" -e'.format(port, user, safe_pwd)
        if database_name:
            conn_cmd += " -d {}".format(database_name)
        stdin_script = "{}\n{};\n\\q\n".format(conn_cmd, sql.rstrip().rstrip(";"))
        env = dict(os.environ)
        ld_existing = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = (
            "{}:{}".format(exe_dir, ld_existing) if ld_existing else exe_dir
        )
        proc = subprocess.run(
            [hdbsql_bin, "-a", "-x", "-j", "-F", sep],
            input=stdin_script,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            env=env,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            err_txt = (
                proc.stderr or proc.stdout or "rc={}".format(proc.returncode)
            ).strip()
            raise RuntimeError(
                "Local hdbsql fallback failed on {}: {}".format(sid, err_txt[:400])
            )
        rows: List[List[str]] = []
        for raw_ln in (proc.stdout or "").splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith("Connected to "):
                continue
            parts = [p.strip().strip('"') for p in raw_ln.split(sep)]
            rows.append(parts)
        return rows

    def _run_local_hdbsql(
        self,
        sid: str,
        sql: str,
        *,
        role: str = "monitor",
        database_name: Optional[str] = None,
        timeout: int = 30,
    ) -> List[List[str]]:
        """Execute local loopback TLS SQL via HANA's built-in Python hdbcli over stdin JSON (zero argv secrets, zero hdbuserstore)."""
        user, pwd = self._get_hana_credentials(sid, role)
        inst = self._detect_instance_number(sid)
        port = int("3{}13".format(inst))
        exe_dir = "/usr/sap/{}/HDB{}/exe".format(sid, inst)
        py_candidates = [
            "{}/Python/bin/python3".format(exe_dir),
            "{}/Python3/bin/python3".format(exe_dir),
            "{}/Python/bin/python".format(exe_dir),
            "/usr/sap/{}/SYS/exe/hdb/Python/bin/python3".format(sid),
            "/usr/sap/{}/SYS/exe/hdb/Python3/bin/python3".format(sid),
            sys.executable,
        ]
        py_bin = next((p for p in py_candidates if Path(p).is_file()), sys.executable)
        helper_code = (
            "import json, sys\n"
            "req = json.loads(sys.stdin.read())\n"
            "for p in req['py_paths']:\n"
            "    if p not in sys.path: sys.path.insert(0, p)\n"
            "from hdbcli import dbapi\n"
            "kw = dict(address='127.0.0.1', port=req['port'], user=req['user'], "
            "password=req['password'], encrypt=True, sslValidateCertificate=False)\n"
            "if req.get('database_name'): kw['databaseName'] = req['database_name']\n"
            "conn = dbapi.connect(**kw)\n"
            "try:\n"
            "    cur = conn.cursor()\n"
            "    cur.execute(req['sql'])\n"
            "    rows = [[str(c) if c is not None else '' for c in r] for r in cur.fetchall()] if cur.description else []\n"
            "    print(json.dumps({'ok': True, 'rows': rows}))\n"
            "finally:\n"
            "    conn.close()\n"
        )
        py_paths = [
            exe_dir,
            "{}/python_support".format(exe_dir),
            "{}/python_support/hdbcli".format(exe_dir),
            "/usr/sap/{}/hdbclient".format(sid),
            "/usr/sap/{}/SYS/exe/hdb".format(sid),
            "/usr/sap/{}/SYS/exe/hdb/python_support".format(sid),
        ]
        for search_root in (
            exe_dir,
            "/usr/sap/{}/hdbclient".format(sid),
            "/usr/sap/{}/SYS/exe/hdb".format(sid),
        ):
            root_p = Path(search_root)
            if not root_p.is_dir():
                continue
            try:
                for pat in ("pyhdbcli*.so", "*/pyhdbcli*.so", "*/*/pyhdbcli*.so"):
                    for so_file in root_p.glob(pat):
                        p_str = str(so_file.parent)
                        if p_str not in py_paths:
                            py_paths.insert(0, p_str)
            except OSError:
                pass
        req_payload = json.dumps(
            {
                "port": port,
                "user": user,
                "password": pwd,
                "sql": sql.rstrip().rstrip(";"),
                "database_name": database_name,
                "py_paths": py_paths,
            }
        )
        env = dict(os.environ)
        ld_parts = [exe_dir, "{}/Python/lib".format(exe_dir)]
        if py_bin != sys.executable:
            py_home = str(Path(py_bin).parent.parent)
            env["PYTHONHOME"] = py_home
            ld_parts.append("{}/lib".format(py_home))
        ld_existing = env.get("LD_LIBRARY_PATH", "")
        if ld_existing:
            ld_parts.append(ld_existing)
        env["LD_LIBRARY_PATH"] = ":".join(ld_parts)
        proc = subprocess.run(
            [py_bin, "-c", helper_code],
            input=req_payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            env=env,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            err_txt = (
                proc.stderr or proc.stdout or "rc={}".format(proc.returncode)
            ).strip()
            if "No module named" in err_txt or "ImportError" in err_txt:
                logger.info(
                    "hdbcli import unavailable with %s; using stdin-only hdbsql fallback.",
                    py_bin,
                )
                return self._run_local_hdbsql_cli_fallback(
                    sid,
                    inst,
                    port,
                    user,
                    pwd,
                    sql,
                    database_name=database_name,
                    timeout=timeout,
                )
            raise RuntimeError(
                "Local HANA SQL failed on {}: {}".format(sid, err_txt[:400])
            )
        out_lines = [
            ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()
        ]
        if not out_lines:
            return []
        parsed = json.loads(out_lines[-1])
        return parsed.get("rows") or []

    def _read_hana_log_tail(
        self, sid: str, database: str, backup_id: str
    ) -> Dict[str, List[str]]:
        inst = self._detect_instance_number(sid)
        host = self.vm_ctx.get("vm_hostname", "")
        trace_base = Path("/usr/sap/{}/HDB{}/{}/trace".format(sid, inst, host))
        sub = (
            trace_base
            if database == "SYSTEMDB"
            else trace_base / "DB_{}".format(database)
        )
        checked: List[str] = []
        backup_lines: List[str] = []
        backint_lines: List[str] = []
        for fname, dest in (
            ("backup.log", backup_lines),
            ("backint.log", backint_lines),
        ):
            fpath = sub / fname
            if not fpath.is_file():
                continue
            checked.append(str(fpath))
            try:
                all_lines = fpath.read_text(
                    encoding="utf-8", errors="ignore"
                ).splitlines()
                if backup_id:
                    matched = [ln for ln in all_lines[-2000:] if backup_id in ln]
                    dest.extend(matched[-30:] if matched else all_lines[-25:])
                else:
                    dest.extend(all_lines[-25:])
            except OSError:
                pass
        return {
            "backup_log": backup_lines,
            "backint_log": backint_lines,
            "checked": checked,
        }

    def _discover_hana_data_disks(self) -> List[str]:
        """Discover GCE persistent disk name(s) backing /hana/data via GCE metadata / local block devices."""
        disks: List[str] = []
        excluded = ("log", "shared", "usrsap", "backup", "swap", "boot")
        # 1. Inspect GCE instance metadata disks (zero credentials needed, instant local call)
        try:
            raw_meta = _metadata_get("instance/disks/?recursive=true")
            if raw_meta:
                parsed = json.loads(raw_meta)
                if isinstance(parsed, list):
                    for item in parsed:
                        if not isinstance(item, dict):
                            continue
                        if str(item.get("index", "")) == "0" or item.get("boot"):
                            continue
                        dev_name = str(item.get("deviceName") or "").strip().lower()
                        if (
                            dev_name
                            and "data" in dev_name
                            and not any(
                                re.search(r"(?:^|[-_]){}(?:$|[-_])".format(t), dev_name)
                                for t in excluded
                            )
                        ):
                            if dev_name not in disks:
                                disks.append(dev_name)
        except Exception:
            pass
        return disks

    def collect_telemetry(self, sid: str) -> Dict[str, Any]:
        now_str = _utc_now().strftime("%Y-%m-%d %H:%M:%S UTC")
        node_role, dep_type, hsr_mode, hsr_status = self._detect_hsr_role(sid)
        inst = self._detect_instance_number(sid)
        data_disks = self._discover_hana_data_disks()
        base_payload: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "gcp_project_id": self.vm_ctx["gcp_project_id"],
            "sid": sid,
            "db_engine": self.db_engine,
            "engine_id": self.engine_id,
            "backup_mechanism": self.backup_mechanism,
            "instance_number": inst,
            "vm_hostname": self.vm_ctx["vm_hostname"],
            "zone": self.vm_ctx["zone"],
            "deployment_type": dep_type,
            "node_role": node_role,
            "cluster_health": "HEALTHY" if hsr_status != "UNKNOWN" else "UNKNOWN",
            "hsr_mode": hsr_mode,
            "hsr_status": hsr_status,
            "hana_data_disks": data_disks,
            "backup_disk_usage_pct": disk_usage_pct("/hana/log"),
            "collected_at_utc": now_str,
            "databases": [],
            "latest_failed_backup_30d": None,
        }
        if node_role in {"SECONDARY", "STOPPED"}:
            return base_payload

        full_filter = (
            "(LOWER(ENTRY_TYPE_NAME) LIKE '%complete data%' "
            "OR LOWER(ENTRY_TYPE_NAME) LIKE '%snapshot%' "
            "OR LOWER(ENTRY_TYPE_NAME) LIKE '%differential%' "
            "OR LOWER(ENTRY_TYPE_NAME) LIKE '%incremental%')"
        )
        fail_filter = (
            "(LOWER(STATE_NAME) LIKE '%fail%' "
            "OR LOWER(STATE_NAME) LIKE '%error%' "
            "OR LOWER(STATE_NAME) LIKE '%cancel%')"
        )
        sql_dbs = "SELECT DATABASE_NAME FROM M_DATABASES WHERE ACTIVE_STATUS = 'YES' ORDER BY DATABASE_NAME"
        sql_full_ok = (
            "SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, "
            "TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), "
            "COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
            "COALESCE(MESSAGE, '') FROM ("
            "  SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, UTC_END_TIME, MESSAGE, "
            "  ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
            "  FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE LOWER(STATE_NAME) = 'successful' AND "
            + full_filter
            + ") WHERE RN = 1"
        )
        sql_log_ok = (
            "SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, "
            "TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS') FROM ("
            "  SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, "
            "  ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
            "  FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE LOWER(STATE_NAME) = 'successful' "
            "  AND LOWER(ENTRY_TYPE_NAME) LIKE '%log backup%'"
            ") WHERE RN = 1"
        )
        sql_fail30 = (
            "SELECT DATABASE_NAME, TO_VARCHAR(BACKUP_ID), ENTRY_TYPE_NAME, STATE_NAME, "
            "COALESCE(TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
            "COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
            "COALESCE(MESSAGE, '') FROM ("
            "  SELECT DATABASE_NAME, BACKUP_ID, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, UTC_END_TIME, MESSAGE, "
            "  ROW_NUMBER() OVER (ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
            "  FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE "
            + fail_filter
            + " AND UTC_START_TIME >= ADD_DAYS(CURRENT_UTCTIMESTAMP, -30)"
            ") WHERE RN = 1"
        )

        dbs = [r[0].upper() for r in self._run_local_hdbsql(sid, sql_dbs) if r and r[0]]
        if not dbs:
            dbs = ["SYSTEMDB", sid]
        full_ok_map = {
            r[0].upper(): r
            for r in self._run_local_hdbsql(sid, sql_full_ok)
            if len(r) >= 6
        }
        log_ok_map = {
            r[0].upper(): r
            for r in self._run_local_hdbsql(sid, sql_log_ok)
            if len(r) >= 4
        }
        fail_rows = self._run_local_hdbsql(sid, sql_fail30)
        latest_fail_row = fail_rows[0] if fail_rows and len(fail_rows[0]) >= 7 else None

        db_items: List[Dict[str, Any]] = []
        for db_n in dbs:
            f_ok = full_ok_map.get(db_n)
            l_ok = log_ok_map.get(db_n)
            is_this_fail = bool(latest_fail_row and latest_fail_row[0].upper() == db_n)
            is_log_fail = bool(
                is_this_fail and latest_fail_row and "log" in latest_fail_row[2].lower()
            )
            db_items.append(
                {
                    "database": db_n,
                    "role": "SYSTEMDB" if db_n == "SYSTEMDB" else "TENANT",
                    "database_type": self.db_engine,
                    "last_full_type": f_ok[1] if f_ok else "none_recorded",
                    "last_full_state": f_ok[2] if f_ok else "no_backup",
                    "last_full_start_utc": f_ok[3] if f_ok else "",
                    "last_full_end_utc": f_ok[4] if f_ok else "",
                    "last_full_failed_utc": latest_fail_row[4]
                    if (latest_fail_row and is_this_fail and not is_log_fail)
                    else "",
                    "last_full_failed_type": latest_fail_row[2]
                    if (latest_fail_row and is_this_fail and not is_log_fail)
                    else "",
                    "last_full_failed_state": latest_fail_row[3]
                    if (latest_fail_row and is_this_fail and not is_log_fail)
                    else "",
                    "last_log_state": l_ok[2] if l_ok else "no_log_backup",
                    "last_log_time_utc": l_ok[3] if l_ok else "",
                    "last_log_failed_utc": latest_fail_row[4]
                    if (latest_fail_row and is_this_fail and is_log_fail)
                    else "",
                    "last_log_failed_state": latest_fail_row[3]
                    if (latest_fail_row and is_this_fail and is_log_fail)
                    else "",
                    "destination": "SNAPSHOT"
                    if (f_ok and "snapshot" in f_ok[1].lower())
                    else "BACKINT",
                    "message": f_ok[5] if f_ok else "",
                }
            )
        base_payload["databases"] = db_items

        if latest_fail_row:
            f_db = latest_fail_row[0].upper()
            f_bid = latest_fail_row[1]
            logs = self._read_hana_log_tail(sid, f_db, f_bid)
            f_ok = full_ok_map.get(f_db)
            later_ok = f_ok[3] if (f_ok and f_ok[3] > latest_fail_row[4]) else ""
            base_payload["latest_failed_backup_30d"] = {
                "database": f_db,
                "backup_id": f_bid,
                "entry_type": latest_fail_row[2],
                "state": latest_fail_row[3],
                "start_time_utc": latest_fail_row[4],
                "end_time_utc": latest_fail_row[5],
                "message": latest_fail_row[6][:500],
                "later_success_utc": later_ok,
                "is_latest_failed": not bool(later_ok),
                "backup_log_excerpt": logs["backup_log"],
                "backint_log_excerpt": logs["backint_log"],
                "agent_log_excerpt": [],
                "log_files_checked": logs["checked"],
            }
        return base_payload

    def execute_action(
        self, sid: str, action: str, params: Dict[str, Any]
    ) -> BackupJobResult:
        now_start = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
        backup_id = str(int(time.time() * 1000))
        if action in RESTORE_ACTIONS:
            return self._execute_restore_action(
                sid, action, params, now_start, backup_id
            )
        if action == "apply_backint_config":
            return self._execute_apply_backint_config(
                sid, params, now_start, backup_id
            )
        node_role, _, _, _ = self._detect_hsr_role(sid)
        if node_role in {"SECONDARY", "STOPPED"}:
            return BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=sid,
                backup_id=backup_id,
                entry_type=action,
                state="skipped_secondary",
                start_time_utc=now_start,
                end_time_utc=now_start,
                destination="BACKINT",
                staging_purged=False,
                gcs_objects=[],
                message="Skipped execution on HSR SECONDARY node.",
                log_excerpt=[],
            )
        if action == "run_hana_disk_snapshot":
            inst = self._detect_instance_number(sid)
            sec_name = "sap-hana-{}-backup-operator".format(sid.lower())
            disk_name = str(params.get("data_disk_name") or "").strip().lower()
            if not disk_name:
                discovered_disks = self._discover_hana_data_disks()
                if discovered_disks:
                    disk_name = discovered_disks[0]
            if not disk_name:
                by_id = Path("/dev/disk/by-id")
                excluded = ("log", "shared", "usrsap", "backup", "swap", "boot")
                if by_id.is_dir():
                    for p in sorted(by_id.glob("google-*")):
                        nm = _strip_prefix(p.name, "google-").lower()
                        if (
                            "part" not in nm
                            and "data" in nm
                            and not any(
                                re.search(r"(?:^|[-_]){}(?:$|[-_])".format(t), nm)
                                for t in excluded
                            )
                        ):
                            disk_name = nm
                            break
            snapshot_type = str(params.get("snapshot_type") or "STANDARD").strip().upper()
            if snapshot_type not in {"STANDARD", "ARCHIVE"}:
                snapshot_type = "STANDARD"
            storage_loc = str(params.get("storage_location") or "").strip()
            group_snap = str(params.get("group_snapshot_name") or "").strip()
            freeze_fs = bool(params.get("freeze_file_system", True))
            confirm_after_create = bool(
                params.get("confirm_data_snapshot_after_create", False)
            )
            # Official Google Cloud Agent for SAP `hanadiskbackup` command:
            # https://docs.cloud.google.com/sap/docs/agent-for-sap/latest/disk-snapshot-backup-recovery#create_disk_snapshot_based_backups
            cmd = [
                "/usr/bin/google_cloud_sap_agent",
                "hanadiskbackup",
                "-project={}".format(self.vm_ctx["gcp_project_id"]),
                "-host=localhost",
                "-port=3{}13".format(inst),
                "-sid={}".format(sid),
                "-hana-db-user=BACKUP_OPERATOR",
                "-password-secret={}".format(sec_name),
                "-snapshot-type={}".format(snapshot_type),
                "-freeze-file-system={}".format("true" if freeze_fs else "false"),
                "-send-metrics-to-monitoring=true",
                "-confirm-data-snapshot-after-create={}".format(
                    "true" if confirm_after_create else "false"
                ),
            ]
            if disk_name and re.match(r"^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$", disk_name):
                cmd.extend(
                    [
                        "-source-disk={}".format(disk_name),
                        "-source-disk-zone={}".format(self.vm_ctx["zone"]),
                    ]
                )
            if storage_loc and re.match(r"^[a-zA-Z0-9-]{2,32}$", storage_loc):
                cmd.append("-storage-location={}".format(storage_loc))
            if group_snap and re.match(r"^[a-z0-9][a-z0-9-]{0,62}$", group_snap):
                cmd.append("-group-snapshot-name={}".format(group_snap))
            if params.get("abandon_prepared_snapshot"):
                cmd.append("-abandon-prepared=TRUE")
            agent_snap_log = Path("/var/log/google-cloud-sap-agent/hanadiskbackup.log")
            log_start_offset = 0
            if agent_snap_log.is_file():
                try:
                    log_start_offset = agent_snap_log.stat().st_size
                except OSError:
                    log_start_offset = 0

            pub_mid = str(params.get("_pubsub_message_id") or "")
            pub_audit = str(params.get("_audit_id") or "")
            pub_actor = str(params.get("_initiated_by") or "")
            snap_out_lines: List[str] = []

            def _infer_snap_progress(text_blob: str, elapsed_s: int) -> Tuple[int, str]:
                low_t = text_blob.lower()
                if any(tok in low_t for tok in ("confirm", "close snapshot", "unfreez", "successfully created snapshot")):
                    return 90, "Unfreezing /hana/data & confirming HANA data snapshot in catalog..."
                if any(tok in low_t for tok in ("waiting for snapshot", "snapshot creation", "creating snapshot", "createsnapshot", "uploading")):
                    return min(85, 55 + min(30, elapsed_s // 5)), "Creating & uploading Compute Engine disk snapshot ({}s elapsed)...".format(elapsed_s)
                if any(tok in low_t for tok in ("xfs_freeze", "freezing", "freeze file system")):
                    return 45, "Freezing /hana/data filesystem & triggering GCE disk snapshot..."
                if any(tok in low_t for tok in ("create data snapshot", "prepare snapshot", "preparing hana", "backup data create")):
                    return 25, "Creating HANA internal data snapshot (BACKUP DATA CREATE SNAPSHOT)..."
                if elapsed_s >= 20:
                    return min(75, 25 + min(50, elapsed_s // 3)), "Running Agent for SAP hanadiskbackup (disk={}, {}s elapsed)...".format(disk_name or "auto", elapsed_s)
                return 15, "Running Agent for SAP hanadiskbackup (disk={}, type={})...".format(disk_name or "auto", snapshot_type)

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                universal_newlines=True,
            )

            def _drain_stdout() -> None:
                if proc.stdout is None:
                    return
                for raw_ln in proc.stdout:
                    snap_out_lines.append(raw_ln.rstrip("\r\n"))

            reader_t = threading.Thread(target=_drain_stdout, daemon=True)
            reader_t.start()

            t_snap_start = time.monotonic()
            last_emit_ts = 0.0
            last_pct = 0
            last_phase = ""
            while proc.poll() is None:
                elapsed_now = int(time.monotonic() - t_snap_start)
                if elapsed_now > 3600:
                    proc.kill()
                    snap_out_lines.append("ERROR: hanadiskbackup timed out after 3600s.")
                    break
                new_file_lines: List[str] = []
                if agent_snap_log.is_file():
                    try:
                        with agent_snap_log.open("r", encoding="utf-8", errors="ignore") as fh:
                            if fh.seek(0, os.SEEK_END) >= log_start_offset:
                                fh.seek(log_start_offset)
                            new_file_lines = fh.read().splitlines()[-20:]
                    except OSError:
                        new_file_lines = []
                combined_live = "\n".join(snap_out_lines[-20:] + new_file_lines[-20:])
                pct_now, phase_now = _infer_snap_progress(combined_live, elapsed_now)
                now_mono = time.monotonic()
                if pub_mid and (
                    (now_mono - last_emit_ts) >= 5.0
                    or pct_now != last_pct
                    or phase_now != last_phase
                ):
                    last_emit_ts = now_mono
                    last_pct = pct_now
                    last_phase = phase_now
                    live_excerpt = (snap_out_lines[-10:] + new_file_lines[-12:])[-20:]
                    try:
                        emit_telemetry_to_cloud_logging(
                            self.vm_ctx,
                            {
                                "schema_version": SCHEMA_VERSION,
                                "event_type": "backup_job_result",
                                "pubsub_message_id": pub_mid,
                                "audit_id": pub_audit,
                                "initiated_by": pub_actor,
                                "action": action,
                                "entry_type": "data snapshot",
                                "sid": sid,
                                "engine_id": self.engine_id,
                                "database": "FULL_SYSTEM",
                                "vm_hostname": self.vm_ctx.get("vm_hostname", ""),
                                "zone": self.vm_ctx.get("zone", ""),
                                "state": "running",
                                "progress_pct": pct_now,
                                "current_phase": phase_now,
                                "start_time_utc": now_start,
                                "end_time_utc": "",
                                "message": phase_now,
                                "log_excerpt": live_excerpt,
                            },
                            log_name="sap_backup_jobs",
                        )
                    except Exception:
                        pass
                time.sleep(2.0)

            reader_t.join(timeout=10)
            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            ok = proc.returncode == 0
            excerpt = snap_out_lines[-20:]
            if agent_snap_log.is_file():
                try:
                    tail_lines = agent_snap_log.read_text(
                        encoding="utf-8", errors="ignore"
                    ).splitlines()[-12:]
                    if tail_lines:
                        excerpt = (excerpt + ["--- hanadiskbackup.log ---"] + tail_lines)[-25:]
                except OSError:
                    pass
            return BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=sid,
                backup_id=backup_id,
                entry_type="data snapshot",
                state="successful" if ok else "failed",
                start_time_utc=now_start,
                end_time_utc=end_ts,
                destination="SNAPSHOT",
                staging_purged=False,
                gcs_objects=[],
                message=(
                    "hanadiskbackup succeeded for {}/{} (disk={})".format(
                        sid, self.vm_ctx.get("vm_hostname", ""), disk_name or "auto"
                    )
                    if ok
                    else ("\n".join(snap_out_lines[-6:]) or "hanadiskbackup failed")[:400]
                ),
                log_excerpt=excerpt,
            )
        if action in {"run_backint_full", "run_backint_log"}:
            target_dbs = params.get("target_databases") or ["SYSTEMDB", sid]
            if isinstance(target_dbs, str):
                target_dbs = [
                    d.strip().upper() for d in target_dbs.split(",") if d.strip()
                ]
            raw_prefix = str(
                params.get("backup_prefix") or "{}_{}".format(sid, backup_id)
            )
            safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "_", raw_prefix)[:48]
            completed_dbs: List[str] = []
            current_db = ""
            try:
                for db_n in target_dbs:
                    current_db = db_n
                    if not DB_NAME_RE.match(db_n):
                        raise ValueError(
                            "Invalid HANA database name '{}'.".format(db_n)
                        )
                    if action == "run_backint_log":
                        self._run_local_hdbsql(
                            sid,
                            "ALTER SYSTEM RECLAIM LOG",
                            role="operator",
                            database_name=None if db_n == "SYSTEMDB" else db_n,
                            timeout=600,
                        )
                    else:
                        sql = (
                            "BACKUP DATA FOR {} USING BACKINT ('{}_{}')".format(
                                db_n, safe_prefix, db_n
                            )
                            if db_n != "SYSTEMDB"
                            else "BACKUP DATA USING BACKINT ('{}_SYSTEMDB')".format(
                                safe_prefix
                            )
                        )
                        self._run_local_hdbsql(sid, sql, role="operator", timeout=3600)
                    completed_dbs.append(db_n)
                end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
                return BackupJobResult(
                    sid=sid,
                    engine_id=self.engine_id,
                    database=",".join(completed_dbs),
                    backup_id=backup_id,
                    entry_type="log backup"
                    if action == "run_backint_log"
                    else "complete data backup",
                    state="successful",
                    start_time_utc=now_start,
                    end_time_utc=end_ts,
                    destination="BACKINT",
                    staging_purged=False,
                    gcs_objects=[],
                    message="Completed sequential Backint ({}) for {}.".format(
                        action, ", ".join(completed_dbs)
                    ),
                    log_excerpt=[],
                )
            except Exception as exc:
                end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
                err_s = str(exc)
                hint = ""
                if (
                    "258" in err_s or "insufficient privilege" in err_s.lower()
                ) and current_db not in {"", "SYSTEMDB"}:
                    hint = (
                        " [Fix: Run once on {} SYSTEMDB as SYSTEM/USER ADMIN: "
                        "GRANT DATABASE BACKUP OPERATOR TO BACKUP_OPERATOR;]"
                    ).format(sid)
                prefix_note = (
                    "Completed: [{}]; Failed on {}: ".format(
                        ", ".join(completed_dbs), current_db or sid
                    )
                    if completed_dbs
                    else "Failed on {}: ".format(current_db or sid)
                )
                full_msg = "{}{}{}".format(prefix_note, err_s[:320], hint)[:500]
                return BackupJobResult(
                    sid=sid,
                    engine_id=self.engine_id,
                    database=",".join(target_dbs),
                    backup_id=backup_id,
                    entry_type="log backup"
                    if action == "run_backint_log"
                    else "complete data backup",
                    state="failed",
                    start_time_utc=now_start,
                    end_time_utc=end_ts,
                    destination="BACKINT",
                    staging_purged=False,
                    gcs_objects=[],
                    message=full_msg,
                    log_excerpt=["ERROR {} {}: {}".format(sid, action, full_msg)],
                )
        if action in {
            "run_native_full_stage_gcs_purge",
            "run_native_log_stage_gcs_purge",
        }:
            return self._run_hana_native_disk_gcs_purge(
                sid=sid,
                action=action,
                params=params,
                now_start=now_start,
                backup_id=backup_id,
            )
        if action == "purge_verified_staging":
            staging_base = validate_staging_dir(
                str(
                    params.get("staging_dir")
                    or self.vm_ctx.get("staging_dir")
                    or "/backup"
                )
            )
            keep_cnt = max(0, int(params.get("disk_retention_count", 0)))
            sid_root = staging_base / self.engine_id / sid
            purged_dirs, freed = purge_excess_disk_backups(sid_root, keep_cnt)
            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            return BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=sid,
                backup_id=backup_id,
                entry_type="staging purge",
                state="successful",
                start_time_utc=now_start,
                end_time_utc=end_ts,
                destination="GCS_STAGED_PURGED",
                staging_purged=bool(purged_dirs),
                gcs_objects=[],
                message="Purged {} verified HANA staging backup run(s), freeing {:.1f} MiB.".format(
                    len(purged_dirs), freed / (1024.0 * 1024.0)
                ),
                log_excerpt=[],
            )
        raise PermissionError("Unsupported HANA action '{}'.".format(action))

    @staticmethod
    def _merge_global_ini_backup_section(
        ini_text: str, backup_params: Dict[str, str]
    ) -> str:
        """Idempotently update ONLY the [backup] section keys in HANA global.ini."""
        lines = ini_text.splitlines()
        out: List[str] = []
        in_backup = False
        saw_backup = False
        written: set = set()
        for line in lines:
            s = line.strip()
            if s.startswith("[") and s.endswith("]"):
                if in_backup:
                    for k, v in backup_params.items():
                        if k not in written:
                            out.append("{} = {}".format(k, v))
                            written.add(k)
                    in_backup = False
                if s.lower() == "[backup]":
                    in_backup = True
                    saw_backup = True
                out.append(line)
                continue
            if in_backup and "=" in line and not s.startswith(("#", ";")):
                k = line.split("=", 1)[0].strip()
                if k in backup_params:
                    out.append("{} = {}".format(k, backup_params[k]))
                    written.add(k)
                    continue
            out.append(line)
        if in_backup:
            for k, v in backup_params.items():
                if k not in written:
                    out.append("{} = {}".format(k, v))
        elif not saw_backup:
            if out and out[-1].strip():
                out.append("")
            out.append("[backup]")
            for k, v in backup_params.items():
                out.append("{} = {}".format(k, v))
        return "\n".join(out) + "\n"

    def _execute_apply_backint_config(
        self,
        sid: str,
        params: Dict[str, Any],
        now_start: str,
        backup_id: str,
    ) -> BackupJobResult:
        """Atomically apply Backint parameter JSON files and sync HANA global.ini [backup] locally (Zero-SSH)."""
        log_lines: List[str] = []
        sid_u = sid.strip().upper()
        sid_lc = sid_u.lower()
        base_dir = Path(
            "/usr/sap/{}/SYS/global/hdb/opt/backint/backint-gcs".format(sid_u)
        )
        safe_fname_re = re.compile(r"^parameters([a-z0-9_]{0,32})?\.json$")
        safe_ini_key_re = re.compile(r"^[a-z0-9_]{2,64}$")
        safe_ini_val_re = re.compile(r"^[A-Za-z0-9_./:-]{1,256}$")

        uid = -1
        gid = -1
        if pwd is not None:
            try:
                pw = pwd.getpwnam("{}adm".format(sid_lc))
                uid, gid = pw.pw_uid, pw.pw_gid
            except KeyError:
                pass

        try:
            raw_files = params.get("parameter_files") or {}
            if not isinstance(raw_files, dict):
                raise ValueError("parameter_files must be a JSON object.")

            written_files: List[str] = []
            base_dir.mkdir(parents=True, exist_ok=True)
            base_resolved = base_dir.resolve()
            if uid >= 0 and gid >= 0:
                try:
                    os.chown(str(base_dir), uid, gid)
                except OSError:
                    pass

            primary_param_file = str(params.get("primary_data_parameter_file") or "")
            default_param_file = str(
                params.get("default_parameters_file")
                or str(base_dir / "parameters.json")
            )
            files_to_write: Dict[str, Dict[str, Any]] = {}
            for raw_path, payload_obj in raw_files.items():
                if not isinstance(payload_obj, dict):
                    raise ValueError(
                        "Backint parameter payload for '{}' must be a JSON object.".format(
                            raw_path
                        )
                    )
                fname = Path(str(raw_path)).name
                if not safe_fname_re.match(fname):
                    raise ValueError(
                        "Rejected Backint parameter filename '{}'.".format(fname)
                    )
                files_to_write[fname] = payload_obj

            if (
                primary_param_file
                and Path(primary_param_file).name in files_to_write
                and Path(default_param_file).name == "parameters.json"
                and "parameters.json" not in files_to_write
            ):
                files_to_write["parameters.json"] = files_to_write[
                    Path(primary_param_file).name
                ]

            for fname, payload_obj in sorted(files_to_write.items()):
                dest = (base_dir / fname).resolve()
                if dest.parent != base_resolved:
                    raise ValueError("Path traversal blocked for '{}'.".format(fname))
                fd, tmp_path = tempfile.mkstemp(
                    prefix=".backint_", suffix=".tmp", dir=str(base_dir)
                )
                try:
                    os.chmod(tmp_path, 0o640)
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump(payload_obj, fh, indent=2, sort_keys=True)
                        fh.write("\n")
                    if uid >= 0 and gid >= 0:
                        try:
                            os.chown(tmp_path, uid, gid)
                        except OSError:
                            pass
                    os.replace(tmp_path, str(dest))
                except Exception:
                    if os.path.exists(tmp_path):
                        os.unlink(tmp_path)
                    raise
                written_files.append(str(dest))
            log_lines.append(
                "[Backint JSON] Wrote {} parameter file(s) under {}.".format(
                    len(written_files), base_dir
                )
            )

            # Remove obsolete managed tier parameter files when switching backup strategies (e.g., Option A -> Option B)
            allowed_obsolete = {
                "parameters_data_daily.json",
                "parameters_data_weekly.json",
                "parameters_data_monthly.json",
            }
            removed_obsolete: List[str] = []
            for raw_obs in params.get("obsolete_parameter_files") or []:
                obs_fn = Path(str(raw_obs)).name
                if obs_fn not in allowed_obsolete or obs_fn in files_to_write:
                    continue
                obs_path = (base_dir / obs_fn).resolve()
                if obs_path.parent != base_resolved:
                    continue
                if obs_path.is_file():
                    try:
                        obs_path.unlink()
                        removed_obsolete.append(obs_fn)
                    except OSError:
                        pass
            if removed_obsolete:
                log_lines.append(
                    "[Backint JSON] Removed obsolete strategy file(s): {}.".format(
                        ", ".join(removed_obsolete)
                    )
                )

            agent_bin = Path("/usr/bin/google_cloud_sap_agent")
            hdbbackint_bin = Path(
                "/usr/sap/{}/SYS/global/hdb/opt/hdbbackint".format(sid_u)
            )
            if agent_bin.is_file() and not hdbbackint_bin.exists():
                rc_inst, out_inst, err_inst = self._run_cmd_checked(
                    [str(agent_bin), "installbackint", "-sid={}".format(sid_u)],
                    timeout=90,
                    check=False,
                )
                log_lines.append(
                    "[installbackint] rc={}: {}".format(
                        rc_inst, (out_inst or err_inst or "done")[:200]
                    )
                )

            check_param = (
                primary_param_file
                if primary_param_file and Path(primary_param_file).is_file()
                else str(base_dir / "parameters.json")
            )
            if agent_bin.is_file() and Path(check_param).is_file():
                rc_st, out_st, err_st = self._run_cmd_checked(
                    [
                        str(agent_bin),
                        "status",
                        "-b={}".format(check_param),
                        "-f=backint",
                    ],
                    timeout=60,
                    check=False,
                )
                log_lines.append(
                    "[Backint status] rc={}: {}".format(
                        rc_st, (out_st or err_st or "ok")[:240]
                    )
                )

            raw_ini = params.get("global_ini_backup_section") or {}
            if isinstance(raw_ini, dict) and raw_ini:
                clean_ini: Dict[str, str] = {}
                for k_raw, v_raw in raw_ini.items():
                    k_s = str(k_raw).strip()
                    v_s = str(v_raw).strip()
                    if not safe_ini_key_re.match(k_s) or not safe_ini_val_re.match(v_s):
                        raise ValueError(
                            "Unsafe global.ini parameter '{}={}'.".format(k_s, v_s)
                        )
                    clean_ini[k_s] = v_s
                ini_path = Path(
                    "/usr/sap/{}/SYS/global/hdb/custom/config/global.ini".format(sid_u)
                )
                if ini_path.is_file():
                    orig_stat = ini_path.stat()
                    orig_text = ini_path.read_text(encoding="utf-8", errors="ignore")
                    bak_path = ini_path.with_name("global.ini.pre_backint.bak")
                    if not bak_path.exists():
                        bak_path.write_text(orig_text, encoding="utf-8")
                        try:
                            os.chown(str(bak_path), orig_stat.st_uid, orig_stat.st_gid)
                            os.chmod(str(bak_path), orig_stat.st_mode & 0o777)
                        except OSError:
                            pass
                    merged_text = self._merge_global_ini_backup_section(
                        orig_text, clean_ini
                    )
                    fd_i, tmp_ini = tempfile.mkstemp(
                        prefix=".global_ini_", suffix=".tmp", dir=str(ini_path.parent)
                    )
                    try:
                        with os.fdopen(fd_i, "w", encoding="utf-8") as fh_i:
                            fh_i.write(merged_text)
                        try:
                            os.chown(tmp_ini, orig_stat.st_uid, orig_stat.st_gid)
                            os.chmod(tmp_ini, orig_stat.st_mode & 0o777)
                        except OSError:
                            pass
                        os.replace(tmp_ini, str(ini_path))
                    except Exception:
                        if os.path.exists(tmp_ini):
                            os.unlink(tmp_ini)
                        raise
                    log_lines.append(
                        "[global.ini] Synced {} [backup] key(s) in {}.".format(
                            len(clean_ini), ini_path
                        )
                    )
                    # Best-effort live ALTER SYSTEM ... WITH RECONFIGURE on PRIMARY if privileges allow
                    if str(params.get("node_role") or "").upper() == "PRIMARY":
                        reconf_ok = 0
                        for k_s, v_s in clean_ini.items():
                            try:
                                self._run_local_hdbsql(
                                    sid_u,
                                    "ALTER SYSTEM ALTER CONFIGURATION ('global.ini', 'SYSTEM') "
                                    "SET ('backup', '{}') = '{}' WITH RECONFIGURE".format(
                                        k_s, v_s
                                    ),
                                    role="operator",
                                    timeout=20,
                                )
                                reconf_ok += 1
                            except Exception:
                                break
                        if reconf_ok == len(clean_ini):
                            log_lines.append(
                                "[global.ini] Live WITH RECONFIGURE applied for {} key(s).".format(
                                    reconf_ok
                                )
                            )
                        else:
                            log_lines.append(
                                "[global.ini] File updated on disk (live SQL RECONFIGURE skipped; least-privilege BACKUP_OPERATOR)."
                            )
                else:
                    log_lines.append(
                        "[global.ini] Skipped: {} not found on this host.".format(
                            ini_path
                        )
                    )

            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            return BackupJobResult(
                sid=sid_u,
                engine_id=self.engine_id,
                database=sid_u,
                backup_id=backup_id,
                entry_type="backint configuration",
                state="successful",
                start_time_utc=now_start,
                end_time_utc=end_ts,
                destination="BACKINT",
                staging_purged=False,
                gcs_objects=[],
                message="Applied {} Backint parameter file(s) and synced global.ini [backup] on {} (Zero-SSH).".format(
                    len(written_files),
                    self.vm_ctx.get("vm_hostname", "local"),
                ),
                log_excerpt=log_lines[-25:],
            )
        except Exception as exc:
            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            err_msg = "apply_backint_config failed on {}: {}".format(
                self.vm_ctx.get("vm_hostname", "local"), str(exc)[:340]
            )
            log_lines.append("ERROR " + err_msg)
            return BackupJobResult(
                sid=sid_u,
                engine_id=self.engine_id,
                database=sid_u,
                backup_id=backup_id,
                entry_type="backint configuration",
                state="failed",
                start_time_utc=now_start,
                end_time_utc=end_ts,
                destination="BACKINT",
                staging_purged=False,
                gcs_objects=[],
                message=err_msg[:500],
                log_excerpt=log_lines[-25:],
            )

    def _resolve_hana_backup_bucket(self, sid: str, params: Dict[str, Any]) -> str:
        """Resolve target GCS bucket from explicit param -> VM metadata -> Backint parameters.json."""
        explicit = _strip_prefix(
            str(params.get("bucket_name") or self.vm_ctx.get("backup_bucket") or ""),
            "gs://",
        ).strip("/")
        if explicit:
            return explicit
        param_path = Path(
            "/usr/sap/{}/SYS/global/hdb/opt/backint/backint-gcs/parameters.json".format(
                sid
            )
        )
        if param_path.is_file():
            try:
                parsed = json.loads(param_path.read_text(encoding="utf-8"))
                bkt = _strip_prefix(str(parsed.get("bucket") or ""), "gs://").strip("/")
                if bkt:
                    return bkt
            except Exception:
                pass
        return ""

    @staticmethod
    def _ensure_sidadm_writable_dir(sid: str, target_dir: Path) -> None:
        """Ensure <sid>adm (SAP HANA OS user) can write native FILE backups into target_dir."""
        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(target_dir), 0o775)
        except OSError:
            pass
        if pwd is not None:
            try:
                pw = pwd.getpwnam("{}adm".format(sid.lower()))
                os.chown(str(target_dir), pw.pw_uid, pw.pw_gid)
            except (KeyError, PermissionError, OSError):
                pass

    def _run_hana_native_disk_gcs_purge(
        self,
        *,
        sid: str,
        action: str,
        params: Dict[str, Any],
        now_start: str,
        backup_id: str,
    ) -> BackupJobResult:
        """Option D for SAP HANA: (1) Pre-Checks & Old Disk Purge -> (2) Native SQL FILE Backup -> (3) Streaming Verified GCS Copy & Retention Purge."""
        is_log = action == "run_native_log_stage_gcs_purge"
        entry_type = (
            "native disk log backup -> GCS"
            if is_log
            else "native disk complete data backup -> GCS"
        )
        target_dbs = params.get("target_databases") or ["SYSTEMDB", sid]
        if isinstance(target_dbs, str):
            target_dbs = [d.strip().upper() for d in target_dbs.split(",") if d.strip()]
        db_csv = ",".join(target_dbs)
        log_lines: List[str] = []
        gcs_uris: List[str] = []
        all_purged: List[str] = []
        total_freed = 0

        try:
            bucket = self._resolve_hana_backup_bucket(sid, params)
            if not bucket or not BUCKET_RE.match(bucket):
                raise ValueError(
                    "Valid target GCS bucket_name is required for Option D native disk -> GCS backup (got '{}').".format(
                        bucket
                    )
                )
            staging_base = validate_staging_dir(
                str(
                    params.get("staging_dir")
                    or self.vm_ctx.get("staging_dir")
                    or "/backup"
                )
            )
            disk_retention_count = max(0, int(params.get("disk_retention_count", 1)))
            max_disk_usage_pct = max(
                50, min(95, int(params.get("max_disk_usage_pct", 85)))
            )
            prefix = str(
                params.get("folder_prefix")
                or "sap-hana/{}/{}".format(self.vm_ctx["gcp_project_id"], sid)
            ).strip("/")
            tier_seg = (
                str(
                    params.get("gcs_tier_prefix") or ("log" if is_log else "daily-full")
                ).strip("/")
                or "daily-full"
            )

            # Action 1: Pre-Checks & Proactive Old-Backup Disk Purge
            self._emit_backup_job_progress(
                sid=sid,
                action=action,
                params=params,
                database=db_csv,
                message="Step 1/3: Running disk space pre-checks, active-backup gate, and old disk backup purge...",
                log_excerpt=log_lines,
            )

            # Check no other HANA data backup is currently running
            running_rows = self._run_local_hdbsql(
                sid,
                (
                    "SELECT COUNT(*) FROM SYS_DATABASES.M_BACKUP_CATALOG "
                    "WHERE ENTRY_TYPE_NAME IN ('complete data backup', 'differential data backup', 'incremental data backup') "
                    "AND STATE_NAME = 'running'"
                ),
                role="operator",
                timeout=30,
            )
            active_cnt = (
                int(running_rows[0][0])
                if running_rows and running_rows[0] and running_rows[0][0].isdigit()
                else 0
            )
            if active_cnt > 0:
                raise RuntimeError(
                    "Pre-check ABORTED: {} HANA data backup(s) are already running in M_BACKUP_CATALOG for {}.".format(
                        active_cnt, sid
                    )
                )
            log_lines.append(
                "[Pre-Check HANA] Verified 0 active data backups in SYS_DATABASES.M_BACKUP_CATALOG."
            )

            # Estimate HANA data volume size (non-fatal if view is unavailable)
            est_bytes = 0
            try:
                sz_rows = self._run_local_hdbsql(
                    sid,
                    "SELECT COALESCE(SUM(USED_SIZE), 0) FROM M_VOLUME_FILES WHERE FILE_TYPE = 'DATA'",
                    role="operator",
                    timeout=20,
                )
                if sz_rows and sz_rows[0] and sz_rows[0][0].isdigit():
                    est_bytes = int(sz_rows[0][0])
                    log_lines.append(
                        "[Pre-Check HANA] Estimated HANA DATA used size: {:.2f} GiB.".format(
                            est_bytes / (1024.0**3)
                        )
                    )
            except Exception:
                est_bytes = 0

            precheck = self._run_option_d_prechecks_and_purge(
                sid=sid,
                bucket=bucket,
                staging_base=staging_base,
                disk_retention_count=disk_retention_count,
                max_disk_usage_pct=max_disk_usage_pct,
                estimated_needed_bytes=est_bytes,
                log_lines=log_lines,
            )
            sid_root = precheck["sid_root"]
            all_purged.extend(precheck["pre_purged_paths"])
            total_freed += int(precheck["pre_bytes_freed"])

            # Action 2: Trigger Native HANA SQL Database Backup to Local Disk
            self._ensure_sidadm_writable_dir(sid, staging_base / self.engine_id)
            self._ensure_sidadm_writable_dir(sid, sid_root)
            run_dir = sid_root / backup_id
            self._ensure_sidadm_writable_dir(sid, run_dir)

            self._emit_backup_job_progress(
                sid=sid,
                action=action,
                params=params,
                database=db_csv,
                message="Step 2/3: Triggering native HANA SQL FILE backup to {} for {}...".format(
                    run_dir, db_csv
                ),
                log_excerpt=log_lines,
            )

            completed_dbs: List[str] = []
            for db_n in target_dbs:
                if not DB_NAME_RE.match(db_n):
                    raise ValueError("Invalid HANA database name '{}'.".format(db_n))
                if is_log:
                    self._run_local_hdbsql(
                        sid,
                        "ALTER SYSTEM RECLAIM LOG",
                        role="operator",
                        database_name=None if db_n == "SYSTEMDB" else db_n,
                        timeout=600,
                    )
                    log_lines.append(
                        "[Step 2/3 Native SQL] Executed ALTER SYSTEM RECLAIM LOG for {}.".format(
                            db_n
                        )
                    )
                else:
                    file_prefix = "{}/{}_{}".format(run_dir, db_n, backup_id)
                    sql = (
                        "BACKUP DATA USING FILE ('{}')".format(file_prefix)
                        if db_n == "SYSTEMDB"
                        else "BACKUP DATA FOR {} USING FILE ('{}')".format(
                            db_n, file_prefix
                        )
                    )
                    log_lines.append("[Step 2/3 Native SQL] Running: {}".format(sql))
                    self._run_local_hdbsql(sid, sql, role="operator", timeout=7200)
                    log_lines.append(
                        "[Step 2/3 Native SQL] Completed native disk backup for {}.".format(
                            db_n
                        )
                    )
                completed_dbs.append(db_n)

            # Action 3: Copy ALL generated backup files to GCS + verify checksum + enforce disk retention
            artifact_files = sorted(
                p
                for p in run_dir.rglob("*")
                if p.is_file() and not p.name.endswith(".gcs_verified")
            )
            if not is_log and not artifact_files:
                raise RuntimeError(
                    "Native HANA SQL backup exited without creating any backup files under {}.".format(
                        run_dir
                    )
                )

            self._emit_backup_job_progress(
                sid=sid,
                action=action,
                params=params,
                database=",".join(completed_dbs),
                message="Step 3/3: Copying {} backup file(s) from {} to gs://{} and enforcing disk retention...".format(
                    len(artifact_files), run_dir, bucket
                ),
                log_excerpt=log_lines,
            )

            total_uploaded_bytes = 0
            uploaded_meta: List[Dict[str, Any]] = []
            for fp in artifact_files:
                rel_name = fp.relative_to(run_dir).as_posix()
                obj_name = "{}/{}/{}/{}/{}/{}".format(
                    prefix, tier_seg, self.engine_id, sid, backup_id, rel_name
                )
                up = self._upload_and_verify_gcs(
                    local_file=fp,
                    bucket=bucket,
                    object_name=obj_name,
                )
                gcs_uris.append(up["gcs_uri"])
                uploaded_meta.append(up)
                total_uploaded_bytes += int(up["size_bytes"])
                log_lines.append(
                    "[Step 3/3 GCS Copy] Verified {} ({:.2f} MiB, md5={})".format(
                        up["gcs_uri"],
                        up["size_bytes"] / (1024.0 * 1024.0),
                        up["md5_base64"],
                    )
                )

            # Mark run verified ONLY after every file's size + MD5 passed GCS verification
            manifest_path = run_dir / ".gcs_verified"
            manifest_path.write_text(
                json.dumps(
                    {
                        "backup_id": backup_id,
                        "sid": sid,
                        "engine_id": self.engine_id,
                        "databases": completed_dbs,
                        "gcs_objects": uploaded_meta,
                        "total_bytes": total_uploaded_bytes,
                        "verified_at_utc": _utc_now().strftime("%Y-%m-%d %H:%M:%S UTC"),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            # Enforce post-copy local disk retention policy
            post_purged, post_freed = purge_excess_disk_backups(
                sid_root, disk_retention_count
            )
            all_purged.extend(post_purged)
            total_freed += post_freed
            if post_purged:
                log_lines.append(
                    "[Step 3/3 Disk Purge] Purged {} verified local backup run(s) "
                    "(keep_cap={}, freed {:.1f} MiB).".format(
                        len(post_purged),
                        disk_retention_count,
                        post_freed / (1024.0 * 1024.0),
                    )
                )
            else:
                log_lines.append(
                    "[Step 3/3 Disk Purge] Retained {} newest verified run(s) on local disk '{}'.".format(
                        disk_retention_count, sid_root
                    )
                )

            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            msg = (
                "Option D completed for {} ({}): backed up {} file(s) ({:.2f} MiB) to gs://{}/{}/... "
                "and purged {} old/staged disk run(s) ({:.1f} MiB freed)."
            ).format(
                sid,
                ",".join(completed_dbs),
                len(artifact_files),
                total_uploaded_bytes / (1024.0 * 1024.0),
                bucket,
                "{}/{}".format(prefix, tier_seg),
                len(all_purged),
                total_freed / (1024.0 * 1024.0),
            )
            return BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=",".join(completed_dbs),
                backup_id=backup_id,
                entry_type=entry_type,
                state="successful",
                start_time_utc=now_start,
                end_time_utc=end_ts,
                destination="GCS_STAGED_PURGED",
                staging_purged=bool(all_purged),
                gcs_objects=gcs_uris,
                message=msg[:500],
                log_excerpt=log_lines[-30:],
            )
        except Exception as exc:
            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            err_msg = str(exc)[:460]
            log_lines.append("ERROR {} Option D failed: {}".format(sid, err_msg))
            return BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=db_csv,
                backup_id=backup_id,
                entry_type=entry_type,
                state="failed",
                start_time_utc=now_start,
                end_time_utc=end_ts,
                destination="GCS_STAGED_PURGED",
                staging_purged=False,
                gcs_objects=gcs_uris,
                message=err_msg,
                log_excerpt=log_lines[-30:],
            )

    @staticmethod
    def _strip_hana_memory_noise(text: str) -> str:
        """Remove benign SAP HANA teardown lines emitted to stderr by hdbnsutil/hdbbackupdiag."""
        kept: List[str] = []
        for raw_ln in (text or "").splitlines():
            low = raw_ln.strip().lower()
            if not low:
                continue
            if (
                "performing final memory release" in low
                or "finished final memory release" in low
            ):
                continue
            kept.append(raw_ln.strip())
        return "\n".join(kept).strip()

    @staticmethod
    def _format_cmd_label(argv: List[str]) -> str:
        """Return the real command name (skipping sudo -n -i -u <sid>adm prefix)."""
        if (
            len(argv) >= 6
            and argv[0] == "sudo"
            and argv[1] == "-n"
            and argv[2] == "-i"
            and argv[3] == "-u"
        ):
            return " ".join(argv[5:7])
        return " ".join(argv[:2])

    def _run_cmd_checked(
        self, argv: List[str], *, timeout: int = 300, check: bool = True
    ) -> Tuple[int, str, str]:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        if check and proc.returncode != 0:
            clean_out = self._strip_hana_memory_noise(out)
            clean_err = self._strip_hana_memory_noise(err)
            parts: List[str] = []
            if clean_out:
                parts.append("stdout: {}".format(clean_out))
            if clean_err:
                parts.append("stderr: {}".format(clean_err))
            if not parts:
                fallback = (
                    out or err or "exit code {}".format(proc.returncode)
                ).strip()
                parts.append(fallback)
            detail = " | ".join(parts)[:420]
            raise RuntimeError(
                "Command '{}' failed (rc={}): {}".format(
                    self._format_cmd_label(argv), proc.returncode, detail
                )
            )
        return proc.returncode, out, err

    @staticmethod
    def _parse_hsr_state_output(out_st: str) -> Dict[str, str]:
        """Parse site name, mode/replicationMode, and operationMode from `hdbnsutil -sr_state`."""
        parsed: Dict[str, str] = {
            "mode": "",
            "site_name": "",
            "replication_mode": "",
            "operation_mode": "",
        }
        if not out_st:
            return parsed
        m_mode = re.search(r"^\s*mode:\s*([A-Za-z0-9_-]+)", out_st, re.IGNORECASE | re.MULTILINE)
        if m_mode:
            mode_val = m_mode.group(1).strip().lower()
            parsed["mode"] = mode_val
            if mode_val in {"sync", "syncmem", "async"}:
                parsed["replication_mode"] = mode_val
        m_repl = re.search(
            r"^\s*replication\s+mode:\s*(syncmem|sync|async)\b",
            out_st,
            re.IGNORECASE | re.MULTILINE,
        )
        if m_repl:
            parsed["replication_mode"] = m_repl.group(1).strip().lower()
        m_op = re.search(
            r"^\s*operation\s+mode:\s*(logreplay_readaccess|logreplay|delta_datashipping)\b",
            out_st,
            re.IGNORECASE | re.MULTILINE,
        )
        if m_op:
            parsed["operation_mode"] = m_op.group(1).strip().lower()
        m_site = re.search(
            r"^\s*site\s+name:\s*([A-Za-z0-9_-]+)",
            out_st,
            re.IGNORECASE | re.MULTILINE,
        )
        if m_site and SITE_NAME_RE.match(m_site.group(1).strip()):
            parsed["site_name"] = m_site.group(1).strip()
        return parsed

    def _disable_primary_hsr_and_stop(
        self, sid: str, log_lines: List[str], prefix: str
    ) -> None:
        """Disable Primary HSR while HANA is running (starting it briefly if already stopped), then stop HANA.

        SAP HANA requires the Primary nameserver to be running when executing `hdbnsutil -sr_disable`
        (running `HDB stop` first fails with rc=110: 'system must be running before system replication site can be disabled').
        """
        rc_st, out_st, _ = self._run_sidadm(
            sid, ["hdbnsutil", "-sr_state"], timeout=30, check=False
        )
        parsed_st = self._parse_hsr_state_output(out_st or "")
        if rc_st == 0 and parsed_st["mode"] == "none":
            log_lines.append(
                "[{}] Primary HSR is already disabled (mode: none); skipping hdbnsutil -sr_disable.".format(
                    prefix
                )
            )
        else:
            rc_dis, out_dis, err_dis = self._run_sidadm(
                sid, ["hdbnsutil", "-sr_disable"], timeout=180, check=False
            )
            clean_d = self._strip_hana_memory_noise(out_dis or err_dis)
            if rc_dis != 0 and "system must be running" in clean_d.lower():
                log_lines.append(
                    "[{}] Primary HANA is stopped; starting HANA briefly so hdbnsutil -sr_disable can run online...".format(
                        prefix
                    )
                )
                _, out_start, _ = self._run_sidadm(sid, ["HDB", "start"], timeout=600)
                log_lines.extend(
                    ["[{}] Primary HDB start completed.".format(prefix)]
                    + out_start.splitlines()[-4:]
                )
                rc_dis, out_dis, err_dis = self._run_sidadm(
                    sid, ["hdbnsutil", "-sr_disable"], timeout=180, check=False
                )
                clean_d = self._strip_hana_memory_noise(out_dis or err_dis)
            if rc_dis != 0 and any(
                tok in clean_d.lower()
                for tok in ("--force", "secondary", "attached", "registered")
            ):
                log_lines.append(
                    "[{}] Retrying hdbnsutil -sr_disable --force because secondary topology reference remains...".format(
                        prefix
                    )
                )
                rc_dis, out_dis, err_dis = self._run_sidadm(
                    sid,
                    ["hdbnsutil", "-sr_disable", "--force"],
                    timeout=180,
                    check=False,
                )
                clean_d = self._strip_hana_memory_noise(out_dis or err_dis)
            if rc_dis != 0 and "not enabled" not in clean_d.lower():
                raise RuntimeError(
                    "Command 'hdbnsutil -sr_disable' failed (rc={}): {}".format(
                        rc_dis, clean_d[:300]
                    )
                )
            log_lines.extend(
                ["[{}] hdbnsutil -sr_disable completed.".format(prefix)]
                + clean_d.splitlines()[-5:]
            )

        _, out_stop, _ = self._run_sidadm(sid, ["HDB", "stop"], timeout=600)
        log_lines.extend(
            ["[{}] Primary HDB stop completed.".format(prefix)]
            + out_stop.splitlines()[-5:]
        )

    def _wait_for_systemdb_sql_ready(
        self,
        sid: str,
        inst: str,
        log_lines: List[str],
        prefix: str,
        *,
        max_wait_s: int = 240,
    ) -> None:
        """Wait for SYSTEMDB SQL port 3<NN>13 to accept connections after recoverSys.py exits.

        `recoverSys.py` issues a non-blocking `sapcontrol -function Start` and exits rc=0
        before `hdbnameserver` / SYSTEMDB SQL listener finishes opening port 3<NN>13.
        If `HDB` services appear stopped halfway through, issue `HDB start` once and keep polling.
        """
        t0 = time.monotonic()
        # First let sapcontrol wait up to 60s for started processes (non-fatal)
        rc_ws, out_ws, err_ws = self._run_sidadm(
            sid,
            ["sapcontrol", "-nr", inst, "-function", "WaitforStarted", "60", "3"],
            timeout=90,
            check=False,
        )
        ws_clean = self._strip_hana_memory_noise(out_ws or err_ws).strip()
        log_lines.append(
            "[{}] sapcontrol WaitforStarted rc={}: {}".format(
                prefix, rc_ws, (ws_clean.splitlines()[-1] if ws_clean else "ok")[:140]
            )
        )

        started_retry_issued = False
        last_err = ""
        while (time.monotonic() - t0) < max_wait_s:
            try:
                self._run_local_hdbsql(
                    sid, "SELECT 1 FROM DUMMY", role="recovery", timeout=15
                )
                elapsed = int(time.monotonic() - t0)
                log_lines.append(
                    "[{}] SYSTEMDB SQL port 3{}13 verified ready after {}s.".format(
                        prefix, inst, elapsed
                    )
                )
                return
            except Exception as exc:
                last_err = str(exc)
                err_l = last_err.lower()
                is_conn_err = any(
                    tok in err_l
                    for tok in (
                        "-10709",
                        "connection refused",
                        "rc=111",
                        "rte:[89006]",
                        "starting",
                        "not ready",
                        "connection failed",
                    )
                )
                if not is_conn_err:
                    # Non-connectivity error (e.g. SQL auth error) -> surface immediately
                    raise
                if not started_retry_issued and (time.monotonic() - t0) >= 30:
                    _, pl_out, _ = self._run_sidadm(
                        sid,
                        ["sapcontrol", "-nr", inst, "-function", "GetProcessList"],
                        timeout=30,
                        check=False,
                    )
                    if "hdbnameserver" not in pl_out.lower() or (
                        "green" not in pl_out.lower()
                        and "yellow" not in pl_out.lower()
                    ):
                        started_retry_issued = True
                        log_lines.append(
                            "[{}] SYSTEMDB SQL still unreachable after 30s and nameserver not GREEN/YELLOW; running HDB start...".format(
                                prefix
                            )
                        )
                        _, out_st, _ = self._run_sidadm(
                            sid, ["HDB", "start"], timeout=600, check=False
                        )
                        log_lines.extend(
                            ["[{}] HDB start completed.".format(prefix)]
                            + out_st.splitlines()[-4:]
                        )
                time.sleep(5)

        raise RuntimeError(
            "Timed out after {}s waiting for SYSTEMDB SQL port 3{}13 to accept connections after recoverSys.py: {}".format(
                max_wait_s, inst, last_err[:260]
            )
        )

    def _hsr_note_paths(self, sid: str, role_tag: str = "secondary") -> List[Path]:
        fname = "hsr_pre_unregister_{}_{}.json".format(sid.lower(), role_tag)
        custom_dir = getattr(self, "_hsr_snapshot_dir", None)
        if custom_dir:
            return [Path(custom_dir) / fname]
        if os.environ.get("PYTEST_CURRENT_TEST"):
            return []
        return [
            Path("/var/lib/sap-backup-agent") / fname,
            Path(tempfile.gettempdir()) / ("sap_backup_agent_" + fname),
        ]

    def _save_hsr_pre_unregister_note(
        self, sid: str, role_tag: str, snapshot: Dict[str, Any]
    ) -> str:
        """Persist captured HSR site name & replication/operation mode atomically before breaking replication."""
        for dest in self._hsr_note_paths(sid, role_tag):
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(
                    prefix="hsr_note_", suffix=".tmp", dir=str(dest.parent)
                )
                try:
                    os.chmod(tmp_name, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump(snapshot, fh, indent=2)
                    os.replace(tmp_name, str(dest))
                    return str(dest)
                except OSError:
                    if os.path.exists(tmp_name):
                        os.unlink(tmp_name)
            except OSError:
                continue
        return ""

    def _load_hsr_pre_unregister_note(
        self, sid: str, role_tag: str = "secondary", restore_job_id: str = ""
    ) -> Dict[str, Any]:
        """Load the HSR replication mode & site name recorded prior to `hdbnsutil -sr_unregister`."""
        now_epoch = time.time()
        for src in self._hsr_note_paths(sid, role_tag):
            try:
                if not src.is_file():
                    continue
                raw = json.loads(src.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    continue
                if str(raw.get("sid") or "").upper() != sid.upper():
                    continue
                saved_jid = str(raw.get("restore_job_id") or "")
                saved_epoch = float(raw.get("captured_epoch") or 0.0)
                if restore_job_id and saved_jid == restore_job_id:
                    return raw
                if saved_epoch and (now_epoch - saved_epoch) <= 86400:
                    return raw
            except (OSError, ValueError, TypeError):
                continue
        return {}

    def _capture_hsr_config_note(
        self,
        sid: str,
        fallback_host: str,
        default_repl_mode: str = "sync",
        *,
        sr_state_output: str = "",
        query_sr_state: bool = True,
    ) -> Dict[str, Any]:
        """Capture exact case-sensitive HSR site name, replicationMode, and operationMode from live cluster state."""
        host_lc = (
            (self.vm_ctx.get("vm_hostname") or fallback_host or "").strip().lower()
        )
        site_name = ""
        op_mode = ""
        repl_mode = ""
        raw_mode = ""
        sources: List[str] = []

        # 1. Live `hdbnsutil -sr_state` (authoritative local HANA HSR configuration BEFORE unregister)
        st_out = sr_state_output
        if not st_out and query_sr_state:
            rc_st, out_st, _ = self._run_sidadm(
                sid, ["hdbnsutil", "-sr_state"], timeout=30, check=False
            )
            if rc_st == 0 and out_st:
                st_out = out_st
        if st_out:
            parsed = self._parse_hsr_state_output(st_out)
            raw_mode = parsed["mode"]
            if parsed["site_name"]:
                site_name = parsed["site_name"]
                sources.append("hdbnsutil:-sr_state")
            if parsed["replication_mode"]:
                repl_mode = parsed["replication_mode"]
                if "hdbnsutil:-sr_state" not in sources:
                    sources.append("hdbnsutil:-sr_state")
            if parsed["operation_mode"]:
                op_mode = parsed["operation_mode"]
                if "hdbnsutil:-sr_state" not in sources:
                    sources.append("hdbnsutil:-sr_state")

        # 2. Pacemaker SAPHanaSR-showAttr (preserves exact case registered in SLES cluster CIB)
        if shutil.which("SAPHanaSR-showAttr"):
            rc_sr, out_sr, _ = self._run_cmd_checked(
                ["SAPHanaSR-showAttr"], timeout=30, check=False
            )
            if rc_sr == 0 and out_sr:
                headers: List[str] = []
                for ln in out_sr.splitlines():
                    tokens = ln.split()
                    if not tokens or set(tokens[0]) == {"-"}:
                        continue
                    if tokens[0].lower() == "hosts":
                        headers = [t.lower() for t in tokens]
                        continue
                    if headers and tokens[0].lower() == host_lc:
                        row = {
                            headers[i]: tokens[i]
                            for i in range(min(len(headers), len(tokens)))
                        }
                        cand_site = row.get("site", "").strip()
                        if cand_site and SITE_NAME_RE.match(cand_site) and not site_name:
                            site_name = cand_site
                            sources.append("SAPHanaSR-showAttr")
                        cand_op = row.get("op_mode", "").strip().lower()
                        if (
                            cand_op
                            in {
                                "logreplay",
                                "logreplay_readaccess",
                                "delta_datashipping",
                            }
                            and not op_mode
                        ):
                            op_mode = cand_op
                            if "SAPHanaSR-showAttr" not in sources:
                                sources.append("SAPHanaSR-showAttr")
                        cand_rm = row.get("srmode", "").strip().lower()
                        if cand_rm in {"sync", "syncmem", "async"} and not repl_mode:
                            repl_mode = cand_rm
                            if "SAPHanaSR-showAttr" not in sources:
                                sources.append("SAPHanaSR-showAttr")
                        break

        # 3. nameserver.ini fallback (site_name / mode / operation_mode)
        if not site_name or not repl_mode or not op_mode:
            ns_ini = Path(
                "/usr/sap/{}/SYS/global/hdb/custom/config/nameserver.ini".format(sid)
            )
            if ns_ini.is_file():
                try:
                    txt = ns_ini.read_text(encoding="utf-8", errors="ignore")
                    if not site_name:
                        m_ini = re.search(
                            r"^\s*site_name\s*=\s*([A-Za-z0-9_-]+)",
                            txt,
                            re.IGNORECASE | re.MULTILINE,
                        )
                        if m_ini and SITE_NAME_RE.match(m_ini.group(1)):
                            site_name = m_ini.group(1)
                            sources.append("nameserver.ini")
                    if not repl_mode:
                        m_rm = re.search(
                            r"^\s*mode\s*=\s*(syncmem|sync|async)\b",
                            txt,
                            re.IGNORECASE | re.MULTILINE,
                        )
                        if m_rm:
                            repl_mode = m_rm.group(1).strip().lower()
                            if "nameserver.ini" not in sources:
                                sources.append("nameserver.ini")
                    if not op_mode:
                        m_op = re.search(
                            r"^\s*operation_mode\s*=\s*(logreplay_readaccess|logreplay|delta_datashipping)\b",
                            txt,
                            re.IGNORECASE | re.MULTILINE,
                        )
                        if m_op:
                            op_mode = m_op.group(1).strip().lower()
                            if "nameserver.ini" not in sources:
                                sources.append("nameserver.ini")
                except OSError:
                    pass

        detected = bool(sources)
        if not site_name:
            cand = (fallback_host or self.vm_ctx.get("vm_hostname") or "SITE2").strip()
            site_name = cand if SITE_NAME_RE.match(cand) else "SITE2"
        if not op_mode:
            op_mode = "logreplay"
        if not repl_mode:
            repl_mode = (
                default_repl_mode
                if default_repl_mode in {"sync", "syncmem", "async"}
                else "sync"
            )

        return {
            "sid": sid.upper(),
            "vm_hostname": self.vm_ctx.get("vm_hostname", "") or fallback_host,
            "site_name": site_name,
            "replication_mode": repl_mode,
            "operation_mode": op_mode,
            "raw_mode": raw_mode,
            "detected": detected,
            "source": ",".join(sources) if sources else "fallback",
            "captured_at_utc": _utc_now().strftime("%Y-%m-%d %H:%M:%S UTC"),
            "captured_epoch": time.time(),
        }

    def _detect_original_hsr_site_config(
        self, sid: str, fallback_host: str, default_repl_mode: str = "sync"
    ) -> Tuple[str, str, str]:
        """Auto-detect exact case-sensitive HSR site name, operationMode, and replicationMode."""
        note = self._capture_hsr_config_note(
            sid,
            fallback_host,
            default_repl_mode,
            query_sr_state=True,
        )
        return (
            str(note["site_name"]),
            str(note["operation_mode"]),
            str(note["replication_mode"]),
        )

    def _run_sidadm(
        self, sid: str, argv: List[str], *, timeout: int = 600, check: bool = True
    ) -> Tuple[int, str, str]:
        sid_lc = sid.lower()
        return self._run_cmd_checked(
            ["sudo", "-n", "-i", "-u", "{}adm".format(sid_lc)] + argv,
            timeout=timeout,
            check=check,
        )

    def _emit_restore_progress(
        self,
        *,
        sid: str,
        action: str,
        params: Dict[str, Any],
        state: str,
        current_step: str,
        message: str,
        log_lines: Optional[List[str]] = None,
        steps_completed: Optional[List[str]] = None,
        severity: str = "INFO",
        extra_payload: Optional[Dict[str, Any]] = None,
    ) -> None:
        restore_job_id = str(params.get("restore_job_id") or "")
        if not restore_job_id:
            return
        try:
            body: Dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "event_type": "restore_stage_event",
                "restore_job_id": restore_job_id,
                "audit_id": str(params.get("audit_id") or ""),
                "initiated_by": str(params.get("initiated_by") or ""),
                "action": action,
                "stage_id": str(params.get("stage_id") or action),
                "stage_index": int(params.get("stage_index") or 1),
                "stage_total": int(params.get("stage_total") or 1),
                "stage_title": str(params.get("stage_title") or action),
                "sid": sid,
                "engine_id": self.engine_id,
                "database": str(params.get("target_tenant_db") or sid),
                "vm_hostname": self.vm_ctx.get("vm_hostname", ""),
                "zone": self.vm_ctx.get("zone", ""),
                "state": state,
                "current_step": current_step,
                "steps_completed": list(steps_completed or []),
                "message": message[:500],
                "log_excerpt": list(log_lines or [])[-40:],
                "updated_at_utc": _utc_now().strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
            if extra_payload:
                body.update(extra_payload)
            emit_telemetry_to_cloud_logging(
                self.vm_ctx,
                body,
                log_name=DEFAULT_RESTORE_JOBS_LOG,
                severity=severity,
            )
        except Exception as exc:
            logger.warning("Failed to emit restore progress: %s", type(exc).__name__)

    def _run_restore_preflight(
        self,
        *,
        sid: str,
        tenant: str,
        restore_target_type: str,
        is_ha: bool,
        os_distro: str,
        log_lines: List[str],
    ) -> None:
        """Validate Backint agent, parameters.json, catalog, Pacemaker CLI, and HANA recovery privileges BEFORE mutating state."""
        param_file = Path(
            "/usr/sap/{}/SYS/global/hdb/opt/backint/backint-gcs/parameters.json".format(
                sid
            )
        )
        if not param_file.is_file():
            raise RuntimeError(
                "Backint parameters.json not found at {}.".format(param_file)
            )
        try:
            parsed_params = json.loads(param_file.read_text(encoding="utf-8"))
            bkt = str(parsed_params.get("bucket") or "")
            log_lines.append(
                "[Pre-Flight] parameters.json verified (bucket={})".format(bkt or "set")
            )
        except Exception as exc:
            raise RuntimeError(
                "Invalid JSON in {}: {}".format(param_file, exc)
            ) from exc

        agent_bin = Path("/usr/bin/google_cloud_sap_agent")
        if agent_bin.is_file():
            rc, out, err = self._run_cmd_checked(
                [str(agent_bin), "status"], timeout=30, check=False
            )
            log_lines.append(
                "[Pre-Flight] google_cloud_sap_agent status rc={}: {}".format(
                    rc, (out or err).splitlines()[0] if (out or err) else "ok"
                )
            )

        rc_diag, out_diag, err_diag = self._run_sidadm(
            sid,
            [
                "hdbbackupdiag",
                "-d",
                "/usr/sap/{}/SYS/global/hdb/backint/SYSTEMDB".format(sid),
                "--check",
            ],
            timeout=120,
            check=False,
        )
        if rc_diag != 0:
            log_lines.append(
                "[Pre-Flight] hdbbackupdiag warning (rc={}): {}".format(
                    rc_diag, (err_diag or out_diag)[:220]
                )
            )
        else:
            log_lines.append("[Pre-Flight] hdbbackupdiag --check passed.")

        if is_ha:
            cli_name = "pcs" if os_distro == "rhel" else "crm"
            if not shutil.which(cli_name):
                raise RuntimeError(
                    "Pacemaker CLI '{}' not found on PATH for OS distro '{}'.".format(
                        cli_name, os_distro
                    )
                )
            log_lines.append(
                "[Pre-Flight] Pacemaker CLI '{}' verified.".format(cli_name)
            )

        # Verify HANA recovery privileges BEFORE touching Pacemaker or stopping DBs.
        # For full_system recovery (e.g. disaster recovery or retrying after a halted disk restore),
        # SYSTEMDB may already be stopped (127.0.0.1:3xx13 Connection refused / -10709); tolerate that gracefully.
        try:
            priv_rows = self._run_local_hdbsql(
                sid,
                (
                    "SELECT PRIVILEGE FROM SYS.EFFECTIVE_PRIVILEGES "
                    "WHERE USER_NAME = CURRENT_USER AND OBJECT_TYPE = 'SYSTEMPRIVILEGE' "
                    "AND PRIVILEGE IN ('DATABASE RECOVERY OPERATOR', 'DATABASE ADMIN', "
                    "'BACKUP OPERATOR', 'DATABASE BACKUP OPERATOR')"
                ),
                role="recovery",
                timeout=30,
            )
        except Exception as exc:
            err_l = str(exc).lower()
            is_stopped_err = any(
                tok in err_l
                for tok in ("-10709", "connection refused", "rc=111", "rte:[89006]")
            )
            if is_stopped_err and restore_target_type == "full_system":
                log_lines.append(
                    "[Pre-Flight] HANA SYSTEMDB is currently stopped/offline (local SQL -10709 Connection refused) — skipping live privilege query; full_system recovery will proceed offline."
                )
                return
            raise
        privs = {r[0].upper() for r in priv_rows if r and r[0]}
        missing_privs: List[str] = []
        if "DATABASE RECOVERY OPERATOR" not in privs:
            missing_privs.append("DATABASE RECOVERY OPERATOR")
        if "DATABASE ADMIN" not in privs:
            missing_privs.append("DATABASE ADMIN")
        if is_ha and "DATABASE BACKUP OPERATOR" not in privs:
            missing_privs.append("DATABASE BACKUP OPERATOR")
        if missing_privs:
            grants = " ".join(
                "GRANT {} TO BACKUP_OPERATOR;".format(p) for p in missing_privs
            )
            raise PermissionError(
                "Pre-Flight ABORTED (zero changes applied): HANA recovery user is missing "
                "required SYSTEMDB privilege(s): {}. Run once on {} SYSTEMDB as SYSTEM/USER ADMIN: {}".format(
                    ", ".join(missing_privs), sid, grants
                )
            )
        log_lines.append(
            "[Pre-Flight] Verified HANA SYSTEMDB privileges for {} restore ({}).".format(
                restore_target_type, ", ".join(sorted(privs))
            )
        )

        # Verify target tenant database exists BEFORE placing Pacemaker in maintenance or stopping Secondary
        if restore_target_type == "tenant_only":
            db_rows = self._run_local_hdbsql(
                sid,
                "SELECT DATABASE_NAME FROM M_DATABASES ORDER BY DATABASE_NAME",
                role="recovery",
                timeout=30,
            )
            known_dbs = [r[0].upper() for r in db_rows if r and r[0]]
            if known_dbs and tenant.upper() not in known_dbs:
                tenants_only = [d for d in known_dbs if d != "SYSTEMDB"]
                raise ValueError(
                    "Pre-Flight ABORTED (zero changes applied): Target tenant database '{}' "
                    "does not exist in {} M_DATABASES (available tenant DBs: {}).".format(
                        tenant, sid, ", ".join(tenants_only) or "none"
                    )
                )
            log_lines.append(
                "[Pre-Flight] Verified target tenant '{}' exists in M_DATABASES ({}).".format(
                    tenant, ", ".join(known_dbs)
                )
            )

    def _build_validated_recovery_cmds(
        self,
        *,
        tenant: str,
        recovery_method: str,
        recovery_timestamp_utc: str,
        specific_backup_id: str,
    ) -> Tuple[str, str]:
        """Construct strictly validated Tenant SQL and recoverSys.py command string."""
        if not DB_NAME_RE.match(tenant) or tenant == "SYSTEMDB":
            raise ValueError("Invalid tenant database name '{}'.".format(tenant))
        method = recovery_method.strip().lower()
        if method == "specific_backup_id":
            bid = specific_backup_id.strip()
            if not BACKUP_ID_RE.match(bid):
                raise ValueError("Invalid specific_backup_id '{}'.".format(bid))
            tenant_sql = "RECOVER DATA FOR {} USING BACKUP_ID {} USING CATALOG BACKINT CLEAR LOG".format(
                tenant, bid
            )
            sysdb_cmd = "RECOVER DATA USING BACKUP_ID {} USING CATALOG BACKINT CLEAR LOG".format(
                bid
            )
            return tenant_sql, sysdb_cmd
        if method == "most_recent":
            tenant_sql = (
                "RECOVER DATABASE FOR {} UNTIL TIMESTAMP '2099-12-31 23:59:59' "
                "USING CATALOG BACKINT".format(tenant)
            )
            sysdb_cmd = (
                "RECOVER DATABASE UNTIL TIMESTAMP '2099-12-31 23:59:59' "
                "USING CATALOG BACKINT"
            )
            return tenant_sql, sysdb_cmd
        ts_clean = (
            recovery_timestamp_utc.strip()
            .replace("T", " ")
            .replace(" UTC", "")
            .replace("Z", "")
            .strip()
        )
        if not TIMESTAMP_SQL_RE.match(ts_clean):
            raise ValueError(
                "Invalid PITR timestamp '{}' (expected 'YYYY-MM-DD HH:MM:SS').".format(
                    recovery_timestamp_utc
                )
            )
        tenant_sql = (
            "RECOVER DATABASE FOR {} UNTIL TIMESTAMP '{}' USING CATALOG BACKINT "
            "CHECK ACCESS USING BACKINT".format(tenant, ts_clean)
        )
        sysdb_cmd = (
            "RECOVER DATABASE UNTIL TIMESTAMP '{}' USING CATALOG BACKINT".format(
                ts_clean
            )
        )
        return tenant_sql, sysdb_cmd

    def _execute_restore_action(
        self,
        sid: str,
        action: str,
        params: Dict[str, Any],
        now_start: str,
        backup_id: str,
    ) -> BackupJobResult:
        """Execute strictly allow-listed Zero-SSH Backint Self-SID Standalone & HSR + Pacemaker restore stages."""
        tenant = str(params.get("target_tenant_db") or sid).strip().upper()
        restore_target_type = (
            str(params.get("restore_target_type") or "tenant_only").strip().lower()
        )
        recovery_method = str(params.get("recovery_method") or "pitr").strip().lower()
        recovery_ts = str(params.get("recovery_timestamp_utc") or "").strip()
        specific_bid = str(params.get("specific_backup_id") or "").strip()
        deployment_mode = (
            str(params.get("deployment_mode") or "standalone").strip().lower()
        )
        is_ha = deployment_mode == "ha_hsr_pacemaker"
        os_distro = str(params.get("os_distro") or "sles").strip().lower()
        inst = self._detect_instance_number(sid)
        primary_host = (
            str(params.get("primary_node") or self.vm_ctx.get("vm_hostname") or "")
            .strip()
            .lower()
        )
        secondary_host = str(params.get("secondary_node") or "").strip().lower()
        repl_mode = str(params.get("hsr_replication_mode") or "sync").strip().lower()
        if repl_mode not in {"sync", "syncmem", "async"}:
            repl_mode = "sync"

        log_lines: List[str] = []
        steps_done: List[str] = []
        stage_extra_payload: Dict[str, Any] = {}
        restore_job_id = str(params.get("restore_job_id") or "")

        try:
            if action == "run_hsr_restore_prepare_primary":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 1: Running Pre-Flight Checks",
                    message="Validating Backint agent, catalog, Pacemaker CLI, and HANA recovery privileges...",
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                self._run_restore_preflight(
                    sid=sid,
                    tenant=tenant,
                    restore_target_type=restore_target_type,
                    is_ha=True,
                    os_distro=os_distro,
                    log_lines=log_lines,
                )
                steps_done.append("Phase 1: Pre-Flight Validation Passed")

                # Record Primary HSR site name BEFORE Pacemaker maintenance / recovery
                prim_note = self._capture_hsr_config_note(
                    sid, primary_host, repl_mode, query_sr_state=True
                )
                if prim_note.get("detected") and prim_note.get("site_name"):
                    prim_note["restore_job_id"] = restore_job_id
                    self._save_hsr_pre_unregister_note(sid, "primary", prim_note)
                    stage_extra_payload["captured_hsr_config"] = {
                        "primary_site_name": str(prim_note["site_name"]),
                        "primary_host": primary_host,
                        "captured_at_utc": str(prim_note.get("captured_at_utc") or ""),
                        "source": str(prim_note.get("source") or ""),
                    }
                    log_lines.append(
                        "[Step 1] Noted Primary HSR site name BEFORE recovery: site_name={} (source={}).".format(
                            prim_note["site_name"], prim_note.get("source", "")
                        )
                    )

                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 1: Enabling Pacemaker Maintenance Mode",
                    message="Setting Pacemaker maintenance-mode=true on {}...".format(
                        os_distro.upper()
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                    extra_payload=stage_extra_payload or None,
                )
                if os_distro == "rhel":
                    self._run_cmd_checked(
                        ["pcs", "property", "set", "maintenance-mode=true"], timeout=60
                    )
                    _, mon_out, _ = self._run_cmd_checked(
                        ["pcs", "status"], timeout=60, check=False
                    )
                else:
                    self._run_cmd_checked(
                        ["crm", "configure", "property", "maintenance-mode=true"],
                        timeout=60,
                    )
                    _, mon_out, _ = self._run_cmd_checked(
                        ["crm_mon", "-rfn"], timeout=60, check=False
                    )
                log_lines.extend(
                    ["[Step 1] Pacemaker maintenance-mode=true enabled."]
                    + mon_out.splitlines()[:12]
                )
                steps_done.append("Phase 2B Step 1: Pacemaker Maintenance Mode Enabled")
                msg = "Pre-flight checks passed and Pacemaker placed into maintenance mode."

            elif action == "run_hsr_restore_stop_secondary":
                node_role, _, _, _ = self._detect_hsr_role(sid)
                if node_role == "PRIMARY":
                    raise PermissionError(
                        "Safety abort: refusing to unregister active PRIMARY node as Secondary."
                    )
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 2: Recording HSR Mode/Site & Unregistering Secondary",
                    message="Capturing live HSR replication mode & site name before HDB stop and hdbnsutil -sr_unregister on Secondary {}...".format(
                        self.vm_ctx.get("vm_hostname", "")
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                # Step 2a: Capture HSR site name, replicationMode, and operationMode BEFORE stopping / breaking replication!
                rc_pre, out_pre, _ = self._run_sidadm(
                    sid, ["hdbnsutil", "-sr_state"], timeout=30, check=False
                )
                parsed_pre = self._parse_hsr_state_output(out_pre or "")
                pre_mode = parsed_pre["mode"]
                captured_note: Dict[str, Any] = {}
                if rc_pre == 0 and pre_mode == "none":
                    # Idempotent retry: preserve any earlier pre-unregister note without overwriting it
                    prev_note = self._load_hsr_pre_unregister_note(
                        sid, "secondary", restore_job_id
                    )
                    if prev_note:
                        captured_note = prev_note
                        log_lines.append(
                            "[Step 2] Preserved earlier pre-unregister HSR note: site_name={}, replicationMode={}, operationMode={} (source={}).".format(
                                prev_note.get("site_name", ""),
                                prev_note.get("replication_mode", ""),
                                prev_note.get("operation_mode", ""),
                                prev_note.get("source", "saved_note"),
                            )
                        )
                else:
                    note = self._capture_hsr_config_note(
                        sid,
                        secondary_host or self.vm_ctx.get("vm_hostname", ""),
                        repl_mode,
                        sr_state_output=out_pre if rc_pre == 0 else "",
                        query_sr_state=False,
                    )
                    note["restore_job_id"] = restore_job_id
                    note["primary_host"] = primary_host
                    if note.get("detected"):
                        saved_path = self._save_hsr_pre_unregister_note(
                            sid, "secondary", note
                        )
                        captured_note = note
                        log_lines.append(
                            "[Step 2] Noted HSR replication config BEFORE unregister: site_name={}, replicationMode={}, operationMode={} (source={}{}).".format(
                                note["site_name"],
                                note["replication_mode"],
                                note["operation_mode"],
                                note["source"],
                                ", saved={}".format(saved_path) if saved_path else "",
                            )
                        )
                        steps_done.append(
                            "Phase 2B Step 2a: Noted HSR Site ({}) & Replication Mode ({}/{})".format(
                                note["site_name"],
                                note["replication_mode"],
                                note["operation_mode"],
                            )
                        )
                if captured_note:
                    stage_extra_payload["captured_hsr_config"] = {
                        "secondary_site_name": str(
                            captured_note.get("site_name") or ""
                        ),
                        "replication_mode": str(
                            captured_note.get("replication_mode") or ""
                        ),
                        "operation_mode": str(
                            captured_note.get("operation_mode") or ""
                        ),
                        "secondary_host": secondary_host
                        or self.vm_ctx.get("vm_hostname", ""),
                        "primary_host": primary_host,
                        "captured_at_utc": str(
                            captured_note.get("captured_at_utc") or ""
                        ),
                        "source": str(captured_note.get("source") or ""),
                    }

                _, out_stop, _ = self._run_sidadm(sid, ["HDB", "stop"], timeout=600)
                log_lines.extend(
                    ["[Step 2] HDB stop completed."] + out_stop.splitlines()[-6:]
                )
                if rc_pre == 0 and pre_mode == "none":
                    log_lines.append(
                        "[Step 2] Secondary is already unregistered from HSR (hdbnsutil -sr_state mode: none); skipping hdbnsutil -sr_unregister."
                    )
                else:
                    rc_unreg, out_unreg, err_unreg = self._run_sidadm(
                        sid, ["hdbnsutil", "-sr_unregister"], timeout=180, check=False
                    )
                    clean_out = self._strip_hana_memory_noise(out_unreg)
                    clean_err = self._strip_hana_memory_noise(err_unreg)
                    combined = "\n".join(p for p in (clean_out, clean_err) if p).strip()
                    if rc_unreg == 0:
                        log_lines.extend(
                            ["[Step 2] hdbnsutil -sr_unregister completed."]
                            + (clean_out or out_unreg).splitlines()[-6:]
                        )
                    else:
                        # Re-check sr_state: if node is already unregistered / not registered, treat idempotently
                        rc_post, out_post, _ = self._run_sidadm(
                            sid, ["hdbnsutil", "-sr_state"], timeout=30, check=False
                        )
                        post_mode_m = re.search(
                            r"mode:\s*(\S+)", out_post or "", re.IGNORECASE
                        )
                        post_mode = post_mode_m.group(1).lower() if post_mode_m else ""
                        comb_lc = combined.lower()
                        already_unreg = (rc_post == 0 and post_mode == "none") or any(
                            tok in comb_lc
                            for tok in (
                                "not registered",
                                "not enabled",
                                "already unregistered",
                                "system replication is not",
                                "not a secondary",
                                "no secondary",
                                "is disabled",
                                "unregistration already",
                            )
                        )
                        if already_unreg and post_mode != "primary":
                            log_lines.append(
                                "[Step 2] Secondary already unregistered from HSR (idempotent retry, rc={}, mode={}): {}".format(
                                    rc_unreg,
                                    post_mode or "none",
                                    combined[:240] or "ok",
                                )
                            )
                        else:
                            raise RuntimeError(
                                "Command 'hdbnsutil -sr_unregister' failed (rc={}): {}".format(
                                    rc_unreg,
                                    combined[:400] or "exit code {}".format(rc_unreg),
                                )
                            )
                steps_done.append("Phase 2B Step 2: Secondary Stopped & Unregistered")
                if captured_note:
                    msg = (
                        "Secondary node stopped and unregistered from HSR "
                        "(recorded pre-unregister note: site={}, replicationMode={}, operationMode={}).".format(
                            captured_note.get("site_name", ""),
                            captured_note.get("replication_mode", ""),
                            captured_note.get("operation_mode", ""),
                        )
                    )
                else:
                    msg = "Secondary node stopped and unregistered from HSR."

            elif action == "run_hsr_restore_disable_primary":
                # Record Primary HSR site name BEFORE stopping & disabling HSR (required before hanadiskrestore on HA Primary)
                prim_note = self._capture_hsr_config_note(
                    sid, primary_host, repl_mode, query_sr_state=True
                )
                if prim_note.get("detected") and prim_note.get("site_name"):
                    prim_note["restore_job_id"] = restore_job_id
                    self._save_hsr_pre_unregister_note(sid, "primary", prim_note)
                    stage_extra_payload["captured_hsr_config"] = {
                        "primary_site_name": str(prim_note["site_name"]),
                        "primary_host": primary_host,
                        "captured_at_utc": str(prim_note.get("captured_at_utc") or ""),
                        "source": str(prim_note.get("source") or ""),
                    }
                    log_lines.append(
                        "[Step 4] Noted Primary HSR site name BEFORE disable: site_name={} (source={}).".format(
                            prim_note["site_name"], prim_note.get("source", "")
                        )
                    )
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B: Disabling Primary HSR & Stopping HANA",
                    message="Running hdbnsutil -sr_disable while Primary HANA is running, then HDB stop prior to hanadiskrestore...",
                    log_lines=log_lines,
                    steps_completed=steps_done,
                    extra_payload=stage_extra_payload or None,
                )
                self._disable_primary_hsr_and_stop(sid, log_lines, "Step 4")
                steps_done.append("Phase 2B: Primary HSR Disabled & HANA Stopped Before Disk Restore")
                msg = "Primary HSR disabled (online) and HANA stopped cleanly prior to hanadiskrestore."

            elif action == "run_hana_disk_restore":
                skip_post_hsr = bool(params.get("skip_post_hsr_steps", False))
                skip_standalone_pf = bool(
                    params.get("skip_standalone_preflight", False)
                )
                snap_name = str(params.get("source_snapshot_name") or "").strip().lower()
                snap_group = (
                    str(params.get("source_snapshot_group_name") or "").strip().lower()
                )
                disk_name = str(params.get("data_disk_name") or "").strip().lower()
                disk_zone = (
                    str(params.get("data_disk_zone") or self.vm_ctx.get("zone") or "")
                    .strip()
                    .lower()
                )
                new_disk = str(params.get("new_disk_name") or "").strip().lower()
                new_disk_type = str(params.get("new_disk_type") or "").strip().lower()
                gcp_name_re = re.compile(r"^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$")
                if not snap_name and not snap_group:
                    raise ValueError(
                        "source_snapshot_name or source_snapshot_group_name is required for hanadiskrestore."
                    )
                if snap_name and not gcp_name_re.match(snap_name):
                    raise ValueError("Invalid source_snapshot_name '{}'.".format(snap_name))
                if snap_group and not gcp_name_re.match(snap_group):
                    raise ValueError(
                        "Invalid source_snapshot_group_name '{}'.".format(snap_group)
                    )
                if disk_name and not gcp_name_re.match(disk_name):
                    raise ValueError("Invalid data_disk_name '{}'.".format(disk_name))
                if new_disk and not gcp_name_re.match(new_disk):
                    raise ValueError("Invalid new_disk_name '{}'.".format(new_disk))
                if new_disk_type and new_disk_type not in {
                    "pd-ssd",
                    "pd-balanced",
                    "pd-extreme",
                    "hyperdisk-balanced",
                    "hyperdisk-extreme",
                }:
                    raise ValueError("Invalid new_disk_type '{}'.".format(new_disk_type))

                # Build official SQL commands using SNAPSHOT (+ optional Backint log PITR)
                if recovery_method == "snapshot_point":
                    sysdb_snap_sql = "RECOVER DATA USING SNAPSHOT CLEAR LOG;"
                    tenant_snap_sql = (
                        "RECOVER DATA FOR {} USING SNAPSHOT CLEAR LOG;".format(tenant)
                    )
                elif recovery_method == "most_recent":
                    sysdb_snap_sql = (
                        "RECOVER DATABASE UNTIL TIMESTAMP '2099-12-31 23:59:59' "
                        "CLEAR LOG USING CATALOG BACKINT USING SNAPSHOT;"
                    )
                    tenant_snap_sql = (
                        "RECOVER DATABASE FOR {} UNTIL TIMESTAMP '2099-12-31 23:59:59' "
                        "CLEAR LOG USING CATALOG BACKINT USING SNAPSHOT;".format(tenant)
                    )
                else:
                    if not TIMESTAMP_SQL_RE.match(recovery_ts):
                        raise ValueError(
                            "Invalid recovery_timestamp_utc '{}' for disk snapshot PITR.".format(
                                recovery_ts
                            )
                        )
                    sysdb_snap_sql = (
                        "RECOVER DATABASE UNTIL TIMESTAMP '{}' "
                        "CLEAR LOG USING CATALOG BACKINT USING SNAPSHOT;".format(
                            recovery_ts
                        )
                    )
                    tenant_snap_sql = (
                        "RECOVER DATABASE FOR {} UNTIL TIMESTAMP '{}' "
                        "CLEAR LOG USING CATALOG BACKINT USING SNAPSHOT;".format(
                            tenant, recovery_ts
                        )
                    )

                if not is_ha and not skip_standalone_pf:
                    self._emit_restore_progress(
                        sid=sid,
                        action=action,
                        params=params,
                        state="running",
                        current_step="Step 1: Running Pre-Flight Checks",
                        message="Validating Agent for SAP and HANA recovery privileges...",
                        log_lines=log_lines,
                        steps_completed=steps_done,
                    )
                    self._run_restore_preflight(
                        sid=sid,
                        tenant=tenant,
                        restore_target_type="full_system",
                        is_ha=False,
                        os_distro=os_distro,
                        log_lines=log_lines,
                    )
                    steps_done.append("Step 1: Pre-Flight Validation Passed")

                if is_ha:
                    # Capture Primary site name before stopping/disabling HSR
                    prim_note = self._capture_hsr_config_note(
                        sid, primary_host, repl_mode, query_sr_state=True
                    )
                    if prim_note.get("detected") and prim_note.get("site_name"):
                        prim_note["restore_job_id"] = restore_job_id
                        self._save_hsr_pre_unregister_note(sid, "primary", prim_note)
                        stage_extra_payload["captured_hsr_config"] = {
                            "primary_site_name": str(prim_note["site_name"]),
                            "primary_host": primary_host,
                            "captured_at_utc": str(
                                prim_note.get("captured_at_utc") or ""
                            ),
                            "source": str(prim_note.get("source") or ""),
                        }
                        log_lines.append(
                            "[Disk Restore] Noted Primary HSR site name BEFORE disable: {}.".format(
                                prim_note["site_name"]
                            )
                        )

                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Disabling Primary HSR (if HA), HDB stop & google_cloud_sap_agent hanadiskrestore",
                    message="Disabling Primary HSR (while running), stopping HANA, and restoring /hana/data from snapshot {} via Agent for SAP hanadiskrestore...".format(
                        snap_group or snap_name
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                    extra_payload=stage_extra_payload or None,
                )
                if is_ha:
                    self._disable_primary_hsr_and_stop(sid, log_lines, "Disk Restore")
                else:
                    _, out_stop, _ = self._run_sidadm(sid, ["HDB", "stop"], timeout=600)
                    log_lines.extend(
                        ["[Disk Restore] HDB stop completed."]
                        + out_stop.splitlines()[-4:]
                    )

                # Official Google Cloud Agent for SAP `hanadiskrestore` invocation
                hdr_cmd = [
                    "/usr/bin/google_cloud_sap_agent",
                    "hanadiskrestore",
                    "-sid={}".format(sid),
                    "-project={}".format(self.vm_ctx["gcp_project_id"]),
                    "-log-path=/var/log/google-cloud-sap-agent/hanadiskrestore.log",
                ]
                if snap_group:
                    hdr_cmd.append("-source-snapshot-group-name={}".format(snap_group))
                else:
                    hdr_cmd.append("-source-snapshot={}".format(snap_name))
                if disk_name:
                    hdr_cmd.append("-data-disk-name={}".format(disk_name))
                if disk_zone:
                    hdr_cmd.append("-data-disk-zone={}".format(disk_zone))
                if new_disk:
                    hdr_cmd.append("-new-disk-name={}".format(new_disk))
                if new_disk_type:
                    hdr_cmd.append("-new-disk-type={}".format(new_disk_type))

                _, out_hdr, _ = self._run_cmd_checked(hdr_cmd, timeout=3600)
                log_lines.extend(
                    ["[Disk Restore] hanadiskrestore completed."]
                    + self._strip_hana_memory_noise(out_hdr).splitlines()[-10:]
                )
                steps_done.append("Agent for SAP hanadiskrestore Completed (/hana/data Mounted)")

                # Recover SYSTEMDB first via recoverSys.py (USING SNAPSHOT)
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Recovering SYSTEMDB (USING SNAPSHOT)",
                    message="Executing recoverSys.py for SYSTEMDB using restored disk snapshot...",
                    log_lines=log_lines,
                    steps_completed=steps_done,
                    extra_payload=stage_extra_payload or None,
                )
                _, out_sys, _ = self._run_sidadm(
                    sid,
                    [
                        "HDBSettings.sh",
                        "recoverSys.py",
                        "--command={}".format(sysdb_snap_sql),
                    ],
                    timeout=3600,
                )
                log_lines.extend(
                    ["[Disk Restore] SYSTEMDB recovery succeeded."]
                    + out_sys.splitlines()[-10:]
                )
                steps_done.append("SYSTEMDB Recovered (USING SNAPSHOT)")

                # Wait for SYSTEMDB SQL port 3<NN>13 to accept connections before issuing Tenant SQL
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Waiting for SYSTEMDB SQL Listener (Port 3{}13)".format(
                        inst
                    ),
                    message="Waiting for SYSTEMDB to finish startup and accept local SQL connections before recovering Tenant DB {}...".format(
                        tenant
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                    extra_payload=stage_extra_payload or None,
                )
                self._wait_for_systemdb_sql_ready(
                    sid, inst, log_lines, "Disk Restore", max_wait_s=240
                )

                # Recover Tenant DB via hdbsql on SYSTEMDB
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Recovering Tenant DB {} (USING SNAPSHOT)".format(tenant),
                    message="Stopping and recovering Tenant DB {} using restored disk snapshot...".format(
                        tenant
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                    extra_payload=stage_extra_payload or None,
                )
                try:
                    self._run_local_hdbsql(
                        sid,
                        "ALTER SYSTEM STOP DATABASE {}".format(tenant),
                        role="recovery",
                        timeout=300,
                    )
                    log_lines.append(
                        "[Disk Restore] Tenant DB {} stop issued.".format(tenant)
                    )
                except Exception as stop_exc:
                    exc_lc = str(stop_exc).lower()
                    if any(
                        tok in exc_lc
                        for tok in ("already stopped", "not running", "not active")
                    ):
                        log_lines.append(
                            "[Disk Restore] Tenant DB {} was already stopped.".format(
                                tenant
                            )
                        )
                    else:
                        log_lines.append(
                            "[Disk Restore] STOP DATABASE note: {}".format(
                                str(stop_exc)[:180]
                            )
                        )

                # Wait until M_DATABASES confirms tenant ACTIVE_STATUS='NO' before RECOVER SQL
                for _ in range(30):
                    try:
                        st_rows = self._run_local_hdbsql(
                            sid,
                            "SELECT ACTIVE_STATUS FROM M_DATABASES WHERE DATABASE_NAME = '{}'".format(
                                tenant
                            ),
                            role="recovery",
                            timeout=20,
                        )
                        cur_st = (
                            st_rows[0][0].strip().upper()
                            if st_rows and st_rows[0]
                            else ""
                        )
                        if cur_st == "NO":
                            break
                    except Exception:
                        break
                    time.sleep(2)

                self._run_local_hdbsql(
                    sid, tenant_snap_sql, role="recovery", timeout=3600
                )
                log_lines.append(
                    "[Disk Restore] Tenant DB {} recovery succeeded.".format(tenant)
                )
                steps_done.append("Tenant DB {} Recovered (USING SNAPSHOT)".format(tenant))

                db_rows = self._run_local_hdbsql(
                    sid,
                    "SELECT DATABASE_NAME, ACTIVE_STATUS FROM M_DATABASES ORDER BY DATABASE_NAME",
                    role="monitor",
                    timeout=30,
                )
                log_lines.append(
                    "[Disk Restore] M_DATABASES: {}".format(
                        ", ".join(
                            "{}={}".format(r[0], r[1]) for r in db_rows if len(r) >= 2
                        )
                    )
                )
                active_map = {
                    str(r[0]).upper(): str(r[1]).upper()
                    for r in db_rows
                    if len(r) >= 2
                }
                if active_map.get(tenant.upper()) != "YES":
                    raise RuntimeError(
                        "Post-recovery verification failed: Tenant DB {} ACTIVE_STATUS is '{}'".format(
                            tenant, active_map.get(tenant.upper(), "MISSING")
                        )
                    )
                steps_done.append("Verified {} ACTIVE_STATUS=YES".format(tenant))

                if is_ha and not skip_post_hsr:
                    self._emit_restore_progress(
                        sid=sid,
                        action=action,
                        params=params,
                        state="running",
                        current_step="Taking Post-Restore Full Backup & Re-Enabling Primary HSR",
                        message="Running post-restore full backup and re-enabling Primary HSR...",
                        log_lines=log_lines,
                        steps_completed=steps_done,
                        extra_payload=stage_extra_payload or None,
                    )
                    self._run_local_hdbsql(
                        sid,
                        "BACKUP DATA USING BACKINT ('initial_post_snapshot_restore_sysdb')",
                        role="operator",
                        timeout=3600,
                    )
                    self._run_local_hdbsql(
                        sid,
                        "BACKUP DATA FOR {} USING BACKINT ('initial_post_snapshot_restore_tenant')".format(
                            tenant
                        ),
                        role="operator",
                        timeout=3600,
                    )
                    steps_done.append("Post-Restore Full Backups Complete")
                    role_after, _, _, _ = self._detect_hsr_role(sid)
                    if role_after != "PRIMARY":
                        p_site_param = str(
                            params.get("captured_primary_site_name") or ""
                        ).strip()
                        p_note = self._load_hsr_pre_unregister_note(
                            sid, "primary", restore_job_id
                        )
                        p_site = (
                            p_site_param
                            if p_site_param and SITE_NAME_RE.match(p_site_param)
                            else str(p_note.get("site_name") or "").strip()
                        )
                        if not (p_site and SITE_NAME_RE.match(p_site)):
                            p_site, _, _ = self._detect_original_hsr_site_config(
                                sid, primary_host, repl_mode
                            )
                        self._run_sidadm(
                            sid,
                            ["hdbnsutil", "-sr_enable", "--name={}".format(p_site)],
                            timeout=180,
                        )
                        log_lines.append(
                            "[Disk Restore] Re-enabled Primary HSR with site name {}.".format(
                                p_site
                            )
                        )
                    steps_done.append("Primary HSR Re-Enabled")

                msg = "Disk snapshot recovery (hanadiskrestore) completed cleanly for {}/{} (snapshot={}).".format(
                    sid, tenant, snap_group or snap_name
                )

            elif action == "run_backint_restore":
                skip_post_hsr = bool(params.get("skip_post_hsr_steps", False))
                skip_standalone_pf = bool(
                    params.get("skip_standalone_preflight", False)
                )
                tenant_sql, sysdb_cmd = self._build_validated_recovery_cmds(
                    tenant=tenant,
                    recovery_method=recovery_method,
                    recovery_timestamp_utc=recovery_ts,
                    specific_backup_id=specific_bid,
                )
                if not is_ha and not skip_standalone_pf:
                    self._emit_restore_progress(
                        sid=sid,
                        action=action,
                        params=params,
                        state="running",
                        current_step="Phase 1: Running Standalone Pre-Flight Checks",
                        message="Validating Backint agent, parameters.json, catalog, and HANA recovery privileges...",
                        log_lines=log_lines,
                        steps_completed=steps_done,
                    )
                    self._run_restore_preflight(
                        sid=sid,
                        tenant=tenant,
                        restore_target_type=restore_target_type,
                        is_ha=False,
                        os_distro=os_distro,
                        log_lines=log_lines,
                    )
                    steps_done.append("Phase 1: Pre-Flight Validation Passed")

                if restore_target_type == "full_system":
                    self._emit_restore_progress(
                        sid=sid,
                        action=action,
                        params=params,
                        state="running",
                        current_step="Recovering SYSTEMDB (HDB stop + recoverSys.py)",
                        message="Stopping HANA instance and recovering SYSTEMDB first via recoverSys.py...",
                        log_lines=log_lines,
                        steps_completed=steps_done,
                    )
                    _, out_stop, _ = self._run_sidadm(sid, ["HDB", "stop"], timeout=600)
                    log_lines.extend(
                        ["[Restore] HDB stop completed."] + out_stop.splitlines()[-4:]
                    )
                    _, out_rec, _ = self._run_sidadm(
                        sid,
                        [
                            "HDBSettings.sh",
                            "recoverSys.py",
                            "--command={}".format(sysdb_cmd),
                        ],
                        timeout=3600,
                    )
                    log_lines.extend(
                        ["[Restore] recoverSys.py SYSTEMDB completed."]
                        + out_rec.splitlines()[-10:]
                    )
                    steps_done.append("SYSTEMDB Recovered via recoverSys.py")
                    # Wait for SYSTEMDB SQL port readiness before Tenant SQL
                    self._wait_for_systemdb_sql_ready(
                        sid, inst, log_lines, "Restore", max_wait_s=240
                    )

                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Stopping & Recovering Tenant DB {}".format(tenant),
                    message="Executing ALTER SYSTEM STOP DATABASE {} and Backint RECOVER...".format(
                        tenant
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                try:
                    self._run_local_hdbsql(
                        sid,
                        "ALTER SYSTEM STOP DATABASE {}".format(tenant),
                        role="recovery",
                        timeout=300,
                    )
                    log_lines.append(
                        "[Restore] Tenant DB {} stop issued.".format(tenant)
                    )
                except Exception as stop_exc:
                    exc_lc = str(stop_exc).lower()
                    if (
                        "already stopped" not in exc_lc
                        and "not running" not in exc_lc
                        and "not active" not in exc_lc
                    ):
                        raise
                    log_lines.append(
                        "[Restore] Tenant DB {} was already stopped.".format(tenant)
                    )

                # Wait until M_DATABASES confirms ACTIVE_STATUS='NO' before running RECOVER SQL
                for _ in range(30):
                    try:
                        st_rows = self._run_local_hdbsql(
                            sid,
                            "SELECT ACTIVE_STATUS FROM M_DATABASES WHERE DATABASE_NAME = '{}'".format(
                                tenant
                            ),
                            role="recovery",
                            timeout=20,
                        )
                        cur_st = (
                            st_rows[0][0].strip().upper()
                            if st_rows and st_rows[0]
                            else ""
                        )
                        if cur_st == "NO":
                            break
                    except Exception:
                        break
                    time.sleep(2)

                self._run_local_hdbsql(sid, tenant_sql, role="recovery", timeout=7200)
                log_lines.append(
                    "[Restore] Backint recovery SQL finished for Tenant DB {}.".format(
                        tenant
                    )
                )
                db_rows = self._run_local_hdbsql(
                    sid,
                    "SELECT DATABASE_NAME, ACTIVE_STATUS FROM M_DATABASES ORDER BY DATABASE_NAME",
                    role="recovery",
                    timeout=30,
                )
                log_lines.append(
                    "[Restore] M_DATABASES status: {}".format(
                        ", ".join(
                            "{}={}".format(r[0], r[1]) for r in db_rows if len(r) >= 2
                        )
                    )
                )
                _, proc_out, _ = self._run_sidadm(
                    sid,
                    ["sapcontrol", "-nr", inst, "-function", "GetProcessList"],
                    timeout=60,
                    check=False,
                )
                log_lines.extend(proc_out.splitlines()[-8:])
                steps_done.append("Tenant DB {} Recovered & Online".format(tenant))

                if is_ha and not skip_post_hsr:
                    self._emit_restore_progress(
                        sid=sid,
                        action=action,
                        params=params,
                        state="running",
                        current_step="Phase 2B Step 4: Post-Restore Full Backups for HSR",
                        message="Taking fresh Backint full backups of SYSTEMDB & {} required to re-initialize HSR...".format(
                            tenant
                        ),
                        log_lines=log_lines,
                        steps_completed=steps_done,
                    )
                    self._run_local_hdbsql(
                        sid,
                        "BACKUP DATA USING BACKINT ('initial_post_restore_sysdb')",
                        role="operator",
                        timeout=3600,
                    )
                    self._run_local_hdbsql(
                        sid,
                        "BACKUP DATA FOR {} USING BACKINT ('initial_post_restore_tenant')".format(
                            tenant
                        ),
                        role="operator",
                        timeout=3600,
                    )
                    log_lines.append(
                        "[Step 4] Fresh post-restore Backint backups completed for SYSTEMDB & {}.".format(
                            tenant
                        )
                    )
                    steps_done.append(
                        "Phase 2B Step 4: Post-Restore Full Backups Complete"
                    )

                    self._emit_restore_progress(
                        sid=sid,
                        action=action,
                        params=params,
                        state="running",
                        current_step="Phase 2B Step 5: Verifying Primary HSR Enablement",
                        message="Checking hdbnsutil -sr_state on Primary...",
                        log_lines=log_lines,
                        steps_completed=steps_done,
                    )
                    role_after, _, _, _ = self._detect_hsr_role(sid)
                    if role_after != "PRIMARY":
                        p_site_param = str(
                            params.get("captured_primary_site_name") or ""
                        ).strip()
                        p_note = self._load_hsr_pre_unregister_note(
                            sid, "primary", restore_job_id
                        )
                        p_site = (
                            p_site_param
                            if p_site_param and SITE_NAME_RE.match(p_site_param)
                            else str(p_note.get("site_name") or "").strip()
                        )
                        if not (p_site and SITE_NAME_RE.match(p_site)):
                            p_site, _, _ = self._detect_original_hsr_site_config(
                                sid, primary_host, repl_mode
                            )
                        self._run_sidadm(
                            sid,
                            ["hdbnsutil", "-sr_enable", "--name={}".format(p_site)],
                            timeout=180,
                        )
                        log_lines.append(
                            "[Step 5] Re-enabled HSR primary with captured site name {}.".format(
                                p_site
                            )
                        )
                    else:
                        log_lines.append(
                            "[Step 5] Verified hdbnsutil -sr_state mode: primary."
                        )
                    steps_done.append("Phase 2B Step 5: Primary HSR Verified")
                elif not skip_post_hsr and recovery_method == "specific_backup_id":
                    self._emit_restore_progress(
                        sid=sid,
                        action=action,
                        params=params,
                        state="running",
                        current_step="Post-Recovery Backup (after CLEAR LOG)",
                        message="Taking fresh Backint data backup for {} after CLEAR LOG...".format(
                            tenant
                        ),
                        log_lines=log_lines,
                        steps_completed=steps_done,
                    )
                    self._run_local_hdbsql(
                        sid,
                        "BACKUP DATA FOR {} USING BACKINT ('post_restore_{}')".format(
                            tenant, tenant.lower()
                        ),
                        role="operator",
                        timeout=3600,
                    )
                    log_lines.append(
                        "[Post-Recovery] Fresh Backint backup completed for {}.".format(
                            tenant
                        )
                    )
                    steps_done.append("Post-Recovery Full Backup Complete")

                msg = "Backint restore completed cleanly for {}/{}.".format(sid, tenant)

            elif action == "run_hsr_restore_rejoin_secondary":
                if not HOSTNAME_RE.match(primary_host):
                    raise ValueError(
                        "Invalid primary_node '{}' for HSR registration.".format(
                            primary_host
                        )
                    )
                # Prefer the exact site name, replicationMode, and operationMode recorded BEFORE unregister
                saved_note = self._load_hsr_pre_unregister_note(
                    sid, "secondary", restore_job_id
                )
                param_site = str(params.get("captured_hsr_site_name") or "").strip()
                param_repl = (
                    str(params.get("captured_hsr_replication_mode") or "")
                    .strip()
                    .lower()
                )
                param_op = (
                    str(params.get("captured_hsr_operation_mode") or "")
                    .strip()
                    .lower()
                )
                note_site = str(saved_note.get("site_name") or "").strip()
                note_repl = (
                    str(saved_note.get("replication_mode") or "").strip().lower()
                )
                note_op = str(saved_note.get("operation_mode") or "").strip().lower()

                det_site, det_op, det_repl = self._detect_original_hsr_site_config(
                    sid, secondary_host, repl_mode
                )
                sec_site = (
                    param_site
                    if param_site and SITE_NAME_RE.match(param_site)
                    else (
                        note_site
                        if note_site and SITE_NAME_RE.match(note_site)
                        else det_site
                    )
                )
                eff_repl = (
                    param_repl
                    if param_repl in {"sync", "syncmem", "async"}
                    else (
                        note_repl
                        if note_repl in {"sync", "syncmem", "async"}
                        else (det_repl or repl_mode)
                    )
                )
                valid_ops = {"logreplay", "logreplay_readaccess", "delta_datashipping"}
                op_mode = (
                    param_op
                    if param_op in valid_ops
                    else (note_op if note_op in valid_ops else det_op)
                )
                note_source = (
                    "stage2_forwarded_note"
                    if (param_site or param_repl or param_op)
                    else (
                        "pre_unregister_local_note"
                        if (note_site or note_repl or note_op)
                        else "live_cluster_fallback"
                    )
                )
                log_lines.append(
                    "[Step 6] Using HSR registration settings: site_name={}, replicationMode={}, operationMode={} (source={}).".format(
                        sec_site, eff_repl, op_mode, note_source
                    )
                )
                stage_extra_payload["captured_hsr_config"] = {
                    "secondary_site_name": sec_site,
                    "replication_mode": eff_repl,
                    "operation_mode": op_mode,
                    "secondary_host": secondary_host
                    or self.vm_ctx.get("vm_hostname", ""),
                    "primary_host": primary_host,
                    "source": note_source,
                }
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 6: Re-Registering & Starting Secondary",
                    message="Running hdbnsutil -sr_register (site={}, mode={}, op={}) against {} and HDB start...".format(
                        sec_site, eff_repl, op_mode, primary_host
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                    extra_payload=stage_extra_payload,
                )
                # Ensure secondary HANA is cleanly stopped before -sr_register
                self._run_sidadm(sid, ["HDB", "stop"], timeout=300, check=False)
                _, out_reg, _ = self._run_sidadm(
                    sid,
                    [
                        "hdbnsutil",
                        "-sr_register",
                        "--remoteHost={}".format(primary_host),
                        "--remoteInstance={}".format(inst),
                        "--replicationMode={}".format(eff_repl),
                        "--operationMode={}".format(op_mode),
                        "--name={}".format(sec_site),
                    ],
                    timeout=300,
                )
                log_lines.extend(
                    [
                        "[Step 6] hdbnsutil -sr_register succeeded (site={}, mode={}, op={}).".format(
                            sec_site, eff_repl, op_mode
                        )
                    ]
                    + self._strip_hana_memory_noise(out_reg).splitlines()[-6:]
                )
                _, out_start, _ = self._run_sidadm(sid, ["HDB", "start"], timeout=600)
                log_lines.extend(
                    ["[Step 6] HDB start on Secondary succeeded."]
                    + out_start.splitlines()[-6:]
                )
                steps_done.append(
                    "Phase 2B Step 6: Secondary Re-Registered (site={}, mode={}/{}) & Started".format(
                        sec_site, eff_repl, op_mode
                    )
                )
                msg = (
                    "Secondary node (site={}, replicationMode={}, operationMode={}) re-registered to {} and started.".format(
                        sec_site, eff_repl, op_mode, primary_host
                    )
                )

            elif action == "run_hsr_restore_finalize_primary":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 7: Waiting for HSR ACTIVE Sync",
                    message="Polling systemReplicationStatus.py until all HANA services report ACTIVE...",
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                status_script = "/usr/sap/{}/HDB{}/exe/python_support/systemReplicationStatus.py".format(
                    sid, inst
                )
                hsr_active = False
                last_sr_out = ""
                for attempt in range(60):
                    rc_sr, out_sr, err_sr = self._run_sidadm(
                        sid,
                        ["HDBSettings.sh", "systemReplicationStatus.py"],
                        timeout=60,
                        check=False,
                    )
                    if rc_sr not in (0, 15) and Path(status_script).is_file():
                        rc_sr, out_sr, err_sr = self._run_sidadm(
                            sid, ["python", status_script], timeout=60, check=False
                        )
                    last_sr_out = (
                        self._strip_hana_memory_noise(out_sr)
                        or self._strip_hana_memory_noise(err_sr)
                        or out_sr
                        or err_sr
                    )
                    # Return code 15 = ACTIVE in SAP HANA systemReplicationStatus.py; also inspect text
                    if rc_sr == 15 or (
                        "overall system replication status: active"
                        in last_sr_out.lower()
                    ):
                        hsr_active = True
                        break
                    if attempt % 3 == 0:
                        self._emit_restore_progress(
                            sid=sid,
                            action=action,
                            params=params,
                            state="running",
                            current_step="Phase 2B Step 7: HSR Syncing (check {}/60)".format(
                                attempt + 1
                            ),
                            message="Waiting for systemReplicationStatus.py to report ACTIVE...",
                            log_lines=log_lines + last_sr_out.splitlines()[-8:],
                            steps_completed=steps_done,
                        )
                    time.sleep(10)
                if not hsr_active:
                    raise RuntimeError(
                        "Timed out waiting for HSR ACTIVE sync (Pacemaker left safely in maintenance mode). Last output: {}".format(
                            last_sr_out[-300:]
                        )
                    )
                log_lines.extend(
                    ["[Step 7] HSR synchronization confirmed ACTIVE."]
                    + last_sr_out.splitlines()[-8:]
                )
                steps_done.append("Phase 2B Step 7: HSR Sync ACTIVE")

                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 8: Resource Cleanup & Exit Maintenance Mode",
                    message="Cleaning up Pacemaker resources and exiting maintenance mode ({})...".format(
                        os_distro.upper()
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                if os_distro == "rhel":
                    rc_cln, cln_out, cln_err = self._run_cmd_checked(
                        ["pcs", "resource", "cleanup"], timeout=90, check=False
                    )
                    log_lines.append(
                        "[Step 8] pcs resource cleanup rc={}: {}".format(
                            rc_cln, (cln_out or cln_err or "ok")[:180]
                        )
                    )
                    self._run_cmd_checked(
                        ["pcs", "property", "set", "maintenance-mode=false"], timeout=60
                    )
                    _, health_out, _ = self._run_cmd_checked(
                        ["pcs", "status"], timeout=60, check=False
                    )
                else:
                    rc_cln, cln_out, cln_err = self._run_cmd_checked(
                        ["crm", "resource", "cleanup"], timeout=90, check=False
                    )
                    if rc_cln != 0 and shutil.which("crm_resource"):
                        rc_cln, cln_out, cln_err = self._run_cmd_checked(
                            ["crm_resource", "--cleanup"], timeout=90, check=False
                        )
                    log_lines.append(
                        "[Step 8] crm resource cleanup rc={}: {}".format(
                            rc_cln, (cln_out or cln_err or "ok")[:180]
                        )
                    )
                    self._run_cmd_checked(
                        ["crm", "configure", "property", "maintenance-mode=false"],
                        timeout=60,
                    )
                    _, health_out, _ = self._run_cmd_checked(
                        ["crm_mon", "-rfn"], timeout=60, check=False
                    )
                    _, attr_out, _ = self._run_cmd_checked(
                        ["SAPHanaSR-showAttr"], timeout=60, check=False
                    )
                    if attr_out:
                        health_out = health_out + "\n" + attr_out
                log_lines.extend(
                    ["[Step 8] Pacemaker cleanup & maintenance-mode=false completed."]
                    + health_out.splitlines()[:16]
                )
                steps_done.append(
                    "Phase 2B Step 8: Cluster Healthy & Out of Maintenance"
                )
                msg = (
                    "HSR ACTIVE confirmed, Pacemaker cleaned up and exited maintenance mode. "
                    "Phase 2B Step 9: Verify VIP/ILB health, re-enable scheduled backups, and start SAP Apps."
                )

            elif action == "run_restore_step_preflight":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 1: Pre-Recovery Validation",
                    message="Checking google_cloud_sap_agent, parameters.json, Backint catalog, and HANA recovery privileges...",
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                self._run_restore_preflight(
                    sid=sid,
                    tenant=tenant,
                    restore_target_type=restore_target_type,
                    is_ha=is_ha,
                    os_distro=os_distro,
                    log_lines=log_lines,
                )
                steps_done.append("Phase 1: Pre-Recovery Preparation Verified")
                msg = "Pre-recovery validation passed on {} ({}/{}).".format(
                    self.vm_ctx.get("vm_hostname", primary_host), sid, tenant
                )

            elif action == "run_restore_step_maint_enable":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 1: Enabling Pacemaker Maintenance Mode",
                    message="Setting Pacemaker maintenance-mode=true ({})...".format(
                        os_distro.upper()
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                if os_distro == "rhel":
                    self._run_cmd_checked(
                        ["pcs", "property", "set", "maintenance-mode=true"], timeout=60
                    )
                    _, mon_out, _ = self._run_cmd_checked(
                        ["pcs", "status"], timeout=60, check=False
                    )
                else:
                    self._run_cmd_checked(
                        ["crm", "configure", "property", "maintenance-mode=true"],
                        timeout=60,
                    )
                    _, mon_out, _ = self._run_cmd_checked(
                        ["crm_mon", "-rfn"], timeout=60, check=False
                    )
                log_lines.extend(
                    ["[Step 1] Pacemaker maintenance-mode=true enabled."]
                    + mon_out.splitlines()[:14]
                )
                steps_done.append("Phase 2B Step 1: Pacemaker Maintenance Mode Enabled")
                msg = "Pacemaker cluster placed into maintenance mode ({}).".format(
                    os_distro.upper()
                )

            elif action == "run_restore_step_post_backup":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 4: Taking Fresh Post-Restore Full Backups",
                    message="Running Backint full backups of SYSTEMDB & {} required for HSR...".format(
                        tenant
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                self._run_local_hdbsql(
                    sid,
                    "BACKUP DATA USING BACKINT ('initial_post_restore_sysdb')",
                    role="operator",
                    timeout=3600,
                )
                log_lines.append(
                    "[Step 4] SYSTEMDB Backint full backup ('initial_post_restore_sysdb') completed."
                )
                self._run_local_hdbsql(
                    sid,
                    "BACKUP DATA FOR {} USING BACKINT ('initial_post_restore_tenant')".format(
                        tenant
                    ),
                    role="operator",
                    timeout=3600,
                )
                log_lines.append(
                    "[Step 4] Tenant {} Backint full backup ('initial_post_restore_tenant') completed.".format(
                        tenant
                    )
                )
                steps_done.append("Phase 2B Step 4: Post-Restore Full Backups Complete")
                msg = "Fresh post-restore Backint full backups completed for SYSTEMDB & {}.".format(
                    tenant
                )

            elif action == "run_restore_step_verify_primary_hsr":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 5: Verifying Primary HSR Enablement",
                    message="Checking hdbnsutil -sr_state on Primary...",
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                rc_st, out_st, _ = self._run_sidadm(
                    sid, ["hdbnsutil", "-sr_state"], timeout=30, check=False
                )
                log_lines.extend(
                    ["[Step 5] hdbnsutil -sr_state (rc={}):".format(rc_st)]
                    + self._strip_hana_memory_noise(out_st).splitlines()[:10]
                )
                role_after, _, _, _ = self._detect_hsr_role(sid)
                if role_after != "PRIMARY":
                    p_site_param = str(
                        params.get("captured_primary_site_name") or ""
                    ).strip()
                    p_note = self._load_hsr_pre_unregister_note(
                        sid, "primary", restore_job_id
                    )
                    p_site = (
                        p_site_param
                        if p_site_param and SITE_NAME_RE.match(p_site_param)
                        else str(p_note.get("site_name") or "").strip()
                    )
                    if not (p_site and SITE_NAME_RE.match(p_site)):
                        p_site, _, _ = self._detect_original_hsr_site_config(
                            sid, primary_host, repl_mode
                        )
                    self._run_sidadm(
                        sid,
                        ["hdbnsutil", "-sr_enable", "--name={}".format(p_site)],
                        timeout=180,
                    )
                    log_lines.append(
                        "[Step 5] Re-enabled HSR primary with captured site name {}.".format(
                            p_site
                        )
                    )
                    msg = "Re-enabled HSR primary with site name {}.".format(p_site)
                else:
                    log_lines.append(
                        "[Step 5] Verified hdbnsutil -sr_state mode: primary."
                    )
                    msg = "Verified Primary HSR enablement (mode: primary)."
                steps_done.append("Phase 2B Step 5: Primary HSR Verified")

            elif action == "run_restore_step_check_hsr_sync":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 7: Validating HSR Synchronization",
                    message="Polling systemReplicationStatus.py until all HANA services report ACTIVE...",
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                status_script = "/usr/sap/{}/HDB{}/exe/python_support/systemReplicationStatus.py".format(
                    sid, inst
                )
                hsr_active = False
                last_sr_out = ""
                for attempt in range(60):
                    rc_sr, out_sr, err_sr = self._run_sidadm(
                        sid,
                        ["HDBSettings.sh", "systemReplicationStatus.py"],
                        timeout=60,
                        check=False,
                    )
                    if rc_sr not in (0, 15) and Path(status_script).is_file():
                        rc_sr, out_sr, err_sr = self._run_sidadm(
                            sid, ["python", status_script], timeout=60, check=False
                        )
                    last_sr_out = (
                        self._strip_hana_memory_noise(out_sr)
                        or self._strip_hana_memory_noise(err_sr)
                        or out_sr
                        or err_sr
                    )
                    if rc_sr == 15 or (
                        "overall system replication status: active"
                        in last_sr_out.lower()
                    ):
                        hsr_active = True
                        break
                    if attempt % 3 == 0:
                        self._emit_restore_progress(
                            sid=sid,
                            action=action,
                            params=params,
                            state="running",
                            current_step="Phase 2B Step 7: HSR Syncing (check {}/60)".format(
                                attempt + 1
                            ),
                            message="Waiting for systemReplicationStatus.py to report ACTIVE...",
                            log_lines=log_lines + last_sr_out.splitlines()[-8:],
                            steps_completed=steps_done,
                        )
                    time.sleep(10)
                if not hsr_active:
                    raise RuntimeError(
                        "HSR synchronization is not ACTIVE yet (timed out after 60 checks). Last output: {}".format(
                            last_sr_out[-300:]
                        )
                    )
                log_lines.extend(
                    ["[Step 7] HSR synchronization confirmed ACTIVE."]
                    + last_sr_out.splitlines()[-10:]
                )
                steps_done.append("Phase 2B Step 7: HSR Sync ACTIVE")
                msg = "HSR synchronization confirmed ACTIVE across all HANA services."

            elif action == "run_restore_step_exit_maint":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 8: Resource Cleanup & Exit Maintenance Mode",
                    message="Cleaning up Pacemaker resources and setting maintenance-mode=false ({})...".format(
                        os_distro.upper()
                    ),
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                if os_distro == "rhel":
                    rc_cln, cln_out, cln_err = self._run_cmd_checked(
                        ["pcs", "resource", "cleanup"], timeout=90, check=False
                    )
                    log_lines.append(
                        "[Step 8] pcs resource cleanup rc={}: {}".format(
                            rc_cln, (cln_out or cln_err or "ok")[:180]
                        )
                    )
                    self._run_cmd_checked(
                        ["pcs", "property", "set", "maintenance-mode=false"], timeout=60
                    )
                    _, health_out, _ = self._run_cmd_checked(
                        ["pcs", "status"], timeout=60, check=False
                    )
                else:
                    rc_cln, cln_out, cln_err = self._run_cmd_checked(
                        ["crm", "resource", "cleanup"], timeout=90, check=False
                    )
                    if rc_cln != 0 and shutil.which("crm_resource"):
                        rc_cln, cln_out, cln_err = self._run_cmd_checked(
                            ["crm_resource", "--cleanup"], timeout=90, check=False
                        )
                    log_lines.append(
                        "[Step 8] crm resource cleanup rc={}: {}".format(
                            rc_cln, (cln_out or cln_err or "ok")[:180]
                        )
                    )
                    self._run_cmd_checked(
                        ["crm", "configure", "property", "maintenance-mode=false"],
                        timeout=60,
                    )
                    _, health_out, _ = self._run_cmd_checked(
                        ["crm_mon", "-rfn"], timeout=60, check=False
                    )
                    _, attr_out, _ = self._run_cmd_checked(
                        ["SAPHanaSR-showAttr"], timeout=60, check=False
                    )
                    if attr_out:
                        health_out = health_out + "\n" + attr_out
                log_lines.extend(
                    ["[Step 8] Pacemaker cleanup & maintenance-mode=false completed."]
                    + health_out.splitlines()[:16]
                )
                steps_done.append("Phase 2B Step 8: Exited Pacemaker Maintenance Mode")
                msg = "Pacemaker resources cleaned up and maintenance mode disabled."

            elif action == "run_restore_step_final_validate":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 2B Step 9: Final Cluster & HANA Health Validation",
                    message="Checking M_DATABASES, sapcontrol GetProcessList, Pacemaker VIP/cluster state, and Agent for SAP...",
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                db_rows = self._run_local_hdbsql(
                    sid,
                    "SELECT DATABASE_NAME, ACTIVE_STATUS FROM M_DATABASES ORDER BY DATABASE_NAME",
                    role="monitor",
                    timeout=30,
                )
                log_lines.append(
                    "[Step 9] M_DATABASES: {}".format(
                        ", ".join(
                            "{}={}".format(r[0], r[1]) for r in db_rows if len(r) >= 2
                        )
                    )
                )
                _, proc_out, _ = self._run_sidadm(
                    sid,
                    ["sapcontrol", "-nr", inst, "-function", "GetProcessList"],
                    timeout=60,
                    check=False,
                )
                log_lines.extend(
                    ["[Step 9] GetProcessList:"] + proc_out.splitlines()[-8:]
                )
                mon_cmd = (
                    ["pcs", "status"] if os_distro == "rhel" else ["crm_mon", "-rfn"]
                )
                if shutil.which(mon_cmd[0]):
                    _, mon_out, _ = self._run_cmd_checked(
                        mon_cmd, timeout=60, check=False
                    )
                    log_lines.extend(
                        ["[Step 9] Cluster status:"] + mon_out.splitlines()[:14]
                    )
                if os_distro != "rhel" and shutil.which("SAPHanaSR-showAttr"):
                    _, attr_out, _ = self._run_cmd_checked(
                        ["SAPHanaSR-showAttr"], timeout=60, check=False
                    )
                    if attr_out:
                        log_lines.extend(
                            ["[Step 9] SAPHanaSR-showAttr:"] + attr_out.splitlines()[:8]
                        )
                steps_done.append("Phase 2B Step 9: Final Health Validated")
                msg = "Final HANA DB, process list, and Pacemaker/VIP health validation completed. Re-enable scheduled backups and start SAP Apps."

            elif action == "run_restore_step_standalone_post":
                self._emit_restore_progress(
                    sid=sid,
                    action=action,
                    params=params,
                    state="running",
                    current_step="Phase 3: Standalone Post-Recovery Verification",
                    message="Verifying HANA services and taking post-restore backup if CLEAR LOG was used...",
                    log_lines=log_lines,
                    steps_completed=steps_done,
                )
                db_rows = self._run_local_hdbsql(
                    sid,
                    "SELECT DATABASE_NAME, ACTIVE_STATUS FROM M_DATABASES ORDER BY DATABASE_NAME",
                    role="monitor",
                    timeout=30,
                )
                log_lines.append(
                    "[Post-Recovery] M_DATABASES: {}".format(
                        ", ".join(
                            "{}={}".format(r[0], r[1]) for r in db_rows if len(r) >= 2
                        )
                    )
                )
                _, proc_out, _ = self._run_sidadm(
                    sid,
                    ["sapcontrol", "-nr", inst, "-function", "GetProcessList"],
                    timeout=60,
                    check=False,
                )
                log_lines.extend(proc_out.splitlines()[-8:])
                if recovery_method == "specific_backup_id":
                    self._run_local_hdbsql(
                        sid,
                        "BACKUP DATA FOR {} USING BACKINT ('post_restore_{}')".format(
                            tenant, tenant.lower()
                        ),
                        role="operator",
                        timeout=3600,
                    )
                    log_lines.append(
                        "[Post-Recovery] Fresh Backint backup completed for {}.".format(
                            tenant
                        )
                    )
                steps_done.append("Phase 3: Standalone Post-Recovery Verified")
                msg = (
                    "Standalone post-recovery verification completed for {}/{}.".format(
                        sid, tenant
                    )
                )
            else:
                raise PermissionError("Unsupported restore action '{}'.".format(action))

            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            self._emit_restore_progress(
                sid=sid,
                action=action,
                params=params,
                state="succeeded",
                current_step="Completed",
                message=msg,
                log_lines=log_lines,
                steps_completed=steps_done,
                extra_payload=stage_extra_payload or None,
            )
            return BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=tenant,
                backup_id=backup_id,
                entry_type=action,
                state="successful",
                start_time_utc=now_start,
                end_time_utc=end_ts,
                destination="BACKINT",
                staging_purged=False,
                gcs_objects=[],
                message=msg,
                log_excerpt=log_lines[-30:],
            )
        except Exception as exc:
            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            err_msg = str(exc)[:480]
            log_lines.append("ERROR ({}): {}".format(action, err_msg))
            self._emit_restore_progress(
                sid=sid,
                action=action,
                params=params,
                state="failed",
                current_step="Failed",
                message=err_msg,
                log_lines=log_lines,
                steps_completed=steps_done,
                severity="ERROR",
            )
            return BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=tenant,
                backup_id=backup_id,
                entry_type=action,
                state="failed",
                start_time_utc=now_start,
                end_time_utc=end_ts,
                destination="BACKINT",
                staging_purged=False,
                gcs_objects=[],
                message=err_msg,
                log_excerpt=log_lines[-30:],
            )


# ---------------------------------------------------------------------------
# Adapter 2+: Non-HANA Native Backup -> Local Staging -> GCS Copy -> Safe Purge
# (SAP MaxDB, SAP ASE, Oracle, IBM Db2)
# ---------------------------------------------------------------------------


class NativeStageCopyPurgeAdapter(BaseBackupAdapter):
    """Reusable Non-HANA adapter: Native Backup -> Staging Disk -> Verified GCS Copy -> Safe Purge."""

    backup_mechanism = "native_stage_gcs_purge"

    def detect_local_sids(self) -> List[str]:
        return list(self.vm_ctx.get("sids") or [])

    def _history_path(self, sid: str) -> Path:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        return self.state_dir / "history_{}_{}.json".format(self.engine_id, sid.lower())

    def _load_history(self, sid: str) -> List[Dict[str, Any]]:
        hp = self._history_path(sid)
        if not hp.is_file():
            return []
        try:
            data = json.loads(hp.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _append_history(self, sid: str, record: Dict[str, Any]) -> None:
        items = self._load_history(sid)
        items.append(record)
        items = items[-200:]
        hp = self._history_path(sid)
        hp.write_text(json.dumps(items, indent=2), encoding="utf-8")
        try:
            os.chmod(str(hp), 0o600)
        except OSError:
            pass

    @abc.abstractmethod
    def build_native_backup_command(
        self,
        *,
        sid: str,
        backup_kind: str,
        stage_file: Path,
        params: Dict[str, Any],
    ) -> List[str]:
        """Return engine-native CLI argv writing backup artifact to stage_file."""

    def purge_verified_staging_files(
        self,
        *,
        sid: str,
        retention_hours: int = 0,
        verified_files: Optional[List[Path]] = None,
        disk_retention_count: Optional[int] = None,
        staging_dir: Optional[str] = None,
    ) -> List[str]:
        """Safely purge ONLY checksum-verified staged backup files/runs to keep backup disk free."""
        purged: List[str] = []
        now = time.time()
        cutoff = now - max(0, retention_hours) * 3600

        if (
            verified_files
            and retention_hours == 0
            and disk_retention_count in {None, 0}
        ):
            for fp in verified_files:
                if fp.is_file():
                    fp.unlink()
                    purged.append(str(fp))
            return purged

        base_str = str(staging_dir or self.vm_ctx.get("staging_dir", "/backup"))
        stage_root = Path(base_str) / self.engine_id / sid
        if not stage_root.is_dir():
            return purged

        if disk_retention_count is not None:
            purged_dirs, _ = purge_excess_disk_backups(stage_root, disk_retention_count)
            purged.extend(purged_dirs)

        for marker in stage_root.rglob("*.gcs_verified"):
            data_file = marker.with_suffix("")
            if marker.stat().st_mtime <= cutoff:
                if data_file.is_file():
                    data_file.unlink()
                    purged.append(str(data_file))
                _safe_unlink(marker)
        return purged

    def run_native_stage_copy_purge(
        self,
        *,
        sid: str,
        backup_kind: str,
        params: Dict[str, Any],
        command_runner: Any = None,
    ) -> BackupJobResult:
        """Execute Option D 3-step pipeline: (1) Pre-Checks & Old Disk Purge -> (2) Native SQL Backup -> (3) Streaming Verified GCS Copy & Disk Purge."""
        start_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
        backup_id = str(int(time.time() * 1000))
        entry_type = (
            "native log backup"
            if backup_kind == "log"
            else "native complete data backup"
        )
        bucket = _strip_prefix(
            str(params.get("bucket_name") or self.vm_ctx.get("backup_bucket") or ""),
            "gs://",
        ).rstrip("/")
        if not bucket or not BUCKET_RE.match(bucket):
            raise ValueError(
                "Valid target GCS bucket_name is required (got '{}').".format(bucket)
            )

        staging_base = validate_staging_dir(
            str(
                params.get("staging_dir") or self.vm_ctx.get("staging_dir") or "/backup"
            )
        )
        retention_hrs = int(
            params.get(
                "staging_retention_hours",
                self.vm_ctx.get("staging_retention_hours", 0),
            )
        )
        if "disk_retention_count" in params:
            disk_retention_count = max(0, int(params["disk_retention_count"]))
        else:
            disk_retention_count = 0 if retention_hrs == 0 else 1
        max_disk_usage_pct = max(50, min(95, int(params.get("max_disk_usage_pct", 85))))
        prefix = str(
            params.get("folder_prefix")
            or "sap-backups/{}/{}/{}".format(
                self.vm_ctx["gcp_project_id"], self.engine_id, sid
            )
        ).strip("/")
        tier_seg = (
            str(params.get("gcs_tier_prefix") or backup_kind).strip("/") or backup_kind
        )

        log_lines: List[str] = []
        gcs_uris: List[str] = []
        all_purged: List[str] = []
        total_freed = 0

        try:
            # Step 1: Pre-Checks (staging path, GCS bucket reachability, proactive old backup purge, disk space)
            self._emit_backup_job_progress(
                sid=sid,
                action="run_native_{}_stage_gcs_purge".format(backup_kind),
                params=params,
                database=sid,
                message="Step 1/3: Running disk space pre-checks and purging excess old disk backups for {} {}...".format(
                    self.db_engine, sid
                ),
                log_excerpt=log_lines,
            )
            precheck = self._run_option_d_prechecks_and_purge(
                sid=sid,
                bucket=bucket,
                staging_base=staging_base,
                disk_retention_count=disk_retention_count,
                max_disk_usage_pct=max_disk_usage_pct,
                estimated_needed_bytes=0,
                log_lines=log_lines,
            )
            sid_root = precheck["sid_root"]
            all_purged.extend(precheck["pre_purged_paths"])
            total_freed += int(precheck["pre_bytes_freed"])

            # Step 2: Trigger Native SQL / CLI Database Backup to Local Disk
            run_dir = sid_root / backup_id
            run_dir.mkdir(parents=True, exist_ok=True)
            stage_file = run_dir / "{}_{}_{}.bak".format(sid, backup_kind, backup_id)

            self._emit_backup_job_progress(
                sid=sid,
                action="run_native_{}_stage_gcs_purge".format(backup_kind),
                params=params,
                database=sid,
                message="Step 2/3: Triggering native {} backup to {}...".format(
                    self.db_engine, run_dir
                ),
                log_excerpt=log_lines,
            )

            cmd = self.build_native_backup_command(
                sid=sid,
                backup_kind=backup_kind,
                stage_file=stage_file,
                params=params,
            )
            if command_runner is not None:
                proc = command_runner(cmd)
            else:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    universal_newlines=True,
                    timeout=7200,
                    check=False,
                )
            if proc.stdout:
                log_lines.extend(proc.stdout.splitlines()[-20:])
            if proc.stderr:
                log_lines.extend(proc.stderr.splitlines()[-20:])

            artifact_files = sorted(
                p
                for p in run_dir.rglob("*")
                if p.is_file() and not p.name.endswith(".gcs_verified")
            )
            if proc.returncode != 0 or not artifact_files:
                raise RuntimeError(
                    "Native {} backup failed (rc={}): {}".format(
                        self.db_engine,
                        proc.returncode,
                        (proc.stderr or proc.stdout or "no backup artifact created")[
                            :300
                        ],
                    )
                )

            # Step 3: Copy ALL generated backup files to GCS + verify checksum + enforce disk retention purge
            self._emit_backup_job_progress(
                sid=sid,
                action="run_native_{}_stage_gcs_purge".format(backup_kind),
                params=params,
                database=sid,
                message="Step 3/3: Copying {} backup file(s) to gs://{} and enforcing disk retention...".format(
                    len(artifact_files), bucket
                ),
                log_excerpt=log_lines,
            )
            uploaded_meta: List[Dict[str, Any]] = []
            total_uploaded_bytes = 0
            for fp in artifact_files:
                rel_name = fp.relative_to(run_dir).as_posix()
                obj_name = "{}/{}/{}/{}".format(prefix, tier_seg, backup_id, rel_name)
                upload_info = self._upload_and_verify_gcs(
                    local_file=fp,
                    bucket=bucket,
                    object_name=obj_name,
                )
                gcs_uris.append(upload_info["gcs_uri"])
                uploaded_meta.append(upload_info)
                total_uploaded_bytes += int(upload_info["size_bytes"])
                log_lines.append(
                    "INFO GCS upload verified: {} ({} bytes, sha256={}...)".format(
                        upload_info["gcs_uri"],
                        upload_info["size_bytes"],
                        upload_info["sha256"][:16],
                    )
                )

            manifest_path = run_dir / ".gcs_verified"
            manifest_path.write_text(
                json.dumps(
                    {
                        "backup_id": backup_id,
                        "sid": sid,
                        "engine_id": self.engine_id,
                        "gcs_objects": uploaded_meta,
                        "total_bytes": total_uploaded_bytes,
                        "verified_at_utc": _utc_now().strftime("%Y-%m-%d %H:%M:%S UTC"),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            post_purged, post_freed = purge_excess_disk_backups(
                sid_root, disk_retention_count
            )
            all_purged.extend(post_purged)
            total_freed += post_freed
            if post_purged:
                log_lines.append(
                    "INFO Purged {} verified staging run(s) from {} (freed {:.1f} MiB).".format(
                        len(post_purged), staging_base, post_freed / (1024.0 * 1024.0)
                    )
                )

            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            res = BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=sid,
                backup_id=backup_id,
                entry_type=entry_type,
                state="successful",
                start_time_utc=start_ts,
                end_time_utc=end_ts,
                destination="GCS_STAGED_PURGED",
                staging_purged=bool(all_purged),
                gcs_objects=gcs_uris,
                message="{} {} backup uploaded & verified to {}{}".format(
                    self.db_engine,
                    backup_kind,
                    gcs_uris[0],
                    " and local staging disk purged."
                    if post_purged
                    else " (retained {} newest verified run(s) locally).".format(
                        disk_retention_count
                    ),
                ),
                log_excerpt=log_lines[-25:],
            )
        except Exception as exc:
            end_ts = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            log_lines.append("ERROR {} pipeline failed: {}".format(self.engine_id, exc))
            res = BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=sid,
                backup_id=backup_id,
                entry_type=entry_type,
                state="failed",
                start_time_utc=start_ts,
                end_time_utc=end_ts,
                destination="GCS_STAGED_PURGED",
                staging_purged=False,
                gcs_objects=gcs_uris,
                message=str(exc)[:400],
                log_excerpt=log_lines[-25:],
            )
        self._append_history(sid, res.__dict__)
        return res

    def collect_telemetry(self, sid: str) -> Dict[str, Any]:
        now_utc = _utc_now()
        cutoff_30d = (now_utc - datetime.timedelta(days=30)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        history = self._load_history(sid)

        last_full_ok: Optional[Dict[str, Any]] = None
        last_full_fail: Optional[Dict[str, Any]] = None
        last_log_ok: Optional[Dict[str, Any]] = None
        last_log_fail: Optional[Dict[str, Any]] = None
        latest_fail_any: Optional[Dict[str, Any]] = None

        for rec in reversed(history):
            et = str(rec.get("entry_type", "")).lower()
            st = str(rec.get("state", "")).lower()
            ts = str(rec.get("start_time_utc", ""))
            is_log = "log" in et
            is_ok = st == "successful"
            is_recent = ts >= cutoff_30d

            if is_ok and not is_log and last_full_ok is None:
                last_full_ok = rec
            elif is_ok and is_log and last_log_ok is None:
                last_log_ok = rec
            elif not is_ok and is_recent:
                if latest_fail_any is None:
                    latest_fail_any = rec
                if not is_log and last_full_fail is None:
                    last_full_fail = rec
                if is_log and last_log_fail is None:
                    last_log_fail = rec

        latest_fail_obj: Optional[Dict[str, Any]] = None
        if latest_fail_any:
            later_ref = (
                last_log_ok
                if "log" in str(latest_fail_any.get("entry_type", "")).lower()
                else last_full_ok
            )
            later_ok_ts = (
                str(later_ref.get("start_time_utc", ""))
                if (
                    later_ref
                    and str(later_ref.get("start_time_utc", ""))
                    > str(latest_fail_any.get("start_time_utc", ""))
                )
                else ""
            )
            latest_fail_obj = {
                "database": str(latest_fail_any.get("database") or sid),
                "backup_id": str(latest_fail_any.get("backup_id") or ""),
                "entry_type": str(latest_fail_any.get("entry_type") or "native backup"),
                "state": str(latest_fail_any.get("state") or "failed"),
                "start_time_utc": str(latest_fail_any.get("start_time_utc") or ""),
                "end_time_utc": str(latest_fail_any.get("end_time_utc") or ""),
                "message": str(latest_fail_any.get("message") or ""),
                "later_success_utc": later_ok_ts,
                "is_latest_failed": not bool(later_ok_ts),
                "backup_log_excerpt": list(latest_fail_any.get("log_excerpt") or []),
                "backint_log_excerpt": [],
                "agent_log_excerpt": [],
                "log_files_checked": [str(self._history_path(sid))],
            }

        staging_dir = str(self.vm_ctx.get("staging_dir", "/backup"))
        return {
            "schema_version": SCHEMA_VERSION,
            "gcp_project_id": self.vm_ctx["gcp_project_id"],
            "sid": sid,
            "db_engine": self.db_engine,
            "engine_id": self.engine_id,
            "backup_mechanism": self.backup_mechanism,
            "instance_number": self.vm_ctx.get("instance_number", "00"),
            "vm_hostname": self.vm_ctx["vm_hostname"],
            "zone": self.vm_ctx["zone"],
            "deployment_type": "STANDALONE",
            "node_role": "PRIMARY",
            "cluster_health": "HEALTHY",
            "hsr_mode": "none",
            "hsr_status": "STANDALONE",
            "backup_disk_usage_pct": disk_usage_pct(staging_dir),
            "collected_at_utc": now_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "databases": [
                {
                    "database": sid,
                    "role": "DATABASE",
                    "database_type": self.db_engine,
                    "last_full_type": str(last_full_ok.get("entry_type", ""))
                    if last_full_ok
                    else "none_recorded",
                    "last_full_state": str(last_full_ok.get("state", ""))
                    if last_full_ok
                    else "no_backup",
                    "last_full_start_utc": str(last_full_ok.get("start_time_utc", ""))
                    if last_full_ok
                    else "",
                    "last_full_end_utc": str(last_full_ok.get("end_time_utc", ""))
                    if last_full_ok
                    else "",
                    "last_full_failed_utc": str(
                        last_full_fail.get("start_time_utc", "")
                    )
                    if last_full_fail
                    else "",
                    "last_full_failed_type": str(last_full_fail.get("entry_type", ""))
                    if last_full_fail
                    else "",
                    "last_full_failed_state": str(last_full_fail.get("state", ""))
                    if last_full_fail
                    else "",
                    "last_log_state": str(last_log_ok.get("state", ""))
                    if last_log_ok
                    else "no_log_backup",
                    "last_log_time_utc": str(last_log_ok.get("start_time_utc", ""))
                    if last_log_ok
                    else "",
                    "last_log_failed_utc": str(last_log_fail.get("start_time_utc", ""))
                    if last_log_fail
                    else "",
                    "last_log_failed_state": str(last_log_fail.get("state", ""))
                    if last_log_fail
                    else "",
                    "destination": "GCS_STAGED_PURGED",
                    "staging_purged": last_full_ok.get("staging_purged")
                    if last_full_ok
                    else None,
                    "message": str(last_full_ok.get("message", ""))
                    if last_full_ok
                    else "",
                }
            ],
            "latest_failed_backup_30d": latest_fail_obj,
        }

    def execute_action(
        self, sid: str, action: str, params: Dict[str, Any]
    ) -> BackupJobResult:
        if action == "run_native_full_stage_gcs_purge":
            return self.run_native_stage_copy_purge(
                sid=sid, backup_kind="full", params=params
            )
        if action == "run_native_log_stage_gcs_purge":
            return self.run_native_stage_copy_purge(
                sid=sid, backup_kind="log", params=params
            )
        if action == "purge_verified_staging":
            retention = int(params.get("staging_retention_hours", 0))
            keep_cnt = (
                int(params["disk_retention_count"])
                if "disk_retention_count" in params
                else None
            )
            stg_dir = str(params.get("staging_dir") or "") or None
            purged = self.purge_verified_staging_files(
                sid=sid,
                retention_hours=retention,
                disk_retention_count=keep_cnt,
                staging_dir=stg_dir,
            )
            now_s = _utc_now().strftime("%Y-%m-%d %H:%M:%S")
            return BackupJobResult(
                sid=sid,
                engine_id=self.engine_id,
                database=sid,
                backup_id=str(int(time.time() * 1000)),
                entry_type="staging purge",
                state="successful",
                start_time_utc=now_s,
                end_time_utc=now_s,
                destination="GCS_STAGED_PURGED",
                staging_purged=True,
                gcs_objects=[],
                message="Purged {} verified staging file(s).".format(len(purged)),
                log_excerpt=[],
            )
        raise PermissionError(
            "Unsupported {} action '{}'.".format(self.db_engine, action)
        )


class MaxDbBackupAdapter(NativeStageCopyPurgeAdapter):
    """SAP MaxDB native dbmcli backup -> staging disk -> verified GCS copy -> safe purge."""

    engine_id = "maxdb"
    db_engine = "SAP MaxDB"

    def build_native_backup_command(
        self,
        *,
        sid: str,
        backup_kind: str,
        stage_file: Path,
        params: Dict[str, Any],
    ) -> List[str]:
        medium_name = str(
            params.get("maxdb_medium")
            or ("LOG_STAGE" if backup_kind == "log" else "DATA_STAGE")
        )
        if not re.match(r"^[A-Za-z0-9_-]{1,32}$", medium_name):
            raise ValueError("Invalid MaxDB medium name '{}'.".format(medium_name))
        kind_kw = "LOG" if backup_kind == "log" else "DATA"
        return [
            "/sapdb/programs/bin/dbmcli",
            "-d",
            sid,
            "-uUTL",
            "-c",
            "backup_start",
            medium_name,
            kind_kw,
            str(stage_file),
        ]


class SapAseBackupAdapter(NativeStageCopyPurgeAdapter):
    """SAP ASE native dump database/transaction -> staging disk -> verified GCS copy -> safe purge."""

    engine_id = "ase"
    db_engine = "SAP ASE"

    def build_native_backup_command(
        self,
        *,
        sid: str,
        backup_kind: str,
        stage_file: Path,
        params: Dict[str, Any],
    ) -> List[str]:
        compression = str(params.get("ase_compression_level", "101"))
        if not re.match(r"^[0-9]{1,3}$", compression):
            compression = "101"
        sql = (
            "dump transaction {} to '{}' with compression = '{}'\ngo\n".format(
                sid, stage_file, compression
            )
            if backup_kind == "log"
            else "dump database {} to '{}' with compression = '{}'\ngo\n".format(
                sid, stage_file, compression
            )
        )
        return [
            "/sybase/{}/OCS-16_0/bin/isql".format(sid),
            "-U",
            "BACKUP_OPERATOR",
            "-S",
            sid,
            "-X",
            "-b",
            "-c",
            sql,
        ]


class OracleBackupAdapter(NativeStageCopyPurgeAdapter):
    """Oracle RMAN native backup -> staging disk -> verified GCS copy -> safe purge."""

    engine_id = "oracle"
    db_engine = "Oracle"

    def build_native_backup_command(
        self,
        *,
        sid: str,
        backup_kind: str,
        stage_file: Path,
        params: Dict[str, Any],
    ) -> List[str]:
        rman_cmd = (
            "BACKUP AS COMPRESSED BACKUPSET ARCHIVELOG ALL FORMAT '{}';".format(
                stage_file
            )
            if backup_kind == "log"
            else "BACKUP AS COMPRESSED BACKUPSET DATABASE PLUS ARCHIVELOG FORMAT '{}';".format(
                stage_file
            )
        )
        return ["rman", "target", "/", "cmdfile=/dev/stdin", "--", rman_cmd]


class Db2BackupAdapter(NativeStageCopyPurgeAdapter):
    """IBM Db2 native backup -> staging disk -> verified GCS copy -> safe purge."""

    engine_id = "db2"
    db_engine = "IBM Db2"

    def build_native_backup_command(
        self,
        *,
        sid: str,
        backup_kind: str,
        stage_file: Path,
        params: Dict[str, Any],
    ) -> List[str]:
        return [
            "db2",
            "backup",
            "db",
            sid,
            "online",
            "to",
            str(stage_file.parent),
            "compress",
            "include",
            "logs",
        ]


class SqlServerBackupAdapter(NativeStageCopyPurgeAdapter):
    """Microsoft SQL Server native BACKUP DATABASE/LOG -> staging disk -> verified GCS copy -> safe purge."""

    engine_id = "mssql"
    db_engine = "SQL Server"

    def build_native_backup_command(
        self,
        *,
        sid: str,
        backup_kind: str,
        stage_file: Path,
        params: Dict[str, Any],
    ) -> List[str]:
        server = str(params.get("mssql_server") or "localhost").strip()
        if not re.match(r"^[A-Za-z0-9._:\\-]{1,64}$", server):
            server = "localhost"
        sql = (
            "BACKUP LOG [{}] TO DISK = N'{}' WITH COMPRESSION, CHECKSUM, STATS = 10;".format(
                sid, stage_file
            )
            if backup_kind == "log"
            else "BACKUP DATABASE [{}] TO DISK = N'{}' WITH COMPRESSION, CHECKSUM, STATS = 10;".format(
                sid, stage_file
            )
        )
        return ["sqlcmd", "-S", server, "-E", "-b", "-Q", sql]


ADAPTER_REGISTRY: Dict[str, Type[BaseBackupAdapter]] = {
    "hana": HanaBackupAdapter,
    "maxdb": MaxDbBackupAdapter,
    "ase": SapAseBackupAdapter,
    "oracle": OracleBackupAdapter,
    "db2": Db2BackupAdapter,
    "mssql": SqlServerBackupAdapter,
}


def get_adapter(
    vm_ctx: Dict[str, Any], state_dir: str = DEFAULT_STATE_DIR
) -> BaseBackupAdapter:
    eng = str(vm_ctx.get("engine_id", "hana")).strip().lower()
    cls = ADAPTER_REGISTRY.get(eng, HanaBackupAdapter)
    return cls(vm_ctx, state_dir=state_dir)


# ---------------------------------------------------------------------------
# Outbound Telemetry Loop & Allow-Listed Pub/Sub Pull Worker
# ---------------------------------------------------------------------------


def collect_and_emit_all(
    adapter: BaseBackupAdapter, *, dry_run: bool = False
) -> List[Dict[str, Any]]:
    emitted: List[Dict[str, Any]] = []
    for sid in adapter.detect_local_sids():
        payload = adapter.collect_telemetry(sid)
        emitted.append(payload)
        if dry_run:
            print(json.dumps(payload, indent=2))
        else:
            emit_telemetry_to_cloud_logging(adapter.vm_ctx, payload)
            logger.info(
                "Emitted telemetry for %s (%s, role=%s)",
                sid,
                adapter.db_engine,
                payload.get("node_role"),
            )
    return emitted


def poll_pubsub_once(adapter: BaseBackupAdapter, subscription_name: str) -> int:
    """Pull allow-listed backup/refresh triggers (primary only) and host-targeted restore triggers."""
    proj = adapter.vm_ctx["gcp_project_id"]
    local_sids = adapter.detect_local_sids()
    if not proj or not subscription_name or not local_sids:
        return 0
    local_host = str(adapter.vm_ctx.get("vm_hostname") or "").strip().lower()
    active_primary_sids = {
        s
        for s in local_sids
        if not isinstance(adapter, HanaBackupAdapter)
        or adapter.is_active_primary_for_sid(s)
    }
    sub_path = "projects/{}/subscriptions/{}".format(proj, subscription_name)
    try:
        resp = gcp_rest_json(
            "POST",
            "{}/{}:pull".format(PUBSUB_API, sub_path),
            {"maxMessages": 5, "returnImmediately": True},
            timeout=15,
        )
    except urllib.error.HTTPError as exc:
        logger.warning("Pub/Sub pull HTTP %s: %s", exc.code, exc.reason)
        return 0
    except Exception as exc:
        logger.warning("Pub/Sub pull warning (%s): %s", type(exc).__name__, exc)
        return 0

    handled = 0
    for item in resp.get("receivedMessages") or []:
        ack_id = str(item.get("ackId") or "")
        msg = item.get("message") or {}
        pubsub_message_id = str(msg.get("messageId") or "")
        raw_b64 = str(msg.get("data") or "")
        if not raw_b64:
            continue
        try:
            env = json.loads(base64.b64decode(raw_b64).decode("utf-8"))
        except Exception:
            continue
        target_sid = str(env.get("sid", "")).strip().upper()
        action = str(env.get("action", "")).strip()
        if not action:
            bkind = str(env.get("backup_kind", "")).strip().lower()
            if bkind == "hana_disk_snapshot":
                action = "run_hana_disk_snapshot"
            elif bkind.startswith("backint_full"):
                action = "run_backint_full"
            elif bkind.startswith("backint_log"):
                action = "run_backint_log"
            elif bkind.startswith("native_disk_gcs"):
                action = "run_native_full_stage_gcs_purge"
        target_vm = str(env.get("target_vm_hostname") or "").strip().lower()

        is_for_this_node = False
        if action in RESTORE_ACTIONS or action in CONFIG_ACTIONS:
            is_for_this_node = bool(
                target_sid in local_sids
                and target_vm
                and local_host
                and target_vm == local_host
            )
        else:
            is_for_this_node = bool(
                target_sid in active_primary_sids
                and (not target_vm or target_vm == local_host)
            )
        if not is_for_this_node:
            if ack_id:
                gcp_rest_json(
                    "POST",
                    "{}/{}:modifyAckDeadline".format(PUBSUB_API, sub_path),
                    {"ackIds": [ack_id], "ackDeadlineSeconds": 0},
                )
            continue
        if action not in ALLOWED_ACTIONS:
            logger.warning("Rejected disallowed Pub/Sub action '%s'", action)
            if ack_id:
                gcp_rest_json(
                    "POST",
                    "{}/{}:acknowledge".format(PUBSUB_API, sub_path),
                    {"ackIds": [ack_id]},
                )
            continue

        if ack_id:
            gcp_rest_json(
                "POST",
                "{}/{}:acknowledge".format(PUBSUB_API, sub_path),
                {"ackIds": [ack_id]},
            )
        if action == "refresh_telemetry":
            try:
                collect_and_emit_all(adapter, dry_run=False)
            except Exception as exc:
                logger.warning(
                    "Post-job telemetry refresh error (%s): %s",
                    type(exc).__name__,
                    str(exc)[:300],
                )
        else:
            params = (
                dict(env.get("params"))
                if isinstance(env.get("params"), dict)
                else dict(env)
            )
            initiated_by = str(
                env.get("initiated_by") or params.get("initiated_by") or ""
            ).strip()[:128]
            audit_id = str(env.get("audit_id") or params.get("audit_id") or "").strip()[
                :64
            ]
            if initiated_by and "initiated_by" not in params:
                params["initiated_by"] = initiated_by
            if audit_id and "audit_id" not in params:
                params["audit_id"] = audit_id
            if pubsub_message_id and "pubsub_message_id" not in params:
                params["pubsub_message_id"] = pubsub_message_id
            target_dbs_raw = params.get("target_databases") or [
                params.get("target_tenant_db") or target_sid
            ]
            if isinstance(target_dbs_raw, list):
                target_dbs_str = ",".join(str(x) for x in target_dbs_raw)
            else:
                target_dbs_str = str(target_dbs_raw)
            logger.info(
                "Executing allow-listed Pub/Sub action '%s' for %s on %s (messageId=%s, actor=%s, audit_id=%s)...",
                action,
                target_sid,
                local_host,
                pubsub_message_id,
                initiated_by or "scheduler",
                audit_id or "-",
            )
            init_phase_map = {
                "run_hana_disk_snapshot": "Starting Agent for SAP hanadiskbackup (preparing HANA & GCE disk snapshot)...",
                "run_backint_log": "Starting Backint log backup...",
                "run_backint_full": "Starting Backint data backup...",
                "run_native_full_stage_gcs_purge": "Starting Native SQL Disk -> GCS -> Purge full backup...",
                "run_native_log_stage_gcs_purge": "Starting Native SQL Disk -> GCS -> Purge log backup...",
            }
            init_phase = init_phase_map.get(action, "Executing {}...".format(action))
            if action not in RESTORE_ACTIONS:
                try:
                    emit_telemetry_to_cloud_logging(
                        adapter.vm_ctx,
                        {
                            "schema_version": SCHEMA_VERSION,
                            "event_type": "backup_job_result",
                            "pubsub_message_id": pubsub_message_id,
                            "audit_id": audit_id,
                            "initiated_by": initiated_by,
                            "action": action,
                            "entry_type": (
                                "data snapshot"
                                if action == "run_hana_disk_snapshot"
                                else ""
                            ),
                            "sid": target_sid,
                            "engine_id": adapter.engine_id,
                            "database": target_dbs_str,
                            "vm_hostname": adapter.vm_ctx.get("vm_hostname", ""),
                            "zone": adapter.vm_ctx.get("zone", ""),
                            "state": "running",
                            "progress_pct": 10,
                            "current_phase": init_phase,
                            "start_time_utc": _utc_now().strftime("%Y-%m-%d %H:%M:%S"),
                            "end_time_utc": "",
                            "message": "Executing {} for {} on {}...".format(
                                action,
                                target_dbs_str,
                                adapter.vm_ctx.get("vm_hostname", "primary"),
                            ),
                        },
                        log_name="sap_backup_jobs",
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed to emit running job log: %s", type(exc).__name__
                    )
            exec_params = dict(params)
            exec_params["_pubsub_message_id"] = pubsub_message_id
            exec_params["_audit_id"] = audit_id
            exec_params["_initiated_by"] = initiated_by
            job_res = adapter.execute_action(target_sid, action, exec_params)
            if action not in RESTORE_ACTIONS:
                try:
                    done_phase = (
                        "HANA Disk Snapshot completed successfully"
                        if (action == "run_hana_disk_snapshot" and job_res.state == "successful")
                        else (
                            "Completed successfully"
                            if job_res.state == "successful"
                            else "Failed"
                        )
                    )
                    job_payload = {
                        "schema_version": SCHEMA_VERSION,
                        "event_type": "backup_job_result",
                        "pubsub_message_id": pubsub_message_id,
                        "audit_id": audit_id,
                        "initiated_by": initiated_by,
                        "action": action,
                        "progress_pct": 100 if job_res.state == "successful" else None,
                        "current_phase": done_phase,
                        "vm_hostname": adapter.vm_ctx.get("vm_hostname", ""),
                        "zone": adapter.vm_ctx.get("zone", ""),
                    }
                    job_payload.update(job_res.__dict__)
                    emit_telemetry_to_cloud_logging(
                        adapter.vm_ctx,
                        job_payload,
                        log_name="sap_backup_jobs",
                        severity="ERROR" if job_res.state == "failed" else "INFO",
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed to emit job result log: %s", type(exc).__name__
                    )
            logger.info(
                "Finished action '%s' for %s: state=%s message=%s",
                action,
                target_sid,
                job_res.state,
                job_res.message[:160],
            )
            if action not in {"run_hsr_restore_stop_secondary"}:
                try:
                    collect_and_emit_all(adapter, dry_run=False)
                except Exception as exc:
                    logger.warning(
                        "Post-job telemetry refresh error (%s): %s",
                        type(exc).__name__,
                        str(exc)[:300],
                    )
        handled += 1
    return handled


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Outbound-Only Multi-Engine SAP Backup Collector & Worker (Zero Inbound Ports)"
    )
    parser.add_argument(
        "--once", action="store_true", help="Collect & emit telemetry once and exit."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print telemetry JSON to stdout without calling Cloud Logging.",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=60,
        help="Telemetry emission interval in seconds (default: 60).",
    )
    parser.add_argument(
        "--subscription",
        default="",
        help="Optional Pub/Sub pull subscription name for allow-listed triggers.",
    )
    parser.add_argument(
        "--state-dir", default=DEFAULT_STATE_DIR, help="Local job history directory."
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    vm_ctx = get_vm_context()
    adapter = get_adapter(vm_ctx, state_dir=args.state_dir)

    if args.once:
        collect_and_emit_all(adapter, dry_run=args.dry_run)
        return 0

    interval = max(15, args.interval)
    last_emit = 0.0
    while True:
        now = time.monotonic()
        if now - last_emit >= interval:
            last_emit = now
            try:
                collect_and_emit_all(adapter, dry_run=args.dry_run)
            except Exception as exc:
                logger.error(
                    "Telemetry cycle error (%s): %s",
                    type(exc).__name__,
                    str(exc)[:300],
                )
        if args.subscription and not args.dry_run:
            poll_pubsub_once(adapter, args.subscription)
        time.sleep(5)


if __name__ == "__main__":
    sys.exit(main())
