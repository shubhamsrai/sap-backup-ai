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

"""Deterministic planning engine for Backint, GCS lifecycle, Scheduler, and Alerts."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from app.models import (
    BackupStrategy,
    BucketCheckResult,
    RestoreRequest,
    SIDBackupConfig,
    TopologyResult,
)


def compute_plan_hash(plan_payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash over a backup plan payload."""
    canonical = json.dumps(plan_payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def merge_gcs_lifecycle_rules(
    existing_rules: list[dict[str, Any]],
    new_sid_rules: list[dict[str, Any]],
    sid_managed_prefix: str,
) -> list[dict[str, Any]]:
    """Merge SID-scoped GCS lifecycle rules without touching unrelated bucket rules.

    Any existing rule whose `condition.matchesPrefix` consists solely of prefixes
    under `sid_managed_prefix` is replaced by `new_sid_rules`; all other bucket
    rules are preserved intact.
    """
    prefix_root = sid_managed_prefix.rstrip("/") + "/"
    preserved: list[dict[str, Any]] = []
    for rule in existing_rules:
        condition = rule.get("condition", {})
        prefixes = (
            condition.get("matchesPrefix") or condition.get("matches_prefix") or []
        )
        if prefixes and all(str(p).startswith(prefix_root) for p in prefixes):
            continue
        preserved.append(rule)
    return [*preserved, *new_sid_rules]


ACTIVE_DATA_BACKUP_CHECK_SQL = (
    "SELECT COUNT(*) FROM SYS_DATABASES.M_BACKUP_CATALOG "
    "WHERE ENTRY_TYPE_NAME IN "
    "('complete data backup', 'differential data backup', 'incremental data backup') "
    "AND STATE_NAME = 'running'"
)

MANAGED_BACKINT_TIER_FILES: tuple[str, ...] = (
    "parameters_data_daily.json",
    "parameters_data_weekly.json",
    "parameters_data_monthly.json",
)

MANAGED_SCHEDULER_JOB_SUFFIXES: tuple[str, ...] = (
    "daily-backint-full",
    "weekly-backint-full",
    "monthly-backint-full",
    "daily-disk-snapshot",
    "daily-native-disk-gcs",
    "weekly-native-disk-gcs",
    "monthly-native-disk-gcs",
)

_MANAGED_SCHEDULER_ENGINE_PREFIXES: tuple[str, ...] = (
    "sap-hana",
    "sap-maxdb",
    "sap-ase",
    "sap-oracle",
    "sap-db2",
    "sap-mssql",
)

STRATEGY_DISPLAY_LABELS: dict[str, str] = {
    "backint_full_and_log": "Option A: GCS Backint Full + Continuous Log",
    "hybrid_weekly_backint_daily_snapshot_log": (
        "Option B: Hybrid — Weekly Backint + Daily HANA Disk Snapshot + Log"
    ),
    "daily_snapshot_and_backint_log": (
        "Option C: Daily HANA Disk Snapshot + Backint Log"
    ),
    "native_disk_gcs_purge": (
        "Option D: Native SQL Disk Backup -> Copy to GCS -> Purge Old Disk Backups"
    ),
}


def managed_scheduler_job_names_for_sid(sid: str) -> set[str]:
    """Return every managed Cloud Scheduler job name that could exist for a SID across all backup strategies."""
    sid_lc = sid.strip().lower()
    if not sid_lc:
        return set()
    return {
        f"{prefix}-{sid_lc}-{suffix}"
        for prefix in _MANAGED_SCHEDULER_ENGINE_PREFIXES
        for suffix in MANAGED_SCHEDULER_JOB_SUFFIXES
    }


def _build_sequential_backint_runner_script(
    cfg: SIDBackupConfig,
    databases: list[str],
) -> str:
    """Build a lock-protected, primary-verified bash runner that executes SYSTEMDB then each tenant DB strictly sequentially, waiting for completion in SYS_DATABASES.M_BACKUP_CATALOG before starting the next tenant."""
    sid_u = cfg.sid
    sid_lc = sid_u.lower()
    default_dbs = " ".join(databases)
    return f"""#!/usr/bin/env bash
# Managed by sap-hana-backup-agent for SAP HANA SID {sid_u}
# Executes Backint full backups strictly sequentially (SYSTEMDB -> Tenant 1 -> Tenant 2 ...):
# the next tenant DB is triggered ONLY after the previous DB backup finishes completely.
set -euo pipefail

SID="{sid_u}"
SID_LC="{sid_lc}"
USERSTORE_KEY="${{1:-{cfg.hdbuserstore_key}}}"
BACKUP_PREFIX="${{2:-COMPLETE_DATA_BACKUP}}"
shift 2 2>/dev/null || true

LOCK_FILE="/tmp/sap_hana_backint_seq_${{SID}}.lock"
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "ERROR: Another sequential Backint backup chain is already running for $SID." >&2
  exit 1
fi

# 1. Verify live active PRIMARY HSR state (abort cleanly on HA secondary or offline/fenced node)
DEPLOYMENT_TYPE="${{DEPLOYMENT_TYPE:-AUTO}}"
if ! SR_OUT=$(sudo -i -u "${{SID_LC}}adm" hdbnsutil -sr_state 2>/dev/null); then
  echo "ERROR: hdbnsutil -sr_state failed on $(hostname) for $SID; aborting backup trigger." >&2
  exit 1
fi
SR_MODE=$(printf '%s\n' "$SR_OUT" | awk -F": " '/^mode:/{{print tolower($2); exit}}')
SR_ONLINE=$(printf '%s\n' "$SR_OUT" | awk -F": " '/^online:/{{print tolower($2); exit}}')
if [ "$SR_ONLINE" = "false" ]; then
  echo "INFO: HANA is offline on $(hostname) (online=false) for $SID; skipping backup trigger."
  exit 0
fi
if [ "$DEPLOYMENT_TYPE" = "HA" ]; then
  if [ "$SR_MODE" != "primary" ]; then
    echo "INFO: HA node $(hostname) HSR mode is '${{SR_MODE:-unknown}}' (not PRIMARY) for $SID; skipping backup trigger."
    exit 0
  fi
elif [ "$SR_MODE" != "primary" ] && [ "$SR_MODE" != "none" ]; then
  echo "INFO: Node $(hostname) HSR mode is '${{SR_MODE:-unknown}}' (not PRIMARY) for $SID; skipping backup trigger."
  exit 0
fi

# 2. Resolve ordered database list (SYSTEMDB first, then all active tenants)
if [ "$#" -gt 0 ]; then
  DATABASES=("$@")
else
  DISCOVERED=$(sudo -i -u "${{SID_LC}}adm" hdbsql -U "$USERSTORE_KEY" -x -a "SELECT DATABASE_NAME FROM M_DATABASES WHERE ACTIVE_STATUS = 'YES' ORDER BY DATABASE_NAME" 2>/dev/null | tr -d '"' | grep -E '^[A-Za-z][A-Za-z0-9_]*$' || true)
  if [ -n "$DISCOVERED" ]; then
    DATABASES=("SYSTEMDB")
    while IFS= read -r db; do
      [ -n "$db" ] && [ "$db" != "SYSTEMDB" ] && DATABASES+=("$db")
    done <<< "$DISCOVERED"
  else
    DATABASES=({default_dbs})
  fi
fi

wait_for_no_running_backup() {{
  local max_wait_sec=14400
  local waited=0
  while true; do
    local running
    running=$(sudo -i -u "${{SID_LC}}adm" hdbsql -U "$USERSTORE_KEY" -x -a "{ACTIVE_DATA_BACKUP_CHECK_SQL}" 2>/dev/null | tr -dc '0-9' || echo "0")
    if [ "${{running:-0}}" -eq 0 ]; then
      return 0
    fi
    if [ "$waited" -ge "$max_wait_sec" ]; then
      echo "ERROR: Timed out waiting for active HANA data backup to finish before starting next database." >&2
      return 1
    fi
    echo "INFO: Waiting for currently running HANA data backup to finish ($running active)..."
    sleep 15
    waited=$((waited + 15))
  done
}}

TS=$(date -u +%Y%m%d_%H%M%S)
ORIG_PARAM_FILE=""
restore_param_file() {{
  if [ -n "$ORIG_PARAM_FILE" ]; then
    sudo -i -u "${{SID_LC}}adm" hdbsql -U "$USERSTORE_KEY" -x -a \\
      "ALTER SYSTEM ALTER CONFIGURATION ('global.ini', 'SYSTEM') SET ('backup', 'data_backup_parameter_file') = '${{ORIG_PARAM_FILE}}' WITH RECONFIGURE" >/dev/null 2>&1 || true
  fi
}}
trap restore_param_file EXIT

if [ -n "${{BACKINT_PARAM_FILE:-}}" ] && [ -f "$BACKINT_PARAM_FILE" ]; then
  wait_for_no_running_backup
  ORIG_PARAM_FILE=$(sudo -i -u "${{SID_LC}}adm" hdbsql -U "$USERSTORE_KEY" -x -a "SELECT VALUE FROM M_INIFILE_CONTENTS WHERE FILE_NAME = 'global.ini' AND SECTION = 'backup' AND KEY = 'data_backup_parameter_file' AND LAYER_NAME = 'SYSTEM' LIMIT 1" 2>/dev/null | tr -d '"' | head -n 1 || true)
  echo "INFO: Switching data_backup_parameter_file to '$BACKINT_PARAM_FILE' for tier '$BACKUP_PREFIX'..."
  sudo -i -u "${{SID_LC}}adm" hdbsql -U "$USERSTORE_KEY" -x -a \\
    "ALTER SYSTEM ALTER CONFIGURATION ('global.ini', 'SYSTEM') SET ('backup', 'data_backup_parameter_file') = '${{BACKINT_PARAM_FILE}}' WITH RECONFIGURE"
fi

for DB in "${{DATABASES[@]}}"; do
  wait_for_no_running_backup
  echo "INFO: [$(date -u +%FT%TZ)] Starting synchronous Backint backup for database '$DB'..."
  sudo -i -u "${{SID_LC}}adm" hdbsql -U "$USERSTORE_KEY" -x -a \\
    "BACKUP DATA FOR ${{DB}} USING BACKINT ('${{BACKUP_PREFIX}}_${{DB}}_${{TS}}')"
  wait_for_no_running_backup
  echo "INFO: [$(date -u +%FT%TZ)] Completed Backint backup for database '$DB'."
done
echo "SUCCESS: All databases (${{DATABASES[*]}}) backed up sequentially without overlap."
"""


PUBSUB_BACKUP_LISTENER_PATH = (
    "/usr/local/lib/sap-hana-backup-agent/pubsub_backup_listener.py"
)


def build_pubsub_backup_listener_script() -> str:
    """Return the pure-Python-stdlib Pub/Sub pull subscriber daemon deployed on HANA VMs."""
    return '''#!/usr/bin/env python3
"""SAP HANA Scheduled Backup Pub/Sub Pull Listener (managed by sap-hana-backup-agent).

Pulls Cloud Scheduler trigger messages from a per-VM Pub/Sub subscription using the
GCE metadata server OAuth token (zero external pip dependencies; works over Private
Google Access), verifies active PRIMARY HSR state, and runs completion-gated Backint
or HANA Disk Snapshot backups with Cloud Logging failure reporting.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import json
import logging
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

METADATA_BASE = "http://metadata.google.internal/computeMetadata/v1"
PUBSUB_API = "https://pubsub.googleapis.com/v1"
LOGGING_API = "https://logging.googleapis.com/v2/entries:write"
LOG_FILE = "/var/log/google-cloud-sap-agent/sap-hana-backup-scheduler.log"

SID_RE = re.compile(r"^[A-Z][A-Z0-9]{2}$")
KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
DB_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,29}$")
PARAM_FILE_RE = re.compile(
    r"^/usr/sap/[A-Z][A-Z0-9]{2}/SYS/global/hdb/opt/backint/backint-gcs/parameters[a-z0-9_]*\\.json$"
)
ALLOWED_KINDS = frozenset(
    {
        "backint_full_daily",
        "backint_full_weekly",
        "backint_full_monthly",
        "hana_disk_snapshot",
    }
)

_TOKEN_CACHE: dict[str, object] = {"token": "", "expires_at": 0.0}


def _setup_logging() -> logging.Logger:
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    logger = logging.getLogger("sap_hana_backup_listener")
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for handler in (logging.FileHandler(LOG_FILE), logging.StreamHandler(sys.stdout)):
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger


def _metadata_get(path: str) -> str:
    req = urllib.request.Request(
        f"{METADATA_BASE}/{path}",
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read().decode("utf-8").strip()


def _access_token() -> str:
    now = time.time()
    cached = str(_TOKEN_CACHE.get("token", ""))
    exp = float(_TOKEN_CACHE.get("expires_at", 0.0))
    if cached and now < exp - 60:
        return cached
    raw = _metadata_get("instance/service-accounts/default/token")
    data = json.loads(raw)
    tok = str(data["access_token"])
    _TOKEN_CACHE["token"] = tok
    _TOKEN_CACHE["expires_at"] = now + float(data.get("expires_in", 300))
    return tok


def _api_post(url: str, body: dict[str, object], timeout: int = 90) -> dict[str, object]:
    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {_access_token()}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8").strip()
        return json.loads(raw) if raw else {}


def _emit_cloud_log(
    project: str,
    instance_id: str,
    zone: str,
    severity: str,
    sid: str,
    operation: str,
    message: str,
) -> None:
    try:
        _api_post(
            LOGGING_API,
            {
                "entries": [
                    {
                        "logName": f"projects/{project}/logs/google-cloud-sap-agent",
                        "resource": {
                            "type": "gce_instance",
                            "labels": {
                                "project_id": project,
                                "instance_id": instance_id,
                                "zone": zone,
                            },
                        },
                        "severity": severity,
                        "jsonPayload": {
                            "sid": sid,
                            "operation": operation,
                            "message": message[:1500],
                        },
                    }
                ]
            },
            timeout=15,
        )
    except Exception:
        pass


def _check_live_primary_status(sid: str, deployment_type: str) -> tuple[bool, str]:
    """Check live HSR primary & online status on this VM before triggering any backup."""
    sid_lc = sid.lower()
    proc = subprocess.run(
        ["sudo", "-i", "-u", f"{sid_lc}adm", "hdbnsutil", "-sr_state"],
        shell=False,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        return False, f"hdbnsutil -sr_state exited rc={proc.returncode}"
    mode = ""
    online = ""
    for line in (proc.stdout or "").splitlines():
        low = line.strip().lower()
        if low.startswith("mode:") and not mode:
            mode = low.split(":", 1)[1].strip()
        elif low.startswith("online:") and not online:
            online = low.split(":", 1)[1].strip()
    if online == "false":
        return False, f"mode={mode or 'unknown'} but online=false (node stopped/fenced)"
    dep = deployment_type.strip().upper()
    if dep == "HA":
        if mode == "primary":
            return True, "mode=primary online=" + (online or "unknown")
        return False, f"HA node mode='{mode or 'unknown'}' (must be 'primary')"
    if mode in {"primary", "none"}:
        return True, f"mode={mode} online=" + (online or "unknown")
    return False, f"mode='{mode or 'unknown'}' (not primary/standalone)"


def _handle_payload(
    payload: dict[str, object],
    target_sid: str,
    project: str,
    instance_id: str,
    zone: str,
    logger: logging.Logger,
) -> None:
    msg_sid = str(payload.get("sid", "")).strip().upper()
    if msg_sid != target_sid:
        logger.info("Ignoring trigger for SID '%s' (listener owns '%s').", msg_sid, target_sid)
        return

    backup_kind = str(payload.get("backup_kind", "")).strip().lower()
    if backup_kind not in ALLOWED_KINDS:
        logger.error("Rejected unsupported backup_kind '%s'.", backup_kind)
        return

    password_secret_name = str(payload.get("password_secret_name", "")).strip()
    if password_secret_name and not re.match(r"^[A-Za-z0-9_-]{1,255}$", password_secret_name):
        logger.error("Rejected invalid password_secret_name '%s'.", password_secret_name)
        return
    hana_db_user = str(payload.get("hana_db_user", "BACKUP_OPERATOR")).strip() or "BACKUP_OPERATOR"
    if not re.match(r"^[A-Za-z][A-Za-z0-9_]{0,63}$", hana_db_user) or hana_db_user.upper() == "SYSTEM":
        logger.error("Rejected invalid or disallowed hana_db_user '%s'.", hana_db_user)
        return
    key = str(payload.get("hdbuserstore_key", "BACKUP_KEY")).strip()
    if not password_secret_name and not KEY_RE.match(key):
        logger.error("Rejected invalid hdbuserstore_key '%s'.", key)
        return

    deployment_type = str(payload.get("deployment_type", "HA")).strip().upper() or "HA"
    is_primary, reason = _check_live_primary_status(target_sid, deployment_type)
    if not is_primary:
        logger.info(
            "Skipping scheduled %s for SID %s on this node: %s.",
            backup_kind,
            target_sid,
            reason,
        )
        return
    logger.info(
        "Verified live active PRIMARY for SID %s (%s); proceeding with %s.",
        target_sid,
        reason,
        backup_kind,
    )

    run_env = os.environ.copy()
    run_env["DEPLOYMENT_TYPE"] = deployment_type
    if backup_kind.startswith("backint_full"):
        runner = (
            f"/usr/sap/{target_sid}/SYS/global/hdb/opt/backint/"
            "backint-gcs/run_sequential_backint.sh"
        )
        prefix = (
            "COMPLETE_DATA_BACKUP_MONTHLY"
            if "monthly" in backup_kind
            else "COMPLETE_DATA_BACKUP_WEEKLY"
            if "weekly" in backup_kind
            else "COMPLETE_DATA_BACKUP_DAILY"
        )
        param_file = str(payload.get("parameter_file", "")).strip()
        if param_file and PARAM_FILE_RE.match(param_file):
            run_env["BACKINT_PARAM_FILE"] = param_file
        if password_secret_name:
            run_env["HANA_PASSWORD_SECRET_NAME"] = password_secret_name
            run_env["HANA_DB_USER"] = hana_db_user
            auth_arg = f"SECRET:{password_secret_name}"
        else:
            auth_arg = key
        if payload.get("dynamic_tenant_discovery", True):
            # Discover active SYSTEMDB + all tenant DBs live from M_DATABASES on the active primary
            cmd = [runner, auth_arg, prefix]
        else:
            seq = payload.get("database_sequence")
            dbs: list[str] = []
            if isinstance(seq, list):
                for entry in seq:
                    if isinstance(entry, dict):
                        db = str(entry.get("database", "")).strip().upper()
                        if DB_RE.match(db) and db not in dbs:
                            dbs.append(db)
            cmd = [runner, auth_arg, prefix, *dbs]
        op_name = "backint_backup_data"
    else:
        lock_fd = open(f"/tmp/sap_hana_snapshot_{target_sid}.lock", "w", encoding="utf-8")
        try:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            logger.warning("Snapshot already running for SID %s; skipping duplicate trigger.", target_sid)
            lock_fd.close()
            return
        inst_nr = str(payload.get("instance_number", "00")).strip().zfill(2)
        if not re.match(r"^[0-9]{2}$", inst_nr):
            inst_nr = "00"
        if password_secret_name:
            # Official Agent for SAP hanadiskbackup command (Zero-hdbuserstore via Secret Manager)
            cmd = [
                "/usr/bin/google_cloud_sap_agent",
                "hanadiskbackup",
                f"-project={project}",
                "-host=localhost",
                f"-port=3{inst_nr}13",
                f"-sid={target_sid}",
                f"-hana-db-user={hana_db_user}",
                f"-password-secret={password_secret_name}",
                "-snapshot-type=STANDARD",
                "-freeze-file-system=true",
                "-send-metrics-to-monitoring=true",
            ]
        else:
            cmd = [
                "/usr/bin/google_cloud_sap_agent",
                "hanadiskbackup",
                f"-project={project}",
                "-host=localhost",
                f"-port=3{inst_nr}13",
                f"-sid={target_sid}",
                f"-hdbuserstore-key={key}",
                "-snapshot-type=STANDARD",
                "-freeze-file-system=true",
                "-send-metrics-to-monitoring=true",
            ]
        op_name = "hanadiskbackup"

    logger.info("Executing scheduled %s for SID %s: %s", backup_kind, target_sid, " ".join(cmd))
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            timeout=14400,
            env=run_env,
        )
        if proc.returncode == 0:
            logger.info("Scheduled %s succeeded for SID %s.", backup_kind, target_sid)
            _emit_cloud_log(
                project,
                instance_id,
                zone,
                "INFO",
                target_sid,
                op_name,
                f"Scheduled {backup_kind} succeeded for {target_sid}.",
            )
        else:
            err_msg = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            logger.error(
                "Scheduled %s FAILED for SID %s (rc=%d): %s",
                backup_kind,
                target_sid,
                proc.returncode,
                err_msg[:800],
            )
            _emit_cloud_log(
                project,
                instance_id,
                zone,
                "ERROR",
                target_sid,
                op_name,
                f"Scheduled {backup_kind} failed for {target_sid} (rc={proc.returncode}): {err_msg[:1000]}",
            )
    finally:
        if backup_kind == "hana_disk_snapshot":
            lock_fd.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", required=True)
    parser.add_argument("--subscription", required=True)
    parser.add_argument("--sid", required=True)
    args = parser.parse_args()

    target_sid = args.sid.strip().upper()
    if not SID_RE.match(target_sid):
        print(f"Invalid SID: {args.sid}", file=sys.stderr)
        return 2

    logger = _setup_logging()
    try:
        instance_id = _metadata_get("instance/id")
        zone = _metadata_get("instance/zone").rsplit("/", 1)[-1]
    except Exception:
        instance_id, zone = "unknown", "unknown"

    pull_url = f"{PUBSUB_API}/{args.subscription}:pull"
    ack_url = f"{PUBSUB_API}/{args.subscription}:acknowledge"
    logger.info(
        "Started SAP HANA Pub/Sub backup listener for SID=%s subscription=%s",
        target_sid,
        args.subscription,
    )

    while True:
        try:
            resp = _api_post(pull_url, {"maxMessages": 1}, timeout=90)
            messages = resp.get("receivedMessages") or []
            if not isinstance(messages, list) or not messages:
                time.sleep(2)
                continue
            for item in messages:
                if not isinstance(item, dict):
                    continue
                ack_id = str(item.get("ackId", ""))
                if ack_id:
                    _api_post(ack_url, {"ackIds": [ack_id]}, timeout=15)
                msg = item.get("message") or {}
                raw_b64 = str(msg.get("data", "")) if isinstance(msg, dict) else ""
                if not raw_b64:
                    continue
                payload = json.loads(base64.b64decode(raw_b64).decode("utf-8"))
                if isinstance(payload, dict):
                    _handle_payload(
                        payload, target_sid, args.project, instance_id, zone, logger
                    )
        except urllib.error.HTTPError as exc:
            logger.error("Pub/Sub HTTP error %s: %s", exc.code, exc.reason)
            time.sleep(15)
        except Exception as exc:
            logger.error("Pub/Sub listener loop error: %s", exc)
            time.sleep(15)


if __name__ == "__main__":
    raise SystemExit(main())
'''


def build_systemd_listener_unit(
    project_id: str, subscription_path: str, sid: str
) -> str:
    """Return the systemd service unit for the SAP HANA Pub/Sub backup listener."""
    sid_u = sid.strip().upper()
    return f"""[Unit]
Description=SAP HANA Scheduled Backup Pub/Sub Listener ({sid_u})
After=network-online.target google-cloud-sap-agent.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 {PUBSUB_BACKUP_LISTENER_PATH} --project={project_id} --subscription={subscription_path} --sid={sid_u}
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""


def _build_backint_parameter_files(
    cfg: SIDBackupConfig,
    weekly_days: int,
    daily_days: int,
    monthly_days: int = 0,
) -> dict[str, Any]:
    """Generate separate Backint JSON files for enabled data tiers (daily/weekly/monthly), log, and catalog backups."""
    if cfg.backup_strategy == BackupStrategy.NATIVE_DISK_GCS_PURGE:
        return {
            "not_applicable": True,
            "reason": (
                "Option D (Native SQL Disk -> Copy to GCS -> Purge Old Disk Backups) "
                "runs database-native SQL/CLI backups to local staging disk and streams "
                "checksum-verified objects to Cloud Storage without requiring HANA Backint."
            ),
            "parameter_files": {},
            "obsolete_parameter_files": list(MANAGED_BACKINT_TIER_FILES),
            "default_parameters_file": "",
            "primary_data_parameter_file": "",
            "global_ini_backup_section": {},
            "global_ini_sql": [],
            "installbackint_command": [],
            "configurebackint_commands": [],
            "status_validation_command": [],
            "diagnose_command": [],
            "sequential_runner_script_path": "",
            "sequential_runner_script_content": "",
            "tenant_backup_paths": {},
        }

    base_dir = f"/usr/sap/{cfg.sid}/SYS/global/hdb/opt/backint/backint-gcs"
    prefix_root = cfg.folder_prefix.rstrip("/")
    catalog_retention_days = max(
        monthly_days, weekly_days, daily_days, cfg.log_retention_days
    )
    weekly_bucket = cfg.resolved_weekly_bucket
    monthly_bucket = cfg.resolved_monthly_bucket

    files: dict[str, dict[str, Any]] = {}

    # Daily Backint full data parameter file (Option A when daily retention exists)
    if (
        cfg.backup_strategy == BackupStrategy.BACKINT_FULL_AND_LOG
        and cfg.daily_full_retention_count > 0
    ):
        files[f"{base_dir}/parameters_data_daily.json"] = {
            "bucket": cfg.bucket_name,
            "folder_prefix": f"{prefix_root}/daily-full",
            "log_to_cloud": True,
            "send_metrics_to_monitoring": True,
            "xml_multipart_upload": True,
            "compress": False,
            "parallel_streams": 4,
            "metadata": {
                "sap-sid": cfg.sid.lower(),
                "backup-tier": "daily-full",
                "retention-days": str(daily_days),
            },
        }

    # Weekly Backint full data parameter file (Option A, B, or optional on Option C)
    if weekly_days > 0:
        weekly_json: dict[str, Any] = {
            "bucket": weekly_bucket,
            "folder_prefix": f"{prefix_root}/weekly-full",
            "log_to_cloud": True,
            "send_metrics_to_monitoring": True,
            "xml_multipart_upload": True,
            "compress": False,
            "parallel_streams": 4,
            "metadata": {
                "sap-sid": cfg.sid.lower(),
                "backup-tier": "weekly-full",
                "retention-days": str(weekly_days),
            },
        }
        if cfg.weekly_storage_class:
            weekly_json["storage_class"] = cfg.weekly_storage_class
        files[f"{base_dir}/parameters_data_weekly.json"] = weekly_json

    # Monthly Backint full data parameter file (optional across Options A, B, and C)
    if monthly_days > 0:
        monthly_json: dict[str, Any] = {
            "bucket": monthly_bucket,
            "folder_prefix": f"{prefix_root}/monthly-full",
            "log_to_cloud": True,
            "send_metrics_to_monitoring": True,
            "xml_multipart_upload": True,
            "compress": False,
            "parallel_streams": 4,
            "metadata": {
                "sap-sid": cfg.sid.lower(),
                "backup-tier": "monthly-full",
                "retention-days": str(monthly_days),
            },
        }
        if cfg.monthly_storage_class:
            monthly_json["storage_class"] = cfg.monthly_storage_class
        files[f"{base_dir}/parameters_data_monthly.json"] = monthly_json

    # Log and catalog backups always use Backint across Options A, B, and C
    files[f"{base_dir}/parameters_log.json"] = {
        "bucket": cfg.bucket_name,
        "folder_prefix": f"{prefix_root}/log",
        "log_to_cloud": True,
        "send_metrics_to_monitoring": True,
        "compress": False,
        "metadata": {
            "sap-sid": cfg.sid.lower(),
            "backup-tier": "log",
            "retention-days": str(cfg.log_retention_days),
        },
    }
    files[f"{base_dir}/parameters_catalog.json"] = {
        "bucket": cfg.bucket_name,
        "folder_prefix": f"{prefix_root}/catalog",
        "log_to_cloud": True,
        "send_metrics_to_monitoring": True,
        "compress": False,
        "metadata": {
            "sap-sid": cfg.sid.lower(),
            "backup-tier": "catalog",
            "retention-days": str(catalog_retention_days),
        },
    }

    primary_data_param = (
        f"{base_dir}/parameters_data_daily.json"
        if f"{base_dir}/parameters_data_daily.json" in files
        else f"{base_dir}/parameters_data_weekly.json"
        if f"{base_dir}/parameters_data_weekly.json" in files
        else f"{base_dir}/parameters_data_monthly.json"
        if f"{base_dir}/parameters_data_monthly.json" in files
        else f"{base_dir}/parameters_log.json"
    )

    global_ini_backup_section = {
        "catalog_backup_using_backint": "true",
        "log_backup_using_backint": "true",
        "parallel_data_backup_backint_channels": "4",
        "data_backup_parameter_file": primary_data_param,
        "log_backup_parameter_file": f"{base_dir}/parameters_log.json",
        "catalog_backup_parameter_file": f"{base_dir}/parameters_catalog.json",
    }
    global_ini_sql = [
        f"ALTER SYSTEM ALTER CONFIGURATION ('global.ini', 'SYSTEM') SET ('backup', '{k}') = '{v}' WITH RECONFIGURE;"
        for k, v in global_ini_backup_section.items()
    ]

    install_command = [
        "/usr/bin/google_cloud_sap_agent",
        "installbackint",
        f"-sid={cfg.sid}",
    ]

    default_param_path = f"{base_dir}/parameters.json"
    default_param_content = dict(files[primary_data_param])

    # Only pass flags supported by `google_cloud_sap_agent configurebackint`
    # (note: send_metrics_to_monitoring, xml_multipart_upload, storage_class, and metadata
    # are JSON-only BackintConfiguration fields, not CLI flags).
    configure_commands: list[list[str]] = []
    for path, content in [(default_param_path, default_param_content), *files.items()]:
        cmd = [
            "/usr/bin/google_cloud_sap_agent",
            "configurebackint",
            f"-f={path}",
            f"-bucket={content['bucket']}",
            f"-folder_prefix={content['folder_prefix']}",
            "-log_to_cloud=true",
            f"-compress={'true' if content.get('compress') else 'false'}",
        ]
        if content.get("parallel_streams"):
            cmd.append(f"-parallel_streams={int(content['parallel_streams'])}")
        configure_commands.append(cmd)

    status_validation_command = [
        "sudo",
        "/usr/bin/google_cloud_sap_agent",
        "status",
        f"-b={primary_data_param}",
        "-f=backint",
    ]
    diagnose_command = [
        "sudo",
        "/usr/bin/google_cloud_sap_agent",
        "backint",
        f"-u=DIAG_{cfg.sid}",
        f"-p={primary_data_param}",
        "-f=diagnose",
    ]

    ordered_dbs = ordered_hana_databases(cfg.sid, cfg.tenants)
    runner_script_path = f"{base_dir}/run_sequential_backint.sh"
    runner_script_content = _build_sequential_backint_runner_script(cfg, ordered_dbs)

    tenant_backup_paths = {
        db: (
            f"gs://{cfg.bucket_name}/{prefix_root}/<tier>/{cfg.sid}/usr/sap/{cfg.sid}/SYS/global/hdb/backint/"
            + ("SYSTEMDB" if db.upper() == "SYSTEMDB" else f"DB_{db.upper()}")
        )
        for db in ordered_dbs
    }

    active_fnames = {p.rsplit("/", maxsplit=1)[-1] for p in files}
    obsolete_tier_files = [
        fn for fn in MANAGED_BACKINT_TIER_FILES if fn not in active_fnames
    ]

    return {
        "parameter_files": files,
        "obsolete_parameter_files": obsolete_tier_files,
        "default_parameters_file": default_param_path,
        "primary_data_parameter_file": primary_data_param,
        "global_ini_backup_section": global_ini_backup_section,
        "global_ini_sql": global_ini_sql,
        "installbackint_command": install_command,
        "configurebackint_commands": configure_commands,
        "status_validation_command": status_validation_command,
        "diagnose_command": diagnose_command,
        "sequential_runner_script_path": runner_script_path,
        "sequential_runner_script_content": runner_script_content,
        "tenant_backup_paths": tenant_backup_paths,
    }


def _build_native_disk_gcs_plan(
    cfg: SIDBackupConfig,
    topology: TopologyResult,
) -> dict[str, Any] | None:
    """Build the 3-step universal Option D execution plan (Pre-Checks & Purge -> Native SQL Backup -> GCS Copy & Purge)."""
    if cfg.backup_strategy != BackupStrategy.NATIVE_DISK_GCS_PURGE:
        return None

    engine_labels = {
        "hana": "SAP HANA",
        "maxdb": "SAP MaxDB",
        "ase": "SAP ASE",
        "oracle": "Oracle Database",
        "db2": "IBM Db2",
        "mssql": "SQL Server",
    }
    engine = cfg.db_engine
    engine_label = engine_labels.get(engine, engine.upper())
    databases = (
        ordered_hana_databases(cfg.sid, topology.tenants)
        if engine == "hana"
        else [cfg.sid]
    )
    staging_root = f"{cfg.staging_dir.rstrip('/')}/{engine}/{cfg.sid}"
    prefix_root = cfg.folder_prefix.rstrip("/")

    if engine == "hana":
        native_commands = [
            (
                f"BACKUP DATA USING FILE ('{staging_root}/<BACKUP_ID>/SYSTEMDB_<BACKUP_ID>');"
                if db == "SYSTEMDB"
                else f"BACKUP DATA FOR {db} USING FILE ('{staging_root}/<BACKUP_ID>/{db}_<BACKUP_ID>');"
            )
            for db in databases
        ]
    elif engine == "maxdb":
        native_commands = [
            f"dbmcli -d {cfg.sid} -u <operator_from_secret_manager> backup_start COMPLETE_DATA_DISK DATA"
        ]
    elif engine == "ase":
        native_commands = [
            f"dump database {cfg.sid} to '{staging_root}/<BACKUP_ID>/{cfg.sid}_<BACKUP_ID>.dmp' with compression = '101'"
        ]
    elif engine == "oracle":
        native_commands = [
            f"RMAN> BACKUP AS COMPRESSED BACKUPSET DATABASE PLUS ARCHIVELOG FORMAT '{staging_root}/<BACKUP_ID>/{cfg.sid}_<BACKUP_ID>_%U.bkp';"
        ]
    elif engine == "db2":
        native_commands = [
            f'db2 "BACKUP DATABASE {cfg.sid} ONLINE TO {staging_root}/<BACKUP_ID> COMPRESS INCLUDE LOGS"'
        ]
    else:
        native_commands = [
            f"BACKUP DATABASE [{cfg.sid}] TO DISK = N'{staging_root}/<BACKUP_ID>/{cfg.sid}_<BACKUP_ID>.bak' WITH COMPRESSION, CHECKSUM, STATS = 10;"
        ]

    keep_before_new = max(0, cfg.disk_retention_count - 1)
    post_copy_desc = (
        "Purge the newly uploaded local staging run immediately after GCS size & MD5 checksum verification (disk_retention_count=0)."
        if cfg.disk_retention_count == 0
        else f"Keep only the newest {cfg.disk_retention_count} GCS-verified backup run(s) on local disk and purge all older verified runs."
    )

    return {
        "enabled": True,
        "strategy": BackupStrategy.NATIVE_DISK_GCS_PURGE.value,
        "db_engine": engine,
        "database_type_label": engine_label,
        "applicable_to_all_db_engines": True,
        "supported_db_engines": list(engine_labels.values()),
        "staging_dir": cfg.staging_dir,
        "sid_staging_path": staging_root,
        "disk_retention_count": cfg.disk_retention_count,
        "max_disk_usage_pct": cfg.max_disk_usage_pct,
        "gcs_destination_prefix": f"gs://{cfg.bucket_name}/{prefix_root}/daily-full/{engine}/{cfg.sid}/",
        "step_1_prechecks_and_purge": {
            "title": "Action 1: Pre-Checks & Proactive Old-Backup Disk Purge",
            "checks": [
                f"Validate staging path '{staging_root}' is safe (not an OS root) and writable.",
                f"Verify Cloud Storage bucket 'gs://{cfg.bucket_name}' is reachable & writable BEFORE triggering database backup.",
                (
                    "Verify active HSR PRIMARY node and 0 running data backups in SYS_DATABASES.M_BACKUP_CATALOG."
                    if engine == "hana"
                    else f"Verify {engine_label} instance '{cfg.sid}' is online and ready for native backup."
                ),
                (
                    f"Inspect existing GCS-verified backup runs in '{staging_root}': if more than "
                    f"{keep_before_new} old backup run(s) exist (max disk_retention_count={cfg.disk_retention_count}), "
                    "proactively purge the oldest verified backup sets to free disk space."
                ),
                (
                    f"Measure local filesystem utilization on '{cfg.staging_dir}': if usage >= {cfg.max_disk_usage_pct}%, "
                    "reclaim remaining oldest verified runs and re-check; abort cleanly if disk usage is still "
                    f">= {cfg.max_disk_usage_pct}%."
                ),
            ],
        },
        "step_2_native_sql_backup": {
            "title": f"Action 2: Trigger Native SQL Database Backup to Local Disk ({engine_label})",
            "databases": databases,
            "commands": native_commands,
        },
        "step_3_gcs_copy_and_purge": {
            "title": "Action 3: Copy Backup from Disk to GCS Bucket + Verify + Enforce Disk Retention",
            "actions": [
                f"Stream-upload all backup artifact files from '{staging_root}/<BACKUP_ID>/' to gs://{cfg.bucket_name}/{prefix_root}/<tier>/{engine}/{cfg.sid}/<BACKUP_ID>/ using 8 MiB chunked GCS Resumable Upload.",
                "Verify exact object byte size and MD5 checksum on every uploaded GCS object against the local file before writing '.gcs_verified' manifest.",
                post_copy_desc,
            ],
        },
    }


def _build_gcs_lifecycle_rules_by_bucket(
    cfg: SIDBackupConfig,
    weekly_days: int,
    daily_days: int,
    monthly_days: int = 0,
) -> dict[str, list[dict[str, Any]]]:
    """Translate enabled tier retention windows into per-bucket SID-prefixed GCS Delete rules."""
    prefix_root = cfg.folder_prefix.rstrip("/")
    by_bucket: dict[str, list[dict[str, Any]]] = {cfg.bucket_name: []}

    def _add(bkt: str, rule: dict[str, Any]) -> None:
        by_bucket.setdefault(bkt, []).append(rule)

    if (
        cfg.backup_strategy
        in {BackupStrategy.BACKINT_FULL_AND_LOG, BackupStrategy.NATIVE_DISK_GCS_PURGE}
        and daily_days > 0
    ):
        _add(
            cfg.bucket_name,
            {
                "action": {"type": "Delete"},
                "condition": {
                    "age": daily_days,
                    "matchesPrefix": [f"{prefix_root}/daily-full/"],
                },
            },
        )

    if weekly_days > 0:
        _add(
            cfg.resolved_weekly_bucket,
            {
                "action": {"type": "Delete"},
                "condition": {
                    "age": weekly_days,
                    "matchesPrefix": [f"{prefix_root}/weekly-full/"],
                },
            },
        )

    if monthly_days > 0:
        _add(
            cfg.resolved_monthly_bucket,
            {
                "action": {"type": "Delete"},
                "condition": {
                    "age": monthly_days,
                    "matchesPrefix": [f"{prefix_root}/monthly-full/"],
                },
            },
        )

    _add(
        cfg.bucket_name,
        {
            "action": {"type": "Delete"},
            "condition": {
                "age": cfg.log_retention_days,
                "matchesPrefix": [f"{prefix_root}/log/"],
            },
        },
    )

    catalog_days = max(monthly_days, weekly_days, daily_days, cfg.log_retention_days)
    _add(
        cfg.bucket_name,
        {
            "action": {"type": "Delete"},
            "condition": {
                "age": catalog_days,
                "matchesPrefix": [f"{prefix_root}/catalog/"],
            },
        },
    )
    return by_bucket


def _build_gcs_lifecycle_rules(
    cfg: SIDBackupConfig,
    weekly_days: int,
    daily_days: int,
    monthly_days: int = 0,
) -> list[dict[str, Any]]:
    """Return SID-prefixed GCS Delete rules for the primary bucket (backward-compatible helper)."""
    return _build_gcs_lifecycle_rules_by_bucket(
        cfg, weekly_days, daily_days, monthly_days
    )[cfg.bucket_name]


def _build_snapshot_retention_policy(
    cfg: SIDBackupConfig,
    daily_days: int,
) -> dict[str, Any] | None:
    """Build GCE disk snapshot retention spec for Options B and C."""
    if cfg.backup_strategy in {
        BackupStrategy.BACKINT_FULL_AND_LOG,
        BackupStrategy.NATIVE_DISK_GCS_PURGE,
    }:
        return None
    primary_disk = cfg.data_disk_names[0] if cfg.data_disk_names else "<HANA_DATA_DISK>"
    operator_secret = f"sap-hana-{cfg.sid.lower()}-backup-operator"
    inst_nr = cfg.instance_number.zfill(2)
    storage_loc_flag = (
        f" \\\n  -storage-location={cfg.bucket_location}" if cfg.bucket_location else ""
    )
    hanadiskbackup_cmd = (
        "sudo /usr/bin/google_cloud_sap_agent hanadiskbackup \\\n"
        f"  -project={cfg.gcp_project_id} \\\n"
        "  -host=localhost \\\n"
        f"  -port=3{inst_nr}13 \\\n"
        f"  -sid={cfg.sid} \\\n"
        "  -hana-db-user=BACKUP_OPERATOR \\\n"
        f"  -password-secret={operator_secret} \\\n"
        f"  -source-disk={primary_disk} \\\n"
        f"  -source-disk-zone={cfg.zone} \\\n"
        "  -snapshot-type=STANDARD \\\n"
        "  -freeze-file-system=true \\\n"
        "  -send-metrics-to-monitoring=true"
        f"{storage_loc_flag}"
    )
    return {
        "enabled": True,
        "docs_url": "https://docs.cloud.google.com/sap/docs/agent-for-sap/latest/disk-snapshot-backup-recovery#create_disk_snapshot_based_backups",
        "project_id": cfg.gcp_project_id,
        "retention_days": daily_days,
        "retention_count": cfg.daily_full_retention_count,
        "source_disks": cfg.data_disk_names,
        "hanadiskbackup_command": hanadiskbackup_cmd,
        "step_by_step_backup_guide": [
            {
                "step": 1,
                "title": "Verify Agent for SAP (v3.3+), HANA User Privileges & Secret Manager Access",
                "commands": [
                    "sudo /usr/bin/google_cloud_sap_agent version",
                    f"gcloud secrets versions access latest --secret={operator_secret} --project={cfg.gcp_project_id} >/dev/null && echo 'Secret OK'",
                ],
            },
            {
                "step": 2,
                "title": "Run Application-Consistent Disk Snapshot Backup via hanadiskbackup",
                "commands": [hanadiskbackup_cmd],
            },
            {
                "step": 3,
                "title": "Verify Snapshot Creation & Agent Logs",
                "commands": [
                    f"gcloud compute snapshots list --project={cfg.gcp_project_id} --filter='sourceDisk:{primary_disk}' --sort-by=~creationTimestamp --limit=5",
                    "sudo tail -n 30 /var/log/google-cloud-sap-agent/hanadiskbackup.log",
                ],
            },
            {
                "step": 4,
                "title": "Recovery if a Prior Prepared Snapshot Is Stuck (Optional)",
                "commands": [hanadiskbackup_cmd + " \\\n  -abandon-prepared=true"],
            },
        ],
        "snapshot_labels": {
            "sap-sid": cfg.sid.lower(),
            "backup-tier": "daily-snapshot",
            "managed-by": "sap-hana-backup-agent",
        },
        "cleanup_filter": (
            f"labels.sap-sid={cfg.sid.lower()} "
            "AND labels.backup-tier=daily-snapshot "
            f"AND creationTimestamp<-P{daily_days}D"
        ),
    }


def stagger_cron(cron_expr: str, offset_minutes: int) -> str:
    """Shift a 5-field cron expression forward by offset_minutes to stagger per-DB backups."""
    parts = cron_expr.strip().split()
    if len(parts) != 5 or offset_minutes <= 0:
        return cron_expr.strip()
    minute_s, hour_s, dom, month, dow = parts
    if minute_s.isdigit() and hour_s.isdigit():
        m_val = int(minute_s)
        h_val = int(hour_s)
        if 0 <= m_val < 60 and 0 <= h_val < 24:
            day_shift, rem = divmod(h_val * 60 + m_val + offset_minutes, 1440)
            new_h, new_m = divmod(rem, 60)
            new_dow = dow
            if day_shift > 0 and dow.isdigit():
                new_dow = str((int(dow) % 7 + day_shift) % 7)
            return f"{new_m} {new_h} {dom} {month} {new_dow}"
    if minute_s.isdigit():
        return f"{(int(minute_s) + offset_minutes) % 60} {hour_s} {dom} {month} {dow}"
    return cron_expr.strip()


def ordered_hana_databases(sid: str, tenants: list[str] | None) -> list[str]:
    """Return SYSTEMDB first followed by all tenant databases in deterministic order."""
    raw = [t.strip().upper() for t in (tenants or []) if t.strip()]
    non_sys = sorted(dict.fromkeys(t for t in raw if t != "SYSTEMDB"))
    if not non_sys:
        non_sys = [sid.strip().upper()]
    return ["SYSTEMDB", *non_sys]


def _build_cloud_scheduler_jobs(
    cfg: SIDBackupConfig,
    topology: TopologyResult,
) -> list[dict[str, Any]]:
    """Build completion-gated sequential GCP Cloud Scheduler jobs with dynamic runtime HA primary verification.

    Payloads are strictly node-agnostic (zero hardcoded primary hostnames or VM-specific disks).
    When triggered via Pub/Sub fan-out, every node checks live `hdbnsutil -sr_state` (mode=primary
    and online!=false) at execution time so only the active PRIMARY runs the backup, even after
    HA failover.

    Backint full backups run as a single completion-gated sequential chain per tier
    (`SYSTEMDB` -> Tenant 1 -> Tenant 2 -> ...): the next tenant DB is triggered ONLY
    after the previous DB backup finishes completely (synchronous `hdbsql` +
    `SYS_DATABASES.M_BACKUP_CATALOG` running-count gate + `flock` lock), eliminating
    overlapping I/O load regardless of individual tenant backup duration.
    HANA Disk Snapshots (`hanadiskbackup`) atomically snapshot the full system volume across
    SYSTEMDB and all tenants, auto-detecting the local primary VM's HANA data disk.
    """
    databases = ordered_hana_databases(cfg.sid, topology.tenants)
    runner_script = (
        f"/usr/sap/{cfg.sid}/SYS/global/hdb/opt/backint/"
        "backint-gcs/run_sequential_backint.sh"
    )
    jobs: list[dict[str, Any]] = []

    def _job_entry(
        job_suffix: str,
        cron: str,
        backup_kind: str,
        description: str,
        extra_payload: dict[str, Any],
    ) -> dict[str, Any]:
        payload = {
            "sid": cfg.sid,
            "gcp_project_id": cfg.gcp_project_id,
            "instance_number": cfg.instance_number,
            "tenants": databases,
            "deployment_type": topology.deployment_type,
            "require_primary_check": True,
            "primary_resolution_mode": "dynamic_runtime_hsr_check",
            "dynamic_tenant_discovery": True,
            "backup_kind": backup_kind,
            "hdbuserstore_key": cfg.hdbuserstore_key,
            **extra_payload,
        }
        target_type = (
            "http" if cfg.scheduler_target.startswith("https://") else "pubsub"
        )
        return {
            "job_name": f"sap-hana-{cfg.sid.lower()}-{job_suffix}",
            "project_id": cfg.gcp_project_id,
            "schedule": cron,
            "time_zone": cfg.timezone,
            "description": description,
            "target_type": target_type,
            "target": cfg.scheduler_target,
            "payload": payload,
        }

    def _append_sequential_backint_chain_job(
        tier_suffix: str,
        cron: str,
        backup_kind: str,
        tier_label: str,
        param_file: str,
        target_bucket: str,
    ) -> None:
        database_sequence = [
            {
                "order": idx + 1,
                "database": db_name,
                "wait_for_database": databases[idx - 1] if idx > 0 else None,
                "backup_sql": (
                    f"BACKUP DATA FOR {db_name} USING BACKINT "
                    f"('COMPLETE_DATA_BACKUP_{db_name}')"
                ),
            }
            for idx, db_name in enumerate(databases)
        ]
        jobs.append(
            _job_entry(
                tier_suffix,
                cron,
                backup_kind,
                (
                    f"{tier_label} sequential completion-gated Backint backup chain for "
                    f"SAP HANA {cfg.sid} to gs://{target_bucket} ({' -> '.join(databases)}, primary node only)"
                ),
                {
                    "action": "run_backint_full",
                    "target_databases": databases,
                    "execution_mode": "sequential_wait_for_completion",
                    "wait_for_previous_db_completion": True,
                    "stop_on_failure": True,
                    "active_backup_check_sql": ACTIVE_DATA_BACKUP_CHECK_SQL,
                    "runner_script": runner_script,
                    "bucket_name": target_bucket,
                    "parameter_file": param_file,
                    "database_sequence": database_sequence,
                },
            )
        )

    base_dir = f"/usr/sap/{cfg.sid}/SYS/global/hdb/opt/backint/backint-gcs"
    monthly_param = f"{base_dir}/parameters_data_monthly.json"
    weekly_param = f"{base_dir}/parameters_data_weekly.json"
    daily_param = f"{base_dir}/parameters_data_daily.json"

    if cfg.backup_strategy == BackupStrategy.BACKINT_FULL_AND_LOG:
        if cfg.daily_schedule_cron:
            _append_sequential_backint_chain_job(
                "daily-backint-full",
                cfg.daily_schedule_cron,
                "backint_full_daily",
                "Daily full",
                daily_param,
                cfg.bucket_name,
            )
        if cfg.weekly_schedule_cron:
            _append_sequential_backint_chain_job(
                "weekly-backint-full",
                cfg.weekly_schedule_cron,
                "backint_full_weekly",
                "Weekly full",
                weekly_param,
                cfg.resolved_weekly_bucket,
            )
        if cfg.monthly_schedule_cron:
            _append_sequential_backint_chain_job(
                "monthly-backint-full",
                cfg.monthly_schedule_cron,
                "backint_full_monthly",
                "Monthly full",
                monthly_param,
                cfg.resolved_monthly_bucket,
            )
    elif cfg.backup_strategy == BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG:
        _append_sequential_backint_chain_job(
            "weekly-backint-full",
            cfg.weekly_schedule_cron,
            "backint_full_weekly",
            "Weekly full",
            weekly_param,
            cfg.resolved_weekly_bucket,
        )
        if cfg.monthly_schedule_cron:
            _append_sequential_backint_chain_job(
                "monthly-backint-full",
                cfg.monthly_schedule_cron,
                "backint_full_monthly",
                "Monthly full",
                monthly_param,
                cfg.resolved_monthly_bucket,
            )
        jobs.append(
            _job_entry(
                "daily-disk-snapshot",
                cfg.daily_schedule_cron,
                "hana_disk_snapshot",
                (
                    f"Daily full-system HANA Disk Snapshot backup for SAP HANA {cfg.sid} "
                    f"(covers {', '.join(databases)}, primary node only)"
                ),
                {
                    "action": "run_hana_disk_snapshot",
                    "target_database": "FULL_SYSTEM",
                    "target_databases": databases,
                    "covered_databases": databases,
                    "source_disk_resolution": "dynamic_local_primary_disk",
                    "snapshot_type": "STANDARD",
                    "freeze_file_system": True,
                    "confirm_data_snapshot_after_create": False,
                    "snapshot_labels": {
                        "sap-sid": cfg.sid.lower(),
                        "backup-tier": "daily-snapshot",
                    },
                },
            )
        )
    elif cfg.backup_strategy == BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG:
        jobs.append(
            _job_entry(
                "daily-disk-snapshot",
                cfg.daily_schedule_cron,
                "hana_disk_snapshot",
                (
                    f"Daily full-system HANA Disk Snapshot backup for SAP HANA {cfg.sid} "
                    f"(covers {', '.join(databases)}, primary node only)"
                ),
                {
                    "action": "run_hana_disk_snapshot",
                    "target_database": "FULL_SYSTEM",
                    "target_databases": databases,
                    "covered_databases": databases,
                    "source_disk_resolution": "dynamic_local_primary_disk",
                    "snapshot_type": "STANDARD",
                    "freeze_file_system": True,
                    "confirm_data_snapshot_after_create": False,
                    "snapshot_labels": {
                        "sap-sid": cfg.sid.lower(),
                        "backup-tier": "daily-snapshot",
                    },
                },
            )
        )
        if cfg.weekly_schedule_cron:
            _append_sequential_backint_chain_job(
                "weekly-backint-full",
                cfg.weekly_schedule_cron,
                "backint_full_weekly",
                "Weekly full",
                weekly_param,
                cfg.resolved_weekly_bucket,
            )
        if cfg.monthly_schedule_cron:
            _append_sequential_backint_chain_job(
                "monthly-backint-full",
                cfg.monthly_schedule_cron,
                "backint_full_monthly",
                "Monthly full",
                monthly_param,
                cfg.resolved_monthly_bucket,
            )
    elif cfg.backup_strategy == BackupStrategy.NATIVE_DISK_GCS_PURGE:
        target_dbs = databases if cfg.db_engine == "hana" else [cfg.sid]
        engine_prefix = f"sap-{cfg.db_engine}"

        def _append_native_disk_gcs_job(
            tier_suffix: str,
            cron: str,
            backup_kind: str,
            tier_label: str,
            target_bucket: str,
            tier_prefix: str,
        ) -> None:
            entry = _job_entry(
                tier_suffix,
                cron,
                backup_kind,
                (
                    f"{tier_label} native SQL disk backup -> GCS copy -> old disk purge for "
                    f"{cfg.db_engine.upper()} {cfg.sid} to gs://{target_bucket}/{cfg.folder_prefix.rstrip('/')}/{tier_prefix}/"
                ),
                {
                    "action": "run_native_full_stage_gcs_purge",
                    "db_engine": cfg.db_engine,
                    "execution_mode": "precheck_purge_native_sql_gcs_copy",
                    "bucket_name": target_bucket,
                    "folder_prefix": cfg.folder_prefix,
                    "gcs_tier_prefix": tier_prefix,
                    "staging_dir": cfg.staging_dir,
                    "disk_retention_count": cfg.disk_retention_count,
                    "max_disk_usage_pct": cfg.max_disk_usage_pct,
                    "target_databases": target_dbs,
                    "stop_on_failure": True,
                },
            )
            entry["job_name"] = f"{engine_prefix}-{cfg.sid.lower()}-{tier_suffix}"
            jobs.append(entry)

        if cfg.daily_schedule_cron:
            _append_native_disk_gcs_job(
                "daily-native-disk-gcs",
                cfg.daily_schedule_cron,
                "native_disk_gcs_daily",
                "Daily",
                cfg.bucket_name,
                "daily-full",
            )
        if cfg.weekly_schedule_cron:
            _append_native_disk_gcs_job(
                "weekly-native-disk-gcs",
                cfg.weekly_schedule_cron,
                "native_disk_gcs_weekly",
                "Weekly",
                cfg.resolved_weekly_bucket,
                "weekly-full",
            )
        if cfg.monthly_schedule_cron:
            _append_native_disk_gcs_job(
                "monthly-native-disk-gcs",
                cfg.monthly_schedule_cron,
                "native_disk_gcs_monthly",
                "Monthly",
                cfg.resolved_monthly_bucket,
                "monthly-full",
            )

    return jobs


def _build_cloud_monitoring_alerts(cfg: SIDBackupConfig) -> dict[str, Any]:
    """Build strategy-aware Cloud Logging metrics & immediate Log-Match Cloud Monitoring alert policies for failures AND successes."""
    sid_lower = cfg.sid.lower()
    sid_upper = cfg.sid.upper()
    proj = cfg.gcp_project_id
    channels = (
        [cfg.alert_notification_channel] if cfg.alert_notification_channel else []
    )
    strat_val = cfg.backup_strategy.value
    strat_label = STRATEGY_DISPLAY_LABELS.get(strat_val, strat_val)
    uses_snapshot = cfg.backup_strategy in {
        BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
        BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
    }
    is_opt_d = cfg.backup_strategy == BackupStrategy.NATIVE_DISK_GCS_PURGE

    full_metric_name = f"sap_hana_{sid_lower}_full_backup_failures"
    log_metric_name = f"sap_hana_{sid_lower}_log_backup_failures"

    full_filter_clauses = [
        (
            f'(logName="projects/{proj}/logs/sap_backup_jobs" '
            f'AND jsonPayload.sid="{sid_upper}" '
            'AND jsonPayload.state="failed" '
            'AND NOT jsonPayload.entry_type:"log")'
        ),
        (
            f'(logName="projects/{proj}/logs/sap_hana_backup_log" '
            f'AND labels."agent.googleapis.com/log_file_path":"/usr/sap/{sid_upper}/" '
            'AND (jsonPayload.message:"SAVE DATA finished with error" '
            'OR jsonPayload.message:"ERROR   BACKUP"))'
        ),
    ]
    if uses_snapshot:
        full_filter_clauses.append(
            f'(logName="projects/{proj}/logs/sap_backup_jobs" '
            f'AND jsonPayload.sid="{sid_upper}" '
            'AND jsonPayload.entry_type="data snapshot" '
            'AND jsonPayload.state="failed")'
        )
    full_log_filter = " OR ".join(full_filter_clauses)

    log_backup_filter = (
        f'(logName="projects/{proj}/logs/sap_backup_jobs" '
        f'AND jsonPayload.sid="{sid_upper}" '
        'AND jsonPayload.state="failed" '
        'AND jsonPayload.entry_type:"log") '
        f'OR (logName="projects/{proj}/logs/sap_hana_backup_log" '
        f'AND labels."agent.googleapis.com/log_file_path":"/usr/sap/{sid_upper}/" '
        'AND (jsonPayload.message:"ERROR   LOGBCKUP" '
        'OR jsonPayload.message:"BackupLogFailed"))'
    )
    success_log_filter = (
        f'(logName="projects/{proj}/logs/sap_backup_jobs" '
        f'AND jsonPayload.sid="{sid_upper}" '
        'AND jsonPayload.state="successful") '
        f'OR (logName="projects/{proj}/logs/sap_hana_backup_log" '
        f'AND labels."agent.googleapis.com/log_file_path":"/usr/sap/{sid_upper}/" '
        'AND jsonPayload.message:"SAVE DATA finished successfully")'
    )

    full_metric_desc = (
        f"Counts full database backup failures ({strat_label}) for SAP {cfg.db_engine.upper()} {sid_upper}."
    )
    log_metric_desc = (
        f"Counts log and catalog backup failures ({strat_label}) for SAP {cfg.db_engine.upper()} {sid_upper}."
    )

    metrics = [
        {
            "name": full_metric_name,
            "description": full_metric_desc,
            "filter": full_log_filter,
            "metric_descriptor": {"metric_kind": "DELTA", "value_type": "INT64"},
        },
        {
            "name": log_metric_name,
            "description": log_metric_desc,
            "filter": log_backup_filter,
            "metric_descriptor": {"metric_kind": "DELTA", "value_type": "INT64"},
        },
    ]

    common_extractors = {
        "sid": "EXTRACT(jsonPayload.sid)",
        "database": "EXTRACT(jsonPayload.database)",
        "state": "EXTRACT(jsonPayload.state)",
        "vm_hostname": "EXTRACT(jsonPayload.vm_hostname)",
        "message": "EXTRACT(jsonPayload.message)",
    }
    log_alert_strategy = {
        "notification_rate_limit": {"period": "300s"},
        "auto_close": "1800s",
    }

    remediation_hint = (
        "Inspect `hanadiskbackup.log` / `backup.log` in **Tab 4 (Failure RCA & Gemini AI Pilot)** "
        "(check stale prepared snapshots `-abandon-prepared=TRUE`, disk permissions, and Backint log status)."
        if uses_snapshot
        else (
            f"Inspect local staging disk `{cfg.staging_dir}` utilization and GCS upload verification in "
            "**Tab 4 (Failure RCA & Gemini AI Pilot)**."
            if is_opt_d
            else "Open **Tab 4 (Failure RCA & Gemini AI Pilot)** in the SAP HANA Backup Dashboard "
            "to inspect `backup.log` / `backint.log` and trigger a guided retry."
        )
    )

    policies = [
        {
            "display_name": f"SAP HANA {sid_upper} - Full Backup Failed",
            "combiner": "OR",
            "notification_channels": channels,
            "alert_strategy": log_alert_strategy,
            "conditions": [
                {
                    "display_name": f"{sid_upper} full backup failure log match",
                    "condition_matched_log": {
                        "filter": full_log_filter,
                        "label_extractors": common_extractors,
                    },
                }
            ],
            "documentation": {
                "mime_type": "text/markdown",
                "content": (
                    f"## SAP HANA {sid_upper} Full Backup Failed\n\n"
                    f"- **Active Strategy**: {strat_label}\n"
                    "- **SID**: `${log.extracted_label.sid}`\n"
                    "- **Database**: `${log.extracted_label.database}`\n"
                    "- **Primary Host**: `${log.extracted_label.vm_hostname}`\n"
                    "- **Details**: `${log.extracted_label.message}`\n\n"
                    f"{remediation_hint}"
                ),
            },
        },
        {
            "display_name": f"SAP HANA {sid_upper} - Log Backup Failed",
            "combiner": "OR",
            "notification_channels": channels,
            "alert_strategy": log_alert_strategy,
            "conditions": [
                {
                    "display_name": f"{sid_upper} log backup failure log match",
                    "condition_matched_log": {
                        "filter": log_backup_filter,
                        "label_extractors": common_extractors,
                    },
                }
            ],
            "documentation": {
                "mime_type": "text/markdown",
                "content": (
                    f"## SAP HANA {sid_upper} Log Backup Failed\n\n"
                    f"- **Active Strategy**: {strat_label}\n"
                    "- **Details**: `${log.extracted_label.message}`\n\n"
                    "Check `/hana/log` utilization immediately to prevent DB freeze, "
                    "and open **Tab 4 (Failure RCA & Gemini AI Pilot)** for remediation."
                ),
            },
        },
        {
            "display_name": f"SAP HANA {sid_upper} - Backup Succeeded",
            "combiner": "OR",
            "notification_channels": channels,
            "alert_strategy": log_alert_strategy,
            "conditions": [
                {
                    "display_name": f"{sid_upper} backup succeeded log match",
                    "condition_matched_log": {
                        "filter": success_log_filter,
                        "label_extractors": common_extractors,
                    },
                }
            ],
            "documentation": {
                "mime_type": "text/markdown",
                "content": (
                    f"## SAP HANA {sid_upper} Backup Completed Successfully\n\n"
                    f"- **Active Strategy**: {strat_label}\n"
                    "- **SID**: `${log.extracted_label.sid}`\n"
                    "- **Database**: `${log.extracted_label.database}`\n"
                    "- **Primary Host**: `${log.extracted_label.vm_hostname}`\n"
                    "- **Details**: `${log.extracted_label.message}`\n"
                ),
            },
        },
    ]

    return {
        "project_id": cfg.gcp_project_id,
        "backup_strategy": strat_val,
        "backup_strategy_label": strat_label,
        "log_based_metrics": metrics,
        "alert_policies": policies,
    }


def generate_backup_plan(
    cfg: SIDBackupConfig,
    topology: TopologyResult,
    existing_plans: dict[str, dict[str, Any]] | None = None,
    bucket_check: BucketCheckResult | None = None,
    tier_bucket_checks: dict[str, BucketCheckResult] | None = None,
) -> dict[str, Any]:
    """Generate the complete deterministic backup configuration plan and SHA-256 hash."""
    if topology.cluster_health in {"SPLIT_BRAIN", "UNKNOWN"}:
        raise ValueError(
            f"Refusing to plan backups for SID {cfg.sid}: HA cluster health is "
            f"{topology.cluster_health}. Resolve cluster state before configuring backups."
        )

    # Multi-SID bucket collision guard across ALL unique buckets used by each SID
    if existing_plans:
        my_buckets = set(cfg.all_unique_buckets)
        for other_sid, other_plan in existing_plans.items():
            if other_sid == cfg.sid:
                continue
            other_cfg = other_plan.get("config", {})
            other_buckets = set(
                other_plan.get("all_target_buckets")
                or [other_cfg.get("bucket_name", "")]
            )
            overlap = my_buckets & other_buckets
            if overlap and other_cfg.get("folder_prefix") == cfg.folder_prefix:
                raise ValueError(
                    f"Bucket collision detected: SID {cfg.sid} and SID {other_sid} "
                    f"share bucket(s) {sorted(overlap)} with identical folder_prefix '{cfg.folder_prefix}'."
                )

    weekly_days = cfg.weekly_full_retention_count * 7
    daily_days = cfg.daily_full_retention_count
    monthly_days = cfg.monthly_full_retention_count * 30
    catalog_days = max(monthly_days, weekly_days, daily_days, cfg.log_retention_days)

    gcs_lifecycle_rules_by_bucket = _build_gcs_lifecycle_rules_by_bucket(
        cfg, weekly_days, daily_days, monthly_days
    )
    gcs_lifecycle_rules = gcs_lifecycle_rules_by_bucket[cfg.bucket_name]

    checks_map: dict[str, BucketCheckResult] = dict(tier_bucket_checks or {})
    if bucket_check is not None:
        checks_map[bucket_check.bucket_name] = bucket_check

    # Determine per-bucket creation requirements and tier storage classes
    bucket_storage_classes: dict[str, str] = {cfg.bucket_name: cfg.bucket_storage_class}
    if cfg.resolved_weekly_bucket != cfg.bucket_name:
        bucket_storage_classes[cfg.resolved_weekly_bucket] = (
            cfg.weekly_storage_class or cfg.bucket_storage_class
        )
    if cfg.resolved_monthly_bucket != cfg.bucket_name:
        bucket_storage_classes[cfg.resolved_monthly_bucket] = (
            cfg.monthly_storage_class or "COLDLINE"
        )

    buckets_creation_plan: list[dict[str, Any]] = []
    for bkt in cfg.all_unique_buckets:
        bchk = checks_map.get(bkt)
        missing = (bchk is not None and not bchk.exists) or (
            bkt == cfg.bucket_name and cfg.create_bucket_if_missing
        )
        if bchk is None and bkt != cfg.bucket_name and cfg.create_bucket_if_missing:
            missing = True
        buckets_creation_plan.append(
            {
                "bucket_name": bkt,
                "create_required": missing,
                "exists": not missing,
                "project_id": cfg.gcp_project_id,
                "location": cfg.bucket_location,
                "storage_class": bucket_storage_classes.get(
                    bkt, cfg.bucket_storage_class
                ),
                "uniform_bucket_level_access": True,
                "lifecycle_rules_to_attach": gcs_lifecycle_rules_by_bucket.get(bkt, []),
                "confirmation_required": missing,
            }
        )

    any_bucket_missing = any(b["create_required"] for b in buckets_creation_plan)
    missing_bucket_names = [
        b["bucket_name"] for b in buckets_creation_plan if b["create_required"]
    ]
    bucket_creation_plan: dict[str, Any] = (
        {
            "create_required": True,
            "bucket_name": missing_bucket_names[0],
            "missing_buckets": missing_bucket_names,
            "project_id": cfg.gcp_project_id,
            "location": cfg.bucket_location,
            "storage_class": bucket_storage_classes.get(
                missing_bucket_names[0], cfg.bucket_storage_class
            ),
            "uniform_bucket_level_access": True,
            "lifecycle_rules_to_attach": gcs_lifecycle_rules,
            "confirmation_required": True,
        }
        if any_bucket_missing
        else {
            "create_required": False,
            "bucket_name": cfg.bucket_name,
            "missing_buckets": [],
            "exists": True,
        }
    )

    prefix_root = cfg.folder_prefix.rstrip("/")
    base_dir = f"/usr/sap/{cfg.sid}/SYS/global/hdb/opt/backint/backint-gcs"
    is_native_disk = cfg.backup_strategy == BackupStrategy.NATIVE_DISK_GCS_PURGE
    is_gcs_daily = cfg.backup_strategy in {
        BackupStrategy.BACKINT_FULL_AND_LOG,
        BackupStrategy.NATIVE_DISK_GCS_PURGE,
    }
    tier_bucket_routing: dict[str, dict[str, Any]] = {
        "daily": {
            "enabled": bool(cfg.daily_schedule_cron or daily_days > 0),
            "mechanism": (
                "native_disk_gcs_purge"
                if is_native_disk
                else "backint_full"
                if cfg.backup_strategy == BackupStrategy.BACKINT_FULL_AND_LOG
                else "hana_disk_snapshot"
            ),
            "schedule_cron": cfg.daily_schedule_cron,
            "retention_count": cfg.daily_full_retention_count,
            "retention_days": daily_days,
            "bucket_name": cfg.bucket_name
            if is_gcs_daily
            else "(Compute Disk Snapshot)",
            "bucket_mode": "same_as_primary",
            "storage_class": cfg.bucket_storage_class,
            "prefix": f"{prefix_root}/daily-full/" if is_gcs_daily else "",
            "parameter_file": f"{base_dir}/parameters_data_daily.json"
            if (
                cfg.backup_strategy == BackupStrategy.BACKINT_FULL_AND_LOG
                and daily_days > 0
            )
            else "",
        },
        "weekly": {
            "enabled": bool(cfg.weekly_schedule_cron or weekly_days > 0),
            "mechanism": "native_disk_gcs_purge" if is_native_disk else "backint_full",
            "schedule_cron": cfg.weekly_schedule_cron,
            "retention_count": cfg.weekly_full_retention_count,
            "retention_days": weekly_days,
            "bucket_name": cfg.resolved_weekly_bucket,
            "bucket_mode": (
                "separate_bucket"
                if cfg.resolved_weekly_bucket != cfg.bucket_name
                else "same_as_primary"
            ),
            "storage_class": cfg.weekly_storage_class or cfg.bucket_storage_class,
            "prefix": f"{prefix_root}/weekly-full/",
            "parameter_file": f"{base_dir}/parameters_data_weekly.json"
            if (weekly_days > 0 and not is_native_disk)
            else "",
        },
        "monthly": {
            "enabled": bool(cfg.monthly_schedule_cron or monthly_days > 0),
            "mechanism": "native_disk_gcs_purge" if is_native_disk else "backint_full",
            "schedule_cron": cfg.monthly_schedule_cron,
            "retention_count": cfg.monthly_full_retention_count,
            "retention_days": monthly_days,
            "bucket_name": cfg.resolved_monthly_bucket,
            "bucket_mode": (
                "separate_bucket"
                if cfg.resolved_monthly_bucket != cfg.bucket_name
                else "same_as_primary"
            ),
            "storage_class": cfg.monthly_storage_class or cfg.bucket_storage_class,
            "prefix": f"{prefix_root}/monthly-full/",
            "parameter_file": f"{base_dir}/parameters_data_monthly.json"
            if (monthly_days > 0 and not is_native_disk)
            else "",
        },
        "log": {
            "enabled": True,
            "mechanism": "native_log_stage_gcs"
            if is_native_disk
            else "backint_log_continuous",
            "schedule_cron": (
                "native archive/log staging -> GCS"
                if is_native_disk
                else "continuous (HANA log_backup_timeout_s)"
            ),
            "retention_count": cfg.log_retention_days,
            "retention_days": cfg.log_retention_days,
            "bucket_name": cfg.bucket_name,
            "bucket_mode": "same_as_primary",
            "storage_class": cfg.bucket_storage_class,
            "prefix": f"{prefix_root}/log/",
            "parameter_file": ""
            if is_native_disk
            else f"{base_dir}/parameters_log.json",
        },
        "catalog": {
            "enabled": True,
            "mechanism": "native_disk_manifest"
            if is_native_disk
            else "backint_catalog",
            "schedule_cron": "automatic (on every backup)",
            "retention_count": catalog_days,
            "retention_days": catalog_days,
            "bucket_name": cfg.bucket_name,
            "bucket_mode": "same_as_primary",
            "storage_class": cfg.bucket_storage_class,
            "prefix": f"{prefix_root}/catalog/",
            "parameter_file": ""
            if is_native_disk
            else f"{base_dir}/parameters_catalog.json",
        },
    }

    pitr_note = (
        f"Monthly archive backups ({monthly_days}d) are retained for compliance/full-restore; "
        f"continuous PITR log replay covers the most recent {cfg.log_retention_days} days. "
        "Increase log_retention_days if PITR is also needed across older monthly backups."
        if monthly_days > cfg.log_retention_days
        else f"Continuous PITR log replay covers the full {cfg.log_retention_days}-day operational window."
    )

    all_nodes = [
        {
            "hostname": topology.primary_node,
            "zone": topology.primary_zone,
            "role": "PRIMARY",
        },
        *[
            {"hostname": n["hostname"], "zone": n["zone"], "role": "SECONDARY"}
            for n in topology.secondary_nodes
        ],
    ]

    backint_cfg = _build_backint_parameter_files(
        cfg, weekly_days, daily_days, monthly_days
    )
    sched_jobs = _build_cloud_scheduler_jobs(cfg, topology)
    desired_job_names = {str(j["job_name"]) for j in sched_jobs}
    stale_job_candidates = sorted(
        managed_scheduler_job_names_for_sid(cfg.sid) - desired_job_names
    )

    plan_body: dict[str, Any] = {
        "sid": cfg.sid,
        "gcp_project_id": cfg.gcp_project_id,
        "bucket_name": cfg.bucket_name,
        "all_target_buckets": cfg.all_unique_buckets,
        "backup_strategy": cfg.backup_strategy.value,
        "backup_strategy_label": STRATEGY_DISPLAY_LABELS.get(
            cfg.backup_strategy.value, cfg.backup_strategy.value
        ),
        "db_engine": cfg.db_engine,
        "config": cfg.model_dump(mode="json"),
        "discovered_databases": {
            "sid": cfg.sid,
            "db_engine": cfg.db_engine,
            "instance_number": topology.instance_number,
            "tenants": topology.tenants,
            "hsr_mode": topology.hsr_mode,
            "hsr_status": topology.hsr_status,
        },
        "bucket_creation_plan": bucket_creation_plan,
        "buckets_creation_plan": buckets_creation_plan,
        "tier_bucket_routing": tier_bucket_routing,
        "topology_summary": {
            "deployment_type": topology.deployment_type,
            "cluster_health": topology.cluster_health,
            "hsr_mode": topology.hsr_mode,
            "hsr_status": topology.hsr_status,
            "active_primary_node": topology.primary_node,
            "primary_zone": topology.primary_zone,
            "backint_staging_nodes": all_nodes,
            "backup_trigger_node_policy": "PRIMARY_ONLY",
        },
        "retention_summary": {
            "daily_full_count": cfg.daily_full_retention_count,
            "daily_full_days": daily_days,
            "weekly_full_count": cfg.weekly_full_retention_count,
            "weekly_full_days": weekly_days,
            "monthly_full_count": cfg.monthly_full_retention_count,
            "monthly_full_days": monthly_days,
            "log_retention_days": cfg.log_retention_days,
            "catalog_retention_days": catalog_days,
            "disk_retention_count": cfg.disk_retention_count,
            "max_disk_usage_pct": cfg.max_disk_usage_pct,
            "staging_dir": cfg.staging_dir,
            "pitr_coverage_note": pitr_note,
        },
        "gcs_lifecycle_rules": gcs_lifecycle_rules,
        "gcs_lifecycle_rules_by_bucket": gcs_lifecycle_rules_by_bucket,
        "backint_config": backint_cfg,
        "native_disk_gcs_plan": _build_native_disk_gcs_plan(cfg, topology),
        "disk_snapshot_retention": _build_snapshot_retention_policy(cfg, daily_days),
        "cloud_scheduler_jobs": sched_jobs,
        "cloud_monitoring_alerts": _build_cloud_monitoring_alerts(cfg),
        "strategy_reconciliation": {
            "active_strategy": cfg.backup_strategy.value,
            "active_strategy_label": STRATEGY_DISPLAY_LABELS.get(
                cfg.backup_strategy.value, cfg.backup_strategy.value
            ),
            "desired_scheduler_jobs": sorted(desired_job_names),
            "stale_scheduler_job_candidates": stale_job_candidates,
            "obsolete_backint_parameter_files": list(
                backint_cfg.get("obsolete_parameter_files") or []
            ),
            "active_target_buckets": list(cfg.all_unique_buckets),
        },
    }

    plan_hash = compute_plan_hash(plan_body)
    return {**plan_body, "plan_hash": plan_hash}


def generate_vm_backup_plan(
    *,
    gcp_project_id: str,
    vm_hostname: str,
    zone: str,
    disks: list[str],
    schedule_frequency: str,
    start_time_utc: str,
    retention_days: int,
    storage_location: str,
    include_data_disks: bool,
) -> dict[str, Any]:
    """Generate a deterministic GCE VM disk snapshot schedule (Resource Policy) plan with SHA-256 plan_hash."""
    region = zone.rsplit("-", maxsplit=1)[0]
    freq = schedule_frequency.strip().lower()
    if freq not in {"daily", "weekly", "hourly"}:
        raise ValueError(
            f"Unsupported schedule_frequency '{schedule_frequency}'. Use 'daily', 'weekly', or 'hourly'."
        )
    if retention_days < 1 or retention_days > 3650:
        raise ValueError("retention_days must be between 1 and 3650.")

    policy_name = f"sap-vm-{vm_hostname.lower()}-{freq}-snap"[:62].rstrip("-")
    selected_disks = [
        d
        for d in disks
        if include_data_disks or ("data" not in d.lower() and "log" not in d.lower())
    ]
    if not selected_disks:
        selected_disks = [f"{vm_hostname.lower()}-boot"]

    freq_flag = (
        "--daily-schedule"
        if freq == "daily"
        else "--weekly-schedule=sunday"
        if freq == "weekly"
        else "--hourly-schedule=4"
    )
    create_policy_cmd = [
        "gcloud",
        "compute",
        "resource-policies",
        "create",
        "snapshot-schedule",
        policy_name,
        f"--project={gcp_project_id}",
        f"--region={region}",
        f"--max-retention-days={retention_days}",
        "--on-source-disk-delete=keep-auto-snapshots",
        freq_flag,
        f"--start-time={start_time_utc}",
        f"--storage-location={storage_location}",
        f"--snapshot-labels=managed-by=sap-hana-backup-agent,vm={vm_hostname.lower()}",
        "--quiet",
    ]
    attach_cmds = [
        [
            "gcloud",
            "compute",
            "disks",
            "add-resource-policies",
            disk_name,
            f"--project={gcp_project_id}",
            f"--zone={zone}",
            f"--resource-policies={policy_name}",
            "--quiet",
        ]
        for disk_name in selected_disks
    ]
    warnings: list[str] = []
    if include_data_disks:
        warnings.append(
            "Warning: Crash-consistent GCE snapshot schedules are attached to /hana/data or /hana/log disks. "
            "For application-consistent SAP HANA database recovery, use Agent for SAP `hanadiskbackup` (Database Backup tab)."
        )

    plan_body: dict[str, Any] = {
        "backup_target": "gce_vm_snapshot_schedule",
        "gcp_project_id": gcp_project_id,
        "vm_hostname": vm_hostname.lower(),
        "zone": zone.lower(),
        "region": region,
        "policy_name": policy_name,
        "disks": selected_disks,
        "schedule_frequency": freq,
        "start_time_utc": start_time_utc,
        "retention_days": retention_days,
        "storage_location": storage_location,
        "include_data_disks": include_data_disks,
        "create_policy_command": create_policy_cmd,
        "attach_disk_commands": attach_cmds,
        "warnings": warnings,
    }
    return {**plan_body, "plan_hash": compute_plan_hash(plan_body)}


def build_disk_snapshot_restore_runbook(req: RestoreRequest) -> dict[str, Any]:
    """Generate an official Google Cloud Agent for SAP Disk Snapshot Recovery Runbook (`hanadiskrestore` + `USING SNAPSHOT` / Backint Log PITR).

    Follows: https://docs.cloud.google.com/sap/docs/agent-for-sap/latest/disk-snapshot-backup-recovery#recover_hana_data
    """
    sid = req.target_sid
    sid_lc = sid.lower()
    src_sid = req.source_sid
    tenant = req.target_tenant_db or sid
    inst = req.instance_number.zfill(2)
    primary = req.target_vm_hostname
    secondary = req.secondary_vm_hostname or "<SECONDARY_HOSTNAME>"
    is_self_sid = src_sid == sid and req.source_gcp_project == req.target_gcp_project
    is_ha = req.target_deployment_type == "ha_hsr_pacemaker" or (
        req.target_deployment_type == "auto" and bool(req.secondary_vm_hostname)
    )
    is_rhel = req.os_distro == "rhel"
    repl_mode = req.hsr_replication_mode.strip().lower() or "sync"
    if repl_mode not in {"sync", "syncmem", "async"}:
        repl_mode = "sync"

    ts_sql = (
        req.recovery_timestamp_utc.replace(" UTC", "").replace("T", " ").rstrip("Z")
        if req.recovery_timestamp_utc
        else "YYYY-MM-DD HH:MM:SS"
    )
    snap_name = req.source_snapshot_name.strip()
    snap_group = req.source_snapshot_group_name.strip()
    disk_name = req.data_disk_name.strip()
    disk_zone = req.data_disk_zone.strip() or "<TARGET_ZONE>"
    new_disk = req.new_disk_name.strip()
    new_disk_type = req.new_disk_type.strip()

    # Build official `google_cloud_sap_agent hanadiskrestore` command
    hdr_args = [
        "/usr/bin/google_cloud_sap_agent",
        "hanadiskrestore",
        f"-sid={sid}",
        f"-project={req.target_gcp_project}",
    ]
    if snap_group:
        hdr_args.append(f"-source-snapshot-group-name={snap_group}")
    elif snap_name:
        hdr_args.append(f"-source-snapshot={snap_name}")
    if disk_name:
        hdr_args.append(f"-data-disk-name={disk_name}")
    if req.data_disk_zone.strip():
        hdr_args.append(f"-data-disk-zone={req.data_disk_zone.strip()}")
    if new_disk:
        hdr_args.append(f"-new-disk-name={new_disk}")
    if new_disk_type:
        hdr_args.append(f"-new-disk-type={new_disk_type}")
    hdr_args.append("-log-path=/var/log/google-cloud-sap-agent/hanadiskrestore.log")

    if is_rhel:
        hanadiskrestore_cmd = 'sudo su - -c "' + " ".join(hdr_args) + '"'
    else:
        hanadiskrestore_cmd = (
            f"sudo {hdr_args[0]} {hdr_args[1]} \\\n  " + " \\\n  ".join(hdr_args[2:])
        )

    # Build official SAP HANA recovery SQL using the restored disk snapshot (+ optional Backint log PITR)
    src_sysdb_clause = (
        f" USING SOURCE 'SYSTEMDB@{src_sid}'" if not is_self_sid else ""
    )
    src_tenant_clause = (
        f" USING SOURCE '{tenant}@{src_sid}'" if not is_self_sid else ""
    )
    if req.recovery_method == "snapshot_point":
        sysdb_sql = "RECOVER DATA USING SNAPSHOT CLEAR LOG;"
        tenant_sql = f"RECOVER DATA FOR {tenant} USING SNAPSHOT CLEAR LOG;"
        method_label = (
            f"Disk Snapshot Point Only (USING SNAPSHOT CLEAR LOG — snapshot: {snap_group or snap_name})"
        )
    elif req.recovery_method == "most_recent":
        sysdb_sql = (
            "RECOVER DATABASE UNTIL TIMESTAMP '2099-12-31 23:59:59' "
            f"CLEAR LOG{src_sysdb_clause} USING CATALOG BACKINT USING SNAPSHOT;"
        )
        tenant_sql = (
            f"RECOVER DATABASE FOR {tenant} UNTIL TIMESTAMP '2099-12-31 23:59:59' "
            f"CLEAR LOG{src_tenant_clause} USING CATALOG BACKINT USING SNAPSHOT;"
        )
        method_label = (
            f"Disk Snapshot + Backint Log Replay to Most Recent State (snapshot: {snap_group or snap_name})"
        )
    else:
        sysdb_sql = (
            f"RECOVER DATABASE UNTIL TIMESTAMP '{ts_sql}' "
            f"CLEAR LOG{src_sysdb_clause} USING CATALOG BACKINT USING SNAPSHOT;"
        )
        tenant_sql = (
            f"RECOVER DATABASE FOR {tenant} UNTIL TIMESTAMP '{ts_sql}' "
            f"CLEAR LOG{src_tenant_clause} USING CATALOG BACKINT USING SNAPSHOT;"
        )
        method_label = (
            f"Disk Snapshot + Backint PITR until '{ts_sql}' UTC (snapshot: {snap_group or snap_name})"
        )
    sysdb_recover_cmd = f'HDBSettings.sh recoverSys.py --command="{sysdb_sql}"'

    docs_url = "https://docs.cloud.google.com/sap/docs/agent-for-sap/latest/disk-snapshot-backup-recovery#recover_hana_data"
    uses_backint_logs = req.recovery_method in {"pitr", "most_recent"}
    backint_cfg_note = (
        f"Official Agent for SAP Disk Snapshot Recovery ({docs_url}): "
        f"Restores /hana/data from GCE snapshot '{snap_group or snap_name}' via `hanadiskrestore`"
        + (
            ", then replays Backint transaction logs for PITR (verify parameters.json)."
            if uses_backint_logs
            else " directly to the exact snapshot point (USING SNAPSHOT CLEAR LOG)."
        )
    )

    phases: list[dict[str, Any]] = []
    if req.restore_scope == "vm_and_db":
        phases.append(
            {
                "id": "phase_0_vm",
                "title": f"Phase A (VM First): GCE VM {req.vm_operation_mode.title()}",
                "node_scope": f"{primary} ({req.target_gcp_project})",
                "run_as": "GCP Operator",
                "summary": (
                    f"Restore target GCE VM {primary} first, confirm VPC networking and Agent for SAP v3.4+, "
                    "then proceed with `hanadiskrestore`."
                ),
                "commands": [
                    "sudo /usr/bin/google_cloud_sap_agent version",
                    "df -h /hana/data /hana/log /hana/shared",
                ],
            }
        )

    prep_cmds = [
        "# 1. Confirm Google Cloud Agent for SAP v3.4+ & inspect target snapshot",
        "sudo /usr/bin/google_cloud_sap_agent version",
        (
            f"gcloud compute snapshots describe {snap_name} --project={req.source_gcp_project}"
            if snap_name
            else f"gcloud compute snapshots list --project={req.source_gcp_project} --filter='labels.goog-sapagent-version:*'"
        ),
        "# 2. Stop all SAP ABAP/Java application servers & pause scheduled backups",
    ]
    if uses_backint_logs:
        prep_cmds.extend(
            [
                "# 3. Verify Backint parameters.json & catalog for log replay (PITR)",
                f"cat /usr/sap/{sid}/SYS/global/hdb/opt/backint/backint-gcs/parameters.json",
                f"su - {sid_lc}adm -c 'hdbbackupdiag -d /usr/sap/{sid}/SYS/global/hdb/backint/SYSTEMDB --check'",
            ]
        )

    phases.append(
        {
            "id": "phase_1_prep",
            "title": "Step 1: Verify Prerequisites, Agent for SAP (v3.4+) & Snapshot",
            "node_scope": f"{primary} ({'Primary Node' if is_ha else 'Standalone Host'})",
            "run_as": f"root / {sid_lc}adm",
            "summary": (
                "Confirm Agent for SAP v3.4+ is installed, verify the source GCE disk snapshot exists, "
                "stop SAP Application Servers, and pause scheduled backups."
            ),
            "commands": prep_cmds,
        }
    )

    if is_ha:
        maint_cmd = (
            "pcs property set maintenance-mode=true\npcs status  # confirm unmanaged"
            if is_rhel
            else "crm configure property maintenance-mode=true\ncrm_mon -rfn  # confirm unmanaged"
        )
        phases.append(
            {
                "id": "phase_2b_step1_maint",
                "title": f"Step 2 (HA): Put Pacemaker Cluster into Maintenance Mode ({'RHEL pcs' if is_rhel else 'SLES crm'})",
                "node_scope": f"{primary} (Primary Node)",
                "run_as": "root",
                "summary": (
                    "MANDATORY for HA: Put Pacemaker into maintenance mode before stopping HANA or detaching /hana/data "
                    "to prevent automated failover or STONITH fencing."
                ),
                "commands": [maint_cmd],
            }
        )
        phases.append(
            {
                "id": "phase_2b_step2_unreg_sec",
                "title": "Step 3 (HA): Note HSR Replication Mode & Site Name, Stop & Unregister Secondary",
                "node_scope": f"{secondary} (Secondary Node ONLY)",
                "run_as": f"{sid_lc}adm",
                "summary": (
                    "FIRST record the Secondary's live HSR site name, replicationMode, and operationMode BEFORE "
                    "running `hdbnsutil -sr_unregister` so Stage 4 re-registers with exact original settings."
                ),
                "commands": [
                    "# 1. Record current HSR site name, replication mode, and operation mode BEFORE unregistering",
                    "hdbnsutil -sr_state | grep -iE 'mode:|operation mode:|site name:'",
                    "# (Optional on SLES Pacemaker) sudo SAPHanaSR-showAttr",
                    "# 2. Stop Secondary HANA and unregister HSR",
                    "HDB stop",
                    "hdbnsutil -sr_unregister",
                ],
            }
        )
        phases.append(
            {
                "id": "phase_2b_step2b_disable_prim",
                "title": "Step 4 (HA): Note Primary HSR Site Name, Disable Primary HSR & Stop HANA",
                "node_scope": f"{primary} (Primary Node ONLY)",
                "run_as": f"{sid_lc}adm",
                "summary": (
                    "Per SAP HANA & Google Cloud Agent for SAP `hanadiskrestore` HA guidance: record Primary site name, "
                    "run `hdbnsutil -sr_disable` while Primary HANA is still running, and THEN stop Primary HANA before replacing `/hana/data`."
                ),
                "commands": [
                    "# 1. Record Primary HSR site name BEFORE disabling HSR",
                    "hdbnsutil -sr_state | grep -iE 'mode:|site name:'",
                    "# 2. Disable Primary HSR while HANA is running (required by SAP HANA), then stop HANA",
                    "hdbnsutil -sr_disable",
                    "HDB stop",
                ],
            }
        )

    restore_step_cmds = [
        "# 1. Ensure SAP HANA is stopped on the target host",
        f"su - {sid_lc}adm -c 'HDB stop'",
        "# 2. Run official Google Cloud Agent for SAP `hanadiskrestore`",
        "#    (Unmounts /hana/data -> detaches current disk -> creates new disk from snapshot -> attaches & mounts /hana/data)",
        hanadiskrestore_cmd,
        "# 3. Inspect hanadiskrestore log and confirm /hana/data is mounted",
        "sudo tail -n 30 /var/log/google-cloud-sap-agent/hanadiskrestore.log",
        f"df -h /hana/data && ls -la /hana/data/{src_sid if not is_self_sid else sid}",
    ]
    if not is_self_sid:
        restore_step_cmds.extend(
            [
                "# 4. Cross-SID system copy/refresh: rename data directory & fix ownership",
                f"sudo mv /hana/data/{src_sid} /hana/data/{sid}",
                f"sudo chown -R {sid_lc}adm:sapsys /hana/data",
            ]
        )
    restore_step_cmds.extend(
        [
            f"# {'5' if not is_self_sid else '4'}. Recover SYSTEMDB FIRST via recoverSys.py ({method_label})",
            f"su - {sid_lc}adm -c '{sysdb_recover_cmd}'",
            f"# {'6' if not is_self_sid else '5'}. Once SYSTEMDB is online, recover Tenant DB {tenant} via hdbsql on SYSTEMDB:",
            f"ALTER SYSTEM STOP DATABASE {tenant};",
            tenant_sql,
            f"# {'7' if not is_self_sid else '6'}. Verify SYSTEMDB + Tenant DB active status and HANA processes:",
            "SELECT DATABASE_NAME, ACTIVE_STATUS FROM M_DATABASES;",
            f"HDB info && sapcontrol -nr {inst} -function GetProcessList",
        ]
    )
    phases.append(
        {
            "id": "phase_restore_exec",
            "title": (
                f"Step 5 (HA): Run `hanadiskrestore` & Recover SYSTEMDB + Tenant {tenant} ({method_label})"
                if is_ha
                else f"Step 2: Run `hanadiskrestore` & Recover SYSTEMDB + Tenant {tenant} ({method_label})"
            ),
            "node_scope": f"{primary} ({'Primary Node ONLY' if is_ha else 'Standalone Host'})",
            "run_as": f"root (hanadiskrestore) / {sid_lc}adm (recoverSys.py & hdbsql)",
            "summary": (
                "Agent for SAP `hanadiskrestore` stops HANA, unmounts & detaches the old `/hana/data` disk, "
                "creates a new persistent disk from the GCE snapshot, attaches & rescans/mounts `/hana/data`. "
                "Then recover SYSTEMDB via `recoverSys.py` (`USING SNAPSHOT`), followed by Tenant DB recovery."
            ),
            "commands": restore_step_cmds,
        }
    )

    if is_ha:
        primary_site = primary.upper()
        secondary_site = (
            secondary.upper()
            if not secondary.startswith("<")
            else "<SECONDARY_SITE_NAME>"
        )
        phases.append(
            {
                "id": "phase_2b_step4_backup",
                "title": "Step 6 (HA): Take a Fresh Full Backup on Primary (Required for HSR)",
                "node_scope": f"{primary} (Primary Node)",
                "run_as": f"{sid_lc}adm (hdbsql on SYSTEMDB)",
                "summary": (
                    "Required after snapshot/CLEAR LOG recovery before re-enabling HSR so Secondary can sync cleanly."
                ),
                "commands": [
                    "BACKUP DATA USING BACKINT ('initial_post_snapshot_restore_sysdb');",
                    f"BACKUP DATA FOR {tenant} USING BACKINT ('initial_post_snapshot_restore_tenant');",
                ],
            }
        )
        phases.append(
            {
                "id": "phase_2b_step5_hsr_primary",
                "title": "Step 7 (HA): Re-Enable Primary HSR Using Recorded Site Name",
                "node_scope": f"{primary} (Primary Node)",
                "run_as": f"{sid_lc}adm",
                "summary": "Re-enable HSR on Primary using the exact Primary site name recorded in Step 4.",
                "commands": [
                    f"hdbnsutil -sr_enable --name={primary_site}",
                    "hdbnsutil -sr_state",
                ],
            }
        )
        phases.append(
            {
                "id": "phase_2b_step6_reg_sec",
                "title": "Step 8 (HA): Re-Register (Using Recorded Mode & Site Name) and Start Secondary",
                "node_scope": f"{secondary} (Secondary Node)",
                "run_as": f"{sid_lc}adm",
                "summary": (
                    f"Re-register {secondary} against Primary {primary} using the exact --name, --replicationMode, "
                    "and --operationMode recorded in Step 3 before breaking replication, then start HANA."
                ),
                "commands": [
                    "# Use the exact site name, replicationMode, and operationMode captured in Step 3 before -sr_unregister",
                    (
                        "hdbnsutil -sr_register \\\n"
                        f"  --remoteHost={primary} \\\n"
                        f"  --remoteInstance={inst} \\\n"
                        f"  --replicationMode={repl_mode} \\\n"
                        "  --operationMode=logreplay \\\n"
                        f"  --name={secondary_site}"
                    ),
                    "HDB start",
                ],
            }
        )
        phases.append(
            {
                "id": "phase_2b_step7_sync",
                "title": "Step 9 (HA): Validate HSR ACTIVE Synchronization",
                "node_scope": f"{primary} (Primary Node)",
                "run_as": f"{sid_lc}adm",
                "summary": "Wait until ALL HANA services report replication status ACTIVE before exiting maintenance mode.",
                "commands": [
                    "python $DIR_INSTANCE/exe/python_support/systemReplicationStatus.py",
                ],
            }
        )
        cleanup_cmds = (
            [
                "pcs resource cleanup",
                "pcs property set maintenance-mode=false",
                "pcs status",
            ]
            if is_rhel
            else [
                "crm resource cleanup",
                "crm configure property maintenance-mode=false",
                "crm_mon -rfn",
                "SAPHanaSR-showAttr",
            ]
        )
        phases.append(
            {
                "id": "phase_2b_step8_exit_maint",
                "title": f"Step 10 (HA): Clean Up Pacemaker Resources & Exit Maintenance Mode ({'RHEL pcs' if is_rhel else 'SLES crm'})",
                "node_scope": f"{primary} (Primary Node)",
                "run_as": "root",
                "summary": "Clear resource failcounts and exit Pacemaker maintenance mode only after HSR is ACTIVE.",
                "commands": cleanup_cmds,
            }
        )
        phases.append(
            {
                "id": "phase_2b_step9_final",
                "title": "Step 11 (HA): Final Health Validation, Restart Apps & Clean Up Detached Disk",
                "node_scope": f"{primary} + SAP Application Servers",
                "run_as": "root / SAP Basis",
                "summary": (
                    "Verify VIP/ILB health, re-enable scheduled backups, start SAP Apps, and delete the old detached "
                    f"/hana/data disk ({disk_name or '<OLD_DATA_DISK>'}) once recovery is verified."
                ),
                "commands": [
                    "sudo /usr/bin/google_cloud_sap_agent status",
                    f"# After verifying application health, clean up detached old disk:\n# gcloud compute disks delete {disk_name or '<OLD_DATA_DISK>'} --zone={disk_zone} --project={req.target_gcp_project}",
                ],
            }
        )
    else:
        phases.append(
            {
                "id": "phase_standalone_post",
                "title": "Step 3: Post-Recovery Backup, Validation & Clean Up Detached Disk",
                "node_scope": f"{primary} (Standalone Host)",
                "run_as": f"{sid_lc}adm / GCP Operator",
                "summary": (
                    "Take a fresh baseline backup after CLEAR LOG recovery, re-enable scheduled backups, "
                    "start SAP Apps, and delete the old detached data disk once validated."
                ),
                "commands": [
                    "SELECT DATABASE_NAME, ACTIVE_STATUS FROM M_DATABASES;",
                    f"BACKUP DATA FOR {tenant} USING BACKINT ('post_snapshot_restore_{tenant.lower()}');",
                    f"# After verifying application health, clean up detached old disk:\n# gcloud compute disks delete {disk_name or '<OLD_DATA_DISK>'} --zone={disk_zone} --project={req.target_gcp_project}",
                ],
            }
        )

    automated_supported = True
    automated_block_reason = ""
    if req.restore_scope != "db_only":
        automated_supported = False
        automated_block_reason = (
            "Automated Zero-SSH disk snapshot restore supports DB-Only restores. "
            "For VM + DB restores, restore the GCE VM first, then run DB-Only disk snapshot recovery."
        )
    elif not is_self_sid:
        automated_supported = False
        automated_block_reason = (
            f"Automated Zero-SSH disk snapshot restore enforces Self-SID safety ({src_sid} == {sid}). "
            f"Cross-SID refresh ({src_sid} -> {sid}) requires manual directory rename (/hana/data/{src_sid} -> /hana/data/{sid}) and Backint remapping."
        )
    elif is_ha and (not secondary or secondary.startswith("<")):
        automated_supported = False
        automated_block_reason = (
            "HSR + Pacemaker automated disk snapshot restore requires a known Secondary VM hostname."
        )

    base_stage_params: dict[str, Any] = {
        "restore_backup_source": "disk_snapshot",
        "source_snapshot_name": snap_name,
        "source_snapshot_group_name": snap_group,
        "data_disk_name": disk_name,
        "data_disk_zone": req.data_disk_zone.strip(),
        "new_disk_name": new_disk,
        "new_disk_type": new_disk_type,
        "restore_target_type": "full_system",
        "target_tenant_db": tenant,
        "recovery_method": req.recovery_method,
        "recovery_timestamp_utc": ts_sql if req.recovery_method == "pitr" else "",
        "specific_backup_id": "",
        "deployment_mode": "ha_hsr_pacemaker" if is_ha else "standalone",
        "os_distro": req.os_distro,
        "instance_number": inst,
        "primary_node": primary,
        "secondary_node": secondary if is_ha and not secondary.startswith("<") else "",
        "hsr_replication_mode": repl_mode if is_ha else "none",
    }

    has_valid_secondary = is_ha and bool(secondary) and not secondary.startswith("<")
    step_exec_map: dict[str, dict[str, Any]] = {
        "phase_0_vm": {
            "automatable": False,
            "risk_level": "manual_only",
            "action": "",
            "target_vm_hostname": primary,
            "node_role": "GCP_VM",
            "block_reason": "Restore GCE VM first in GCP Console or gcloud.",
        },
        "phase_1_prep": {
            "automatable": is_self_sid,
            "risk_level": "read_only",
            "action": "run_restore_step_preflight",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY" if is_ha else "STANDALONE",
            "params": dict(base_stage_params),
        },
        "phase_2b_step1_maint": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "mutating",
            "action": "run_restore_step_maint_enable",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step2_unreg_sec": {
            "automatable": is_self_sid and has_valid_secondary,
            "risk_level": "mutating",
            "action": "run_hsr_restore_stop_secondary",
            "target_vm_hostname": secondary if has_valid_secondary else "",
            "node_role": "SECONDARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step2b_disable_prim": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "mutating",
            "action": "run_hsr_restore_disable_primary",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_restore_exec": {
            "automatable": is_self_sid,
            "risk_level": "destructive",
            "action": "run_hana_disk_restore",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY" if is_ha else "STANDALONE",
            "params": {
                **base_stage_params,
                "skip_post_hsr_steps": True,
                "skip_standalone_preflight": True,
            },
        },
        "phase_2b_step4_backup": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "mutating",
            "action": "run_restore_step_post_backup",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step5_hsr_primary": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "mutating",
            "action": "run_restore_step_verify_primary_hsr",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step6_reg_sec": {
            "automatable": is_self_sid and has_valid_secondary,
            "risk_level": "mutating",
            "action": "run_hsr_restore_rejoin_secondary",
            "target_vm_hostname": secondary if has_valid_secondary else "",
            "node_role": "SECONDARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step7_sync": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "read_only",
            "action": "run_restore_step_check_hsr_sync",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step8_exit_maint": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "mutating",
            "action": "run_restore_step_exit_maint",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step9_final": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "read_only",
            "action": "run_restore_step_final_validate",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_standalone_post": {
            "automatable": is_self_sid and not is_ha,
            "risk_level": "mutating",
            "action": "run_restore_step_standalone_post",
            "target_vm_hostname": primary,
            "node_role": "STANDALONE",
            "params": dict(base_stage_params),
        },
    }
    for ph in phases:
        meta = step_exec_map.get(str(ph.get("id") or ""))
        if meta:
            ph["automatable"] = bool(meta.get("automatable", False))
            ph["risk_level"] = str(meta.get("risk_level", "mutating"))
            ph["action"] = str(meta.get("action", ""))
            ph["target_vm_hostname"] = str(meta.get("target_vm_hostname", primary))
            ph["node_role"] = str(meta.get("node_role", "PRIMARY"))
            if "params" in meta:
                ph["params"] = meta["params"]
            if meta.get("block_reason"):
                ph["block_reason"] = str(meta["block_reason"])
            elif not is_self_sid:
                ph["block_reason"] = (
                    "Cross-SID disk snapshot refresh requires manual /hana/data/<SID> directory rename."
                )

    automated_stages: list[dict[str, Any]] = []
    if is_ha:
        automated_stages = [
            {
                "stage_index": 1,
                "stage_total": 5,
                "stage_id": "hsr_prepare_primary",
                "title": f"Stage 1/5: Pre-Flight & Pacemaker Maintenance Mode ({req.os_distro.upper()})",
                "action": "run_hsr_restore_prepare_primary",
                "target_vm_hostname": primary,
                "node_role": "PRIMARY",
                "params": base_stage_params,
            },
            {
                "stage_index": 2,
                "stage_total": 5,
                "stage_id": "hsr_stop_secondary",
                "title": "Stage 2/5: Note HSR Mode & Site, Stop & Unregister Secondary",
                "action": "run_hsr_restore_stop_secondary",
                "target_vm_hostname": secondary,
                "node_role": "SECONDARY",
                "params": base_stage_params,
            },
            {
                "stage_index": 3,
                "stage_total": 5,
                "stage_id": "hanadiskrestore_primary",
                "title": f"Stage 3/5: Disable Primary HSR, Run `hanadiskrestore` & Recover {sid}/{tenant} + Post-Restore Backup",
                "action": "run_hana_disk_restore",
                "target_vm_hostname": primary,
                "node_role": "PRIMARY",
                "params": base_stage_params,
            },
            {
                "stage_index": 4,
                "stage_total": 5,
                "stage_id": "hsr_rejoin_secondary",
                "title": "Stage 4/5: Re-Register (Captured Mode & Site) & Start Secondary",
                "action": "run_hsr_restore_rejoin_secondary",
                "target_vm_hostname": secondary,
                "node_role": "SECONDARY",
                "params": base_stage_params,
            },
            {
                "stage_index": 5,
                "stage_total": 5,
                "stage_id": "hsr_finalize_primary",
                "title": "Stage 5/5: Verify HSR ACTIVE Sync & Exit Maintenance Mode",
                "action": "run_hsr_restore_finalize_primary",
                "target_vm_hostname": primary,
                "node_role": "PRIMARY",
                "params": base_stage_params,
            },
        ]
    else:
        automated_stages = [
            {
                "stage_index": 1,
                "stage_total": 1,
                "stage_id": "hanadiskrestore_standalone",
                "title": f"Stage 1/1: Pre-Flight, `hanadiskrestore` & Recover {sid}/{tenant} (USING SNAPSHOT)",
                "action": "run_hana_disk_restore",
                "target_vm_hostname": primary,
                "node_role": "STANDALONE",
                "params": base_stage_params,
            }
        ]

    restore_plan_hash = compute_plan_hash(
        {
            "restore_backup_source": "disk_snapshot",
            "source_snapshot_name": snap_name,
            "source_snapshot_group_name": snap_group,
            "data_disk_name": disk_name,
            "data_disk_zone": req.data_disk_zone.strip(),
            "new_disk_name": new_disk,
            "new_disk_type": new_disk_type,
            "restore_scope": req.restore_scope,
            "source_sid": req.source_sid,
            "source_vm_hostname": req.source_vm_hostname,
            "source_gcp_project": req.source_gcp_project,
            "target_sid": req.target_sid,
            "target_vm_hostname": req.target_vm_hostname,
            "target_gcp_project": req.target_gcp_project,
            "restore_target_type": "full_system",
            "target_tenant_db": tenant,
            "recovery_method": req.recovery_method,
            "recovery_timestamp_utc": ts_sql if req.recovery_method == "pitr" else "",
            "deployment_mode": "ha_hsr_pacemaker" if is_ha else "standalone",
            "os_distro": req.os_distro,
            "secondary_node": secondary if is_ha else "",
            "instance_number": inst,
            "hsr_replication_mode": repl_mode if is_ha else "none",
        }
    )

    return {
        "restore_plan_hash": restore_plan_hash,
        "restore_backup_source": "disk_snapshot",
        "docs_url": docs_url,
        "source_snapshot_name": snap_name,
        "source_snapshot_group_name": snap_group,
        "data_disk_name": disk_name,
        "data_disk_zone": req.data_disk_zone.strip(),
        "new_disk_name": new_disk,
        "new_disk_type": new_disk_type,
        "execution_mode": req.execution_mode,
        "automated_supported": automated_supported,
        "automated_block_reason": automated_block_reason,
        "automated_stages": automated_stages,
        "is_self_sid": is_self_sid,
        "deployment_mode": "ha_hsr_pacemaker" if is_ha else "standalone",
        "os_distro": req.os_distro,
        "restore_target_type": "full_system",
        "target_tenant_db": tenant,
        "recovery_method": req.recovery_method,
        "recovery_method_label": method_label,
        "instance_number": inst,
        "primary_node": primary,
        "secondary_node": secondary if is_ha else "",
        "hsr_replication_mode": repl_mode if is_ha else "none",
        "backint_config_note": backint_cfg_note,
        "key_takeaway": (
            "Follows Google Cloud Agent for SAP `hanadiskrestore` step-by-step recovery: "
            "detaches old /hana/data disk, creates & mounts a new disk from snapshot, recovers SYSTEMDB first "
            "(`USING SNAPSHOT`), then recovers the Tenant DB. In HSR + Pacemaker HA clusters, always enter "
            "maintenance mode, record HSR mode/site names, unregister Secondary, and disable Primary HSR first."
        ),
        "comparison_matrix": [
            {
                "phase": "Pre-Restore",
                "standalone": "Stop SAP Apps, pause backups, verify Agent for SAP v3.4+ & snapshot.",
                "ha_cluster": "Enter Pacemaker maintenance mode, note HSR mode/site, unregister Secondary, disable Primary HSR.",
            },
            {
                "phase": "Disk Restore",
                "standalone": "Run `google_cloud_sap_agent hanadiskrestore` to replace & mount `/hana/data`.",
                "ha_cluster": "Run `google_cloud_sap_agent hanadiskrestore` strictly on Primary node.",
            },
            {
                "phase": "DB Recovery",
                "standalone": "Recover SYSTEMDB (`recoverSys.py` `USING SNAPSHOT`), then Tenant DB (`hdbsql`).",
                "ha_cluster": "Recover SYSTEMDB + Tenant DB on Primary using snapshot (+ optional Backint logs).",
            },
            {
                "phase": "Post-Restore",
                "standalone": "Take fresh full backup, start SAP Apps, delete old detached disk after verification.",
                "ha_cluster": "Take fresh backup, re-enable Primary HSR, re-register Secondary (captured site/mode), verify ACTIVE, exit maintenance, delete old disk.",
            },
        ],
        "phases": phases,
    }


def build_backint_restore_runbook(req: RestoreRequest) -> dict[str, Any]:
    """Generate an authoritative Self-SID (or Cross-SID) Restore Runbook (Backint or Agent for SAP Disk Snapshot) for Standalone or HSR + Pacemaker HA clusters."""
    if req.restore_backup_source == "disk_snapshot":
        return build_disk_snapshot_restore_runbook(req)
    sid = req.target_sid
    sid_lc = sid.lower()
    src_sid = req.source_sid
    tenant = req.target_tenant_db or sid
    inst = req.instance_number.zfill(2)
    primary = req.target_vm_hostname
    secondary = req.secondary_vm_hostname or "<SECONDARY_HOSTNAME>"
    is_self_sid = src_sid == sid and req.source_gcp_project == req.target_gcp_project
    is_ha = req.target_deployment_type == "ha_hsr_pacemaker" or (
        req.target_deployment_type == "auto" and bool(req.secondary_vm_hostname)
    )
    is_rhel = req.os_distro == "rhel"
    repl_mode = req.hsr_replication_mode.strip().lower() or "sync"
    if repl_mode not in {"sync", "syncmem", "async"}:
        repl_mode = "sync"

    ts_sql = (
        req.recovery_timestamp_utc.replace(" UTC", "").replace("T", " ").rstrip("Z")
        if req.recovery_timestamp_utc
        else "YYYY-MM-DD HH:MM:SS"
    )
    bid = req.specific_backup_id or "<BACKUP_ID>"

    # Build exact Tenant DB recovery SQL for the selected recovery method
    if req.recovery_method == "specific_backup_id":
        tenant_sql = (
            f"RECOVER DATA FOR {tenant}\n"
            f"  USING BACKUP_ID {bid}\n"
            "  USING CATALOG BACKINT\n"
            "  CLEAR LOG;"
        )
        sysdb_recover_cmd = (
            "HDBSettings.sh recoverSys.py "
            f'--command="RECOVER DATA USING BACKUP_ID {bid} USING CATALOG BACKINT CLEAR LOG"'
        )
        method_label = (
            f"Specific Data Backup Only (BACKUP_ID {bid}, CLEAR LOG — No Log Replay)"
        )
    elif req.recovery_method == "most_recent":
        tenant_sql = (
            f"RECOVER DATABASE FOR {tenant}\n"
            "  UNTIL TIMESTAMP '2099-12-31 23:59:59'\n"
            "  USING CATALOG BACKINT;"
        )
        sysdb_recover_cmd = (
            "HDBSettings.sh recoverSys.py "
            "--command=\"RECOVER DATABASE UNTIL TIMESTAMP '2099-12-31 23:59:59' USING CATALOG BACKINT\""
        )
        method_label = (
            "Most Recent State Recovery (UNTIL TIMESTAMP '2099-12-31 23:59:59')"
        )
    else:
        tenant_sql = (
            f"RECOVER DATABASE FOR {tenant}\n"
            f"  UNTIL TIMESTAMP '{ts_sql}'\n"
            "  USING CATALOG BACKINT\n"
            "  CHECK ACCESS USING BACKINT;"
        )
        sysdb_recover_cmd = (
            "HDBSettings.sh recoverSys.py "
            f"--command=\"RECOVER DATABASE UNTIL TIMESTAMP '{ts_sql}' USING CATALOG BACKINT\""
        )
        method_label = f"Point-in-Time Recovery (PITR) until '{ts_sql}' UTC"

    backint_cfg_note = (
        f"Self-SID Backint Restore ({sid} -> {sid}): NO temporary cross-SID folder remapping required. "
        f"Existing /usr/sap/{sid}/SYS/global/hdb/opt/backint/backint-gcs/parameters.json already points to the correct GCS bucket and SID folder path."
        if is_self_sid
        else f"Cross-SID / Cross-Project Backint Restore ({src_sid}@{req.source_gcp_project} -> {sid}@{req.target_gcp_project}): "
        f"Temporarily configure recovery_bucket and recovery_folder_prefix in /usr/sap/{sid}/SYS/global/hdb/opt/backint/backint-gcs/parameters.json "
        f"pointing to {src_sid}'s GCS backup prefix before recovery, and revert immediately afterward."
    )

    phases: list[dict[str, Any]] = []

    if req.restore_scope == "vm_and_db":
        phases.append(
            {
                "id": "phase_0_vm",
                "title": f"Phase A (VM First): GCE VM {req.vm_operation_mode.title()}",
                "node_scope": f"{primary} ({req.target_gcp_project})",
                "run_as": "GCP Operator",
                "summary": (
                    f"Restore/recover target GCE VM {primary} from {req.source_vm_hostname} snapshot/machine image FIRST, "
                    "verify OS boot, VPC networking, /hana/* mounts, and google-cloud-sap-agent service health before database recovery."
                ),
                "commands": [
                    "sudo systemctl status google-cloud-sap-agent --no-pager",
                    "df -h /hana/data /hana/log /hana/shared",
                ],
            }
        )

    # Phase 1: Pre-Recovery Preparation (Common to Standalone & HSR)
    phases.append(
        {
            "id": "phase_1_prep",
            "title": "Phase 1: Pre-Recovery Preparation",
            "node_scope": f"{primary} ({'Primary Node' if is_ha else 'Standalone Host'})",
            "run_as": f"root / {sid_lc}adm",
            "summary": (
                "Validate Google Cloud Agent for SAP (Backint v3.7+) GCS connectivity, verify parameters.json, "
                "stop all SAP ABAP/Java application servers, pause scheduled backups (Cloud Scheduler / cron / Cockpit), "
                "and inspect the Backint backup catalog."
            ),
            "commands": [
                "# 1. Validate Agent for SAP & Backint connectivity to GCS",
                "sudo /usr/bin/google_cloud_sap_agent status",
                f"cat /usr/sap/{sid}/SYS/global/hdb/opt/backint/backint-gcs/parameters.json",
                "# 2. Stop SAP Application Servers & pause scheduled Cloud Scheduler / cron backups",
                f"# 3. Inspect available Backint catalog backups as {sid_lc}adm",
                f"su - {sid_lc}adm -c 'hdbbackupdiag -d /usr/sap/{sid}/SYS/global/hdb/backint/SYSTEMDB --check'",
            ],
        }
    )

    if is_ha:
        # Phase 2B: HSR + Pacemaker HA Cluster Pre-Steps
        maint_cmd = (
            "pcs property set maintenance-mode=true\npcs status  # confirm unmanaged"
            if is_rhel
            else "crm configure property maintenance-mode=true\ncrm_mon -rfn  # confirm unmanaged"
        )
        phases.append(
            {
                "id": "phase_2b_step1_maint",
                "title": f"Phase 2B — Step 1: Put Pacemaker Cluster into Maintenance Mode ({'RHEL pcs' if is_rhel else 'SLES crm'})",
                "node_scope": f"{primary} (either cluster node)",
                "run_as": "root",
                "summary": (
                    "MANDATORY for HA: Never restore while Pacemaker is active — cluster monitoring will detect "
                    "the stopped database and trigger failover or STONITH fencing."
                ),
                "commands": [maint_cmd],
            }
        )
        phases.append(
            {
                "id": "phase_2b_step2_unreg_sec",
                "title": "Phase 2B — Step 2: Note HSR Replication Mode & Site Name, Then Stop & Unregister Secondary",
                "node_scope": f"{secondary} (Secondary Node ONLY)",
                "run_as": f"{sid_lc}adm",
                "summary": (
                    "FIRST record the Secondary's live HSR site name, replicationMode (sync/syncmem/async), and "
                    "operationMode (logreplay/logreplay_readaccess) BEFORE breaking replication — `-sr_unregister` "
                    "clears these settings. Keeping the secondary stopped and unregistered prevents split-brain."
                ),
                "commands": [
                    "# 1. Record current HSR site name, replication mode, and operation mode BEFORE unregistering",
                    "hdbnsutil -sr_state | grep -iE 'mode:|operation mode:|site name:'",
                    "# (Optional on SLES Pacemaker) sudo SAPHanaSR-showAttr",
                    "# 2. Stop Secondary HANA and unregister HSR",
                    "HDB stop",
                    "hdbnsutil -sr_unregister",
                ],
            }
        )

    # Core Restore Execution (Phase 2A or Phase 2B Step 3)
    exec_prefix = (
        "Phase 2B — Step 3: Execute Backint Restore Strictly on Primary Node"
        if is_ha
        else "Phase 2A: Standalone SAP HANA Backint Restore"
    )
    if req.restore_target_type == "full_system":
        phases.append(
            {
                "id": "phase_restore_exec",
                "title": f"{exec_prefix} (Option 2: Full System — SYSTEMDB First, Then Tenant {tenant})",
                "node_scope": f"{primary} ({'Primary Node ONLY' if is_ha else 'Standalone Host'})",
                "run_as": f"{sid_lc}adm",
                "summary": (
                    f"Full System rollback ({method_label}): stop HANA, recover SYSTEMDB via recoverSys.py FIRST, "
                    f"then once SYSTEMDB starts automatically, recover Tenant DB {tenant} via hdbsql."
                ),
                "commands": [
                    "# 1. Stop the entire HANA instance on Primary",
                    "HDB stop",
                    "# 2. Recover SYSTEMDB FIRST using recoverSys.py",
                    sysdb_recover_cmd,
                    f"# 3. Once SYSTEMDB is online, recover Tenant DB {tenant} via hdbsql on SYSTEMDB:",
                    f"ALTER SYSTEM STOP DATABASE {tenant};",
                    tenant_sql,
                    "# 4. Verify SYSTEMDB + Tenant DB active status and HANA processes:",
                    "SELECT DATABASE_NAME, ACTIVE_STATUS FROM M_DATABASES;",
                    f"HDB info && sapcontrol -nr {inst} -function GetProcessList",
                ],
            }
        )
    else:
        phases.append(
            {
                "id": "phase_restore_exec",
                "title": f"{exec_prefix} (Option 1: Tenant DB {tenant} Only — Most Common)",
                "node_scope": f"{primary} ({'Primary Node ONLY' if is_ha else 'Standalone Host'})",
                "run_as": f"{sid_lc}adm (hdbsql on SYSTEMDB)",
                "summary": (
                    f"SYSTEMDB remains online while recovering Tenant DB {tenant} ({method_label})."
                ),
                "commands": [
                    f"# 1. Ensure SYSTEMDB is running and stop Tenant DB {tenant} (via hdbsql on SYSTEMDB):",
                    f"ALTER SYSTEM STOP DATABASE {tenant};",
                    f"# 2. Execute Backint recovery for {tenant}:",
                    tenant_sql,
                    "# 3. Verify Tenant DB status:",
                    "SELECT DATABASE_NAME, ACTIVE_STATUS FROM M_DATABASES;",
                    f"HDB info && sapcontrol -nr {inst} -function GetProcessList",
                ],
            }
        )

    if is_ha:
        primary_site = primary.upper()
        secondary_site = (
            secondary.upper()
            if not secondary.startswith("<")
            else "<SECONDARY_SITE_NAME>"
        )
        phases.append(
            {
                "id": "phase_2b_step4_backup",
                "title": "Phase 2B — Step 4: Take a Fresh Full Backup on Primary (Required for HSR)",
                "node_scope": f"{primary} (Primary Node)",
                "run_as": f"{sid_lc}adm (hdbsql on SYSTEMDB)",
                "summary": (
                    "If you restored SYSTEMDB or used CLEAR LOG, HANA requires a fresh data backup before "
                    "HSR can re-initialize the secondary."
                ),
                "commands": [
                    "BACKUP DATA USING BACKINT ('initial_post_restore_sysdb');",
                    f"BACKUP DATA FOR {tenant} USING BACKINT ('initial_post_restore_tenant');",
                ],
            }
        )
        phases.append(
            {
                "id": "phase_2b_step5_hsr_primary",
                "title": "Phase 2B — Step 5: Verify Primary HSR Enablement",
                "node_scope": f"{primary} (Primary Node)",
                "run_as": f"{sid_lc}adm",
                "summary": "Confirm mode: primary. Re-enable HSR if disabled during a full SYSTEMDB restore.",
                "commands": [
                    "hdbnsutil -sr_state",
                    f"# Only if mode != primary:\nhdbnsutil -sr_enable --name={primary_site}",
                ],
            }
        )
        phases.append(
            {
                "id": "phase_2b_step6_reg_sec",
                "title": "Phase 2B — Step 6: Re-Register (Using Recorded Mode & Site Name) and Start Secondary",
                "node_scope": f"{secondary} (Secondary Node)",
                "run_as": f"{sid_lc}adm",
                "summary": (
                    f"Re-register {secondary} against Primary {primary} using the exact --name (site name), "
                    "--replicationMode, and --operationMode recorded in Step 2 before breaking replication, "
                    "then start HANA."
                ),
                "commands": [
                    "# Use the exact site name, replicationMode, and operationMode captured in Step 2 before -sr_unregister",
                    (
                        "hdbnsutil -sr_register \\\n"
                        f"  --remoteHost={primary} \\\n"
                        f"  --remoteInstance={inst} \\\n"
                        f"  --replicationMode={repl_mode} \\\n"
                        "  --operationMode=logreplay \\\n"
                        f"  --name={secondary_site}"
                    ),
                    "HDB start",
                ],
            }
        )
        phases.append(
            {
                "id": "phase_2b_step7_sync",
                "title": "Phase 2B — Step 7: Validate HSR Synchronization",
                "node_scope": f"{primary} (Primary Node)",
                "run_as": f"{sid_lc}adm",
                "summary": "Wait until ALL HANA services report replication status ACTIVE before exiting maintenance mode.",
                "commands": [
                    "python $DIR_INSTANCE/exe/python_support/systemReplicationStatus.py",
                ],
            }
        )
        cleanup_cmds = (
            [
                "pcs resource cleanup",
                "pcs property set maintenance-mode=false",
                "pcs status",
            ]
            if is_rhel
            else [
                "crm resource cleanup",
                "crm configure property maintenance-mode=false",
                "crm_mon -rfn",
                "SAPHanaSR-showAttr",
            ]
        )
        phases.append(
            {
                "id": "phase_2b_step8_exit_maint",
                "title": f"Phase 2B — Step 8: Clean Up Resources and Exit Maintenance Mode ({'RHEL pcs' if is_rhel else 'SLES crm'})",
                "node_scope": f"{primary} (either cluster node)",
                "run_as": "root",
                "summary": "Only execute after systemReplicationStatus.py confirms all services are ACTIVE.",
                "commands": cleanup_cmds,
            }
        )
        phases.append(
            {
                "id": "phase_2b_step9_final",
                "title": "Phase 2B — Step 9: Final Validation",
                "node_scope": f"{primary} & SAP App Tier",
                "run_as": "SAP Basis / Operator",
                "summary": (
                    f"Confirm the Virtual IP (VIP) / ILB health check resource is active on {primary}, "
                    "re-enable scheduled HANA backups (Cloud Scheduler), and start SAP Application Servers."
                ),
                "commands": [
                    f"# Verify VIP/ILB health check active on {primary}, re-enable Cloud Scheduler backup jobs, and start SAP Apps.",
                ],
            }
        )
    else:
        phases.append(
            {
                "id": "phase_standalone_post",
                "title": "Phase 3: Standalone Post-Recovery",
                "node_scope": f"{primary} (Standalone Host)",
                "run_as": f"{sid_lc}adm / SAP Basis",
                "summary": (
                    "Verify all HANA services are green, take a fresh full data backup if CLEAR LOG was used, "
                    "re-enable scheduled backups, and start SAP Application Servers."
                ),
                "commands": [
                    f"HDB info && sapcontrol -nr {inst} -function GetProcessList",
                    *(
                        [
                            f"BACKUP DATA FOR {tenant} USING BACKINT ('post_restore_{tenant.lower()}');"
                        ]
                        if req.recovery_method == "specific_backup_id"
                        else []
                    ),
                    "# Re-enable scheduled HANA backups and start SAP Application Servers.",
                ],
            }
        )

    # Build deterministic automated Zero-SSH VM worker execution stages
    automated_supported = True
    automated_block_reason = ""
    if req.restore_scope != "db_only":
        automated_supported = False
        automated_block_reason = (
            "Automated Zero-SSH restore currently supports DB-Only Backint restores. "
            "For VM + DB restores, first restore the GCE VM/disks manually (Phase A), then run DB-Only automated recovery."
        )
    elif not is_self_sid:
        automated_supported = False
        automated_block_reason = (
            f"Automated Zero-SSH restore currently enforces Self-SID safety ({req.source_sid} == {req.target_sid}). "
            f"Cross-SID restore ({req.source_sid} -> {req.target_sid}) requires manual temporary recovery_folder_prefix setup in parameters.json."
        )
    elif is_ha and (not secondary or secondary.startswith("<")):
        automated_supported = False
        automated_block_reason = (
            "HSR + Pacemaker automated restore requires a known Secondary VM hostname so the worker can safely "
            "stop/unregister and re-register the Secondary node."
        )

    base_stage_params: dict[str, Any] = {
        "restore_target_type": req.restore_target_type,
        "target_tenant_db": tenant,
        "recovery_method": req.recovery_method,
        "recovery_timestamp_utc": ts_sql if req.recovery_method == "pitr" else "",
        "specific_backup_id": req.specific_backup_id.strip()
        if req.recovery_method == "specific_backup_id"
        else "",
        "deployment_mode": "ha_hsr_pacemaker" if is_ha else "standalone",
        "os_distro": req.os_distro,
        "instance_number": inst,
        "primary_node": primary,
        "secondary_node": secondary if is_ha and not secondary.startswith("<") else "",
        "hsr_replication_mode": repl_mode if is_ha else "none",
    }

    # Annotate every manual runbook phase with its allow-listed Zero-SSH step action so
    # operators can execute any individual step or selected subset directly via the tool.
    has_valid_secondary = is_ha and bool(secondary) and not secondary.startswith("<")
    step_exec_map: dict[str, dict[str, Any]] = {
        "phase_0_vm": {
            "automatable": False,
            "risk_level": "manual_only",
            "action": "",
            "target_vm_hostname": primary,
            "node_role": "GCP_VM",
            "block_reason": "Restore GCE VM disks/images in GCP Console or gcloud first.",
        },
        "phase_1_prep": {
            "automatable": is_self_sid,
            "risk_level": "read_only",
            "action": "run_restore_step_preflight",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY" if is_ha else "STANDALONE",
            "params": dict(base_stage_params),
        },
        "phase_2b_step1_maint": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "mutating",
            "action": "run_restore_step_maint_enable",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step2_unreg_sec": {
            "automatable": is_self_sid and has_valid_secondary,
            "risk_level": "mutating",
            "action": "run_hsr_restore_stop_secondary",
            "target_vm_hostname": secondary if has_valid_secondary else "",
            "node_role": "SECONDARY",
            "params": dict(base_stage_params),
            "block_reason": ""
            if has_valid_secondary
            else "Secondary VM hostname is required to execute Step 2 automatically.",
        },
        "phase_restore_exec": {
            "automatable": is_self_sid,
            "risk_level": "destructive",
            "action": "run_backint_restore",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY" if is_ha else "STANDALONE",
            "params": {
                **base_stage_params,
                "skip_post_hsr_steps": True,
                "skip_standalone_preflight": True,
            },
        },
        "phase_2b_step4_backup": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "mutating",
            "action": "run_restore_step_post_backup",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step5_hsr_primary": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "mutating",
            "action": "run_restore_step_verify_primary_hsr",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step6_reg_sec": {
            "automatable": is_self_sid and has_valid_secondary,
            "risk_level": "mutating",
            "action": "run_hsr_restore_rejoin_secondary",
            "target_vm_hostname": secondary if has_valid_secondary else "",
            "node_role": "SECONDARY",
            "params": dict(base_stage_params),
            "block_reason": ""
            if has_valid_secondary
            else "Secondary VM hostname is required to execute Step 6 automatically.",
        },
        "phase_2b_step7_sync": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "read_only",
            "action": "run_restore_step_check_hsr_sync",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step8_exit_maint": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "mutating",
            "action": "run_restore_step_exit_maint",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_2b_step9_final": {
            "automatable": is_self_sid and is_ha,
            "risk_level": "read_only",
            "action": "run_restore_step_final_validate",
            "target_vm_hostname": primary,
            "node_role": "PRIMARY",
            "params": dict(base_stage_params),
        },
        "phase_standalone_post": {
            "automatable": is_self_sid and not is_ha,
            "risk_level": "mutating"
            if req.recovery_method == "specific_backup_id"
            else "read_only",
            "action": "run_restore_step_standalone_post",
            "target_vm_hostname": primary,
            "node_role": "STANDALONE",
            "params": dict(base_stage_params),
        },
    }
    for ph in phases:
        meta = step_exec_map.get(str(ph.get("id") or ""))
        if meta:
            ph["automatable"] = bool(meta.get("automatable", False))
            ph["risk_level"] = str(meta.get("risk_level", "mutating"))
            ph["action"] = str(meta.get("action", ""))
            ph["target_vm_hostname"] = str(meta.get("target_vm_hostname", primary))
            ph["node_role"] = str(meta.get("node_role", "PRIMARY"))
            if "params" in meta:
                ph["params"] = meta["params"]
            if meta.get("block_reason"):
                ph["block_reason"] = str(meta["block_reason"])
            elif not is_self_sid:
                ph["block_reason"] = (
                    "Cross-SID restore requires manual parameters.json remapping before execution."
                )
        else:
            ph["automatable"] = False
            ph["risk_level"] = "manual_only"

    automated_stages: list[dict[str, Any]] = []
    if is_ha:
        automated_stages = [
            {
                "stage_index": 1,
                "stage_total": 5,
                "stage_id": "hsr_prepare_primary",
                "title": f"Stage 1/5: Pre-Flight & Pacemaker Maintenance Mode ({req.os_distro.upper()})",
                "action": "run_hsr_restore_prepare_primary",
                "target_vm_hostname": primary,
                "node_role": "PRIMARY",
                "params": base_stage_params,
            },
            {
                "stage_index": 2,
                "stage_total": 5,
                "stage_id": "hsr_stop_secondary",
                "title": "Stage 2/5: Note HSR Mode & Site, Stop & Unregister Secondary",
                "action": "run_hsr_restore_stop_secondary",
                "target_vm_hostname": secondary,
                "node_role": "SECONDARY",
                "params": base_stage_params,
            },
            {
                "stage_index": 3,
                "stage_total": 5,
                "stage_id": "backint_restore_primary",
                "title": f"Stage 3/5: Execute Backint Restore + Post-Restore Backup on Primary ({tenant})",
                "action": "run_backint_restore",
                "target_vm_hostname": primary,
                "node_role": "PRIMARY",
                "params": base_stage_params,
            },
            {
                "stage_index": 4,
                "stage_total": 5,
                "stage_id": "hsr_rejoin_secondary",
                "title": "Stage 4/5: Re-Register (Captured Mode & Site) & Start Secondary",
                "action": "run_hsr_restore_rejoin_secondary",
                "target_vm_hostname": secondary,
                "node_role": "SECONDARY",
                "params": base_stage_params,
            },
            {
                "stage_index": 5,
                "stage_total": 5,
                "stage_id": "hsr_finalize_primary",
                "title": "Stage 5/5: Verify HSR ACTIVE Sync & Exit Maintenance Mode",
                "action": "run_hsr_restore_finalize_primary",
                "target_vm_hostname": primary,
                "node_role": "PRIMARY",
                "params": base_stage_params,
            },
        ]
    else:
        automated_stages = [
            {
                "stage_index": 1,
                "stage_total": 1,
                "stage_id": "backint_restore_standalone",
                "title": f"Stage 1/1: Pre-Flight & Standalone Backint Restore ({tenant})",
                "action": "run_backint_restore",
                "target_vm_hostname": primary,
                "node_role": "STANDALONE",
                "params": base_stage_params,
            }
        ]

    restore_plan_hash = compute_plan_hash(
        {
            "restore_scope": req.restore_scope,
            "source_sid": req.source_sid,
            "source_vm_hostname": req.source_vm_hostname,
            "source_gcp_project": req.source_gcp_project,
            "target_sid": req.target_sid,
            "target_vm_hostname": req.target_vm_hostname,
            "target_gcp_project": req.target_gcp_project,
            "restore_target_type": req.restore_target_type,
            "target_tenant_db": tenant,
            "recovery_method": req.recovery_method,
            "recovery_timestamp_utc": ts_sql if req.recovery_method == "pitr" else "",
            "specific_backup_id": req.specific_backup_id.strip(),
            "deployment_mode": "ha_hsr_pacemaker" if is_ha else "standalone",
            "os_distro": req.os_distro,
            "secondary_node": secondary if is_ha else "",
            "instance_number": inst,
            "hsr_replication_mode": repl_mode if is_ha else "none",
        }
    )

    return {
        "restore_plan_hash": restore_plan_hash,
        "execution_mode": req.execution_mode,
        "automated_supported": automated_supported,
        "automated_block_reason": automated_block_reason,
        "automated_stages": automated_stages,
        "is_self_sid": is_self_sid,
        "deployment_mode": "ha_hsr_pacemaker" if is_ha else "standalone",
        "os_distro": req.os_distro,
        "restore_target_type": req.restore_target_type,
        "target_tenant_db": tenant,
        "recovery_method": req.recovery_method,
        "recovery_method_label": method_label,
        "instance_number": inst,
        "primary_node": primary,
        "secondary_node": secondary if is_ha else "",
        "hsr_replication_mode": repl_mode if is_ha else "none",
        "backint_config_note": backint_cfg_note,
        "key_takeaway": (
            "Always recover SYSTEMDB first (only if a full system/catalog restore is required), followed by the Tenant DB. "
            "In an HSR + Pacemaker HA cluster, NEVER restore while Pacemaker is active — cluster monitoring will detect "
            "the stopped database and trigger a failover or STONITH fencing."
        ),
        "comparison_matrix": [
            {
                "phase": "Pre-Restore",
                "standalone": "Stop SAP Apps & disable scheduled backups.",
                "ha_cluster": "Stop SAP Apps, disable backups, enable Pacemaker maintenance mode, and stop/unregister Secondary.",
            },
            {
                "phase": "Backint Config",
                "standalone": "Use existing parameters.json (same SID/bucket).",
                "ha_cluster": "Use existing parameters.json (both nodes share the same bucket/config).",
            },
            {
                "phase": "Restore Execution",
                "standalone": "Run recoverSys.py (SYSTEMDB) and/or RECOVER DATABASE (Tenant).",
                "ha_cluster": "Run restore strictly on the Primary node only.",
            },
            {
                "phase": "Post-Restore",
                "standalone": "Validate DB, take fresh full backup if CLEAR LOG, re-enable backups, start SAP Apps.",
                "ha_cluster": "Take fresh full backup, re-register & start Secondary, verify HSR ACTIVE, cleanup & exit maintenance mode.",
            },
        ],
        "phases": phases,
        "common_pitfalls": [
            f"Log Locations: If Backint fails to locate or stream objects from GCS, inspect HANA backup.log, /usr/sap/{sid}/SYS/global/hdb/opt/backint/backint-gcs/logs, and /var/log/google-cloud-sap-agent/.",
            "Never Rename GCS Folders or Files: Modifying object paths or folder names inside Cloud Storage will immediately break Backint recovery until reverted.",
            "Encryption Keys: If backups were encrypted with Cloud KMS or CSEK (encryption_key), confirm the VM's service account still has IAM decrypt permissions and the path in parameters.json is intact.",
            "Split-Brain Backup Overwrite Risk: Never start the secondary node as a standalone DB while Pacemaker is in maintenance mode with scheduled backups enabled — both nodes writing to the same SID folder in GCS can corrupt the backup catalog.",
        ],
    }
