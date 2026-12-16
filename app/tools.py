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

"""Cohesive deterministic ADK FunctionTools for SAP HANA backup operations."""

from __future__ import annotations

import base64
import datetime
import json
import logging
import os
import re
import secrets
import shlex
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Literal

from google.adk.tools import ToolContext
from pydantic import ValidationError

from app.fleet import (
    BACKUP_PROFILES,
    FLEET_REGISTRY,
    IAP_SSH_MUX_POOL,
    discover_project_fleet,
    list_backup_profiles,
    resolve_sid_to_vms,
)
from app.models import (
    BUCKET_RE,
    HOSTNAME_RE,
    INSTANCE_NUM_RE,
    PROJECT_ID_RE,
    SID_RE,
    USERSTORE_RE,
    ZONE_RE,
    BackupStrategy,
    BucketCheckResult,
    RestoreRequest,
    SIDBackupConfig,
    TopologyResult,
    normalize_backup_strategy,
)
from app.planning import (
    ACTIVE_DATA_BACKUP_CHECK_SQL,
    MANAGED_BACKINT_TIER_FILES,
    PUBSUB_BACKUP_LISTENER_PATH,
    build_backint_restore_runbook,
    build_pubsub_backup_listener_script,
    build_systemd_listener_unit,
    compute_plan_hash,
    generate_backup_plan,
    generate_vm_backup_plan,
    managed_scheduler_job_names_for_sid,
    merge_gcs_lifecycle_rules,
    ordered_hana_databases,
    stagger_cron,
)
from app.rca import MOCK_FAILURE_SCENARIOS, classify_backup_failure
from app.telemetry_hub import (
    build_backup_status_from_telemetry,
    build_failed_backups_rca_from_telemetry,
    build_fleet_discovery_from_telemetry,
    fetch_and_advance_restore_job,
    fetch_failed_restores_for_rca,
    fetch_fleet_telemetry_from_cloud_logging,
    is_direct_tls_fallback_enabled,
    register_restore_job_plan,
    write_restore_orchestration_event,
)
from app.zero_ssh import (
    _get_gcp_authorized_session,
    assert_iap_ssh_permitted,
    discover_sap_hana_fleet_zero_ssh,
    fetch_hana_log_disk_usage_from_monitoring,
    fetch_hana_logs_from_cloud_logging,
    is_cloud_zero_ssh_mode,
    list_gce_instances_zero_ssh,
    probe_hana_backup_status_zero_ssh,
    probe_hana_failed_backup_zero_ssh,
    publish_backup_action_pubsub,
    secret_name_for_hana_role,
)

# Remote read-only discovery shell payload executed via IAP SSH (no user input interpolated)
_LIVE_HANA_DISCOVERY_SCRIPT = (
    "set -u; "
    "AGENT_VER=$(/usr/bin/google_cloud_sap_agent -version 2>/dev/null | head -n 1 || echo unknown); "
    'echo "AGENT_VERSION=$AGENT_VER"; '
    'DATA_DISKS=$(ls -1 /dev/disk/by-id/google-* 2>/dev/null | grep -iE "data|hana" | xargs -r -n1 basename | sed "s/^google-//" | tr "\\n" "," || true); '
    'echo "DATA_DISKS=$DATA_DISKS"; '
    "for d in /usr/sap/[A-Z][A-Z0-9][A-Z0-9]/HDB[0-9][0-9]; do "
    '  [ -d "$d" ] || continue; '
    '  SID=$(basename "$(dirname "$d")"); '
    '  INST=$(basename "$d" | sed "s/^HDB//"); '
    '  SID_LC=$(echo "$SID" | tr "[:upper:]" "[:lower:]"); '
    '  SR_OUT=$(sudo -i -u "${SID_LC}adm" hdbnsutil -sr_state 2>/dev/null || true); '
    '  HSR_MODE=$(echo "$SR_OUT" | awk -F": " "/^mode:/{print tolower(\\$2); exit}"); '
    '  [ -n "$HSR_MODE" ] || HSR_MODE=$(echo "$SR_OUT" | awk -F": " "/mode:/{print tolower(\\$2); exit}"); '
    '  [ -n "$HSR_MODE" ] || HSR_MODE="none"; '
    '  KEYS_LIST=$(sudo -i -u "${SID_LC}adm" hdbuserstore list 2>/dev/null | awk "/^KEY / && \\$2 != \\"FILE\\" {print \\$2}" | tr "\\n" "," || true); '
    '  TENANTS=""; '
    '  for TRY_KEY in BACKUP_KEY BACKUP $(echo "$KEYS_LIST" | tr "," " "); do '
    '    [ -n "$TRY_KEY" ] || continue; '
    '    Q_OUT=$(sudo -i -u "${SID_LC}adm" hdbsql -U "$TRY_KEY" -x -a "SELECT DATABASE_NAME FROM M_DATABASES" 2>/dev/null | tr -d "\\"" | grep -E "^[A-Za-z][A-Za-z0-9_]*$" | tr "\\n" "," || true); '
    '    if [ -n "$Q_OUT" ]; then TENANTS="$Q_OUT"; break; fi; '
    "  done; "
    '  DB_DIRS=$(sudo sh -c \'ls -1d "/usr/sap/$1/SYS/global/hdb/backint"/DB_* "/usr/sap/$1/SYS/global/hdb/custom/config"/DB_* 2>/dev/null\' _ "$SID" | xargs -r -n1 basename | sed "s/^DB_//" | sort -u | tr "\\n" "," || true); '
    '  TENANTS="SYSTEMDB,${TENANTS}${DB_DIRS}"; '
    '  echo "HANA_INSTANCE|SID=$SID|INST=$INST|HSR_MODE=$HSR_MODE|TENANTS=$TENANTS|USERSTORE_KEYS=$KEYS_LIST"; '
    "done"
)

_SSH_BANNER_PREFIXES: tuple[str, ...] = (
    "Using private SSH key [",
    "WARNING:",
    "To increase the performance of the tunnel",
    "please see https://cloud.google.com/iap/",
    "** WARNING: connection is not using a post-quantum",
    "** This session may be vulnerable",
    "** The server may need to be upgraded",
    "Warning: Permanently added",
)


def _clean_ssh_stderr(stderr: str, max_chars: int = 1500) -> str:
    """Strip noisy IAP/OpenSSH connection banners so actual remote errors remain visible."""
    if not stderr:
        return ""
    kept: list[str] = []
    for raw_line in stderr.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if any(line.startswith(prefix) for prefix in _SSH_BANNER_PREFIXES):
            continue
        kept.append(line)
    cleaned = "\n".join(kept) if kept else stderr.strip()
    if len(cleaned) > max_chars:
        return cleaned[-max_chars:]
    return cleaned


_SAFE_INI_KEY_RE = re.compile(r"^[a-z0-9_]+$")
_SAFE_INI_VAL_RE = re.compile(r"^[A-Za-z0-9_./:-]+$")


def _build_backint_remote_script(
    sid: str,
    parameter_files: dict[str, dict[str, Any]],
    configure_commands: list[list[str]],
    primary_param_file: str = "",
    runner_script_path: str = "",
    runner_script_content: str = "",
) -> str:
    """Build an idempotent remote shell script that installs Backint if needed, stages JSON configs (including default parameters.json) and the sequential completion-gated runner script, runs configurebackint, and validates via agent status."""
    sid_u = sid.strip().upper()
    if not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    sid_lc = sid_u.lower()
    opt_dir = f"/usr/sap/{sid_u}/SYS/global/hdb/opt"
    backint_dir = f"{opt_dir}/backint/backint-gcs"
    default_param = f"{backint_dir}/parameters.json"
    primary_file = primary_param_file or next(iter(parameter_files))

    # Stage default parameters.json alongside the tier-specific files so it
    # never remains stuck on the `<GCS Bucket Name>` placeholder from installbackint.
    files_to_stage: dict[str, dict[str, Any]] = {}
    if default_param not in parameter_files and primary_file in parameter_files:
        files_to_stage[default_param] = parameter_files[primary_file]
    files_to_stage.update(parameter_files)

    lines: list[str] = [
        "set -eu",
        "test -x /usr/bin/google_cloud_sap_agent || { echo 'ERROR: /usr/bin/google_cloud_sap_agent not found' >&2; exit 1; }",
        f"sudo test -d {shlex.quote(opt_dir)} || {{ echo 'ERROR: HANA opt dir not found: {opt_dir}' >&2; exit 1; }}",
        (
            f"if ! sudo test -x {shlex.quote(opt_dir + '/hdbbackint')} "
            f"|| ! sudo test -d {shlex.quote(backint_dir)}; then "
            f"sudo -u {shlex.quote(sid_lc + 'adm')} "
            f"/usr/bin/google_cloud_sap_agent installbackint -sid={sid_u} "
            f"-log-path=/tmp/installbackint_{sid_u}_$$.log; "
            "fi"
        ),
    ]

    # Seed each planned JSON file with exact content (including metadata,
    # xml_multipart_upload, send_metrics_to_monitoring) and HANA opt dir
    # uid:gid + 0640 permissions before running `configurebackint`, which
    # requires -f to already exist on disk.
    for path, content in files_to_stage.items():
        encoded = base64.b64encode(
            (json.dumps(content, indent=2, sort_keys=True) + "\n").encode("utf-8")
        ).decode("ascii")
        q_path = shlex.quote(path)
        lines.append(
            f"printf '%s' {shlex.quote(encoded)} | base64 -d | sudo tee {q_path} >/dev/null"
        )
        lines.append(f"sudo chown --reference={shlex.quote(opt_dir)} {q_path}")
        lines.append(f"sudo chmod 0640 {q_path}")

    for cmd_argv in configure_commands:
        lines.append("sudo " + " ".join(shlex.quote(arg) for arg in cmd_argv))

    # Remove obsolete managed tier parameter files (e.g. parameters_data_daily.json when switching Option A -> Option B)
    active_fnames = {p.rsplit("/", maxsplit=1)[-1] for p in files_to_stage}
    for obs_fn in MANAGED_BACKINT_TIER_FILES:
        if obs_fn not in active_fnames:
            lines.append(f"sudo rm -f {shlex.quote(f'{backint_dir}/{obs_fn}')}")

    ls_targets = [f"{opt_dir}/hdbbackint", *files_to_stage.keys()]
    if runner_script_path and runner_script_content:
        runner_b64 = base64.b64encode(runner_script_content.encode("utf-8")).decode(
            "ascii"
        )
        q_runner = shlex.quote(runner_script_path)
        lines.append(
            f"printf '%s' {shlex.quote(runner_b64)} | base64 -d | sudo tee {q_runner} >/dev/null"
        )
        lines.append(f"sudo chown --reference={shlex.quote(opt_dir)} {q_runner}")
        lines.append(f"sudo chmod 0750 {q_runner}")
        ls_targets.append(runner_script_path)

    lines.append("sudo ls -la " + " ".join(shlex.quote(p) for p in ls_targets))
    lines.append("echo '---BACKINT_STATUS_START---'")
    lines.append(
        f"sudo /usr/bin/google_cloud_sap_agent status -b={shlex.quote(primary_file)} -f=backint || true"
    )
    lines.append("echo '---BACKINT_STATUS_END---'")
    return "; ".join(lines)


def _parse_backint_status_output(stdout: str) -> dict[str, Any]:
    """Parse `google_cloud_sap_agent status -b=... -f=backint` output."""
    section = stdout
    if "---BACKINT_STATUS_START---" in stdout:
        section = stdout.split("---BACKINT_STATUS_START---", maxsplit=1)[1]
        if "---BACKINT_STATUS_END---" in section:
            section = section.split("---BACKINT_STATUS_END---", maxsplit=1)[0]

    backint_state = ""
    functional_status = ""
    iam_permissions = ""
    cloud_api_scopes = ""
    for raw_line in section.splitlines():
        line = raw_line.strip()
        if line.startswith("Backint:"):
            backint_state = line.split(":", maxsplit=1)[1].strip()
        elif line.startswith("Status:"):
            functional_status = line.split(":", maxsplit=1)[1].strip()
        elif line.startswith("IAM Permissions:"):
            iam_permissions = line.split(":", maxsplit=1)[1].strip()
        elif line.startswith("Cloud API Full Scopes:"):
            cloud_api_scopes = line.split(":", maxsplit=1)[1].strip()

    return {
        "backint_enabled": backint_state.lower() == "enabled",
        "backint_state": backint_state or "unknown",
        "fully_functional": "fully functional" in functional_status.lower(),
        "functional_status": functional_status or "unknown",
        "iam_all_granted": "all granted" in iam_permissions.lower(),
        "iam_permissions": iam_permissions or "unknown",
        "cloud_api_full_scopes": cloud_api_scopes.lower() == "true",
    }


def _ensure_vm_bucket_storage_object_admin(
    project_id: str, zone: str, hostname: str, bucket_name: str
) -> dict[str, Any]:
    """Grant least-privilege roles/storage.objectAdmin on the target bucket to the VM service account."""
    sa_res = _run_subprocess(
        [
            "gcloud",
            "compute",
            "instances",
            "describe",
            hostname,
            f"--zone={zone}",
            f"--project={project_id}",
            "--quiet",
            "--format=value(serviceAccounts[0].email)",
        ],
        timeout=30,
    )
    sa_email = sa_res["stdout"].strip()
    if sa_res["returncode"] != 0 or not sa_email:
        return {
            "status": "failed",
            "hostname": hostname,
            "error": sa_res["stderr"][:400] or "Could not resolve VM service account.",
        }

    bind_res = _run_subprocess(
        [
            "gcloud",
            "storage",
            "buckets",
            "add-iam-policy-binding",
            f"gs://{bucket_name}",
            f"--project={project_id}",
            f"--member=serviceAccount:{sa_email}",
            "--role=roles/storage.objectAdmin",
            "--quiet",
        ],
        timeout=45,
    )
    return {
        "status": "granted" if bind_res["returncode"] == 0 else "failed",
        "hostname": hostname,
        "service_account": sa_email,
        "role": "roles/storage.objectAdmin",
        "bucket": f"gs://{bucket_name}",
        "returncode": bind_res["returncode"],
        "stderr": bind_res["stderr"][:400],
    }


def _merge_hana_global_ini_backup_section(
    ini_text: str, backup_params: dict[str, str]
) -> str:
    """Idempotently update ONLY the [backup] section keys in a HANA global.ini file, preserving all other sections and comments verbatim."""
    lines = ini_text.splitlines()
    out: list[str] = []
    in_backup = False
    saw_backup = False
    written_keys: set[str] = set()

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_backup:
                for k, v in backup_params.items():
                    if k not in written_keys:
                        out.append(f"{k} = {v}")
                        written_keys.add(k)
                in_backup = False
            if stripped.lower() == "[backup]":
                in_backup = True
                saw_backup = True
            out.append(line)
            continue

        if in_backup and "=" in line and not stripped.startswith(("#", ";")):
            key = line.split("=", maxsplit=1)[0].strip()
            if key in backup_params:
                out.append(f"{key} = {backup_params[key]}")
                written_keys.add(key)
                continue
        out.append(line)

    if in_backup:
        for k, v in backup_params.items():
            if k not in written_keys:
                out.append(f"{k} = {v}")
                written_keys.add(k)
    elif not saw_backup:
        if out and out[-1].strip():
            out.append("")
        out.append("[backup]")
        for k, v in backup_params.items():
            out.append(f"{k} = {v}")

    return "\n".join(out) + "\n"


def _build_hana_global_ini_primary_script(
    sid: str,
    hdbuserstore_key: str,
    global_ini_backup_section: dict[str, str],
) -> str:
    """Build a safe remote script that applies global.ini [backup] parameters via hdbsql WITH RECONFIGURE on the PRIMARY node and reads back M_INIFILE_CONTENTS."""
    sid_u = sid.strip().upper()
    key = hdbuserstore_key.strip()
    if not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    if not USERSTORE_RE.match(key):
        raise ValueError(f"Invalid hdbuserstore_key '{hdbuserstore_key}'.")

    sql_lines: list[str] = []
    for param_k, param_v in global_ini_backup_section.items():
        if not _SAFE_INI_KEY_RE.match(param_k):
            raise ValueError(f"Unsafe global.ini key '{param_k}'.")
        if not _SAFE_INI_VAL_RE.match(param_v):
            raise ValueError(f"Unsafe global.ini value '{param_v}'.")
        sql_lines.append(
            f"ALTER SYSTEM ALTER CONFIGURATION ('global.ini', 'SYSTEM') "
            f"SET ('backup', '{param_k}') = '{param_v}' WITH RECONFIGURE;"
        )

    verify_sql = (
        "SELECT SECTION, KEY, VALUE FROM M_INIFILE_CONTENTS "
        "WHERE FILE_NAME='global.ini' AND LAYER_NAME='SYSTEM' "
        "AND ((SECTION='backup' AND KEY IN ("
        + ",".join(f"'{k}'" for k in global_ini_backup_section)
        + ")) OR (SECTION='persistence' AND KEY IN ('basepath_logbackup','basepath_catalogbackup'))) "
        "ORDER BY SECTION, KEY;"
    )
    full_sql = "\n".join([*sql_lines, verify_sql]) + "\n"
    sql_b64 = base64.b64encode(full_sql.encode("utf-8")).decode("ascii")
    sid_lc = sid_u.lower()
    tmp_sql = f"/tmp/hana_backint_global_ini_{sid_u}_$$.sql"

    return (
        "set -eu; "
        f"printf '%s' {shlex.quote(sql_b64)} | base64 -d > {tmp_sql}; "
        f"chmod 0644 {tmp_sql}; "
        f"trap 'rm -f {tmp_sql}' EXIT; "
        f"if ! sudo -i -u {shlex.quote(sid_lc + 'adm')} hdbsql -U {shlex.quote(key)} -x -a -I {tmp_sql}; then "
        "  echo '---AVAILABLE_USERSTORE_KEYS---' >&2; "
        f"  sudo -i -u {shlex.quote(sid_lc + 'adm')} hdbuserstore list 2>/dev/null | awk '/^KEY / && $2 != \"FILE\" {{print $2}}' >&2 || true; "
        "  exit 1; "
        "fi"
    )


def _build_hana_global_ini_secondary_sync_script(
    sid: str,
    global_ini_backup_section: dict[str, str],
    hdbuserstore_key: str = "",
) -> str:
    """Build a safe remote script to sync the [backup] section in global.ini on an HA SECONDARY node so takeover preserves Backint settings, and verify hdbuserstore key parity for failover."""
    sid_u = sid.strip().upper()
    if not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    for param_k, param_v in global_ini_backup_section.items():
        if not _SAFE_INI_KEY_RE.match(param_k) or not _SAFE_INI_VAL_RE.match(param_v):
            raise ValueError(f"Unsafe global.ini entry '{param_k}={param_v}'.")
    key_clean = hdbuserstore_key.strip()
    if key_clean and not USERSTORE_RE.match(key_clean):
        raise ValueError(f"Invalid hdbuserstore_key '{hdbuserstore_key}'.")

    ini_path = f"/usr/sap/{sid_u}/SYS/global/hdb/custom/config/global.ini"
    payload = json.dumps(global_ini_backup_section, sort_keys=True)
    py_code = (
        "import json, pathlib, sys\n"
        f"ini_path = pathlib.Path({ini_path!r})\n"
        f"params = json.loads({payload!r})\n"
        "text = ini_path.read_text(encoding='utf-8')\n"
        "lines = text.splitlines()\n"
        "out, in_b, saw_b, written = [], False, False, set()\n"
        "for line in lines:\n"
        "    s = line.strip()\n"
        "    if s.startswith('[') and s.endswith(']'):\n"
        "        if in_b:\n"
        "            for k, v in params.items():\n"
        "                if k not in written:\n"
        "                    out.append(f'{k} = {v}')\n"
        "                    written.add(k)\n"
        "            in_b = False\n"
        "        if s.lower() == '[backup]':\n"
        "            in_b, saw_b = True, True\n"
        "        out.append(line)\n"
        "        continue\n"
        "    if in_b and '=' in line and not s.startswith(('#', ';')):\n"
        "        k = line.split('=', 1)[0].strip()\n"
        "        if k in params:\n"
        "            out.append(f'{k} = {params[k]}')\n"
        "            written.add(k)\n"
        "            continue\n"
        "    out.append(line)\n"
        "if in_b:\n"
        "    for k, v in params.items():\n"
        "        if k not in written:\n"
        "            out.append(f'{k} = {v}')\n"
        "elif not saw_b:\n"
        "    if out and out[-1].strip():\n"
        "        out.append('')\n"
        "    out.append('[backup]')\n"
        "    for k, v in params.items():\n"
        "        out.append(f'{k} = {v}')\n"
        "bak = ini_path.with_name('global.ini.pre_backint.bak')\n"
        "if not bak.exists():\n"
        "    bak.write_text(text, encoding='utf-8')\n"
        "ini_path.write_text('\\n'.join(out) + '\\n', encoding='utf-8')\n"
        "print('SYNCED_SECONDARY_GLOBAL_INI=' + str(ini_path))\n"
    )
    py_b64 = base64.b64encode(py_code.encode("utf-8")).decode("ascii")
    q_ini = shlex.quote(ini_path)
    q_bak = shlex.quote(f"{ini_path}.pre_backint.bak")
    key_check = ""
    if key_clean:
        sid_lc = sid_u.lower()
        q_key = shlex.quote(key_clean)
        key_check = (
            f"; if sudo -i -u {sid_lc}adm hdbuserstore list {q_key} >/dev/null 2>&1; "
            'then echo "USERSTORE_KEY_PRESENT=yes"; else echo "USERSTORE_KEY_PRESENT=no"; fi'
        )
    return (
        "set -eu; "
        f"sudo test -f {q_ini} || {{ echo 'ERROR: global.ini not found: {ini_path}' >&2; exit 1; }}; "
        f"printf '%s' {shlex.quote(py_b64)} | base64 -d | sudo python3 -; "
        f"if sudo test -f {q_bak}; then sudo chown --reference={q_bak} {q_ini}; sudo chmod --reference={q_bak} {q_ini}; fi; "
        f"sudo grep -A 10 '^\\[backup\\]' {q_ini} || true" + key_check
    )


def _parse_pubsub_topic_target(target: str, default_project: str) -> tuple[str, str]:
    """Parse 'projects/<proj>/topics/<topic>' or bare '<topic>' into (project, topic_name)."""
    cleaned = target.strip().rstrip("/")
    m = re.match(r"^projects/([^/]+)/topics/([^/]+)$", cleaned)
    if m:
        return m.group(1), m.group(2)
    return default_project, cleaned.rsplit("/", maxsplit=1)[-1]


def _build_pubsub_listener_deploy_script(
    project_id: str,
    subscription_path: str,
    sid: str,
) -> str:
    """Build an idempotent remote shell script that installs & starts the systemd Pub/Sub backup listener on a HANA VM."""
    sid_u = sid.strip().upper()
    if not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    sid_lc = sid_u.lower()
    service_name = f"sap-hana-backup-listener-{sid_lc}.service"
    unit_path = f"/etc/systemd/system/{service_name}"
    listener_dir = os.path.dirname(PUBSUB_BACKUP_LISTENER_PATH)
    py_b64 = base64.b64encode(
        build_pubsub_backup_listener_script().encode("utf-8")
    ).decode("ascii")
    unit_b64 = base64.b64encode(
        build_systemd_listener_unit(project_id, subscription_path, sid_u).encode(
            "utf-8"
        )
    ).decode("ascii")
    return "; ".join(
        [
            "set -eu",
            f"sudo mkdir -p {shlex.quote(listener_dir)} /var/log/google-cloud-sap-agent",
            f"printf '%s' {shlex.quote(py_b64)} | base64 -d | sudo tee {shlex.quote(PUBSUB_BACKUP_LISTENER_PATH)} >/dev/null",
            f"sudo chown root:root {shlex.quote(PUBSUB_BACKUP_LISTENER_PATH)}",
            f"sudo chmod 0750 {shlex.quote(PUBSUB_BACKUP_LISTENER_PATH)}",
            f"printf '%s' {shlex.quote(unit_b64)} | base64 -d | sudo tee {shlex.quote(unit_path)} >/dev/null",
            f"sudo chown root:root {shlex.quote(unit_path)}",
            f"sudo chmod 0644 {shlex.quote(unit_path)}",
            "sudo systemctl daemon-reload",
            f"sudo systemctl enable {shlex.quote(service_name)}",
            f"sudo systemctl restart {shlex.quote(service_name)}",
            f"sudo systemctl is-active {shlex.quote(service_name)}",
        ]
    )


def _provision_pubsub_trigger_infra_live(
    project_id: str,
    sid_u: str,
    scheduler_jobs: list[dict[str, Any]],
    staging_nodes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Ensure Pub/Sub topic, per-VM pull subscriptions, IAM bindings, and systemd listeners exist before creating Cloud Scheduler jobs."""
    pubsub_topics_seen: list[tuple[str, str]] = []
    for job in scheduler_jobs:
        if job.get("target_type") == "pubsub" and job.get("target"):
            pair = _parse_pubsub_topic_target(str(job["target"]), project_id)
            if pair not in pubsub_topics_seen:
                pubsub_topics_seen.append(pair)

    if not pubsub_topics_seen:
        return {
            "status": "not_applicable",
            "topics": [],
            "subscriptions": [],
            "listeners": [],
        }

    topic_results: list[dict[str, Any]] = []
    sub_results: list[dict[str, Any]] = []
    listener_results: list[dict[str, Any]] = []

    for topic_proj, topic_name in pubsub_topics_seen:
        t_res = _run_subprocess(
            [
                "gcloud",
                "pubsub",
                "topics",
                "create",
                topic_name,
                f"--project={topic_proj}",
                "--quiet",
            ],
            timeout=60,
        )
        t_exists = (
            t_res["returncode"] != 0 and "already exists" in t_res["stderr"].lower()
        )
        t_ok = t_res["returncode"] == 0 or t_exists
        topic_results.append(
            {
                "topic": f"projects/{topic_proj}/topics/{topic_name}",
                "status": "already_exists"
                if t_exists
                else ("created" if t_res["returncode"] == 0 else "failed"),
                "returncode": 0 if t_ok else t_res["returncode"],
                "stderr": "" if t_ok else t_res["stderr"][:600],
            }
        )
        if not t_ok:
            continue

        for node in staging_nodes:
            host = str(node["hostname"]).strip().lower()
            zone = str(node["zone"]).strip().lower()
            host_slug = re.sub(r"[^a-z0-9-]", "-", host).strip("-")
            sub_name = f"sap-hana-{sid_u.lower()}-{host_slug}-sub"
            sub_path = f"projects/{topic_proj}/subscriptions/{sub_name}"

            s_res = _run_subprocess(
                [
                    "gcloud",
                    "pubsub",
                    "subscriptions",
                    "create",
                    sub_name,
                    f"--project={topic_proj}",
                    f"--topic={topic_name}",
                    "--ack-deadline=600",
                    "--expiration-period=never",
                    "--message-retention-duration=1d",
                    "--quiet",
                ],
                timeout=60,
            )
            s_exists = (
                s_res["returncode"] != 0 and "already exists" in s_res["stderr"].lower()
            )
            s_ok = s_res["returncode"] == 0 or s_exists

            # Ensure VM service account can pull/ack from its subscription
            sa_res = _run_subprocess(
                [
                    "gcloud",
                    "compute",
                    "instances",
                    "describe",
                    host,
                    f"--zone={zone}",
                    f"--project={project_id}",
                    "--quiet",
                    "--format=value(serviceAccounts[0].email)",
                ],
                timeout=30,
            )
            sa_email = sa_res["stdout"].strip()
            iam_status = "skipped_no_sa"
            if s_ok and sa_email:
                iam_res = _run_subprocess(
                    [
                        "gcloud",
                        "pubsub",
                        "subscriptions",
                        "add-iam-policy-binding",
                        sub_name,
                        f"--project={topic_proj}",
                        f"--member=serviceAccount:{sa_email}",
                        "--role=roles/pubsub.subscriber",
                        "--quiet",
                    ],
                    timeout=45,
                )
                iam_status = (
                    "granted"
                    if iam_res["returncode"] == 0
                    else f"failed: {iam_res['stderr'][:200]}"
                )

            sub_results.append(
                {
                    "hostname": host,
                    "role": node["role"],
                    "subscription": sub_path,
                    "status": "already_exists"
                    if s_exists
                    else ("created" if s_res["returncode"] == 0 else "failed"),
                    "service_account": sa_email,
                    "pubsub_subscriber_iam": iam_status,
                    "returncode": 0 if s_ok else s_res["returncode"],
                    "stderr": "" if s_ok else s_res["stderr"][:600],
                }
            )

            if s_ok:
                if is_cloud_zero_ssh_mode():
                    listener_results.append(
                        {
                            "hostname": host,
                            "zone": zone,
                            "role": node["role"],
                            "service": "sap-backup-agent.service",
                            "subscription": sub_path,
                            "status": "managed_by_zero_ssh_os_config_agent",
                            "returncode": 0,
                            "stdout": "",
                            "stderr": "",
                        }
                    )
                else:
                    deploy_script = _build_pubsub_listener_deploy_script(
                        project_id=project_id,
                        subscription_path=sub_path,
                        sid=sid_u,
                    )
                    l_res = _run_subprocess(
                        _iap_ssh_argv(project_id, zone, host, deploy_script),
                        timeout=90,
                    )
                    listener_results.append(
                        {
                            "hostname": host,
                            "zone": zone,
                            "role": node["role"],
                            "service": f"sap-hana-backup-listener-{sid_u.lower()}.service",
                            "subscription": sub_path,
                            "status": "active"
                            if l_res["returncode"] == 0
                            else "failed",
                            "returncode": l_res["returncode"],
                            "stdout": l_res["stdout"][:400],
                            "stderr": _clean_ssh_stderr(l_res["stderr"], max_chars=800),
                        }
                    )

    all_ok = (
        all(r["returncode"] == 0 for r in topic_results)
        and all(r["returncode"] == 0 for r in sub_results)
        and len(listener_results) == len(staging_nodes) * len(pubsub_topics_seen)
        and all(r["returncode"] == 0 for r in listener_results)
    )
    return {
        "status": "applied" if all_ok else "partial_or_failed",
        "topics": topic_results,
        "subscriptions": sub_results,
        "listeners": listener_results,
    }


def _resolve_scheduler_action(payload: dict[str, Any]) -> str:
    """Resolve the allow-listed Zero-SSH VM agent action from a scheduler job payload."""
    explicit = str(payload.get("action") or "").strip()
    if explicit:
        return explicit
    bkind = str(payload.get("backup_kind") or "").strip().lower()
    if bkind == "hana_disk_snapshot":
        return "run_hana_disk_snapshot"
    if bkind.startswith("backint_full"):
        return "run_backint_full"
    if bkind.startswith("backint_log"):
        return "run_backint_log"
    if bkind.startswith("native_disk_gcs"):
        return "run_native_full_stage_gcs_purge"
    return "run_backint_full"


def _provision_pubsub_trigger_infra_zero_ssh(
    project_id: str,
    sid_u: str,
    scheduler_jobs: list[dict[str, Any]],
    staging_nodes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Verify/ensure Pub/Sub topic via REST API (zero gcloud CLI, zero SSH); VM pull subscriptions are OS Config managed."""
    pubsub_topics_seen: list[tuple[str, str]] = []
    for job in scheduler_jobs:
        if job.get("target_type") == "pubsub" and job.get("target"):
            pair = _parse_pubsub_topic_target(str(job["target"]), project_id)
            if pair not in pubsub_topics_seen:
                pubsub_topics_seen.append(pair)

    if not pubsub_topics_seen:
        return {
            "status": "not_applicable",
            "transport": "gcp_rest_api_zero_ssh",
            "topics": [],
            "subscriptions": [],
            "listeners": [],
        }

    try:
        session = _get_gcp_authorized_session()
    except Exception as exc:
        return {
            "status": "partial_or_failed",
            "transport": "gcp_rest_api_zero_ssh",
            "error": f"Failed to initialize authenticated GCP REST session: {exc}",
            "topics": [],
            "subscriptions": [],
            "listeners": [],
        }

    topic_results: list[dict[str, Any]] = []
    sub_results: list[dict[str, Any]] = []
    listener_results: list[dict[str, Any]] = []

    for topic_proj, topic_name in pubsub_topics_seen:
        topic_path = f"projects/{topic_proj}/topics/{topic_name}"
        topic_url = f"https://pubsub.googleapis.com/v1/{topic_path}"
        t_ok = False
        t_status = "failed"
        t_rc = 1
        t_err = ""
        try:
            get_resp = session.get(topic_url, timeout=20)
            if get_resp.status_code == 200:
                t_ok = True
                t_status = "already_exists"
                t_rc = 0
            elif get_resp.status_code == 404:
                put_resp = session.put(topic_url, json={}, timeout=20)
                if put_resp.status_code in {200, 409}:
                    t_ok = True
                    t_status = (
                        "created" if put_resp.status_code == 200 else "already_exists"
                    )
                    t_rc = 0
                else:
                    t_rc = put_resp.status_code
                    hint = (
                        " Grant roles/pubsub.editor to the runtime service account."
                        if put_resp.status_code == 403
                        else ""
                    )
                    t_err = (
                        f"Pub/Sub topic create HTTP {put_resp.status_code}: "
                        f"{(put_resp.text or '')[:300]}{hint}"
                    )
            else:
                t_rc = get_resp.status_code
                hint = (
                    " Grant roles/pubsub.editor (or roles/pubsub.viewer) to the runtime service account."
                    if get_resp.status_code == 403
                    else ""
                )
                t_err = (
                    f"Pub/Sub topic check HTTP {get_resp.status_code}: "
                    f"{(get_resp.text or '')[:300]}{hint}"
                )
        except Exception as exc:
            t_err = f"Pub/Sub REST error: {type(exc).__name__}: {str(exc)[:300]}"

        topic_results.append(
            {
                "topic": topic_path,
                "status": t_status,
                "returncode": t_rc,
                "stderr": t_err,
            }
        )

        # Zero-SSH outbound VM agents share the OS Config managed pull subscription
        shared_sub_name = f"{topic_name}-vm-pull"
        shared_sub_path = f"projects/{topic_proj}/subscriptions/{shared_sub_name}"
        shared_sub_status = "managed_by_zero_ssh_os_config_agent"
        if t_ok:
            try:
                sub_resp = session.get(
                    f"https://pubsub.googleapis.com/v1/{shared_sub_path}",
                    timeout=15,
                )
                if sub_resp.status_code == 200:
                    shared_sub_status = "already_exists"
            except Exception:
                pass
        sub_results.append(
            {
                "subscription": shared_sub_path,
                "status": shared_sub_status,
                "returncode": 0 if t_ok else t_rc,
                "note": (
                    "Zero-SSH outbound VM agent (sap-backup-agent.service via OS Config) "
                    "polls this subscription and enforces runtime HSR primary verification."
                ),
            }
        )

        for node in staging_nodes:
            host = str(node.get("hostname", "")).strip().lower()
            zone = str(node.get("zone", "")).strip().lower()
            listener_results.append(
                {
                    "hostname": host,
                    "zone": zone,
                    "role": node.get("role", "PRIMARY"),
                    "service": "sap-backup-agent.service",
                    "subscription": shared_sub_path,
                    "status": "managed_by_zero_ssh_os_config_agent",
                    "returncode": 0,
                }
            )

    all_ok = bool(topic_results) and all(r["returncode"] == 0 for r in topic_results)
    return {
        "status": "applied" if all_ok else "partial_or_failed",
        "transport": "gcp_rest_api_zero_ssh",
        "topics": topic_results,
        "subscriptions": sub_results,
        "listeners": listener_results,
    }


def _apply_cloud_scheduler_jobs_zero_ssh(
    project_id: str,
    region: str,
    scheduler_jobs: list[dict[str, Any]],
    *,
    sid_u: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Create/update active Cloud Scheduler jobs and prune stale managed jobs from previous strategies via REST API (zero gcloud CLI)."""
    if not scheduler_jobs and not sid_u:
        return [], []
    try:
        session = _get_gcp_authorized_session()
    except Exception as exc:
        return (
            [
                {
                    "job_name": str(j.get("job_name", "")),
                    "action": "create",
                    "status": "failed",
                    "returncode": 1,
                    "stderr": f"GCP REST session error: {exc}",
                }
                for j in scheduler_jobs
            ],
            [],
        )

    parent_url = (
        f"https://cloudscheduler.googleapis.com/v1/"
        f"projects/{project_id}/locations/{region}/jobs"
    )
    outputs: list[dict[str, Any]] = []
    for job in scheduler_jobs:
        job_name = str(job["job_name"])
        job_path = f"projects/{project_id}/locations/{region}/jobs/{job_name}"
        raw_payload = dict(job.get("payload") or {})
        # Enforce Zero-hdbuserstore in Cloud Scheduler Pub/Sub payloads
        clean_payload = {
            k: v for k, v in raw_payload.items() if k != "hdbuserstore_key"
        }
        action_name = _resolve_scheduler_action(clean_payload)
        clean_payload["action"] = action_name
        clean_payload.setdefault("auth_mode", "secret_manager_zero_hdbuserstore")

        encoded_body = base64.b64encode(
            json.dumps(clean_payload).encode("utf-8")
        ).decode("ascii")
        job_body: dict[str, Any] = {
            "name": job_path,
            "description": str(job.get("description", ""))[:500],
            "schedule": str(job["schedule"]),
            "timeZone": str(job.get("time_zone") or "UTC"),
        }
        if job.get("target_type") == "pubsub":
            t_proj, t_name = _parse_pubsub_topic_target(
                str(job["target"]), project_id
            )
            target_resolved = f"projects/{t_proj}/topics/{t_name}"
            job_body["pubsubTarget"] = {
                "topicName": target_resolved,
                "data": encoded_body,
                "attributes": {
                    "sid": str(clean_payload.get("sid", "")),
                    "action": action_name,
                    "source": "cloud_scheduler_zero_ssh",
                },
            }
            update_mask = "description,schedule,timeZone,pubsubTarget"
        else:
            target_resolved = str(job["target"])
            job_body["httpTarget"] = {
                "uri": target_resolved,
                "httpMethod": "POST",
                "body": encoded_body,
                "headers": {"Content-Type": "application/json"},
            }
            update_mask = "description,schedule,timeZone,httpTarget"

        action = "create"
        try:
            resp = session.post(parent_url, json=job_body, timeout=30)
            if resp.status_code == 409:
                action = "update"
                resp = session.patch(
                    f"https://cloudscheduler.googleapis.com/v1/{job_path}",
                    params={"updateMask": update_mask},
                    json=job_body,
                    timeout=30,
                )
            ok = resp.status_code == 200
            err_msg = ""
            if not ok:
                hint = (
                    " Grant roles/cloudscheduler.admin to the runtime service account."
                    if resp.status_code == 403
                    else ""
                )
                err_msg = (
                    f"Cloud Scheduler REST HTTP {resp.status_code}: "
                    f"{(resp.text or '')[:400]}{hint}"
                )
            outputs.append(
                {
                    "job_name": job_name,
                    "action": action,
                    "schedule": job["schedule"],
                    "time_zone": job.get("time_zone", "UTC"),
                    "target": target_resolved,
                    "vm_agent_action": action_name,
                    "status": "applied" if ok else "failed",
                    "returncode": 0 if ok else resp.status_code,
                    "stderr": err_msg,
                }
            )
        except Exception as exc:
            outputs.append(
                {
                    "job_name": job_name,
                    "action": action,
                    "schedule": job["schedule"],
                    "time_zone": job.get("time_zone", "UTC"),
                    "target": target_resolved,
                    "vm_agent_action": action_name,
                    "status": "failed",
                    "returncode": 1,
                    "stderr": f"Cloud Scheduler REST error: {type(exc).__name__}: {str(exc)[:400]}",
                }
            )

    # Reconcile/prune stale managed Cloud Scheduler jobs belonging to this SID from prior backup strategies
    # (e.g., removing `sap-hana-ha7-daily-backint-full` when switching from Option A -> Option B).
    deleted_stale: list[dict[str, Any]] = []
    if sid_u:
        desired_names = {str(j["job_name"]) for j in scheduler_jobs}
        stale_candidates = managed_scheduler_job_names_for_sid(sid_u) - desired_names
        if stale_candidates:
            try:
                list_resp = session.get(parent_url, timeout=20)
                if list_resp.status_code == 200:
                    existing_jobs = (list_resp.json() or {}).get("jobs") or []
                    for ej in existing_jobs:
                        full_name = str(ej.get("name") or "")
                        short_name = full_name.rsplit("/", maxsplit=1)[-1]
                        if short_name not in stale_candidates:
                            continue
                        del_fn = getattr(session, "delete", None)
                        if not callable(del_fn):
                            continue
                        del_resp = del_fn(
                            f"https://cloudscheduler.googleapis.com/v1/{full_name}",
                            timeout=20,
                        )
                        del_ok = del_resp.status_code in {200, 204, 404}
                        deleted_stale.append(
                            {
                                "job_name": short_name,
                                "action": "delete_stale",
                                "status": "deleted" if del_ok else "failed",
                                "returncode": 0 if del_ok else del_resp.status_code,
                                "stderr": ""
                                if del_ok
                                else f"Delete HTTP {del_resp.status_code}: {(del_resp.text or '')[:300]}",
                            }
                        )
            except Exception as exc:
                deleted_stale.append(
                    {
                        "job_name": f"{sid_u.lower()}-stale-reconcile",
                        "action": "list_stale",
                        "status": "warning",
                        "returncode": 0,
                        "stderr": f"Stale job check warning: {type(exc).__name__}",
                    }
                )
    return outputs, deleted_stale


def _apply_log_based_metrics_zero_ssh(
    project_id: str,
    metrics: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Create or update Cloud Logging log-based metrics via authenticated REST API (zero gcloud CLI)."""
    if not metrics:
        return []
    try:
        session = _get_gcp_authorized_session()
    except Exception as exc:
        return [
            {
                "resource": f"metric:{m.get('name', '')}",
                "action": "create",
                "status": "failed",
                "returncode": 1,
                "stderr": f"GCP REST session error: {exc}",
            }
            for m in metrics
        ]

    base_url = f"https://logging.googleapis.com/v2/projects/{project_id}/metrics"
    outputs: list[dict[str, Any]] = []
    for metric in metrics:
        m_name = str(metric["name"])
        body = {
            "name": m_name,
            "description": str(metric.get("description", "")),
            "filter": str(metric["filter"]),
        }
        action = "create"
        try:
            resp = session.post(base_url, json=body, timeout=30)
            if resp.status_code == 409:
                action = "update"
                resp = session.put(f"{base_url}/{m_name}", json=body, timeout=30)
            ok = resp.status_code == 200
            err_msg = ""
            if not ok:
                hint = (
                    " Grant roles/logging.configWriter to the runtime service account."
                    if resp.status_code == 403
                    else ""
                )
                err_msg = (
                    f"Cloud Logging Metrics REST HTTP {resp.status_code}: "
                    f"{(resp.text or '')[:400]}{hint}"
                )
            outputs.append(
                {
                    "resource": f"metric:{m_name}",
                    "action": action,
                    "status": "applied" if ok else "failed",
                    "returncode": 0 if ok else resp.status_code,
                    "stderr": err_msg,
                }
            )
        except Exception as exc:
            outputs.append(
                {
                    "resource": f"metric:{m_name}",
                    "action": action,
                    "status": "failed",
                    "returncode": 1,
                    "stderr": f"Cloud Logging Metrics REST error: {type(exc).__name__}: {str(exc)[:400]}",
                }
            )
    return outputs


def _apply_cloud_monitoring_alerts_live(
    project_id: str,
    alert_notification_channel: str,
    alert_policies: list[dict[str, Any]],
) -> dict[str, Any]:
    """Create/reuse the Cloud Monitoring notification channel and create/update alert policies live."""
    try:
        from google.cloud import monitoring_v3
    except Exception as exc:
        return {
            "status": "failed",
            "error": f"google-cloud-monitoring import error: {exc}",
        }

    project_name = f"projects/{project_id}"
    resolved_channels: list[str] = []
    channel_info: dict[str, Any] = {"configured": False}

    target = alert_notification_channel.strip()
    if target.startswith("projects/"):
        resolved_channels.append(target)
        channel_info = {"configured": True, "action": "reused_resource", "name": target}
    elif "@" in target:
        try:
            nc_client = monitoring_v3.NotificationChannelServiceClient()
            existing_name = ""
            for ch in nc_client.list_notification_channels(name=project_name):
                if (
                    ch.type_ == "email"
                    and ch.labels.get("email_address", "").lower() == target.lower()
                ):
                    existing_name = ch.name
                    break
            if existing_name:
                resolved_channels.append(existing_name)
                channel_info = {
                    "configured": True,
                    "action": "reused",
                    "email": target,
                    "name": existing_name,
                }
            else:
                created = nc_client.create_notification_channel(
                    name=project_name,
                    notification_channel=monitoring_v3.NotificationChannel(
                        type_="email",
                        display_name=f"SAP HANA Backup Alerts ({target})",
                        labels={"email_address": target},
                        enabled=True,
                    ),
                )
                resolved_channels.append(created.name)
                channel_info = {
                    "configured": True,
                    "action": "created",
                    "email": target,
                    "name": created.name,
                }
        except Exception as exc:
            channel_info = {
                "configured": False,
                "email": target,
                "error": str(exc)[:400],
            }

    policy_results: list[dict[str, Any]] = []
    try:
        ap_client = monitoring_v3.AlertPolicyServiceClient()
        existing_by_name = {
            p.display_name: p for p in ap_client.list_alert_policies(name=project_name)
        }
        for spec in alert_policies:
            cond_objs: list[monitoring_v3.AlertPolicy.Condition] = []
            has_log_match = False
            for cond in spec["conditions"]:
                if "condition_matched_log" in cond:
                    has_log_match = True
                    ml = cond["condition_matched_log"]
                    cond_objs.append(
                        monitoring_v3.AlertPolicy.Condition(
                            display_name=cond["display_name"],
                            condition_matched_log=monitoring_v3.AlertPolicy.Condition.LogMatch(
                                filter=ml["filter"],
                                label_extractors=dict(ml.get("label_extractors") or {}),
                            ),
                        )
                    )
                else:
                    ct = cond["condition_threshold"]
                    aggs = [
                        monitoring_v3.Aggregation(
                            alignment_period={
                                "seconds": int(
                                    str(a["alignment_period"]).rstrip("s") or 60
                                )
                            },
                            per_series_aligner=getattr(
                                monitoring_v3.Aggregation.Aligner,
                                a["per_series_aligner"],
                                monitoring_v3.Aggregation.Aligner.ALIGN_COUNT,
                            ),
                        )
                        for a in ct.get("aggregations", [])
                    ]
                    cond_objs.append(
                        monitoring_v3.AlertPolicy.Condition(
                            display_name=cond["display_name"],
                            condition_threshold=monitoring_v3.AlertPolicy.Condition.MetricThreshold(
                                filter=ct["filter"],
                                comparison=getattr(
                                    monitoring_v3.ComparisonType,
                                    ct["comparison"],
                                    monitoring_v3.ComparisonType.COMPARISON_GT,
                                ),
                                threshold_value=float(ct["threshold_value"]),
                                duration={
                                    "seconds": int(
                                        str(ct.get("duration", "0s")).rstrip("s") or 0
                                    )
                                },
                                aggregations=aggs,
                            ),
                        )
                    )

            alert_strategy_obj = None
            strat_spec = spec.get("alert_strategy")
            if has_log_match or strat_spec:
                strat_spec = strat_spec or {}
                rate_s = int(
                    str(
                        (strat_spec.get("notification_rate_limit") or {}).get(
                            "period", "300s"
                        )
                    ).rstrip("s")
                    or 300
                )
                auto_close_s = int(
                    str(strat_spec.get("auto_close", "1800s")).rstrip("s") or 1800
                )
                alert_strategy_obj = monitoring_v3.AlertPolicy.AlertStrategy(
                    notification_rate_limit=monitoring_v3.AlertPolicy.AlertStrategy.NotificationRateLimit(
                        period={"seconds": max(300, rate_s)}
                    ),
                    auto_close={"seconds": max(1800, auto_close_s)},
                )

            policy_kwargs: dict[str, Any] = {
                "display_name": spec["display_name"],
                "combiner": monitoring_v3.AlertPolicy.ConditionCombinerType.OR,
                "enabled": True,
                "notification_channels": resolved_channels,
                "conditions": cond_objs,
                "documentation": monitoring_v3.AlertPolicy.Documentation(
                    mime_type=spec["documentation"]["mime_type"],
                    content=spec["documentation"]["content"],
                ),
            }
            if alert_strategy_obj is not None:
                policy_kwargs["alert_strategy"] = alert_strategy_obj
            policy_obj = monitoring_v3.AlertPolicy(**policy_kwargs)

            if spec["display_name"] in existing_by_name:
                existing_pol = existing_by_name[spec["display_name"]]
                policy_obj.name = existing_pol.name
                try:
                    updated = ap_client.update_alert_policy(alert_policy=policy_obj)
                    policy_results.append(
                        {
                            "display_name": spec["display_name"],
                            "action": "updated",
                            "status": "applied",
                            "name": updated.name,
                        }
                    )
                except Exception:
                    # Cloud Monitoring disallows mutating metric-threshold -> log-match in-place; recreate cleanly
                    ap_client.delete_alert_policy(name=existing_pol.name)
                    policy_obj.name = ""
                    recreated = ap_client.create_alert_policy(
                        name=project_name, alert_policy=policy_obj
                    )
                    policy_results.append(
                        {
                            "display_name": spec["display_name"],
                            "action": "recreated",
                            "status": "applied",
                            "name": recreated.name,
                        }
                    )
            else:
                created = ap_client.create_alert_policy(
                    name=project_name, alert_policy=policy_obj
                )
                policy_results.append(
                    {
                        "display_name": spec["display_name"],
                        "action": "created",
                        "status": "applied",
                        "name": created.name,
                    }
                )
    except Exception as exc:
        err_txt = str(exc)[:460]
        if "403" in err_txt or "permission" in err_txt.lower():
            err_txt += (
                " Grant roles/monitoring.alertPolicyEditor and "
                "roles/monitoring.notificationChannelEditor to the runtime service account."
            )
        policy_results.append({"status": "failed", "error": err_txt})

    all_ok = bool(policy_results) and all(
        r.get("status") == "applied" for r in policy_results
    )
    return {
        "status": "applied" if all_ok else "partial_or_failed",
        "notification_channel": channel_info,
        "policies": policy_results,
    }


def _run_subprocess(args: list[str], timeout: int = 45) -> dict[str, Any]:
    """Run an external CLI command safely using an explicit argument array (shell=False)."""
    if args and (
        os.path.basename(args[0]) == "ssh"
        or (
            len(args) >= 3
            and args[0] == "gcloud"
            and args[1] == "compute"
            and args[2] == "ssh"
        )
    ):
        assert_iap_ssh_permitted("tools._run_subprocess(ssh)")
    env = os.environ.copy()
    env["CLOUDSDK_CORE_DISABLE_PROMPTS"] = "1"
    try:
        proc = subprocess.run(
            args,
            shell=False,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        return {
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "command": args,
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": str(exc),
            "command": args,
        }


_DEFAULT_RUN_SUBPROCESS = _run_subprocess


def _run_fast_iap_ssh(
    gcp_project_id: str,
    zone: str,
    vm_hostname: str,
    remote_cmd: str,
    timeout: int = 45,
) -> dict[str, Any]:
    """Run remote_cmd over multiplexed IAP SSH in live mode, or _run_subprocess when mocked in tests."""
    assert_iap_ssh_permitted("_run_fast_iap_ssh")
    if _run_subprocess is not _DEFAULT_RUN_SUBPROCESS:
        return _run_subprocess(
            _iap_ssh_argv(gcp_project_id, zone, vm_hostname, remote_cmd),
            timeout=timeout,
        )
    return IAP_SSH_MUX_POOL.run_command(
        gcp_project_id, zone, vm_hostname, remote_cmd, timeout=timeout
    )


def _iap_ssh_argv(
    gcp_project_id: str,
    zone: str,
    vm_hostname: str,
    remote_cmd: str,
) -> list[str]:
    """Build a safe gcloud IAP SSH argv list."""
    return [
        "gcloud",
        "compute",
        "ssh",
        vm_hostname,
        f"--zone={zone}",
        f"--project={gcp_project_id}",
        "--tunnel-through-iap",
        "--quiet",
        "--ssh-flag=-oBatchMode=yes",
        "--ssh-flag=-oConnectTimeout=20",
        "--command",
        remote_cmd,
    ]


def _resolve_vm_metadata_live(
    gcp_project_id: str, hostnames: list[str]
) -> tuple[dict[str, dict[str, Any]], str | None, list[str]]:
    """Auto-resolve GCE VM zones and attached disks from GCP Compute Engine."""
    wanted = {h.strip().lower() for h in hostnames if h.strip()}
    resolved: dict[str, dict[str, Any]] = {}
    all_vm_names: list[str] = []
    if is_cloud_zero_ssh_mode():
        items, rest_err = list_gce_instances_zero_ssh(gcp_project_id, timeout_s=25)
        if rest_err:
            return resolved, rest_err, all_vm_names
    else:
        cmd = [
            "gcloud",
            "compute",
            "instances",
            "list",
            f"--project={gcp_project_id}",
            "--quiet",
            "--format=json(name,zone,disks)",
        ]
        res = _run_subprocess(cmd, timeout=30)
        if res["returncode"] != 0:
            err_text = (
                res["stderr"] or res["stdout"] or f"exit code {res['returncode']}"
            )
            if any(
                tok in err_text.lower()
                for tok in (
                    "reauthentication",
                    "reauth",
                    "refresh",
                    "not logged in",
                    "rapt",
                )
            ):
                return (
                    resolved,
                    "gcloud CLI session requires reauthentication. Run `gcloud auth login` "
                    "(or `gcloud auth login --no-launch-browser`) on this machine and retry. "
                    f"Details: {err_text[:300]}",
                    all_vm_names,
                )
            return (
                resolved,
                f"gcloud compute instances list failed for project '{gcp_project_id}': {err_text[:400]}",
                all_vm_names,
            )
        if not res["stdout"]:
            return resolved, None, all_vm_names
        try:
            items = json.loads(res["stdout"])
        except json.JSONDecodeError as exc:
            return (
                resolved,
                f"Failed to parse gcloud instances output: {exc}",
                all_vm_names,
            )
    for item in items:
        name = str(item.get("name", "")).lower()
        if name:
            all_vm_names.append(name)
        if name not in wanted:
            continue
        zone_url = str(item.get("zone", ""))
        zone = zone_url.rsplit("/", maxsplit=1)[-1] if zone_url else ""
        disks: list[str] = []
        for d in item.get("disks", []):
            src = str(d.get("source", ""))
            dname = src.rsplit("/", maxsplit=1)[-1] if src else ""
            if (
                dname
                and not d.get("boot")
                and ("data" in dname.lower() or "hana" in dname.lower())
            ):
                disks.append(dname.lower())
        if name and zone:
            resolved[name] = {"zone": zone, "data_disks": disks}
    return resolved, None, sorted(all_vm_names)


def _infer_mock_sid(vm_hostname: str) -> str:
    """Infer a realistic 3-char SAP SID from a VM hostname for dry-run fixtures."""
    tokens = re.split(r"[-_.]", vm_hostname.lower())
    for tok in tokens:
        if len(tok) == 3 and tok.isalpha() and tok not in {"sap", "gcp", "gce", "dbs"}:
            return tok.upper()
    return "PRD"


def _parse_live_discovery_output(
    stdout: str,
) -> tuple[str, list[str], list[dict[str, Any]]]:
    """Parse structured key=value lines emitted by _LIVE_HANA_DISCOVERY_SCRIPT."""
    agent_version = "unknown"
    data_disks: list[str] = []
    instances: list[dict[str, Any]] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line.startswith("AGENT_VERSION="):
            val = line.split("=", maxsplit=1)[1].strip()
            if val:
                agent_version = val[:64]
        elif line.startswith("DATA_DISKS="):
            raw_disks = line.split("=", maxsplit=1)[1]
            data_disks = [d.strip().lower() for d in raw_disks.split(",") if d.strip()]
        elif line.startswith("HANA_INSTANCE|"):
            fields: dict[str, str] = {}
            for seg in line.split("|")[1:]:
                if "=" in seg:
                    k, v = seg.split("=", maxsplit=1)
                    fields[k.strip()] = v.strip()
            sid = fields.get("SID", "").upper()
            if SID_RE.match(sid):
                raw_tenants = [
                    t.strip().upper()
                    for t in fields.get("TENANTS", "").split(",")
                    if t.strip()
                ]
                tenants = list(dict.fromkeys(["SYSTEMDB", *raw_tenants]))
                raw_keys = [
                    k.strip()
                    for k in fields.get("USERSTORE_KEYS", "").split(",")
                    if k.strip()
                    and k.strip().upper() != "FILE"
                    and USERSTORE_RE.match(k.strip())
                ]
                instances.append(
                    {
                        "sid": sid,
                        "instance_number": fields.get("INST", "00").zfill(2),
                        "hsr_mode": fields.get("HSR_MODE", "none").lower(),
                        "tenants": tenants,
                        "userstore_keys": list(dict.fromkeys(raw_keys)),
                    }
                )
    return agent_version, data_disks, instances


def _validate_basic_target(
    sid: str, gcp_project_id: str, vm_hostname: str, zone: str
) -> tuple[str, str, str, str]:
    sid_u = sid.strip().upper()
    proj = gcp_project_id.strip()
    host = vm_hostname.strip().lower()
    z = zone.strip().lower()
    if not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    if not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid GCP project ID '{gcp_project_id}'.")
    if not HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid VM hostname '{vm_hostname}'.")
    if not ZONE_RE.match(z):
        raise ValueError(f"Invalid GCP zone '{zone}'.")
    return sid_u, proj, host, z


def discover_hana_topology(
    gcp_project_id: str,
    vm_hostname: str,
    secondary_vm_hostname: str,
    dry_run: bool,
    mock_cluster_state: str,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Log into the SAP HANA VM(s) via IAP SSH using ONLY GCP Project ID and VM hostname(s) to auto-discover all installed HANA SIDs, tenant databases, /hana/data disks, zones, and Primary vs. Secondary roles from HSR status.

    Args:
        gcp_project_id: Target GCP project ID (e.g., 'sap-prod-123').
        vm_hostname: Primary or first SAP HANA VM hostname (e.g., 'hana-prd-01').
        secondary_vm_hostname: Optional secondary HA VM hostname (pass '' if standalone).
        dry_run: False (default) to auto-resolve zones via GCE API and probe live VMs via IAP SSH; True only when user explicitly requests dry-run / mock simulation.
        mock_cluster_state: Dry-run scenario: 'healthy' (default), 'failover' (secondary VM is HSR primary), 'multi_sid_host' (2 SIDs installed on the same VM pair), 'split_brain', or 'unknown'. Pass 'healthy' for normal discovery.

    Returns:
        dict with all auto-discovered SAP HANA SIDs, tenants (SYSTEMDB + tenant DBs), HSR primary/secondary roles, zones, disks, and IAP discovery command preview.
    """
    proj = gcp_project_id.strip()
    host = vm_hostname.strip().lower()
    sec_host = secondary_vm_hostname.strip().lower()
    if not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "error": f"Invalid GCP project ID '{gcp_project_id}'.",
        }
    if not HOSTNAME_RE.match(host):
        return {"status": "error", "error": f"Invalid VM hostname '{vm_hostname}'."}
    if sec_host and not HOSTNAME_RE.match(sec_host):
        return {
            "status": "error",
            "error": f"Invalid secondary_vm_hostname '{secondary_vm_hostname}'.",
        }

    is_ha = bool(sec_host)
    scenario = (mock_cluster_state or "healthy").strip().lower()
    discovered: list[TopologyResult] = []
    iap_preview: list[list[str]] = []

    if dry_run:
        z_primary = "us-central1-a"
        z_secondary = "us-central1-b"
        iap_preview.append(
            _iap_ssh_argv(
                proj, z_primary, host, "<read-only-hana-sid-tenant-hsr-discovery>"
            )
        )
        if is_ha:
            iap_preview.append(
                _iap_ssh_argv(
                    proj,
                    z_secondary,
                    sec_host,
                    "<read-only-hana-sid-tenant-hsr-discovery>",
                )
            )

        inferred_sid = _infer_mock_sid(host)
        if scenario == "multi_sid_host":
            specs = [
                (inferred_sid, "00", ["SYSTEMDB", inferred_sid, "FIN"]),
                ("BIW", "10", ["SYSTEMDB", "BIW"]),
            ]
        else:
            default_tenants = (
                ["SYSTEMDB", inferred_sid, "FIN"]
                if is_ha
                else ["SYSTEMDB", inferred_sid]
            )
            specs = [(inferred_sid, "00", default_tenants)]

        for sid_u, inst_num, tenants in specs:
            disk_name = f"hana-{sid_u.lower()}-data"
            if is_ha and scenario == "failover":
                topo = TopologyResult(
                    sid=sid_u,
                    gcp_project_id=proj,
                    instance_number=inst_num,
                    tenants=tenants,
                    deployment_type="HA",
                    cluster_health="HEALTHY",
                    hsr_mode="sync",
                    hsr_status="ACTIVE",
                    primary_node=sec_host,
                    primary_zone=z_secondary,
                    secondary_nodes=[{"hostname": host, "zone": z_primary}],
                    hana_data_disks=[disk_name],
                    sap_agent_version="3.8.0",
                    source="mock_fixture",
                    diagnostics=[
                        f"IAP auto-discovery (fixture): SID {sid_u} (HDB{inst_num}), tenants={tenants}.",
                        f"HSR status ACTIVE (sync): {sec_host} is PRIMARY; {host} is SECONDARY.",
                    ],
                )
            elif is_ha and scenario == "split_brain":
                topo = TopologyResult(
                    sid=sid_u,
                    gcp_project_id=proj,
                    instance_number=inst_num,
                    tenants=tenants,
                    deployment_type="HA",
                    cluster_health="SPLIT_BRAIN",
                    hsr_mode="primary",
                    hsr_status="SPLIT_BRAIN",
                    primary_node="",
                    primary_zone="",
                    secondary_nodes=[
                        {"hostname": host, "zone": z_primary},
                        {"hostname": sec_host, "zone": z_secondary},
                    ],
                    hana_data_disks=[disk_name],
                    sap_agent_version="3.8.0",
                    source="mock_fixture",
                    diagnostics=[
                        f"CRITICAL: Both {host} and {sec_host} report HSR mode=primary for SID {sid_u} (SPLIT_BRAIN).",
                        "Abort backup configuration until Pacemaker/HSR state is resolved.",
                    ],
                )
            elif scenario == "unknown":
                topo = TopologyResult(
                    sid=sid_u,
                    gcp_project_id=proj,
                    instance_number=inst_num,
                    tenants=tenants,
                    deployment_type="HA" if is_ha else "STANDALONE",
                    cluster_health="UNKNOWN",
                    hsr_mode="unknown",
                    hsr_status="UNKNOWN",
                    primary_node="",
                    primary_zone="",
                    secondary_nodes=[{"hostname": sec_host, "zone": z_secondary}]
                    if is_ha
                    else [],
                    hana_data_disks=[disk_name],
                    sap_agent_version="unknown",
                    source="mock_fixture",
                    diagnostics=[
                        f"Unable to determine HSR status on {host} for SID {sid_u}."
                    ],
                )
            else:
                topo = TopologyResult(
                    sid=sid_u,
                    gcp_project_id=proj,
                    instance_number=inst_num,
                    tenants=tenants,
                    deployment_type="HA" if is_ha else "STANDALONE",
                    cluster_health="HEALTHY",
                    hsr_mode="sync" if is_ha else "none",
                    hsr_status="ACTIVE" if is_ha else "STANDALONE",
                    primary_node=host,
                    primary_zone=z_primary,
                    secondary_nodes=[{"hostname": sec_host, "zone": z_secondary}]
                    if is_ha
                    else [],
                    hana_data_disks=[disk_name],
                    sap_agent_version="3.8.0",
                    source="mock_fixture",
                    diagnostics=[
                        f"IAP auto-discovery (fixture): SID {sid_u} (HDB{inst_num}), tenants={tenants}.",
                        (
                            f"HSR status ACTIVE (sync): {host} is PRIMARY; {sec_host} is SECONDARY."
                            if is_ha
                            else f"Standalone HANA instance healthy: {host} is active PRIMARY."
                        ),
                    ],
                )
            discovered.append(topo)
    elif is_cloud_zero_ssh_mode():
        # Zero-SSH Cloud Mode: prefer Outbound Telemetry Hub (zero inbound ports!) first,
        # falling back to private-VPC TLS SQL only if telemetry has no matching VM AND fallback is enabled.
        wanted_hosts = {h for h in (host, sec_host) if h}
        tel = fetch_fleet_telemetry_from_cloud_logging(
            gcp_project_id=proj,
            sid_filter="",
        )
        if tel.get("status") == "success" and tel.get("records_by_sid"):
            tel_fleet = build_fleet_discovery_from_telemetry(tel)
            for topo_dict in tel_fleet.get("discovered_sids") or []:
                topo_obj = TopologyResult.model_validate(topo_dict)
                topo_hosts = {topo_obj.primary_node.lower()} | {
                    str(s.get("hostname", "")).lower() for s in topo_obj.secondary_nodes
                }
                if topo_hosts & wanted_hosts:
                    discovered.append(topo_obj)

        if not discovered and is_direct_tls_fallback_enabled():
            z_fleet = discover_sap_hana_fleet_zero_ssh(
                gcp_project_id=proj, sid_filter=""
            )
            if z_fleet.get("status") != "success":
                return {
                    "status": "error",
                    "error": str(
                        z_fleet.get("error")
                        or f"Zero-SSH HANA topology discovery failed for '{host}' in project '{proj}'."
                    ),
                    "action_required": (
                        "STOP and report this live Zero-SSH discovery error to the user. "
                        "Do NOT retry with dry_run=True."
                    ),
                }
            for topo_dict in z_fleet.get("discovered_sids") or []:
                topo_obj = TopologyResult.model_validate(topo_dict)
                topo_hosts = {topo_obj.primary_node.lower()} | {
                    str(s.get("hostname", "")).lower() for s in topo_obj.secondary_nodes
                }
                if topo_hosts & wanted_hosts:
                    discovered.append(topo_obj)

        if not discovered:
            return {
                "status": "error",
                "error": (
                    f"No SAP HANA topology matched VM '{host}' in project '{proj}' via Zero-SSH Telemetry Hub. "
                    "Verify the outbound VM telemetry collector (`sap-backup-agent`) is running and reporting to Cloud Logging."
                ),
            }
    else:
        # Live discovery: auto-resolve zones via GCE API, then IAP SSH into every VM
        target_hosts = [host, sec_host] if is_ha else [host]
        vm_meta, lookup_err, visible_vms = _resolve_vm_metadata_live(proj, target_hosts)
        if lookup_err:
            return {
                "status": "error",
                "error": lookup_err,
                "action_required": (
                    "STOP and report this live discovery error to the user. "
                    "Do NOT retry with dry_run=True."
                ),
            }
        visible_hint = (
            f" Visible VMs in project '{proj}': {', '.join(visible_vms[:15])}."
            if visible_vms
            else f" No GCE VMs were returned in project '{proj}' (check active gcloud account via `gcloud auth list`)."
        )
        if host not in vm_meta:
            return {
                "status": "error",
                "error": (
                    f"Could not find GCE VM '{host}' in project '{proj}'. "
                    "Verify the project ID, VM hostname, and roles/compute.viewer."
                    f"{visible_hint}"
                ),
                "action_required": (
                    "STOP and report this error to the user. Do NOT retry with dry_run=True."
                ),
            }
        if is_ha and sec_host not in vm_meta:
            return {
                "status": "error",
                "error": (
                    f"Could not find secondary GCE VM '{sec_host}' in project '{proj}'."
                    f"{visible_hint}"
                ),
                "action_required": (
                    "STOP and report this error to the user. Do NOT retry with dry_run=True."
                ),
            }

        per_sid: dict[str, dict[str, Any]] = {}
        for node_host in target_hosts:
            node_zone = vm_meta[node_host]["zone"]
            cmd = _iap_ssh_argv(proj, node_zone, node_host, _LIVE_HANA_DISCOVERY_SCRIPT)
            iap_preview.append(cmd)
            res = _run_subprocess(cmd, timeout=60)
            if res["returncode"] != 0:
                clean_err = _clean_ssh_stderr(res["stderr"])
                return {
                    "status": "error",
                    "error": (
                        f"IAP SSH login failed on VM '{node_host}' ({node_zone}) "
                        f"(exit code {res['returncode']}): "
                        f"{clean_err or 'non-zero exit'}. "
                        "Verify IAP firewall (35.235.240.0/20:22) and OS Login IAM."
                    ),
                }
            agent_ver, ssh_disks, found_instances = _parse_live_discovery_output(
                res["stdout"]
            )
            disks = vm_meta[node_host]["data_disks"] or ssh_disks
            for inst in found_instances:
                sid_u = inst["sid"]
                bucket = per_sid.setdefault(
                    sid_u,
                    {
                        "instance_number": inst["instance_number"],
                        "tenants": set(inst["tenants"]),
                        "primaries": [],
                        "secondaries": [],
                        "hsr_modes": set(),
                        "disks": set(disks),
                        "userstore_keys": set(),
                        "agent_version": agent_ver,
                        "diagnostics": [],
                    },
                )
                bucket["tenants"].update(inst["tenants"])
                bucket["disks"].update(disks)
                node_keys = inst.get("userstore_keys", [])
                if node_keys:
                    bucket["userstore_keys"].update(node_keys)
                    bucket["diagnostics"].append(
                        f"{node_host}: discovered hdbuserstore keys: {', '.join(node_keys)}."
                    )
                mode = inst["hsr_mode"]
                online = str(inst.get("hsr_online", "unknown")).lower()
                bucket["hsr_modes"].add(mode)
                if mode == "primary" and online == "false":
                    bucket["secondaries"].append(
                        {"hostname": node_host, "zone": node_zone}
                    )
                    bucket["diagnostics"].append(
                        f"{node_host} ({node_zone}): SID {sid_u} mode=primary but online=false "
                        "(stopped/fenced former primary) -> excluded from active PRIMARY."
                    )
                elif (
                    mode == "primary" or (not is_ha and mode == "none")
                ) and online != "false":
                    bucket["primaries"].append((node_host, node_zone))
                    bucket["diagnostics"].append(
                        f"{node_host} ({node_zone}): SID {sid_u} HSR mode={mode} online={online} -> PRIMARY."
                    )
                elif mode in {"sync", "syncmem", "async"}:
                    bucket["secondaries"].append(
                        {"hostname": node_host, "zone": node_zone}
                    )
                    bucket["diagnostics"].append(
                        f"{node_host} ({node_zone}): SID {sid_u} HSR mode={mode} -> SECONDARY."
                    )
                else:
                    bucket["diagnostics"].append(
                        f"{node_host} ({node_zone}): SID {sid_u} returned HSR mode={mode} online={online}."
                    )

        if not per_sid:
            return {
                "status": "error",
                "error": (
                    f"No SAP HANA installations found under /usr/sap/<SID>/HDB<NN> on {', '.join(target_hosts)}."
                ),
            }

        for sid_u, info in per_sid.items():
            primaries = info["primaries"]
            if len(primaries) == 1:
                health: Literal["HEALTHY", "DEGRADED", "SPLIT_BRAIN", "UNKNOWN"] = (
                    "HEALTHY"
                )
                p_host, p_zone = primaries[0]
                hsr_status = "ACTIVE" if is_ha else "STANDALONE"
            elif len(primaries) > 1:
                health = "SPLIT_BRAIN"
                p_host, p_zone = "", ""
                hsr_status = "SPLIT_BRAIN"
            else:
                health = "UNKNOWN"
                p_host, p_zone = "", ""
                hsr_status = "UNKNOWN"

            non_primary_modes = [
                m for m in info["hsr_modes"] if m not in {"primary", "none"}
            ]
            hsr_mode = (
                non_primary_modes[0]
                if non_primary_modes
                else ("primary" if is_ha else "none")
            )
            tenants_sorted = [
                "SYSTEMDB",
                *sorted(t for t in info["tenants"] if t != "SYSTEMDB"),
            ]
            if info["userstore_keys"]:
                saved_keys = dict(
                    tool_context.state.get("discovered_userstore_keys", {})
                )
                saved_keys[sid_u] = sorted(info["userstore_keys"])
                tool_context.state["discovered_userstore_keys"] = saved_keys
            discovered.append(
                TopologyResult(
                    sid=sid_u,
                    gcp_project_id=proj,
                    instance_number=info["instance_number"],
                    tenants=tenants_sorted,
                    deployment_type="HA" if is_ha else "STANDALONE",
                    cluster_health=health,
                    hsr_mode=hsr_mode,
                    hsr_status=hsr_status,
                    primary_node=p_host,
                    primary_zone=p_zone,
                    secondary_nodes=info["secondaries"],
                    hana_data_disks=sorted(info["disks"]),
                    sap_agent_version=info["agent_version"],
                    source="live_ssh",
                    diagnostics=info["diagnostics"],
                )
            )

    topologies = dict(tool_context.state.get("topologies", {}))
    live_to_cache: dict[str, TopologyResult] = {}
    for topo in discovered:
        topologies[topo.sid] = topo.model_dump(mode="json")
        if topo.source in {"live_ssh", "zero_ssh_tls_sql_secret_manager"}:
            live_to_cache[topo.sid] = topo
    tool_context.state["topologies"] = topologies
    if live_to_cache:
        FLEET_REGISTRY.upsert_topologies(
            proj,
            live_to_cache,
            userstore_keys=tool_context.state.get("discovered_userstore_keys"),
        )

    all_healthy = all(t.cluster_health == "HEALTHY" for t in discovered)
    zero_ssh_active = is_cloud_zero_ssh_mode()
    return {
        "status": "success" if all_healthy else "unsafe_cluster",
        "transport": (
            "zero_ssh_tls_sql_secret_manager" if zero_ssh_active else "local_iap_ssh"
        ),
        "iap_ssh_used": not zero_ssh_active,
        "hdbuserstore_used": not zero_ssh_active,
        "discovered_sid_count": len(discovered),
        "discovered_sids": [t.model_dump(mode="json") for t in discovered],
        "topology": discovered[0].model_dump(mode="json")
        if len(discovered) == 1
        else None,
        "iap_discovery_commands": iap_preview,
    }


def check_gcs_bucket(
    gcp_project_id: str,
    bucket_name: str,
    dry_run: bool,
    mock_bucket_exists: bool,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Check whether the requested GCS bucket exists in the GCP project; if missing, prompt the user for confirmation to create it with the defined lifecycle policies.

    Args:
        gcp_project_id: Target GCP project ID.
        bucket_name: Target GCS bucket name (without gs:// prefix).
        dry_run: False (default) to query live Cloud Storage API; True only when user explicitly requests dry-run / mock simulation.
        mock_bucket_exists: In dry_run mode, True if simulating an existing bucket or False if simulating a bucket that does not exist yet.

    Returns:
        dict with bucket existence status, metadata, and next action guidance if the bucket does not exist.
    """
    proj = gcp_project_id.strip()
    bname = bucket_name.strip().removeprefix("gs://").rstrip("/")
    if not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "error": f"Invalid GCP project ID '{gcp_project_id}'.",
        }
    if not BUCKET_RE.match(bname):
        return {"status": "error", "error": f"Invalid GCS bucket name '{bucket_name}'."}

    if dry_run:
        result = BucketCheckResult(
            gcp_project_id=proj,
            bucket_name=bname,
            exists=bool(mock_bucket_exists),
            location="US",
            storage_class="STANDARD",
            uniform_bucket_level_access=True,
            existing_lifecycle_rule_count=1 if mock_bucket_exists else 0,
            source="mock_fixture",
        )
    else:
        try:
            from google.cloud import storage

            client = storage.Client(project=proj)
            bucket = client.lookup_bucket(bname)
            if bucket is None:
                result = BucketCheckResult(
                    gcp_project_id=proj,
                    bucket_name=bname,
                    exists=False,
                    location="US",
                    storage_class="STANDARD",
                    uniform_bucket_level_access=True,
                    existing_lifecycle_rule_count=0,
                    source="live_gcs",
                )
            else:
                result = BucketCheckResult(
                    gcp_project_id=proj,
                    bucket_name=bname,
                    exists=True,
                    location=str(bucket.location or "US"),
                    storage_class=str(bucket.storage_class or "STANDARD"),
                    uniform_bucket_level_access=bool(
                        getattr(
                            bucket.iam_configuration,
                            "uniform_bucket_level_access_enabled",
                            True,
                        )
                    ),
                    existing_lifecycle_rule_count=len(
                        list(bucket.lifecycle_rules or [])
                    ),
                    source="live_gcs",
                )
        except Exception as exc:
            exc_str = str(exc)
            is_forbidden = "403" in exc_str or "storage.buckets.get" in exc_str or (
                getattr(exc, "code", None) == 403
            )
            if is_forbidden:
                try:
                    from google.cloud import storage as _gcs

                    _list_client = _gcs.Client(project=proj)
                    proj_buckets = [
                        str(b.name)
                        for b in _list_client.list_buckets(project=proj, max_results=50)
                        if getattr(b, "name", "")
                    ]
                    if bname not in proj_buckets:
                        # Prioritize SAP/HANA/backup buckets in suggestions
                        suggested = sorted(
                            [
                                bn
                                for bn in proj_buckets
                                if not any(
                                    skip in bn.lower()
                                    for skip in (
                                        "cloudbuild",
                                        "blueprint",
                                        "gcbdr-",
                                        "faq_csv",
                                    )
                                )
                            ],
                            key=lambda bn: (
                                0
                                if any(
                                    k in bn.lower()
                                    for k in ("backup", "hana", "sap", "db")
                                )
                                else 1,
                                bn,
                            ),
                        )[:6]
                        avail_hint = (
                            f" Existing buckets in '{proj}': "
                            + ", ".join(f"gs://{bn}" for bn in suggested)
                            + "."
                            if suggested
                            else ""
                        )
                        return {
                            "status": "error",
                            "error": (
                                f"GCS bucket 'gs://{bname}' is already owned by a different GCP project "
                                f"(GCS bucket names are globally unique) and does not exist in project '{proj}'.{avail_hint} "
                                f"Select an existing bucket in '{proj}' or use a globally unique name like "
                                f"'gs://{proj}-{bname}' to create a new bucket."
                            ),
                            "project_buckets": suggested,
                        }
                except Exception:
                    pass
            return {
                "status": "error",
                "error": f"Failed to check GCS bucket 'gs://{bname}': {exc}",
            }

    checks = dict(tool_context.state.get("bucket_checks", {}))
    checks[bname] = result.model_dump(mode="json")
    tool_context.state["bucket_checks"] = checks

    if not result.exists:
        return {
            "status": "bucket_not_found",
            "bucket": result.model_dump(mode="json"),
            "action_required": (
                f"GCS bucket 'gs://{bname}' does NOT exist in project '{proj}'. "
                "STOP and ask the user for explicit confirmation to create "
                f"'gs://{bname}' with the defined lifecycle policies (confirming location "
                "such as 'US' and storage class such as 'STANDARD'). Do NOT set "
                "create_bucket_if_missing=True until the user explicitly confirms."
            ),
        }

    return {
        "status": "bucket_exists",
        "bucket": result.model_dump(mode="json"),
    }


def plan_backup_setup(
    sid: str,
    bucket_name: str,
    backup_strategy: str,
    daily_schedule_cron: str,
    weekly_schedule_cron: str,
    timezone: str,
    weekly_full_retention_count: int,
    daily_full_retention_count: int,
    log_retention_days: int,
    alert_notification_channel: str,
    scheduler_target: str,
    hdbuserstore_key: str,
    folder_prefix: str,
    create_bucket_if_missing: bool,
    bucket_location: str,
    bucket_storage_class: str,
    tool_context: ToolContext,
    monthly_schedule_cron: str = "",
    monthly_full_retention_count: int = 0,
    weekly_bucket_name: str = "",
    monthly_bucket_name: str = "",
    weekly_storage_class: str = "",
    monthly_storage_class: str = "",
    db_engine: str = "hana",
    staging_dir: str = "/backup",
    disk_retention_count: int = 1,
    max_disk_usage_pct: int = 85,
) -> dict[str, Any]:
    """Build a deterministic backup plan for an auto-discovered SAP HANA SID supporting flexible daily, weekly, and monthly retention tiers in the same or separate GCS buckets.

    Args:
        sid: 3-character SAP System ID previously discovered by discover_hana_topology or resolve_vms_by_sid (e.g., 'PRD', 'QAS').
        bucket_name: Primary Cloud Storage bucket name (used for daily fulls, logs, catalog, and weekly/monthly unless overridden).
        backup_strategy: One of 'backint_full_and_log' (Option A), 'hybrid_weekly_backint_daily_snapshot_log' (Option B), or 'daily_snapshot_and_backint_log' (Option C).
        daily_schedule_cron: 5-field daily cron expression (e.g., '0 2 * * *'; pass '' if no daily policy exists).
        weekly_schedule_cron: 5-field weekly cron expression (e.g., '0 1 * * 0'; pass '' if no weekly policy exists).
        timezone: IANA timezone string for Cloud Scheduler (e.g., 'UTC', 'America/New_York').
        weekly_full_retention_count: Number of weekly full backups to retain (0 if no weekly policy exists).
        daily_full_retention_count: Number of daily full backups to retain (0 if no daily policy exists).
        log_retention_days: Number of days to retain Backint log backups (e.g., 30).
        alert_notification_channel: Cloud Monitoring notification channel resource name or email (pass '' if none yet).
        scheduler_target: Pub/Sub topic path or HTTPS trigger URL for Cloud Scheduler (pass '' to use default topic).
        hdbuserstore_key: HANA hdbuserstore key alias (e.g., 'BACKUP_KEY').
        folder_prefix: Optional GCS bucket folder prefix for multi-SID isolation (pass '' for default 'sap-hana/<project>/<SID>').
        create_bucket_if_missing: Set True ONLY after the user explicitly confirmed creating any missing GCS bucket(s) with the defined lifecycle policies; False otherwise.
        bucket_location: GCS location when creating missing bucket(s) (e.g., 'US', 'EU', 'us-east4').
        bucket_storage_class: Default GCS storage class ('STANDARD', 'NEARLINE', 'COLDLINE', or 'ARCHIVE').
        monthly_schedule_cron: Optional 5-field monthly cron expression (e.g., '0 1 1 * *'; pass '' if no monthly policy exists).
        monthly_full_retention_count: Optional number of monthly full backups to retain (e.g., 12 for 360d; 0 if no monthly policy exists).
        weekly_bucket_name: Optional separate GCS bucket name for weekly backups (pass '' to store weekly backups in the same primary bucket under a separate prefix).
        monthly_bucket_name: Optional separate GCS bucket name for monthly backups (pass '' to store monthly backups in the same primary bucket under a separate prefix).
        weekly_storage_class: Optional GCS storage class for weekly backups ('', 'STANDARD', 'NEARLINE', 'COLDLINE', or 'ARCHIVE').
        monthly_storage_class: Optional GCS storage class for monthly backups ('', 'STANDARD', 'NEARLINE', 'COLDLINE', or 'ARCHIVE').

    Returns:
        dict with 'status', 'plan_hash', and full deterministic 'plan' payload (covering enabled daily/weekly/monthly tiers, per-bucket lifecycle rules, Backint JSONs, Scheduler, and Alerts).
    """
    sid_u = sid.strip().upper()
    bname = bucket_name.strip().removeprefix("gs://").rstrip("/")
    w_bname = weekly_bucket_name.strip().removeprefix("gs://").rstrip("/")
    m_bname = monthly_bucket_name.strip().removeprefix("gs://").rstrip("/")

    topologies = tool_context.state.get("topologies", {})
    if sid_u not in topologies:
        return {
            "status": "topology_required",
            "error": (
                f"Topology not yet discovered for SID '{sid_u}'. "
                "Call resolve_vms_by_sid or discover_hana_topology first "
                "so SID, tenants, disks, zones, and HSR primary/secondary roles are auto-discovered."
            ),
        }

    topology = TopologyResult.model_validate(topologies[sid_u])
    if topology.cluster_health in {"SPLIT_BRAIN", "UNKNOWN"}:
        return {
            "status": "error",
            "error": (
                f"Refusing to plan backups for SID {sid_u}: HSR cluster health is "
                f"{topology.cluster_health}. Resolve cluster state before configuring backups."
            ),
        }

    bucket_checks = tool_context.state.get("bucket_checks", {})
    if bname not in bucket_checks:
        return {
            "status": "bucket_check_required",
            "error": (
                f"GCS bucket 'gs://{bname}' has not been checked yet. "
                "Call check_gcs_bucket first to verify whether it exists."
            ),
        }

    bucket_check = BucketCheckResult.model_validate(bucket_checks[bname])
    tier_checks: dict[str, BucketCheckResult] = {bname: bucket_check}
    for extra_bkt in (w_bname, m_bname):
        if extra_bkt and extra_bkt in bucket_checks:
            tier_checks[extra_bkt] = BucketCheckResult.model_validate(
                bucket_checks[extra_bkt]
            )

    missing_checked = [b.bucket_name for b in tier_checks.values() if not b.exists]
    if missing_checked and not create_bucket_if_missing:
        missing_str = ", ".join(f"gs://{m}" for m in missing_checked)
        return {
            "status": "bucket_creation_confirmation_required",
            "error": (
                f"GCS bucket(s) {missing_str} do not exist in project '{topology.gcp_project_id}'. "
                "Ask the user to explicitly confirm creating these bucket(s) with the defined "
                "lifecycle policies before calling plan_backup_setup with create_bucket_if_missing=True."
            ),
            "action_required": (
                f"STOP and ask the user to confirm creating {missing_str} "
                "with the defined lifecycle policies."
            ),
        }

    sec_host = (
        topology.secondary_nodes[0]["hostname"] if topology.secondary_nodes else ""
    )
    sec_zone = topology.secondary_nodes[0]["zone"] if topology.secondary_nodes else ""

    try:
        strategy = normalize_backup_strategy(backup_strategy)
        storage_cls = (bucket_storage_class or "STANDARD").strip().upper()
        w_cls = weekly_storage_class.strip().upper()
        m_cls = monthly_storage_class.strip().upper()
        engine_clean = (db_engine or "hana").strip().lower()
        resolved_data_disks = list(topology.hana_data_disks or [])
        if (
            strategy
            in {
                BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
                BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
            }
            and not resolved_data_disks
            and topology.source != "mock_fixture"
            and topology.primary_node
            and topology.primary_zone
        ):
            from app.zero_ssh import resolve_hana_data_disks_compute_api

            resolved_data_disks = resolve_hana_data_disks_compute_api(
                topology.gcp_project_id,
                topology.primary_zone,
                topology.primary_node,
            )
            if resolved_data_disks:
                topology = topology.model_copy(
                    update={"hana_data_disks": resolved_data_disks}
                )
                topos_upd = dict(tool_context.state.get("topologies") or {})
                topos_upd[sid_u] = topology.model_dump(mode="json")
                tool_context.state["topologies"] = topos_upd
        cfg = SIDBackupConfig(
            gcp_project_id=topology.gcp_project_id,
            bucket_name=bname,
            sid=sid_u,
            vm_hostname=topology.primary_node,
            zone=topology.primary_zone,
            instance_number=topology.instance_number,
            secondary_vm_hostname=sec_host,
            secondary_zone=sec_zone,
            data_disk_names=resolved_data_disks,
            backup_strategy=strategy,
            db_engine=engine_clean,  # type: ignore[arg-type]
            staging_dir=staging_dir or "/backup",
            disk_retention_count=disk_retention_count,
            max_disk_usage_pct=max_disk_usage_pct,
            daily_schedule_cron=daily_schedule_cron,
            weekly_schedule_cron=weekly_schedule_cron,
            monthly_schedule_cron=monthly_schedule_cron,
            timezone=timezone or "UTC",
            weekly_full_retention_count=weekly_full_retention_count,
            daily_full_retention_count=daily_full_retention_count,
            monthly_full_retention_count=monthly_full_retention_count,
            log_retention_days=log_retention_days,
            weekly_bucket_name=w_bname,
            monthly_bucket_name=m_bname,
            weekly_storage_class=w_cls,  # type: ignore[arg-type]
            monthly_storage_class=m_cls,  # type: ignore[arg-type]
            alert_notification_channel=alert_notification_channel.strip(),
            scheduler_target=scheduler_target.strip(),
            hdbuserstore_key=hdbuserstore_key or "BACKUP_KEY",
            folder_prefix=folder_prefix,
            tenants=topology.tenants,
            create_bucket_if_missing=create_bucket_if_missing,
            bucket_location=(bucket_location or bucket_check.location or "US").strip(),
            bucket_storage_class=storage_cls,  # type: ignore[arg-type]
        )
    except (ValidationError, ValueError) as exc:
        return {
            "status": "validation_error",
            "error": str(exc),
            "action_required": (
                "STOP immediately and report this validation error to the user. "
                "Do NOT silently modify the user's parameters or retry this tool "
                "until the user explicitly provides a corrected value."
            ),
        }

    existing_plans = dict(tool_context.state.get("plans", {}))
    try:
        plan = generate_backup_plan(
            cfg,
            topology,
            existing_plans=existing_plans,
            bucket_check=bucket_check,
            tier_bucket_checks=tier_checks,
        )
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}

    existing_plans[cfg.sid] = plan
    tool_context.state["plans"] = existing_plans

    sid_configs = dict(tool_context.state.get("sid_configs", {}))
    sid_configs[cfg.sid] = cfg.model_dump(mode="json")
    tool_context.state["sid_configs"] = sid_configs

    approved = dict(tool_context.state.get("approved_plan_hashes", {}))
    if approved.get(cfg.sid) != plan["plan_hash"]:
        approved.pop(cfg.sid, None)
        tool_context.state["approved_plan_hashes"] = approved

    return {
        "status": "success",
        "sid": cfg.sid,
        "plan_hash": plan["plan_hash"],
        "plan": plan,
    }


def apply_backup_setup(
    sid: str,
    plan_hash: str,
    dry_run: bool,
    user_confirmed: bool,
    bucket_creation_confirmed: bool,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Apply (or dry-run preview) a validated SAP HANA backup plan, creating the GCS bucket first if missing and confirmed, then configuring GCS lifecycle, Backint on all nodes via IAP SSH, Cloud Scheduler, and Cloud Monitoring alerts.

    Args:
        sid: 3-character SAP System ID whose plan should be applied.
        plan_hash: Exact SHA-256 plan_hash returned by plan_backup_setup.
        dry_run: False (default) to execute live after explicit user confirmation; True only when user explicitly requests a dry-run preview without mutating GCP or VMs.
        user_confirmed: Must be True only after the user explicitly reviewed and approved the plan_hash for live execution.
        bucket_creation_confirmed: Must be True only if the bucket does not exist and the user explicitly confirmed creating it with the defined lifecycle policies (False when bucket already exists or not yet confirmed).

    Returns:
        dict with step-by-step execution or dry-run preview results.
    """
    sid_u = sid.strip().upper()
    plans = tool_context.state.get("plans", {})
    plan = plans.get(sid_u)
    if not plan:
        return {"status": "error", "error": f"No plan found for SID '{sid_u}'."}

    project_id = plan["gcp_project_id"]
    bucket_name = plan["bucket_name"]
    prefix = plan["config"]["folder_prefix"]
    bucket_create_plan = plan.get("bucket_creation_plan", {})
    needs_bucket_create = bool(bucket_create_plan.get("create_required", False))
    gcs_rules = plan["gcs_lifecycle_rules"]
    staging_nodes = plan["topology_summary"]["backint_staging_nodes"]
    is_native_disk_gcs = (
        str(plan.get("backup_strategy") or plan["config"].get("backup_strategy") or "")
        == "native_disk_gcs_purge"
    )
    parameter_files = plan["backint_config"]["parameter_files"]
    primary_param_file = plan["backint_config"].get("primary_data_parameter_file") or (
        next(iter(parameter_files)) if parameter_files else ""
    )
    default_param_file = plan["backint_config"].get(
        "default_parameters_file",
        ""
        if is_native_disk_gcs
        else f"/usr/sap/{sid_u}/SYS/global/hdb/opt/backint/backint-gcs/parameters.json",
    )
    backint_cmds = plan["backint_config"]["configurebackint_commands"]
    install_cmd = plan["backint_config"].get(
        "installbackint_command",
        []
        if is_native_disk_gcs
        else ["/usr/bin/google_cloud_sap_agent", "installbackint", f"-sid={sid_u}"],
    )
    global_ini_backup_section: dict[str, str] = plan["backint_config"][
        "global_ini_backup_section"
    ]
    global_ini_sql = plan["backint_config"].get("global_ini_sql", [])
    status_validation_cmd = plan["backint_config"].get(
        "status_validation_command",
        []
        if is_native_disk_gcs
        else [
            "sudo",
            "/usr/bin/google_cloud_sap_agent",
            "status",
            f"-b={primary_param_file}",
            "-f=backint",
        ],
    )
    diagnose_cmd = plan["backint_config"].get(
        "diagnose_command",
        []
        if is_native_disk_gcs
        else [
            "sudo",
            "/usr/bin/google_cloud_sap_agent",
            "backint",
            f"-u=DIAG_{sid_u}",
            f"-p={primary_param_file}",
            "-f=diagnose",
        ],
    )
    hdbuserstore_key = str(plan["config"].get("hdbuserstore_key", "BACKUP_KEY"))
    alert_channel = str(plan["config"].get("alert_notification_channel", ""))
    scheduler_jobs = plan["cloud_scheduler_jobs"]
    alerts = plan["cloud_monitoring_alerts"]

    zero_ssh = is_cloud_zero_ssh_mode()
    runner_script_path = plan["backint_config"].get("sequential_runner_script_path", "")
    runner_script_content = plan["backint_config"].get(
        "sequential_runner_script_content", ""
    )
    all_configured_files: list[str] = []
    planned_ssh_commands: list[dict[str, Any]] = []
    primary_global_ini_script = ""
    secondary_global_ini_script = ""
    if not is_native_disk_gcs and parameter_files:
        all_configured_files = list(
            dict.fromkeys(
                [
                    *([] if not default_param_file else [default_param_file]),
                    *parameter_files.keys(),
                    *(
                        [runner_script_path]
                        if (runner_script_path and not zero_ssh)
                        else []
                    ),
                ]
            )
        )
        if not zero_ssh:
            remote_backint_script = _build_backint_remote_script(
                sid=sid_u,
                parameter_files=parameter_files,
                configure_commands=backint_cmds,
                primary_param_file=primary_param_file,
                runner_script_path=runner_script_path,
                runner_script_content=runner_script_content,
            )
            planned_ssh_commands = [
                {
                    "hostname": node["hostname"],
                    "zone": node["zone"],
                    "role": node["role"],
                    "files_to_configure": all_configured_files,
                    "install_command": install_cmd,
                    "configure_commands": backint_cmds,
                    "command": _iap_ssh_argv(
                        project_id,
                        node["zone"],
                        node["hostname"],
                        remote_backint_script,
                    ),
                }
                for node in staging_nodes
            ]
            primary_global_ini_script = _build_hana_global_ini_primary_script(
                sid=sid_u,
                hdbuserstore_key=hdbuserstore_key,
                global_ini_backup_section=global_ini_backup_section,
            )
            secondary_global_ini_script = _build_hana_global_ini_secondary_sync_script(
                sid=sid_u,
                global_ini_backup_section=global_ini_backup_section,
                hdbuserstore_key=hdbuserstore_key,
            )

    bucket_create_cmd = (
        [
            "gcloud",
            "storage",
            "buckets",
            "create",
            f"gs://{bucket_name}",
            f"--project={project_id}",
            f"--location={bucket_create_plan.get('location', 'US')}",
            f"--default-storage-class={bucket_create_plan.get('storage_class', 'STANDARD')}",
            "--uniform-bucket-level-access",
        ]
        if needs_bucket_create
        else []
    )

    if dry_run:
        steps: dict[str, Any] = {}
        if needs_bucket_create:
            steps["0_gcs_bucket_creation"] = {
                "create_required": True,
                "bucket": f"gs://{bucket_name}",
                "location": bucket_create_plan.get("location", "US"),
                "storage_class": bucket_create_plan.get("storage_class", "STANDARD"),
                "uniform_bucket_level_access": True,
                "bucket_creation_confirmed": bucket_creation_confirmed,
                "gcloud_command": bucket_create_cmd,
            }
        steps.update(
            {
                "1_gcs_lifecycle_merge": {
                    "bucket": bucket_name,
                    "all_target_buckets": plan.get("all_target_buckets", [bucket_name]),
                    "managed_prefix": prefix,
                    "rules_to_merge": gcs_rules,
                    "rules_by_bucket": plan.get(
                        "gcs_lifecycle_rules_by_bucket", {bucket_name: gcs_rules}
                    ),
                    "tier_bucket_routing": plan.get("tier_bucket_routing", {}),
                },
                "2_backint_vm_configuration": (
                    {
                        "status": "not_applicable",
                        "reason": (
                            "Option D (Native SQL Disk -> Copy to GCS -> Purge) runs native DB SQL "
                            "to local staging disk and streams verified objects to GCS without Backint."
                        ),
                        "native_disk_gcs_plan": plan.get("native_disk_gcs_plan"),
                    }
                    if is_native_disk_gcs
                    else {
                        "transport": (
                            "zero_ssh_pubsub_pull" if zero_ssh else "local_iap_ssh"
                        ),
                        "nodes": staging_nodes,
                        "discovered_tenants": plan["discovered_databases"]["tenants"],
                        "parameter_files": parameter_files,
                        "default_parameters_file": default_param_file,
                        "tenant_backup_paths": plan["backint_config"][
                            "tenant_backup_paths"
                        ],
                        "global_ini_backup_section": global_ini_backup_section,
                        "global_ini_sql": global_ini_sql,
                        **(
                            {
                                "auth_mode": "secret_manager_zero_hdbuserstore",
                                "pubsub_action": "apply_backint_config",
                            }
                            if zero_ssh
                            else {
                                "hdbuserstore_key": hdbuserstore_key,
                                "installbackint_command": install_cmd,
                                "configurebackint_commands": backint_cmds,
                                "status_validation_command": status_validation_cmd,
                                "optional_diagnose_command": diagnose_cmd,
                                "iap_ssh_commands": planned_ssh_commands,
                            }
                        ),
                    }
                ),
                "3_cloud_scheduler_jobs": scheduler_jobs,
                "4_cloud_monitoring_alerts": alerts,
            }
        )
        return {
            "status": "dry_run_preview",
            "sid": sid_u,
            "plan_hash": plan_hash,
            "user_confirmed": user_confirmed,
            "bucket_creation_confirmed": bucket_creation_confirmed,
            "steps": steps,
            "note": (
                "Dry-run completed with zero GCP or VM mutations. Ask the user for explicit "
                "approval of this plan_hash"
                + (
                    " (including confirmation to create the missing GCS bucket)"
                    if needs_bucket_create
                    else ""
                )
                + " before running apply_backup_setup with dry_run=False."
            ),
        }

    # Live execution path
    step_results: dict[str, Any] = {}
    gcs_rules_by_bucket: dict[str, list[dict[str, Any]]] = plan.get(
        "gcs_lifecycle_rules_by_bucket"
    ) or {bucket_name: gcs_rules}
    buckets_plan: list[dict[str, Any]] = plan.get("buckets_creation_plan") or [
        {
            "bucket_name": bucket_name,
            "create_required": needs_bucket_create,
            "location": bucket_create_plan.get("location", "US"),
            "storage_class": bucket_create_plan.get("storage_class", "STANDARD"),
        }
    ]
    all_target_buckets: list[str] = list(
        plan.get("all_target_buckets") or list(gcs_rules_by_bucket.keys())
    )

    # Step 0 & Step 1: Create missing confirmed bucket(s) + apply per-bucket lifecycle policies
    try:
        from google.cloud import storage

        storage_client = storage.Client(project=project_id)
        created_buckets_log: list[dict[str, Any]] = []
        lifecycle_results: list[dict[str, Any]] = []

        for b_entry in buckets_plan:
            target_bkt = str(b_entry["bucket_name"])
            if b_entry.get("create_required"):
                existing_bucket = storage_client.lookup_bucket(target_bkt)
                if existing_bucket is not None:
                    bucket_obj = existing_bucket
                    created_buckets_log.append(
                        {
                            "status": "already_exists",
                            "bucket": f"gs://{target_bkt}",
                            "location": bucket_obj.location,
                            "storage_class": bucket_obj.storage_class,
                        }
                    )
                else:
                    new_bucket = storage_client.bucket(target_bkt)
                    new_bucket.storage_class = str(
                        b_entry.get("storage_class", "STANDARD")
                    )
                    new_bucket.iam_configuration.uniform_bucket_level_access_enabled = (
                        True
                    )
                    bucket_obj = storage_client.create_bucket(
                        new_bucket, location=str(b_entry.get("location", "US"))
                    )
                    created_buckets_log.append(
                        {
                            "status": "created",
                            "bucket": f"gs://{target_bkt}",
                            "location": bucket_obj.location,
                            "storage_class": bucket_obj.storage_class,
                        }
                    )
            else:
                bucket_obj = storage_client.get_bucket(target_bkt)

            bkt_rules = gcs_rules_by_bucket.get(target_bkt, [])
            if bkt_rules:
                existing = list(bucket_obj.lifecycle_rules or [])
                merged = merge_gcs_lifecycle_rules(existing, bkt_rules, prefix)
                bucket_obj.lifecycle_rules = merged
                bucket_obj.patch()
                lifecycle_results.append(
                    {
                        "bucket": target_bkt,
                        "status": "applied",
                        "rules_merged": len(bkt_rules),
                        "total_rules_after_merge": len(merged),
                    }
                )

        # Prune stale SID-scoped lifecycle rules from any previously configured bucket no longer targeted
        prev_buckets = list(
            (tool_context.state.get("previous_target_buckets") or {}).get(sid_u) or []
        )
        pruned_buckets_log: list[dict[str, Any]] = []
        active_bkt_set = set(all_target_buckets)
        for old_bkt in prev_buckets:
            clean_old = str(old_bkt).strip().removeprefix("gs://").rstrip("/")
            if not clean_old or clean_old in active_bkt_set:
                continue
            try:
                old_obj = storage_client.lookup_bucket(clean_old)
                if old_obj is not None:
                    existing_old = list(old_obj.lifecycle_rules or [])
                    pruned_rules = merge_gcs_lifecycle_rules(existing_old, [], prefix)
                    if len(pruned_rules) != len(existing_old):
                        old_obj.lifecycle_rules = pruned_rules
                        old_obj.patch()
                        pruned_buckets_log.append(
                            {
                                "bucket": clean_old,
                                "status": "pruned_stale_sid_rules",
                                "rules_removed": len(existing_old) - len(pruned_rules),
                            }
                        )
            except Exception as prune_exc:
                pruned_buckets_log.append(
                    {
                        "bucket": clean_old,
                        "status": "prune_skipped",
                        "warning": str(prune_exc)[:200],
                    }
                )

        if created_buckets_log:
            step_results["0_gcs_bucket_creation"] = (
                created_buckets_log[0]
                if len(created_buckets_log) == 1
                else {
                    "status": "created",
                    "buckets": created_buckets_log,
                }
            )

        step_results["1_gcs_lifecycle_merge"] = {
            "status": "applied",
            "bucket": bucket_name,
            "buckets": lifecycle_results,
            "pruned_previous_buckets": pruned_buckets_log,
            "total_rules_after_merge": sum(
                r["total_rules_after_merge"] for r in lifecycle_results
            ),
        }
    except Exception as exc:
        err_msg = str(exc)
        if "403" in err_msg or "storage.buckets" in err_msg:
            err_msg += (
                " Grant roles/storage.admin (or a custom role with storage.buckets.update "
                "and storage.buckets.create) to the runtime service account."
            )
        step_results["1_gcs_lifecycle_merge"] = {
            "status": "failed",
            "error": err_msg,
        }

    # Step 2A & 2B: Install/configure Backint & global.ini (skipped cleanly for Option D Native SQL Disk -> GCS -> Purge)
    if is_native_disk_gcs:
        step_results["2a_backint_agent_and_iam_validation"] = {
            "status": "not_applicable",
            "reason": (
                "Option D uses database-native SQL/CLI backup to local staging disk, "
                "chunked streaming copy to GCS, and verified old-backup purge (no Backint required)."
            ),
            "native_disk_gcs_plan": plan.get("native_disk_gcs_plan"),
        }
        step_results["2b_hana_global_ini_configuration"] = {
            "status": "not_applicable",
            "reason": "Option D does not modify HANA Backint global.ini parameters.",
        }
    elif zero_ssh:
        # Zero-SSH Cloud Mode: dispatch strictly allow-listed `apply_backint_config` over
        # private Cloud Pub/Sub pull to each node's OS Config VM agent (zero SSH, zero hdbuserstore).
        actor_email = str(tool_context.state.get("audit_user_email") or "").strip()
        audit_id_val = str(tool_context.state.get("audit_id") or "").strip()
        pubsub_topic_override = ""
        for j in scheduler_jobs:
            if j.get("target_type") == "pubsub" and j.get("target"):
                _, pubsub_topic_override = _parse_pubsub_topic_target(
                    str(j["target"]), project_id
                )
                break
        zero_ssh_node_dispatches: list[dict[str, Any]] = []
        for node in staging_nodes:
            n_host = str(node.get("hostname", "")).strip().lower()
            n_zone = str(node.get("zone", "")).strip().lower()
            n_role = str(node.get("role", "PRIMARY"))
            obsolete_param_files = list(
                plan["backint_config"].get("obsolete_parameter_files") or []
            )
            config_payload: dict[str, Any] = {
                "backup_strategy": str(
                    plan.get("backup_strategy")
                    or plan["config"].get("backup_strategy")
                    or ""
                ),
                "parameter_files": parameter_files,
                "obsolete_parameter_files": obsolete_param_files,
                "default_parameters_file": default_param_file,
                "primary_data_parameter_file": primary_param_file,
                "global_ini_backup_section": global_ini_backup_section,
                "node_role": n_role,
                "all_target_buckets": all_target_buckets,
            }
            try:
                pub_res = publish_backup_action_pubsub(
                    gcp_project_id=project_id,
                    sid=sid_u,
                    action="apply_backint_config",
                    payload=config_payload,
                    topic_name=pubsub_topic_override,
                    target_vm_hostname=n_host,
                    initiated_by=actor_email,
                    audit_id=audit_id_val,
                )
                zero_ssh_node_dispatches.append(
                    {
                        "hostname": n_host,
                        "zone": n_zone,
                        "role": n_role,
                        "status": "dispatched_zero_ssh_pubsub",
                        "message_id": pub_res.get("message_id", ""),
                        "topic": pub_res.get("topic", ""),
                        "files_configured": all_configured_files,
                        "returncode": 0,
                    }
                )
            except Exception as exc:
                zero_ssh_node_dispatches.append(
                    {
                        "hostname": n_host,
                        "zone": n_zone,
                        "role": n_role,
                        "status": "failed",
                        "files_configured": all_configured_files,
                        "returncode": 1,
                        "error": f"{type(exc).__name__}: {str(exc)[:400]}",
                    }
                )
        step_2_zero_ssh_ok = bool(zero_ssh_node_dispatches) and all(
            d["returncode"] == 0 for d in zero_ssh_node_dispatches
        )
        step_results["2a_backint_agent_and_iam_validation"] = {
            "status": "applied" if step_2_zero_ssh_ok else "partial_or_failed",
            "transport": "zero_ssh_pubsub_pull",
            "iap_ssh_used": False,
            "hdbuserstore_used": False,
            "results": zero_ssh_node_dispatches,
            "note": (
                "Dispatched allow-listed apply_backint_config via private Cloud Pub/Sub pull "
                "to OS Config VM agent(s) on all HA nodes (zero IAP SSH). Each VM agent atomically "
                "writes Backint JSON parameter files and runs google_cloud_sap_agent status validation."
            ),
        }
        step_results["2b_hana_global_ini_configuration"] = {
            "status": "applied" if step_2_zero_ssh_ok else "partial_or_failed",
            "transport": "zero_ssh_pubsub_pull",
            "iap_ssh_used": False,
            "hdbuserstore_used": False,
            "applied_backup_parameters": global_ini_backup_section,
            "failover_readiness": {
                "status": "ready" if step_2_zero_ssh_ok else "partial",
                "auth_mode": "secret_manager_zero_hdbuserstore",
                "note": (
                    "Synced global.ini [backup] parameters across all HA nodes via Zero-SSH VM agent. "
                    "hdbuserstore is disabled; split Secret Manager credentials work identically after failover."
                ),
            },
            "results": zero_ssh_node_dispatches,
            "global_ini_sql": global_ini_sql,
        }
    else:
        vm_outputs: list[dict[str, Any]] = []
        iam_bindings: list[dict[str, Any]] = []
        for item in planned_ssh_commands:
            res = _run_subprocess(item["command"], timeout=120)
            parsed_status = _parse_backint_status_output(res["stdout"])
            iam_fix: dict[str, Any] | None = None
            if res["returncode"] == 0 and not parsed_status["iam_all_granted"]:
                iam_fix = _ensure_vm_bucket_storage_object_admin(
                    project_id=project_id,
                    zone=item["zone"],
                    hostname=item["hostname"],
                    bucket_name=bucket_name,
                )
                iam_bindings.append(iam_fix)
                if iam_fix.get("status") == "granted":
                    recheck = _run_subprocess(
                        _iap_ssh_argv(
                            project_id,
                            item["zone"],
                            item["hostname"],
                            " ".join(shlex.quote(a) for a in status_validation_cmd),
                        ),
                        timeout=60,
                    )
                    if recheck["returncode"] == 0:
                        parsed_status = _parse_backint_status_output(recheck["stdout"])
            # Ensure VM service account also has objectAdmin on any distinct weekly/monthly buckets
            if res["returncode"] == 0:
                for extra_bkt in all_target_buckets:
                    if extra_bkt == bucket_name:
                        continue
                    extra_iam = _ensure_vm_bucket_storage_object_admin(
                        project_id=project_id,
                        zone=item["zone"],
                        hostname=item["hostname"],
                        bucket_name=extra_bkt,
                    )
                    iam_bindings.append(extra_iam)

            vm_outputs.append(
                {
                    "hostname": item["hostname"],
                    "zone": item["zone"],
                    "role": item["role"],
                    "files_configured": item["files_to_configure"],
                    "returncode": res["returncode"],
                    "backint_status_check": parsed_status,
                    "iam_remediation": iam_fix,
                    "stdout": res["stdout"][:1200],
                    "stderr": _clean_ssh_stderr(res["stderr"], max_chars=1500),
                }
            )
        step_2a_ok = all(
            o["returncode"] == 0
            and o["backint_status_check"]["backint_enabled"]
            and o["backint_status_check"]["fully_functional"]
            and o["backint_status_check"]["iam_all_granted"]
            for o in vm_outputs
        )
        step_results["2a_backint_agent_and_iam_validation"] = {
            "status": "applied" if step_2a_ok else "partial_or_failed",
            "results": vm_outputs,
            "iam_bindings_applied": iam_bindings,
            "optional_diagnose_command": " ".join(diagnose_cmd),
        }

        # Step 2B: Configure SAP HANA global.ini [backup] live via hdbsql WITH RECONFIGURE
        # on PRIMARY (and sync [backup] in global.ini on HA SECONDARY for seamless failover).
        hana_ini_outputs: list[dict[str, Any]] = []
        for node in staging_nodes:
            if node["role"] == "PRIMARY":
                ini_cmd = _iap_ssh_argv(
                    project_id,
                    node["zone"],
                    node["hostname"],
                    primary_global_ini_script,
                )
                method = f"hdbsql_with_reconfigure (key={hdbuserstore_key})"
            else:
                ini_cmd = _iap_ssh_argv(
                    project_id,
                    node["zone"],
                    node["hostname"],
                    secondary_global_ini_script,
                )
                method = "secondary_global_ini_sync"
            ini_res = _run_subprocess(ini_cmd, timeout=90)
            key_present: bool | None = None
            if node["role"] != "PRIMARY":
                if "USERSTORE_KEY_PRESENT=yes" in ini_res["stdout"]:
                    key_present = True
                elif "USERSTORE_KEY_PRESENT=no" in ini_res["stdout"]:
                    key_present = False
            hana_ini_outputs.append(
                {
                    "hostname": node["hostname"],
                    "zone": node["zone"],
                    "role": node["role"],
                    "method": method,
                    "returncode": ini_res["returncode"],
                    "userstore_key_present": key_present,
                    "verified_inifile_output": ini_res["stdout"][:1200],
                    "stderr": _clean_ssh_stderr(ini_res["stderr"], max_chars=1500),
                }
            )
        missing_sec_keys = [
            o["hostname"]
            for o in hana_ini_outputs
            if o["role"] != "PRIMARY" and o.get("userstore_key_present") is False
        ]
        failover_readiness: dict[str, Any] = {
            "status": "warning_missing_secondary_userstore_key"
            if missing_sec_keys
            else "ready",
            "hdbuserstore_key": hdbuserstore_key,
            "secondary_nodes_missing_key": missing_sec_keys,
            "note": (
                f"HA secondary node(s) {', '.join(missing_sec_keys)} do not have hdbuserstore key "
                f"'{hdbuserstore_key}' configured under {sid_u.lower()}adm. Replicate it on the secondary "
                "so scheduled Backint backups succeed immediately after an HA failover."
                if missing_sec_keys
                else "All HA nodes have global.ini [backup] synced and hdbuserstore key parity verified for automatic failover."
            ),
        }
        step_results["2b_hana_global_ini_configuration"] = {
            "status": "applied"
            if all(o["returncode"] == 0 for o in hana_ini_outputs)
            else "partial_or_failed",
            "applied_backup_parameters": global_ini_backup_section,
            "failover_readiness": failover_readiness,
            "results": hana_ini_outputs,
            "global_ini_sql": global_ini_sql,
        }

    # Step 3: Provision Pub/Sub topic + pull subscriptions + backup listeners,
    # then create/update Cloud Scheduler jobs (Zero-SSH REST APIs on Cloud Run, gcloud in local dev)
    raw_primary_zone = str(
        (plan.get("topology_summary") or {}).get("primary_zone") or ""
    ).strip()
    sched_region = (
        raw_primary_zone.rsplit("-", maxsplit=1)[0]
        if "-" in raw_primary_zone
        else (os.environ.get("GOOGLE_CLOUD_REGION", "").strip() or "us-central1")
    )
    deleted_stale_sched: list[dict[str, Any]] = []
    if zero_ssh:
        pubsub_infra = _provision_pubsub_trigger_infra_zero_ssh(
            project_id=project_id,
            sid_u=sid_u,
            scheduler_jobs=scheduler_jobs,
            staging_nodes=staging_nodes,
        )
        sched_outputs, deleted_stale_sched = _apply_cloud_scheduler_jobs_zero_ssh(
            project_id=project_id,
            region=sched_region,
            scheduler_jobs=scheduler_jobs,
            sid_u=sid_u,
        )
    else:
        pubsub_infra = _provision_pubsub_trigger_infra_live(
            project_id=project_id,
            sid_u=sid_u,
            scheduler_jobs=scheduler_jobs,
            staging_nodes=staging_nodes,
        )
        sched_outputs = []
        for job in scheduler_jobs:
            if job["target_type"] == "pubsub":
                base_args = [
                    "pubsub",
                    job["job_name"],
                    f"--project={project_id}",
                    f"--location={sched_region}",
                    f"--schedule={job['schedule']}",
                    f"--time-zone={job['time_zone']}",
                    f"--topic={job['target']}",
                    f"--message-body={json.dumps(job['payload'])}",
                    f"--description={job['description']}",
                    "--quiet",
                ]
            else:
                base_args = [
                    "http",
                    job["job_name"],
                    f"--project={project_id}",
                    f"--location={sched_region}",
                    f"--schedule={job['schedule']}",
                    f"--time-zone={job['time_zone']}",
                    f"--uri={job['target']}",
                    "--http-method=POST",
                    f"--message-body={json.dumps(job['payload'])}",
                    f"--description={job['description']}",
                    "--quiet",
                ]
            action = "create"
            res = _run_subprocess(
                ["gcloud", "scheduler", "jobs", "create", *base_args], timeout=60
            )
            if res["returncode"] != 0 and "already exists" in res["stderr"].lower():
                action = "update"
                res = _run_subprocess(
                    ["gcloud", "scheduler", "jobs", "update", *base_args], timeout=60
                )
            sched_outputs.append(
                {
                    "job_name": job["job_name"],
                    "action": action,
                    "returncode": res["returncode"],
                    "stderr": res["stderr"][:800],
                }
            )
        # Reconcile stale managed Cloud Scheduler jobs for this SID in local CLI mode
        desired_names = {str(j["job_name"]) for j in scheduler_jobs}
        stale_candidates = managed_scheduler_job_names_for_sid(sid_u) - desired_names
        if stale_candidates:
            list_res = _run_subprocess(
                [
                    "gcloud",
                    "scheduler",
                    "jobs",
                    "list",
                    f"--project={project_id}",
                    f"--location={sched_region}",
                    "--format=value(ID)",
                    "--quiet",
                ],
                timeout=30,
            )
            if list_res["returncode"] == 0:
                existing_ids = {
                    ln.strip().rsplit("/", maxsplit=1)[-1]
                    for ln in (list_res["stdout"] or "").splitlines()
                    if ln.strip()
                }
                for stale_id in sorted(existing_ids & stale_candidates):
                    d_res = _run_subprocess(
                        [
                            "gcloud",
                            "scheduler",
                            "jobs",
                            "delete",
                            stale_id,
                            f"--project={project_id}",
                            f"--location={sched_region}",
                            "--quiet",
                        ],
                        timeout=30,
                    )
                    deleted_stale_sched.append(
                        {
                            "job_name": stale_id,
                            "action": "delete_stale",
                            "status": "deleted"
                            if d_res["returncode"] == 0
                            else "failed",
                            "returncode": d_res["returncode"],
                            "stderr": d_res["stderr"][:400],
                        }
                    )
    pubsub_ok = pubsub_infra["status"] in {"applied", "not_applicable"}
    sched_ok = all(o["returncode"] == 0 for o in sched_outputs) and all(
        d.get("returncode", 0) == 0 for d in deleted_stale_sched
    )
    step_results["3_cloud_scheduler_jobs"] = {
        "status": "applied" if (pubsub_ok and sched_ok) else "partial_or_failed",
        "transport": "gcp_rest_api_zero_ssh" if zero_ssh else "gcloud_cli_local",
        "pubsub_trigger_infra": pubsub_infra,
        "results": sched_outputs,
        "reconciled_stale_jobs_deleted": deleted_stale_sched,
    }

    # Step 4: Cloud Logging metrics + live Cloud Monitoring notification channel & alert policies
    if zero_ssh:
        metric_outputs = _apply_log_based_metrics_zero_ssh(
            project_id=project_id,
            metrics=alerts["log_based_metrics"],
        )
    else:
        metric_outputs = []
        for metric in alerts["log_based_metrics"]:
            metric_args = [
                metric["name"],
                f"--project={project_id}",
                f"--description={metric['description']}",
                f"--log-filter={metric['filter']}",
                "--quiet",
            ]
            action = "create"
            res = _run_subprocess(
                ["gcloud", "logging", "metrics", "create", *metric_args], timeout=60
            )
            if res["returncode"] != 0 and "already exists" in res["stderr"].lower():
                action = "update"
                res = _run_subprocess(
                    ["gcloud", "logging", "metrics", "update", *metric_args], timeout=60
                )
            metric_outputs.append(
                {
                    "resource": f"metric:{metric['name']}",
                    "action": action,
                    "returncode": res["returncode"],
                    "stderr": res["stderr"][:600],
                }
            )

    policies_apply = _apply_cloud_monitoring_alerts_live(
        project_id=project_id,
        alert_notification_channel=alert_channel,
        alert_policies=alerts["alert_policies"],
    )
    metrics_ok = all(o["returncode"] == 0 for o in metric_outputs)
    policies_ok = policies_apply.get("status") == "applied"
    step_results["4_cloud_monitoring_alerts"] = {
        "status": "applied" if (metrics_ok and policies_ok) else "partial_or_failed",
        "metrics_results": metric_outputs,
        "notification_channel": policies_apply.get("notification_channel"),
        "alert_policies_results": policies_apply.get("policies", []),
    }

    all_steps_ok = all(
        step.get("status") in {"applied", "created", "already_exists", "not_applicable"}
        for step in step_results.values()
    )
    return {
        "status": "live_apply_completed"
        if all_steps_ok
        else "live_apply_partial_or_failed",
        "transport": "cloud_zero_ssh_rest_pubsub" if zero_ssh else "local_iap_ssh",
        "iap_ssh_used": not zero_ssh,
        "hdbuserstore_used": not zero_ssh,
        "sid": sid_u,
        "plan_hash": plan_hash,
        "steps": step_results,
    }


def troubleshoot_backup_failure(
    gcp_project_id: str,
    sid: str,
    vm_hostname: str,
    secondary_vm_hostname: str,
    backup_type: str,
    error_log_snippet: str,
    hana_log_usage_pct: int,
    dry_run: bool,
    mock_failure_scenario: str,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Read-only troubleshooting and deterministic Root Cause Analysis (RCA) for a failed SAP HANA backup (full or log, Backint or Disk Snapshot).

    Args:
        gcp_project_id: GCP project ID hosting the SAP HANA system.
        sid: 3-character SAP System ID (pass '' if unknown so auto-discovery detects it from the VM).
        vm_hostname: Primary or candidate HANA VM hostname.
        secondary_vm_hostname: Optional HA peer VM hostname (pass '' if standalone).
        backup_type: One of 'backint_full', 'backint_log', 'hana_disk_snapshot', or 'unknown'.
        error_log_snippet: Pasted error message or log lines from the alert/user (pass '' to fetch from logs/mock fixture).
        hana_log_usage_pct: Observed /hana/log filesystem utilization percent 0-100 (pass -1 if unknown).
        dry_run: False (default) to query live Cloud Logging and read-only VM logs via IAP SSH; True only when user explicitly requests dry-run / mock simulation.
        mock_failure_scenario: Dry-run scenario key when error_log_snippet is empty: 'stale_snapshot', 'gcs_403_iam', 'gcs_429_quota', 'orphaned_ebid_log_full', 'secondary_node_trigger', 'snapshot_rate_limit', or 'hdbuserstore_auth'. Pass '' if error_log_snippet is provided.

    Returns:
        dict containing the structured RCA (root_cause_category, severity, summary, matched_evidence, remediation_steps, safe_to_retry, pre_retry_fixes, recommended_retry_flags, active_primary_node).
    """
    proj = gcp_project_id.strip()
    host = vm_hostname.strip().lower()
    sid_u = sid.strip().upper()
    if not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "error": f"Invalid GCP project ID '{gcp_project_id}'.",
        }
    if host and not HOSTNAME_RE.match(host):
        return {"status": "error", "error": f"Invalid VM hostname '{vm_hostname}'."}
    if sid_u and not SID_RE.match(sid_u):
        return {"status": "error", "error": f"Invalid SAP SID '{sid}'."}
    if not host and not sid_u:
        return {
            "status": "error",
            "error": "Provide either a SAP SID (to auto-resolve VMs) or a VM hostname.",
        }

    norm_btype = backup_type.strip().lower()
    if norm_btype not in {
        "backint_full",
        "backint_log",
        "hana_disk_snapshot",
        "native_disk_gcs_purge",
        "restore_backint",
        "restore_disk_snapshot",
        "restore_hsr",
        "unknown",
    }:
        norm_btype = "unknown"
    typed_btype: Literal[
        "backint_full",
        "backint_log",
        "hana_disk_snapshot",
        "native_disk_gcs_purge",
        "restore_backint",
        "restore_disk_snapshot",
        "restore_hsr",
        "unknown",
    ] = norm_btype  # type: ignore[assignment]

    topologies = tool_context.state.get("topologies", {})
    if not dry_run and not host and sid_u:
        # Always verify live active PRIMARY right before inspecting failure logs
        resolved = resolve_vms_by_sid(
            gcp_project_id=proj,
            sid=sid_u,
            force_refresh=True,
            dry_run=False,
            tool_context=tool_context,
        )
        if resolved.get("status") != "success" or not resolved.get("topology"):
            return resolved
        topology = TopologyResult.model_validate(resolved["topology"])
        sid_u = topology.sid
    elif sid_u and sid_u in topologies:
        topology = TopologyResult.model_validate(topologies[sid_u])
    elif not host and sid_u:
        resolved = resolve_vms_by_sid(
            gcp_project_id=proj,
            sid=sid_u,
            force_refresh=False,
            dry_run=dry_run,
            tool_context=tool_context,
        )
        if resolved.get("status") != "success" or not resolved.get("topology"):
            return resolved
        topology = TopologyResult.model_validate(resolved["topology"])
        sid_u = topology.sid
    else:
        disc = discover_hana_topology(
            gcp_project_id=proj,
            vm_hostname=host,
            secondary_vm_hostname=secondary_vm_hostname,
            dry_run=dry_run,
            mock_cluster_state="healthy",
            tool_context=tool_context,
        )
        if disc.get("status") == "error":
            return disc
        sids_found = disc.get("discovered_sids", [])
        chosen = next((t for t in sids_found if t["sid"] == sid_u), sids_found[0])
        topology = TopologyResult.model_validate(chosen)
        sid_u = topology.sid

    log_lines: list[str] = []
    usage_pct: int | None = (
        hana_log_usage_pct if 0 <= hana_log_usage_pct <= 100 else None
    )
    source = "user_error_snippet"

    if error_log_snippet.strip():
        log_lines = [
            line for line in error_log_snippet.strip().splitlines() if line.strip()
        ]
    elif dry_run:
        key = (mock_failure_scenario or "stale_snapshot").strip().lower()
        fixture = MOCK_FAILURE_SCENARIOS.get(
            key, MOCK_FAILURE_SCENARIOS["stale_snapshot"]
        )
        log_lines = list(fixture["logs"])  # type: ignore[arg-type]
        if typed_btype == "unknown":
            typed_btype = str(fixture["backup_type"])  # type: ignore[assignment]
        if usage_pct is None:
            usage_pct = int(fixture["hana_log_usage_pct"])  # type: ignore[arg-type]
        source = f"mock_fixture:{key}"
    elif is_cloud_zero_ssh_mode():
        source = "zero_ssh_cloud_logging_and_monitoring"
        if topology.primary_node:
            logs_bundle = fetch_hana_logs_from_cloud_logging(
                gcp_project_id=proj,
                sid=sid_u,
                database_name=sid_u,
                backup_id="",
                start_time_utc="",
                primary_node=topology.primary_node,
            )
            log_lines.extend(logs_bundle.get("backup_log") or [])
            log_lines.extend(logs_bundle.get("backint_log") or [])
            log_lines.extend(logs_bundle.get("agent_log") or [])
            if usage_pct is None:
                usage_pct = fetch_hana_log_disk_usage_from_monitoring(
                    gcp_project_id=proj,
                    primary_node=topology.primary_node,
                )
    else:
        source = "live_cloud_logging_and_ssh"
        try:
            from google.cloud import logging as cloud_logging

            logging_client = cloud_logging.Client(project=proj)
            flt = (
                'resource.type="gce_instance" '
                'AND logName:"google-cloud-sap-agent" '
                "AND severity>=ERROR"
            )
            entries = list(logging_client.list_entries(filter_=flt, max_results=20))
            for entry in entries:
                payload = getattr(entry, "payload", "")
                if payload:
                    log_lines.append(str(payload))
        except Exception as exc:
            log_lines.append(f"Cloud Logging query warning: {exc}")

        if topology.primary_node:
            diag_cmd = (
                "df -P /hana/log 2>/dev/null | tail -n 1; "
                "echo '---BACKINT---'; "
                "sudo tail -n 30 /var/log/google-cloud-sap-agent-backint.log 2>/dev/null || true; "
                "echo '---SNAPSHOT---'; "
                "sudo tail -n 30 /var/log/google-cloud-sap-agent/hanadiskbackup.log 2>/dev/null || true"
            )
            ssh_res = _run_subprocess(
                _iap_ssh_argv(
                    proj, topology.primary_zone, topology.primary_node, diag_cmd
                ),
                timeout=45,
            )
            if ssh_res["stdout"]:
                log_lines.extend(ssh_res["stdout"].splitlines())

    rca = classify_backup_failure(
        sid=sid_u,
        gcp_project_id=proj,
        backup_type=typed_btype,
        log_lines=log_lines,
        topology=topology,
        hana_log_usage_pct=usage_pct,
        diagnostics_source=source,
    )

    rcas = dict(tool_context.state.get("last_rcas", {}))
    rcas[sid_u] = rca.model_dump(mode="json")
    tool_context.state["last_rcas"] = rcas

    return {
        "status": "success",
        "rca": rca.model_dump(mode="json"),
        "next_action_required": (
            "Present this RCA and remediation steps clearly to the user, then explicitly ask "
            "whether they want to retry the backup now (never call retry_backup without user confirmation)."
        ),
    }


_SAFE_DB_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,29}$")


def _resolve_target_databases(
    target_databases: str,
    sid: str,
    discovered_tenants: list[str] | None,
) -> list[str]:
    """Resolve requested target_databases ('', 'ALL', or comma-separated DB names) into an ordered list (SYSTEMDB first, then tenants)."""
    all_dbs = ordered_hana_databases(sid, discovered_tenants)
    raw = target_databases.strip().upper()
    if not raw or raw == "ALL":
        return all_dbs

    requested = [
        item.strip()
        for item in re.split(r"[,;\s]+", raw)
        if item.strip() and item.strip() != "ALL"
    ]
    if not requested:
        return all_dbs

    validated: list[str] = []
    for db in requested:
        if not _SAFE_DB_NAME_RE.match(db):
            raise ValueError(
                f"Invalid HANA database name '{db}'. Expected SYSTEMDB or a valid tenant DB name."
            )
        if db not in validated:
            validated.append(db)

    if "SYSTEMDB" in validated:
        return ["SYSTEMDB", *[db for db in validated if db != "SYSTEMDB"]]
    return validated


def _resolve_default_userstore_key(
    requested_key: str,
    sid: str,
    state: dict[str, Any],
) -> str:
    """Resolve hdbuserstore key alias from explicit arg -> planned config -> discovered VM keys -> BACKUP_KEY."""
    if requested_key.strip():
        return requested_key.strip()
    sid_cfg = (state.get("sid_configs") or {}).get(sid, {})
    if sid_cfg.get("hdbuserstore_key"):
        return str(sid_cfg["hdbuserstore_key"]).strip()
    discovered_keys = (state.get("discovered_userstore_keys") or {}).get(sid, [])
    for preferred in ("BACKUP_KEY", "BACKUP"):
        if preferred in discovered_keys:
            return preferred
    if discovered_keys:
        return str(discovered_keys[0])
    return "BACKUP_KEY"


def _build_primary_preflight_shell_snippet(sid_u: str, *, is_ha: bool = True) -> str:
    """Build an atomic VM-side live HSR PRIMARY + online preflight check prepended to every backup command."""
    sid_lc = sid_u.lower()
    if is_ha:
        mode_guard = (
            'if [ "$SR_MODE" != "primary" ]; then '
            f"echo \"ERROR: HA node $(hostname) HSR mode is '${{SR_MODE:-unknown}}' (not PRIMARY) for {sid_u}; aborting backup.\" >&2; exit 2; "
            "fi; "
        )
    else:
        mode_guard = (
            'if [ "$SR_MODE" != "primary" ] && [ "$SR_MODE" != "none" ]; then '
            f"echo \"ERROR: Node $(hostname) HSR mode is '${{SR_MODE:-unknown}}' (not PRIMARY) for {sid_u}; aborting backup.\" >&2; exit 2; "
            "fi; "
        )
    return (
        f"SR_OUT=$(sudo -i -u {sid_lc}adm hdbnsutil -sr_state 2>/dev/null) || "
        f'{{ echo "ERROR: hdbnsutil -sr_state failed on $(hostname) for {sid_u}; aborting backup." >&2; exit 2; }}; '
        "SR_MODE=$(printf '%s\\n' \"$SR_OUT\" | awk -F': ' '/^mode:/{print tolower($2); exit}'); "
        "SR_ONLINE=$(printf '%s\\n' \"$SR_OUT\" | awk -F': ' '/^online:/{print tolower($2); exit}'); "
        'if [ "$SR_ONLINE" = "false" ]; then '
        f'echo "ERROR: HANA is offline (online=false) on $(hostname) for {sid_u}; aborting backup." >&2; exit 2; '
        "fi; " + mode_guard
    )


def _resolve_live_primary_for_backup(
    *,
    gcp_project_id: str,
    sid_u: str,
    tool_context: ToolContext,
    dry_run: bool,
    requested_host: str = "",
    requested_zone: str = "",
    requested_disk: str = "",
    requested_inst: str = "",
    db_engine: str = "",
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Always verify live which node is the active PRIMARY before triggering or retrying a live backup.

    Never relies on hardcoded hostnames or stale cached primary entries when dry_run=False.
    """
    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        return None, {
            "status": "error",
            "error": f"Invalid gcp_project_id '{gcp_project_id}'.",
        }
    if not SID_RE.match(sid_u):
        return None, {"status": "error", "error": f"Invalid SAP SID '{sid_u}'."}

    topologies = dict(tool_context.state.get("topologies", {}))
    prev_topo = topologies.get(sid_u) or {}
    prev_primary = str(prev_topo.get("primary_node", "")).strip().lower()

    if dry_run:
        host = requested_host.strip().lower() or prev_primary
        zone = (
            requested_zone.strip().lower()
            or str(prev_topo.get("primary_zone", "")).strip().lower()
            or ("us-central1-a" if requested_host.strip() else "")
        )
        if not host:
            return None, {
                "status": "topology_required",
                "error": (
                    f"Topology not yet discovered for SID '{sid_u}'. "
                    "Call discover_hana_topology or resolve_vms_by_sid first."
                ),
            }
        topo_disks = prev_topo.get("hana_data_disks", [])
        disk = requested_disk.strip().lower() or (
            str(topo_disks[0]).lower() if topo_disks else ""
        )
        inst = requested_inst.strip() or str(prev_topo.get("instance_number", "00"))
        return (
            {
                "host": host,
                "zone": zone,
                "disk": disk,
                "instance_number": inst,
                "tenants": list(prev_topo.get("tenants") or [sid_u]),
                "is_ha": str(prev_topo.get("deployment_type", "HA")).upper() == "HA",
                "live_primary_verified": False,
                "primary_resolution_source": "dry_run_state",
                "failover_detected": False,
                "previous_primary_node": "",
            },
            None,
        )

    # ZERO-SSH CLOUD MODE: Verify live active primary directly over private-VPC TLS SQL
    # (BACKUP_MONITOR from Secret Manager — ZERO IAP SSH, ZERO hdbuserstore!)
    if is_cloud_zero_ssh_mode():
        inst_num = str(
            requested_inst.strip() or prev_topo.get("instance_number") or "00"
        ).zfill(2)
        eng_low = db_engine.strip().lower()
        if eng_low and eng_low != "hana":
            # Non-HANA DB engines (MaxDB, SAP ASE, Oracle, IBM Db2, SQL Server) execute
            # directly on the VM worker via private Pub/Sub without HANA TLS SQL probe.
            target_h = (
                requested_host.strip().lower()
                or prev_primary
                or "vm-pubsub-auto-primary"
            )
            target_z = (
                requested_zone.strip().lower()
                or str(prev_topo.get("primary_zone", "")).strip().lower()
                or "us-central1-a"
            )
            return (
                {
                    "host": target_h,
                    "zone": target_z,
                    "disk": requested_disk.strip().lower(),
                    "instance_number": inst_num,
                    "tenants": [sid_u],
                    "is_ha": False,
                    "live_primary_verified": True,
                    "primary_resolution_source": f"vm_worker_{eng_low}_pubsub_dispatch",
                    "failover_detected": False,
                    "previous_primary_node": "",
                },
                None,
            )
        # 1. Prefer Outbound Telemetry Hub first (Zero-Inbound-Port architecture — zero inbound DB ports!).
        #    The VM worker ALSO re-verifies live local `hdbnsutil -sr_state` before executing the backup.
        tel = fetch_fleet_telemetry_from_cloud_logging(
            gcp_project_id=proj, sid_filter=sid_u
        )
        if tel.get("status") == "success" and sid_u in (
            tel.get("records_by_sid") or {}
        ):
            disc_tel = build_fleet_discovery_from_telemetry(tel)
            topo_tel = next(
                (
                    t
                    for t in (disc_tel.get("discovered_sids") or [])
                    if str(t.get("sid", "")).upper() == sid_u
                ),
                None,
            )
            if topo_tel is not None:
                health_tel = str(topo_tel.get("cluster_health", "UNKNOWN")).upper()
                if health_tel == "SPLIT_BRAIN":
                    return None, {
                        "status": "blocked",
                        "error": (
                            f"Blocked backup for SID '{sid_u}': live telemetry reported "
                            "cluster_health='SPLIT_BRAIN'. Resolve HSR split-brain first."
                        ),
                    }
                live_h = str(topo_tel.get("primary_node", "")).strip().lower()
                live_z = str(topo_tel.get("primary_zone", "")).strip().lower()
                if live_h and live_z and health_tel in {"HEALTHY", "DEGRADED"}:
                    topologies[sid_u] = topo_tel
                    tool_context.state["topologies"] = topologies
                    tel_disks = [
                        str(d).lower()
                        for d in (topo_tel.get("hana_data_disks") or [])
                        if str(d).strip()
                    ]
                    return (
                        {
                            "host": live_h,
                            "zone": live_z,
                            "disk": requested_disk.strip().lower()
                            or (tel_disks[0] if tel_disks else ""),
                            "instance_number": str(
                                topo_tel.get("instance_number") or inst_num
                            ).zfill(2),
                            "tenants": list(
                                topo_tel.get("tenants")
                                or prev_topo.get("tenants")
                                or ["SYSTEMDB", sid_u]
                            ),
                            "is_ha": str(
                                topo_tel.get("deployment_type", "HA")
                            ).upper()
                            == "HA",
                            "live_primary_verified": True,
                            "primary_resolution_source": (
                                "outbound_telemetry_hub_and_vm_local_hsr_gate"
                            ),
                            "failover_detected": bool(
                                prev_primary and prev_primary != live_h
                            ),
                            "previous_primary_node": prev_primary
                            if prev_primary and prev_primary != live_h
                            else "",
                        },
                        None,
                    )

        # 2. Optional direct private-VPC TLS SQL probe ONLY when direct TLS fallback is explicitly enabled.
        cands: list[tuple[str, str]] = []
        if prev_primary and prev_topo.get("primary_zone"):
            cands.append((prev_primary, str(prev_topo["primary_zone"]).strip().lower()))
        if requested_host.strip() and requested_zone.strip():
            rq = (requested_host.strip().lower(), requested_zone.strip().lower())
            if rq not in cands:
                cands.append(rq)
        for sec in prev_topo.get("secondary_nodes") or []:
            sh = str(sec.get("hostname", "")).strip().lower()
            sz = str(sec.get("zone", "")).strip().lower()
            if sh and sz and (sh, sz) not in cands:
                cands.append((sh, sz))
        if is_direct_tls_fallback_enabled():
            for idx, (cand_host, cand_zone) in enumerate(cands):
                probe = probe_hana_backup_status_zero_ssh(
                    gcp_project_id=proj,
                    sid=sid_u,
                    instance_number=inst_num,
                    zone=cand_zone,
                    vm_hostname=cand_host,
                )
                if probe.get("not_primary"):
                    continue
                topo_disks = [
                    str(d).lower()
                    for d in (prev_topo.get("hana_data_disks") or [])
                    if str(d).strip()
                ]
                return (
                    {
                        "host": cand_host,
                        "zone": cand_zone,
                        "disk": requested_disk.strip().lower()
                        or (topo_disks[0] if topo_disks else ""),
                        "instance_number": inst_num,
                        "tenants": probe.get("discovered_dbs")
                        or list(prev_topo.get("tenants") or [sid_u]),
                        "is_ha": str(prev_topo.get("deployment_type", "HA")).upper()
                        == "HA",
                        "live_primary_verified": True,
                        "primary_resolution_source": "zero_ssh_tls_sql_primary_probe",
                        "failover_detected": idx > 0
                        or bool(prev_primary and prev_primary != cand_host),
                        "previous_primary_node": prev_primary
                        if prev_primary and prev_primary != cand_host
                        else "",
                    },
                    None,
                )
            if cands:
                return None, {
                    "status": "blocked",
                    "error": (
                        f"Blocked backup for SID '{sid_u}': live Zero-SSH TLS primary check "
                        "could not confirm an active online PRIMARY node."
                    ),
                }

        # 3. Zero-Inbound-Port fallback: Pub/Sub pull workers enforce live local HSR primary check (`hdbnsutil -sr_state`)!
        fallback_zone = (
            requested_zone.strip().lower()
            or str(prev_topo.get("primary_zone", "")).strip().lower()
        )
        if not ZONE_RE.match(fallback_zone):
            def_reg = (
                os.environ.get("DASHBOARD_DEFAULT_REGION", "").strip().lower()
                or os.environ.get("GOOGLE_CLOUD_REGION", "").strip().lower()
                or "us-central1"
            )
            cand_z = f"{def_reg}-a"
            fallback_zone = cand_z if ZONE_RE.match(cand_z) else "us-central1-a"
        return (
            {
                "host": prev_primary
                or requested_host.strip().lower()
                or "vm-pubsub-auto-primary",
                "zone": fallback_zone,
                "disk": requested_disk.strip().lower(),
                "instance_number": inst_num,
                "tenants": list(prev_topo.get("tenants") or ["SYSTEMDB", sid_u]),
                "is_ha": True,
                "live_primary_verified": True,
                "primary_resolution_source": "vm_worker_local_hsr_gate",
                "failover_detected": False,
                "previous_primary_node": "",
            },
            None,
        )

    # LIVE EXECUTION: Always perform fresh, uncached HSR primary verification across cluster VMs!
    try:
        res, all_topos, _vm_map = resolve_sid_to_vms(
            gcp_project_id=proj,
            sid=sid_u,
            force_refresh=True,
            dry_run=False,
            registry=FLEET_REGISTRY,
        )
    except Exception as exc:
        return None, {
            "status": "error",
            "error": f"Live primary verification failed for SID '{sid_u}' in project '{proj}': {exc}",
        }

    if all_topos:
        saved_keys = dict(tool_context.state.get("discovered_userstore_keys", {}))
        for k_sid, t_obj in all_topos.items():
            topologies[k_sid] = t_obj.model_dump(mode="json")
            if t_obj.discovered_userstore_keys:
                saved_keys[k_sid] = sorted(
                    set(saved_keys.get(k_sid, []))
                    | set(t_obj.discovered_userstore_keys)
                )
        tool_context.state["topologies"] = topologies
        if saved_keys:
            tool_context.state["discovered_userstore_keys"] = saved_keys

    if not res.found or res.topology is None:
        return None, {
            "status": "error",
            "error": (
                f"Live primary verification failed: no running SAP HANA VM found for SID '{sid_u}' "
                f"in project '{proj}'."
            ),
            "notes": res.notes,
        }

    live_topo = res.topology
    if (
        live_topo.cluster_health in {"SPLIT_BRAIN", "UNKNOWN"}
        or not live_topo.primary_node
    ):
        return None, {
            "status": "blocked",
            "error": (
                f"Blocked backup for SID '{sid_u}': live HSR verification reported "
                f"cluster_health='{live_topo.cluster_health}' (no single active online PRIMARY node)."
            ),
            "diagnostics": live_topo.diagnostics,
        }

    live_primary = live_topo.primary_node.strip().lower()
    live_zone = live_topo.primary_zone.strip().lower()
    baseline_primary = prev_primary or requested_host.strip().lower()
    failover_detected = bool(baseline_primary and baseline_primary != live_primary)

    # On failover, ALWAYS prefer the live active primary's own HANA data disk (never old primary's disk)
    live_disks = [str(d).lower() for d in live_topo.hana_data_disks if str(d).strip()]
    disk = (
        live_disks[0]
        if (failover_detected or not requested_disk.strip()) and live_disks
        else requested_disk.strip().lower()
    )

    return (
        {
            "host": live_primary,
            "zone": live_zone,
            "disk": disk,
            "instance_number": requested_inst.strip() or live_topo.instance_number,
            "tenants": list(live_topo.tenants),
            "is_ha": live_topo.deployment_type == "HA",
            "live_primary_verified": True,
            "primary_resolution_source": f"live_hsr_probe:{res.resolution_tier}",
            "failover_detected": failover_detected,
            "previous_primary_node": baseline_primary if failover_detected else "",
        },
        None,
    )


def _build_completion_gated_db_remote_cmd(
    sid_u: str,
    key: str,
    sql: str,
    db_name: str,
    wait_for_active_check: bool = True,
    is_ha: bool = True,
) -> str:
    """Build a remote command that verifies live HSR PRIMARY status, waits until SYS_DATABASES.M_BACKUP_CATALOG shows 0 running data backups, runs synchronous hdbsql, and re-checks completion."""
    sid_lc = sid_u.lower()
    preflight = _build_primary_preflight_shell_snippet(sid_u, is_ha=is_ha)
    if not wait_for_active_check:
        return (
            "set -eu; "
            + preflight
            + f"sudo -i -u {sid_lc}adm hdbsql -U {shlex.quote(key)} {shlex.quote(sql)}"
        )
    check_sql = ACTIVE_DATA_BACKUP_CHECK_SQL
    q_key = shlex.quote(key)
    q_sql = shlex.quote(sql)
    q_check = shlex.quote(check_sql)
    return (
        "set -eu; " + preflight + "waited=0; "
        "while true; do "
        f"  running=$(sudo -i -u {sid_lc}adm hdbsql -U {q_key} -x -a {q_check} 2>/dev/null | tr -dc '0-9' || echo 0); "
        '  [ "${running:-0}" -eq 0 ] && break; '
        '  [ "$waited" -ge 7200 ] && { echo "ERROR: Previous HANA data backup still running after 7200s; aborting trigger for '
        + db_name
        + '." >&2; exit 1; }; '
        "  sleep 15; waited=$((waited + 15)); "
        "done; "
        f"sudo -i -u {sid_lc}adm hdbsql -U {q_key} {q_sql}; "
        "waited=0; "
        "while true; do "
        f"  running=$(sudo -i -u {sid_lc}adm hdbsql -U {q_key} -x -a {q_check} 2>/dev/null | tr -dc '0-9' || echo 0); "
        '  [ "${running:-0}" -eq 0 ] && break; '
        '  [ "$waited" -ge 300 ] && break; '
        "  sleep 5; waited=$((waited + 5)); "
        "done"
    )


def _run_sequential_hana_backup(
    *,
    proj: str,
    sid_u: str,
    host: str,
    z: str,
    btype: str,
    key: str,
    resolved_disk: str,
    target_dbs: list[str],
    all_discovered_dbs: list[str],
    backup_prefix: str,
    abandon_prepared_snapshot: bool,
    dry_run: bool,
    user_confirmed: bool,
    mode_label: str,
    is_ha: bool = True,
    live_primary_verified: bool = False,
    primary_resolution_source: str = "dry_run_state",
    failover_detected: bool = False,
    previous_primary_node: str = "",
    initiated_by: str = "",
    audit_id: str = "",
    bucket_name: str = "",
    folder_prefix: str = "",
    staging_dir: str = "/backup",
    disk_retention_count: int = 1,
    max_disk_usage_pct: int = 85,
    db_engine: str = "hana",
    custom_hooks_plan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build or sequentially execute completion-gated per-database Backint commands, full-system HANA disk snapshot, or Option D native SQL disk -> GCS -> purge backups.

    Every remote command runs an atomic VM-side `hdbnsutil -sr_state` PRIMARY check before executing.
    The (N+1)th database is triggered ONLY after the Nth database backup has completely
    finished (synchronous `hdbsql` exit code 0 AND `SYS_DATABASES.M_BACKUP_CATALOG`
    confirming 0 running data backups). If any database fails, subsequent tenants are
    skipped rather than triggered.
    """
    eng_clean = (db_engine or "hana").strip().lower()
    bkt_clean = bucket_name.strip().removeprefix("gs://").rstrip("/")
    stg_clean = (staging_dir or "/backup").strip().rstrip("/") or "/backup"
    pfx_clean = folder_prefix.strip().strip("/") or f"sap-hana/{proj}/{sid_u}"

    # ZERO-SSH CLOUD MODE: Dispatch allow-listed backup actions via private Cloud Pub/Sub
    # using GCP Secret Manager (`BACKUP_OPERATOR` / `-password-secret`) — ZERO IAP SSH, ZERO hdbuserstore!
    if is_cloud_zero_ssh_mode():
        action_map = {
            "backint_full": "run_backint_full",
            "backint_log": "run_backint_log",
            "hana_disk_snapshot": "run_hana_disk_snapshot",
            "native_disk_gcs_purge": "run_native_full_stage_gcs_purge",
        }
        action_name = action_map.get(btype)
        if not action_name:
            return {
                "status": "error",
                "error": f"Unsupported backup_type '{btype}' for zero-SSH Pub/Sub dispatch.",
            }
        operator_secret = secret_name_for_hana_role(sid_u, "operator")
        eff_targets = (
            ["FULL_SYSTEM"]
            if btype == "hana_disk_snapshot"
            else ([sid_u] if eng_clean != "hana" else target_dbs)
        )
        pubsub_params: dict[str, Any] = {
            "backup_type": btype,
            "db_engine": eng_clean,
            "target_databases": eff_targets,
            "backup_prefix": backup_prefix,
            "abandon_prepared_snapshot": abandon_prepared_snapshot,
            "hanadiskbackup_password_secret_flag": f"-password-secret={operator_secret}",
            "execution_mode": (
                "precheck_purge_native_sql_gcs_copy"
                if btype == "native_disk_gcs_purge"
                else "sequential_wait_for_completion"
            ),
            "stop_on_failure": True,
        }
        if isinstance(custom_hooks_plan, dict) and (
            custom_hooks_plan.get("pre_hooks") or custom_hooks_plan.get("post_hooks")
        ):
            pubsub_params["pre_hooks"] = list(custom_hooks_plan.get("pre_hooks") or [])
            pubsub_params["post_hooks"] = list(custom_hooks_plan.get("post_hooks") or [])
            pubsub_params["custom_hooks_count"] = int(
                custom_hooks_plan.get("total_hooks")
                or (len(pubsub_params["pre_hooks"]) + len(pubsub_params["post_hooks"]))
            )
        if btype == "native_disk_gcs_purge":
            pubsub_params.update(
                {
                    "bucket_name": bkt_clean,
                    "folder_prefix": pfx_clean,
                    "gcs_tier_prefix": "daily-full",
                    "staging_dir": stg_clean,
                    "disk_retention_count": max(0, int(disk_retention_count)),
                    "max_disk_usage_pct": max(50, min(95, int(max_disk_usage_pct))),
                }
            )
        primary_meta = {
            "live_primary_verified": live_primary_verified,
            "primary_resolution_source": primary_resolution_source,
            "failover_detected": failover_detected,
            "previous_primary_node": previous_primary_node,
        }
        if dry_run or not user_confirmed:
            return {
                "status": f"dry_run_{mode_label}_preview",
                "transport": "zero_ssh_pubsub_secret_manager",
                "iap_ssh_used": False,
                "hdbuserstore_used": False,
                "password_secret_name": operator_secret,
                "sid": sid_u,
                "backup_type": btype,
                "target_primary_node": host,
                "zone": z,
                "discovered_databases": all_discovered_dbs,
                "target_databases": pubsub_params["target_databases"],
                "pubsub_action": action_name,
                "pubsub_params": pubsub_params,
                "user_confirmed": user_confirmed,
                **primary_meta,
            }
        dispatched = publish_backup_action_pubsub(
            gcp_project_id=proj,
            sid=sid_u,
            action=action_name,
            payload=pubsub_params,
            initiated_by=initiated_by,
            audit_id=audit_id,
        )
        return {
            **dispatched,
            "backup_type": btype,
            "target_primary_node": host,
            "zone": z,
            "discovered_databases": all_discovered_dbs,
            "target_databases": pubsub_params["target_databases"],
            **primary_meta,
        }

    planned_runs: list[dict[str, Any]] = []
    preflight = _build_primary_preflight_shell_snippet(sid_u, is_ha=is_ha)
    if btype == "backint_full":
        for idx, db_name in enumerate(target_dbs):
            sql = (
                f"BACKUP DATA FOR {db_name} USING BACKINT ('{backup_prefix}_{db_name}')"
            )
            remote_cmd = _build_completion_gated_db_remote_cmd(
                sid_u=sid_u,
                key=key,
                sql=sql,
                db_name=db_name,
                wait_for_active_check=True,
                is_ha=is_ha,
            )
            planned_runs.append(
                {
                    "order": idx + 1,
                    "database": db_name,
                    "wait_for_database": target_dbs[idx - 1] if idx > 0 else None,
                    "sql": sql,
                    "iap_ssh_command": _iap_ssh_argv(proj, z, host, remote_cmd),
                }
            )
    elif btype == "backint_log":
        for idx, db_name in enumerate(target_dbs):
            sql = "ALTER SYSTEM RECLAIM LOG"
            if db_name == "SYSTEMDB":
                remote_cmd = (
                    "set -eu; "
                    + preflight
                    + f"sudo -i -u {sid_u.lower()}adm hdbsql -U {shlex.quote(key)} "
                    + f"{shlex.quote(sql)}"
                )
            else:
                remote_cmd = (
                    "set -eu; "
                    + preflight
                    + f"sudo -i -u {sid_u.lower()}adm hdbsql -U {shlex.quote(key)} "
                    + f"-d {shlex.quote(db_name)} {shlex.quote(sql)}"
                )
            planned_runs.append(
                {
                    "order": idx + 1,
                    "database": db_name,
                    "wait_for_database": target_dbs[idx - 1] if idx > 0 else None,
                    "sql": sql,
                    "iap_ssh_command": _iap_ssh_argv(proj, z, host, remote_cmd),
                }
            )
    elif btype == "hana_disk_snapshot":
        if not resolved_disk:
            return {
                "status": "error",
                "error": "data_disk_name is required for a hana_disk_snapshot backup.",
            }
        flags = [
            "sudo",
            "/usr/bin/google_cloud_sap_agent",
            "hanadiskbackup",
            f"-project={proj}",
            "-host=localhost",
            f"-sid={sid_u}",
            f"-source-disk={resolved_disk}",
            f"-source-disk-zone={z}",
            f"-hdbuserstore-key={key}",
            "-snapshot-type=STANDARD",
            "-freeze-file-system=true",
            "-send-metrics-to-monitoring=true",
        ]
        if abandon_prepared_snapshot:
            flags.append("-abandon-prepared=TRUE")
        remote_cmd = "set -eu; " + preflight + " ".join(flags)
        planned_runs.append(
            {
                "order": 1,
                "database": "FULL_SYSTEM",
                "wait_for_database": None,
                "covered_databases": all_discovered_dbs,
                "command": remote_cmd,
                "iap_ssh_command": _iap_ssh_argv(proj, z, host, remote_cmd),
            }
        )
    elif btype == "native_disk_gcs_purge":
        stage_root = f"{stg_clean}/{eng_clean}/{sid_u}"
        eff_dbs = target_dbs if eng_clean == "hana" else [sid_u]
        keep_before = max(0, int(disk_retention_count) - 1)
        for idx, db_name in enumerate(eff_dbs):
            if eng_clean == "hana":
                sql = (
                    f"BACKUP DATA USING FILE ('{stage_root}/<BACKUP_ID>/SYSTEMDB_<BACKUP_ID>')"
                    if db_name == "SYSTEMDB"
                    else f"BACKUP DATA FOR {db_name} USING FILE ('{stage_root}/<BACKUP_ID>/{db_name}_<BACKUP_ID>')"
                )
            else:
                sql = (
                    f"NATIVE_SQL_BACKUP({eng_clean.upper()}, SID={sid_u}, "
                    f"STAGE={stage_root}/<BACKUP_ID>)"
                )
            remote_cmd = (
                f"# Option D (Universal {eng_clean.upper()}) -> "
                f"Step 1: Pre-check disk usage < {max_disk_usage_pct}% & purge old verified runs > {keep_before}; "
                f"Step 2: {sql}; "
                f"Step 3: Copy to gs://{bkt_clean or '<bucket>'}/{pfx_clean}/daily-full/{eng_clean}/{sid_u}/ "
                f"& keep <= {disk_retention_count} verified run(s) on disk"
            )
            planned_runs.append(
                {
                    "order": idx + 1,
                    "database": db_name,
                    "wait_for_database": eff_dbs[idx - 1] if idx > 0 else None,
                    "db_engine": eng_clean,
                    "staging_dir": stg_clean,
                    "bucket_name": bkt_clean,
                    "disk_retention_count": disk_retention_count,
                    "max_disk_usage_pct": max_disk_usage_pct,
                    "sql": sql,
                    "iap_ssh_command": _iap_ssh_argv(proj, z, host, remote_cmd),
                }
            )
    else:
        return {
            "status": "error",
            "error": (
                f"Unsupported backup_type '{btype}'. "
                "Use 'backint_full', 'backint_log', 'hana_disk_snapshot', or 'native_disk_gcs_purge'."
            ),
        }

    primary_meta = {
        "live_primary_verified": live_primary_verified,
        "primary_resolution_source": primary_resolution_source,
        "failover_detected": failover_detected,
        "previous_primary_node": previous_primary_node,
    }

    if dry_run:
        return {
            "status": f"dry_run_{mode_label}_preview",
            "sid": sid_u,
            "backup_type": btype,
            "target_primary_node": host,
            "zone": z,
            "hdbuserstore_key": key,
            "discovered_databases": all_discovered_dbs,
            "target_databases": target_dbs
            if btype != "hana_disk_snapshot"
            else ["FULL_SYSTEM"],
            "execution_mode": "sequential_wait_for_completion",
            "wait_for_previous_db_completion": True,
            "stop_on_failure": True,
            "user_confirmed": user_confirmed,
            "abandon_prepared_snapshot": abandon_prepared_snapshot,
            **primary_meta,
            "planned_database_commands": planned_runs,
            "iap_ssh_command": planned_runs[0]["iap_ssh_command"],
            "note": (
                f"Dry-run {mode_label} preview generated (zero live VM execution). "
                "Each database runs strictly sequentially (SYSTEMDB -> Tenant 1 -> Tenant 2 ...) "
                "with VM-side live HSR PRIMARY preflight verification: the next tenant is triggered "
                "ONLY after the previous DB backup finishes completely."
            ),
        }

    db_results: list[dict[str, Any]] = []
    prior_failed_db: str | None = None
    for run in planned_runs:
        if prior_failed_db is not None:
            db_results.append(
                {
                    "order": run["order"],
                    "database": run["database"],
                    "wait_for_database": run["wait_for_database"],
                    "status": "skipped_previous_db_failed",
                    "skipped_reason": (
                        f"Not triggered because previous database '{prior_failed_db}' backup did not finish cleanly."
                    ),
                    "sql": run.get("sql", ""),
                    "returncode": -1,
                }
            )
            continue

        started_utc = datetime.datetime.now(datetime.UTC).isoformat()
        t0 = time.monotonic()
        res = _run_subprocess(run["iap_ssh_command"], timeout=1800)
        elapsed = round(time.monotonic() - t0, 2)
        finished_utc = datetime.datetime.now(datetime.UTC).isoformat()
        ok = res["returncode"] == 0
        db_results.append(
            {
                "order": run["order"],
                "database": run["database"],
                "wait_for_database": run["wait_for_database"],
                "status": "succeeded" if ok else "failed",
                "started_at_utc": started_utc,
                "finished_at_utc": finished_utc,
                "duration_seconds": elapsed,
                "sql": run.get("sql", ""),
                "returncode": res["returncode"],
                "stdout": res["stdout"][:1000],
                "stderr": _clean_ssh_stderr(res["stderr"], max_chars=1500),
            }
        )
        if not ok:
            prior_failed_db = str(run["database"])

    all_ok = all(r["status"] == "succeeded" for r in db_results)
    return {
        "status": f"{mode_label}_succeeded" if all_ok else f"{mode_label}_failed",
        "sid": sid_u,
        "backup_type": btype,
        "target_primary_node": host,
        "zone": z,
        "hdbuserstore_key": key,
        "discovered_databases": all_discovered_dbs,
        "target_databases": [r["database"] for r in db_results],
        "execution_mode": "sequential_wait_for_completion",
        "wait_for_previous_db_completion": True,
        "stop_on_failure": True,
        **primary_meta,
        "database_results": db_results,
        "returncode": 0
        if all_ok
        else next(r["returncode"] for r in db_results if r["returncode"] != 0),
    }


def list_approved_custom_hooks(
    gcp_project_id: str,
    activity: str = "",
    sid: str = "",
) -> dict[str, Any]:
    """List approved Zero-SSH custom Pre/Post Hook scripts registered for a GCP project, optionally filtered by activity ('backup'/'restore') and SAP SID.

    Use this before triggering an ad-hoc backup or validating/executing a restore so the user can choose whether to attach any approved Pre/Post hook scripts.
    """
    from app.custom_hooks import list_custom_hooks

    hooks = list_custom_hooks(gcp_project_id=gcp_project_id.strip(), force_sync=False)
    act_f = activity.strip().lower()
    sid_f = sid.strip().upper()
    filtered = []
    for h in hooks:
        if h.get("enabled") is False:
            continue
        h_act = str(h.get("activity") or "both").lower()
        if act_f and h_act not in (act_f, "both"):
            continue
        h_sids = [str(s).upper() for s in (h.get("sids") or []) if str(s).strip()]
        if sid_f and h_sids and sid_f not in h_sids:
            continue
        filtered.append(
            {
                "hook_id": h.get("hook_id", ""),
                "name": h.get("name", ""),
                "activity": h_act,
                "phase": h.get("phase", ""),
                "script_path": h.get("script_path", ""),
                "run_as_user": h.get("run_as_user", "sidadm"),
                "on_failure": h.get("on_failure", "abort"),
                "timeout_seconds": h.get("timeout_seconds", 300),
                "sids": h_sids,
            }
        )
    return {
        "status": "ok",
        "gcp_project_id": gcp_project_id.strip(),
        "activity_filter": act_f or "all",
        "sid_filter": sid_f or "ALL",
        "count": len(filtered),
        "hooks": filtered,
    }


def trigger_hana_backup(
    gcp_project_id: str,
    sid: str,
    target_databases: str,
    backup_type: str,
    hdbuserstore_key: str,
    dry_run: bool,
    user_confirmed: bool,
    tool_context: ToolContext,
    bucket_name: str = "",
    folder_prefix: str = "",
    staging_dir: str = "/backup",
    disk_retention_count: int = 1,
    max_disk_usage_pct: int = 85,
    db_engine: str = "",
    pre_hook_ids: list[str] | None = None,
    post_hook_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Trigger an on-demand database backup (Backint full/log, HANA disk snapshot, or Option D native SQL disk -> GCS -> purge for all DB types) after live active PRIMARY verification and explicit user confirmation.

    When dry_run=False, ALWAYS probes the cluster live via `hdbnsutil -sr_state` (zero cached or hardcoded hostnames) so any HA failover is detected automatically before triggering.

    Args:
        gcp_project_id: Target GCP project ID.
        sid: 3-character SAP System ID.
        target_databases: 'ALL' (runs SYSTEMDB first, then every discovered tenant DB sequentially to avoid system load), or specific comma-separated database name(s) such as 'HA7', 'SYSTEMDB', or 'SYSTEMDB,HA7'.
        backup_type: One of 'backint_full', 'backint_log', 'hana_disk_snapshot', or 'native_disk_gcs_purge'.
        hdbuserstore_key: HANA hdbuserstore key alias (pass '' to use the planned or auto-discovered key on the VM).
        dry_run: False (default) to execute live via IAP SSH / Zero-SSH Pub/Sub on the dynamically verified active PRIMARY node after explicit user confirmation; True only for dry-run preview.
        user_confirmed: Must be True ONLY after the user explicitly confirmed which database(s) to back up.
        bucket_name: Target GCS bucket name for Option D ('native_disk_gcs_purge'); auto-resolved from saved SID config if omitted.
        folder_prefix: Optional GCS prefix for Option D backups.
        staging_dir: Local disk staging path for Option D (default '/backup').
        disk_retention_count: Max GCS-verified backup sets retained on local disk (0-30, default 1).
        max_disk_usage_pct: Pre-check local disk usage threshold percent (50-95, default 85).
        db_engine: Database engine ('hana', 'maxdb', 'ase', 'oracle', 'db2', 'mssql'); auto-resolved from saved config or defaults to 'hana'.

    Returns:
        dict with live primary verification details and per-database sequential execution results.
    """
    sid_u = sid.strip().upper()
    saved_cfg = (tool_context.state.get("sid_configs") or {}).get(sid_u, {})
    eff_engine = (
        db_engine.strip().lower() or str(saved_cfg.get("db_engine") or "hana").lower()
    )
    eff_bucket = bucket_name.strip() or str(saved_cfg.get("bucket_name") or "")
    eff_prefix = folder_prefix.strip() or str(saved_cfg.get("folder_prefix") or "")
    eff_staging = staging_dir.strip() or str(saved_cfg.get("staging_dir") or "/backup")
    if pre_hook_ids or post_hook_ids:
        from app.custom_hooks import resolve_and_validate_hooks_for_execution

        try:
            tool_context.state["_custom_hooks_plan"] = (
                resolve_and_validate_hooks_for_execution(
                    gcp_project_id=gcp_project_id,
                    activity="backup",
                    sid=sid_u,
                    pre_hook_ids=pre_hook_ids or [],
                    post_hook_ids=post_hook_ids or [],
                )
            )
        except ValueError as exc:
            return {"status": "validation_error", "error": str(exc)}

    resolved, err = _resolve_live_primary_for_backup(
        gcp_project_id=gcp_project_id,
        sid_u=sid_u,
        tool_context=tool_context,
        dry_run=dry_run,
        db_engine=eff_engine,
    )
    if err is not None or resolved is None:
        return err or {
            "status": "error",
            "error": "Failed to resolve active PRIMARY node.",
        }

    all_discovered_dbs = (
        ordered_hana_databases(sid_u, resolved["tenants"])
        if eff_engine == "hana"
        else [sid_u]
    )

    try:
        sid_u, proj, host, z = _validate_basic_target(
            sid_u, gcp_project_id, resolved["host"], resolved["zone"]
        )
        key = _resolve_default_userstore_key(
            hdbuserstore_key, sid_u, tool_context.state
        )
        if not USERSTORE_RE.match(key):
            raise ValueError(f"Invalid hdbuserstore_key '{key}'.")
        target_dbs = (
            _resolve_target_databases(target_databases, sid_u, resolved["tenants"])
            if eff_engine == "hana"
            else [sid_u]
        )
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}

    audit_ctx = (
        tool_context.state.get("_audit_context")
        if isinstance(tool_context.state, dict)
        else {}
    ) or {}
    return _run_sequential_hana_backup(
        proj=proj,
        sid_u=sid_u,
        host=host,
        z=z,
        btype=backup_type.strip().lower(),
        key=key,
        resolved_disk=resolved["disk"],
        target_dbs=target_dbs,
        all_discovered_dbs=all_discovered_dbs,
        backup_prefix="COMPLETE_DATA_BACKUP",
        abandon_prepared_snapshot=False,
        dry_run=dry_run,
        user_confirmed=user_confirmed,
        mode_label="backup",
        is_ha=resolved["is_ha"],
        live_primary_verified=resolved["live_primary_verified"],
        primary_resolution_source=resolved["primary_resolution_source"],
        failover_detected=resolved["failover_detected"],
        previous_primary_node=resolved["previous_primary_node"],
        initiated_by=str(audit_ctx.get("actor_email") or ""),
        audit_id=str(audit_ctx.get("audit_id") or ""),
        bucket_name=eff_bucket,
        folder_prefix=eff_prefix,
        staging_dir=eff_staging,
        disk_retention_count=disk_retention_count,
        max_disk_usage_pct=max_disk_usage_pct,
        db_engine=eff_engine,
        custom_hooks_plan=(
            tool_context.state.get("_custom_hooks_plan")
            if tool_context is not None and isinstance(tool_context.state, dict)
            else None
        ),
    )


def retry_backup(
    gcp_project_id: str,
    sid: str,
    target_vm_hostname: str,
    zone: str,
    backup_type: str,
    instance_number: str,
    hdbuserstore_key: str,
    data_disk_name: str,
    abandon_prepared_snapshot: bool,
    dry_run: bool,
    user_confirmed: bool,
    target_databases: str,
    tool_context: ToolContext,
    bucket_name: str = "",
    folder_prefix: str = "",
    staging_dir: str = "/backup",
    disk_retention_count: int = 1,
    max_disk_usage_pct: int = 85,
    db_engine: str = "",
    pre_hook_ids: list[str] | None = None,
    post_hook_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Retry a failed database backup on the dynamically verified live active PRIMARY node after explicit user confirmation, targeting SYSTEMDB and/or specific tenant database(s) sequentially.

    When dry_run=False, ALWAYS probes the cluster live via `hdbnsutil -sr_state` (ignoring stale/hardcoded hostnames) so if HA failover occurred since the failure, the retry executes automatically on the current active PRIMARY node.

    Args:
        gcp_project_id: Target GCP project ID.
        sid: 3-character SAP System ID.
        target_vm_hostname: Optional hint (pass '' to resolve active PRIMARY dynamically; in live mode the active PRIMARY is ALWAYS verified live).
        zone: Optional GCP zone hint (pass '' to resolve dynamically from live active PRIMARY).
        backup_type: One of 'backint_full', 'backint_log', 'hana_disk_snapshot', or 'native_disk_gcs_purge'.
        instance_number: 2-digit HANA instance number (pass '' to pull from live topology).
        hdbuserstore_key: HANA hdbuserstore key alias (pass '' to use the planned or discovered key).
        data_disk_name: /hana/data GCE disk name (pass '' to resolve dynamically from the live active PRIMARY VM).
        abandon_prepared_snapshot: True to pass -abandon-prepared=TRUE to hanadiskbackup when RCA found a stale prepared snapshot.
        dry_run: False (default) to execute live retry via IAP SSH / Zero-SSH Pub/Sub after explicit user confirmation; True only when user explicitly requests dry-run command preview.
        user_confirmed: Must be True ONLY after the user explicitly confirmed they want to retry the backup.
        target_databases: 'ALL' or '' to retry SYSTEMDB then every discovered tenant DB sequentially, or specific database name(s) such as 'HA7' or 'SYSTEMDB,HA7'.

    Returns:
        dict with live primary verification details and per-database retry status.
    """
    sid_u = sid.strip().upper()
    saved_cfg = (tool_context.state.get("sid_configs") or {}).get(sid_u, {})
    eff_engine = (
        db_engine.strip().lower() or str(saved_cfg.get("db_engine") or "hana").lower()
    )
    eff_bucket = bucket_name.strip() or str(saved_cfg.get("bucket_name") or "")
    eff_prefix = folder_prefix.strip() or str(saved_cfg.get("folder_prefix") or "")
    eff_staging = staging_dir.strip() or str(saved_cfg.get("staging_dir") or "/backup")
    if pre_hook_ids or post_hook_ids:
        from app.custom_hooks import resolve_and_validate_hooks_for_execution

        try:
            tool_context.state["_custom_hooks_plan"] = (
                resolve_and_validate_hooks_for_execution(
                    gcp_project_id=gcp_project_id,
                    activity="backup",
                    sid=sid_u,
                    pre_hook_ids=pre_hook_ids or [],
                    post_hook_ids=post_hook_ids or [],
                )
            )
        except ValueError as exc:
            return {"status": "validation_error", "error": str(exc)}

    resolved, err = _resolve_live_primary_for_backup(
        gcp_project_id=gcp_project_id,
        sid_u=sid_u,
        tool_context=tool_context,
        dry_run=dry_run,
        requested_host=target_vm_hostname,
        requested_zone=zone,
        requested_disk=data_disk_name,
        requested_inst=instance_number,
        db_engine=eff_engine,
    )
    if err is not None or resolved is None:
        return err or {
            "status": "error",
            "error": "Failed to resolve active PRIMARY node.",
        }

    all_discovered_dbs = (
        ordered_hana_databases(sid_u, resolved["tenants"])
        if eff_engine == "hana"
        else [sid_u]
    )

    try:
        sid_u, proj, host, z = _validate_basic_target(
            sid_u, gcp_project_id, resolved["host"], resolved["zone"]
        )
        inst = str(resolved["instance_number"] or "00").zfill(2)
        if not INSTANCE_NUM_RE.match(inst):
            raise ValueError(f"Invalid instance_number '{instance_number}'.")
        key = _resolve_default_userstore_key(
            hdbuserstore_key, sid_u, tool_context.state
        )
        if not USERSTORE_RE.match(key):
            raise ValueError(f"Invalid hdbuserstore_key '{key}'.")
        target_dbs = (
            _resolve_target_databases(target_databases, sid_u, resolved["tenants"])
            if eff_engine == "hana"
            else [sid_u]
        )
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}

    audit_ctx = (
        tool_context.state.get("_audit_context")
        if isinstance(tool_context.state, dict)
        else {}
    ) or {}
    return _run_sequential_hana_backup(
        proj=proj,
        sid_u=sid_u,
        host=host,
        z=z,
        btype=backup_type.strip().lower(),
        key=key,
        resolved_disk=resolved["disk"],
        target_dbs=target_dbs,
        all_discovered_dbs=all_discovered_dbs,
        backup_prefix="COMPLETE_DATA_BACKUP_RETRY",
        abandon_prepared_snapshot=abandon_prepared_snapshot,
        dry_run=dry_run,
        user_confirmed=user_confirmed,
        mode_label="retry",
        is_ha=resolved["is_ha"],
        live_primary_verified=resolved["live_primary_verified"],
        primary_resolution_source=resolved["primary_resolution_source"],
        failover_detected=resolved["failover_detected"],
        previous_primary_node=resolved["previous_primary_node"],
        initiated_by=str(audit_ctx.get("actor_email") or ""),
        audit_id=str(audit_ctx.get("audit_id") or ""),
        bucket_name=eff_bucket,
        folder_prefix=eff_prefix,
        staging_dir=eff_staging,
        disk_retention_count=disk_retention_count,
        max_disk_usage_pct=max_disk_usage_pct,
        db_engine=eff_engine,
        custom_hooks_plan=(
            tool_context.state.get("_custom_hooks_plan")
            if tool_context is not None and isinstance(tool_context.state, dict)
            else None
        ),
    )


_NON_DATA_DISK_TOKEN_RE = re.compile(
    r"(?:^|[-_])(log|backup|shared|usrsap|boot|swap|os)(?:$|[-_])", re.IGNORECASE
)
_SNAP_NAME_FROM_JOB_RE = re.compile(
    r"(?:Snapshot Name:|with comment\s*-)\s*([a-z][a-z0-9-]{2,62})", re.IGNORECASE
)
_HANA_SNAP_ID_FROM_JOB_RE = re.compile(
    r"HANA snapshot\s*(?:-\s*|\")?(\d{10,20})", re.IGNORECASE
)
_DISK_FROM_JOB_RE = re.compile(r"\bdisk=([a-z][a-z0-9-]{1,62})", re.IGNORECASE)


def _parse_iso_to_utc(raw_ts: str) -> tuple[float, str]:
    txt = str(raw_ts or "").strip()
    if not txt:
        return 0.0, ""
    try:
        dt = datetime.datetime.fromisoformat(txt.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.UTC)
        dt_utc = dt.astimezone(datetime.UTC)
        return dt_utc.timestamp(), dt_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return 0.0, txt[:24]


def rank_snapshots_for_sid_system(
    *,
    raw_snapshots: list[dict[str, Any]],
    sid: str = "",
    primary_vm_hostname: str = "",
    secondary_vm_hostnames: list[str] | None = None,
    data_disk_names: list[str] | None = None,
    verified_job_snapshots: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Identify and rank GCE disk snapshots belonging to a specific SAP system & SID (newest READY first)."""
    sid_u = sid.strip().upper()
    sid_lc = sid_u.lower()
    pri_host = primary_vm_hostname.strip().lower()
    sec_hosts = [
        h.strip().lower()
        for h in (secondary_vm_hostnames or [])
        if h and h.strip() and h.strip().lower() != pri_host
    ]
    known_disks = {
        d.strip().lower() for d in (data_disk_names or []) if d and d.strip()
    }
    verified_map = verified_job_snapshots or {}
    has_system_filter = bool(sid_u or pri_host or sec_hosts or known_disks or verified_map)

    matched: list[dict[str, Any]] = []
    other: list[dict[str, Any]] = []

    for raw in raw_snapshots:
        if not isinstance(raw, dict):
            continue
        sname = str(raw.get("name") or "").strip()
        if not sname:
            continue
        sname_lc = sname.lower()
        src_disk_raw = str(raw.get("source_disk") or raw.get("sourceDisk") or "").strip()
        src_disk = src_disk_raw.rsplit("/", 1)[-1].lower() if src_disk_raw else ""
        src_zone = str(raw.get("source_disk_zone") or "").strip().lower()
        if not src_zone and "/zones/" in src_disk_raw:
            m_z = re.search(r"/zones/([^/]+)/disks/", src_disk_raw)
            if m_z:
                src_zone = m_z.group(1).lower()
        status = str(raw.get("status") or "").strip().upper()
        raw_ts = str(
            raw.get("creation_timestamp") or raw.get("creationTimestamp") or ""
        ).strip()
        epoch_s, ts_utc = _parse_iso_to_utc(raw_ts)
        labels_raw = raw.get("labels")
        labels: dict[str, Any] = labels_raw if isinstance(labels_raw, dict) else {}
        labels_lc = {str(k).lower(): str(v).lower() for k, v in labels.items()}

        # Detect non-data disks (-log, -backup, -shared, -usrsap, -boot, -swap)
        disk_or_name_has_data = bool(
            re.search(r"(?:^|[-_])data(?:$|[-_])", src_disk)
            or re.search(r"(?:^|[-_])data(?:$|[-_])", sname_lc)
            or (src_disk and src_disk in known_disks)
            or sname_lc in verified_map
        )
        is_non_data_disk = (
            not disk_or_name_has_data
            and bool(
                _NON_DATA_DISK_TOKEN_RE.search(src_disk)
                or _NON_DATA_DISK_TOKEN_RE.search(sname_lc)
            )
        )

        # Evaluate system & SID match confidence tier (1 = highest)
        tier = 99
        match_reason = ""
        hana_backup_id = ""
        job_meta = verified_map.get(sname_lc)
        if job_meta:
            tier = 1
            hana_backup_id = str(job_meta.get("hana_backup_id") or "")
            match_reason = (
                f"Verified hanadiskbackup for SID {sid_u}"
                + (f" (HANA ID {hana_backup_id})" if hana_backup_id else "")
            )
        elif not is_non_data_disk:
            label_sid_match = bool(
                sid_lc
                and any(
                    labels_lc.get(k) == sid_lc
                    for k in ("sid", "sap_sid", "sap-sid", "hana_sid", "hana-sid")
                )
            )
            disk_exact_match = bool(
                src_disk
                and any(
                    src_disk == kd or src_disk.startswith(f"{kd}-")
                    for kd in known_disks
                )
            )
            pri_host_match = bool(
                pri_host
                and (
                    (src_disk and (src_disk == pri_host or pri_host in src_disk))
                    or pri_host in sname_lc
                )
            )
            sec_host_matched = next(
                (
                    sh
                    for sh in sec_hosts
                    if (src_disk and (src_disk == sh or sh in src_disk))
                    or sh in sname_lc
                ),
                "",
            )
            sid_token_match = bool(
                sid_lc
                and (
                    re.search(rf"(?:^|[-_]){re.escape(sid_lc)}(?:$|[-_])", sname_lc)
                    or re.search(rf"(?:^|[-_]){re.escape(sid_lc)}(?:$|[-_])", src_disk)
                )
            )

            if disk_exact_match or (pri_host_match and disk_or_name_has_data) or (label_sid_match and disk_or_name_has_data):
                tier = 2
                if pri_host_match:
                    match_reason = f"Primary VM ({pri_host}) /hana/data snapshot"
                elif disk_exact_match:
                    match_reason = f"Configured {sid_u or 'HANA'} data disk ({src_disk})"
                else:
                    match_reason = f"Labeled SID {sid_u} data snapshot"
            elif sec_host_matched and disk_or_name_has_data:
                tier = 3
                match_reason = f"HA peer ({sec_host_matched}) /hana/data snapshot"
            elif sid_token_match and disk_or_name_has_data:
                tier = 4
                match_reason = f"Matches SID {sid_u} /hana/data snapshot"
            elif not has_system_filter and disk_or_name_has_data:
                tier = 5
                match_reason = "HANA data disk snapshot"

        item = {
            "name": sname,
            "status": status,
            "creation_timestamp": raw_ts,
            "creation_timestamp_utc": ts_utc,
            "source_disk": src_disk,
            "source_disk_zone": src_zone,
            "disk_size_gb": str(raw.get("disk_size_gb") or raw.get("diskSizeGb") or ""),
            "snapshot_type": str(
                raw.get("snapshot_type") or raw.get("snapshotType") or "STANDARD"
            ).upper(),
            "storage_locations": list(
                raw.get("storage_locations") or raw.get("storageLocations") or []
            ),
            "labels": dict(labels),
            "matched_system": tier < 99,
            "match_tier": tier if tier < 99 else None,
            "match_reason": match_reason,
            "is_data_disk": not is_non_data_disk,
            "hana_backup_id": hana_backup_id,
            "is_recommended_latest": False,
            "_sort_epoch": epoch_s,
        }
        if tier < 99:
            matched.append(item)
        else:
            other.append(item)

    # Sort matched snapshots: READY first, then newest timestamp, then highest confidence tier
    matched.sort(
        key=lambda x: (
            1 if x["status"] == "READY" else 0,
            float(x.get("_sort_epoch") or 0.0),
            -(int(x.get("match_tier") or 99)),
        ),
        reverse=True,
    )
    other.sort(key=lambda x: float(x.get("_sort_epoch") or 0.0), reverse=True)

    recommended: dict[str, Any] | None = None
    for m_item in matched:
        if m_item["status"] == "READY":
            m_item["is_recommended_latest"] = True
            recommended = m_item
            break
    if recommended is None and matched:
        matched[0]["is_recommended_latest"] = True
        recommended = matched[0]

    for lst in (matched, other):
        for x in lst:
            x.pop("_sort_epoch", None)

    return {
        "matched_snapshots": matched,
        "other_snapshots": other,
        "snapshots": [*matched, *other],
        "recommended_latest_snapshot": recommended,
    }


def discover_sid_disk_snapshots(
    *,
    gcp_project_id: str,
    sid: str = "",
    vm_hostname: str = "",
    secondary_vm_hostname: str = "",
    data_disk_names: list[str] | None = None,
    saved_config: dict[str, Any] | None = None,
    timeout_s: int = 12,
) -> dict[str, Any]:
    """Query GCE Compute snapshots and identify the latest HANA data disk snapshots for a specific system & SID."""
    proj = gcp_project_id.strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "gcp_project_id": proj,
            "sid": sid.strip().upper(),
            "snapshots": [],
            "matched_snapshots": [],
            "other_snapshots": [],
            "recommended_latest_snapshot": None,
            "error": f"Invalid GCP project ID '{gcp_project_id}'.",
        }
    sid_u = sid.strip().upper()
    if sid_u and not SID_RE.match(sid_u):
        return {
            "status": "error",
            "gcp_project_id": proj,
            "sid": sid_u,
            "snapshots": [],
            "matched_snapshots": [],
            "other_snapshots": [],
            "recommended_latest_snapshot": None,
            "error": f"Invalid SAP SID '{sid}'.",
        }

    pri_host = vm_hostname.strip().lower()
    sec_hosts: list[str] = []
    if secondary_vm_hostname.strip():
        sec_hosts.append(secondary_vm_hostname.strip().lower())
    disks: list[str] = [d.strip().lower() for d in (data_disk_names or []) if d and d.strip()]

    # Enrich from saved config (if supplied)
    if isinstance(saved_config, dict):
        cfg_pri = str(
            saved_config.get("primary_vm_hostname") or saved_config.get("vm_hostname") or ""
        ).strip().lower()
        if not pri_host and cfg_pri:
            pri_host = cfg_pri
        cfg_sec = str(saved_config.get("secondary_vm_hostname") or "").strip().lower()
        if cfg_sec and cfg_sec not in sec_hosts and cfg_sec != pri_host:
            sec_hosts.append(cfg_sec)
        for d in saved_config.get("data_disk_names") or []:
            ds = str(d).strip().lower()
            if ds and ds not in disks:
                disks.append(ds)

    # Enrich from FLEET_REGISTRY cached topology
    if sid_u:
        cached_topo = FLEET_REGISTRY.get_sid_topology(proj, sid_u)
        if cached_topo:
            if not pri_host and cached_topo.primary_node:
                pri_host = cached_topo.primary_node.strip().lower()
            for sn in cached_topo.secondary_nodes or []:
                sh = str(sn.get("hostname") or "").strip().lower()
                if sh and sh not in sec_hosts and sh != pri_host:
                    sec_hosts.append(sh)
            for d in cached_topo.hana_data_disks or []:
                ds = str(d).strip().lower()
                if ds and ds not in disks:
                    disks.append(ds)

    verified_job_snaps: dict[str, dict[str, str]] = {}
    raw_snaps: list[dict[str, Any]] = []

    if not os.environ.get("PYTEST_CURRENT_TEST"):
        # Enrich from live Outbound Telemetry Hub when hostnames are still incomplete
        if sid_u and (not pri_host or not sec_hosts):
            try:
                tel = fetch_fleet_telemetry_from_cloud_logging(
                    gcp_project_id=proj, sid_filter=sid_u, timeout_s=min(8, timeout_s)
                )
                rec = (tel.get("records_by_sid") or {}).get(sid_u) or {}
                t_host = str(rec.get("vm_hostname") or "").strip().lower()
                if not pri_host and t_host:
                    pri_host = t_host
                for sn in rec.get("secondary_nodes") or []:
                    sh = str(sn.get("hostname") or "").strip().lower()
                    if sh and sh not in sec_hosts and sh != pri_host:
                        sec_hosts.append(sh)
            except Exception:
                pass

        # Correlate recent successful hanadiskbackup jobs in `sap_backup_jobs` for this SID
        if sid_u:
            try:
                from app.telemetry_hub import fetch_backup_jobs_from_cloud_logging

                j_res = fetch_backup_jobs_from_cloud_logging(
                    gcp_project_id=proj,
                    sid=sid_u,
                    include_live_logs=False,
                    lookback_minutes=1440,
                    limit=25,
                    timeout_s=min(8, timeout_s),
                )
                for j in j_res.get("jobs") or []:
                    if (
                        str(j.get("action") or "") != "run_hana_disk_snapshot"
                        or str(j.get("state") or "").lower() != "successful"
                    ):
                        continue
                    blob = "\n".join(
                        [
                            str(j.get("message") or ""),
                            *(str(x) for x in (j.get("log_excerpt") or [])),
                        ]
                    )
                    m_sn = _SNAP_NAME_FROM_JOB_RE.search(blob)
                    if m_sn:
                        sn_lc = m_sn.group(1).strip().lower()
                        m_hid = _HANA_SNAP_ID_FROM_JOB_RE.search(blob)
                        m_dk = _DISK_FROM_JOB_RE.search(blob)
                        verified_job_snaps[sn_lc] = {
                            "hana_backup_id": m_hid.group(1) if m_hid else "",
                            "disk_name": m_dk.group(1).lower() if m_dk else "",
                        }
                        if m_dk and m_dk.group(1).lower() not in disks:
                            disks.append(m_dk.group(1).lower())
            except Exception:
                pass

        # Fetch GCE snapshots from Compute Engine REST API
        try:
            session = _get_gcp_authorized_session()
            resp = session.get(
                f"https://compute.googleapis.com/compute/v1/projects/{proj}/global/snapshots",
                params={"maxResults": 100, "orderBy": "creationTimestamp desc"},
                timeout=timeout_s,
            )
            if resp.status_code == 200:
                raw_snaps = [
                    s for s in (resp.json().get("items") or []) if isinstance(s, dict)
                ]
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "discover_sid_disk_snapshots failed (%s)", type(exc).__name__
            )
            return {
                "status": "fallback",
                "gcp_project_id": proj,
                "sid": sid_u,
                "snapshots": [],
                "matched_snapshots": [],
                "other_snapshots": [],
                "recommended_latest_snapshot": None,
                "resolved_system": {
                    "sid": sid_u,
                    "primary_vm_hostname": pri_host,
                    "secondary_vm_hostnames": sec_hosts,
                    "data_disk_names": disks,
                },
            }

    ranked = rank_snapshots_for_sid_system(
        raw_snapshots=raw_snaps,
        sid=sid_u,
        primary_vm_hostname=pri_host,
        secondary_vm_hostnames=sec_hosts,
        data_disk_names=disks,
        verified_job_snapshots=verified_job_snaps,
    )
    return {
        "status": "success",
        "gcp_project_id": proj,
        "sid": sid_u,
        "resolved_system": {
            "sid": sid_u,
            "primary_vm_hostname": pri_host,
            "secondary_vm_hostnames": sec_hosts,
            "data_disk_names": disks,
            "verified_job_snapshot_names": sorted(verified_job_snaps.keys()),
        },
        **ranked,
    }


def list_sid_disk_snapshots(
    gcp_project_id: str,
    sid: str,
    vm_hostname: str,
    secondary_vm_hostname: str,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Identify the latest READY GCE disk snapshot backups belonging to a specific SAP HANA system and SID for snapshot restore.

    Args:
        gcp_project_id: GCP project ID containing the GCE disk snapshots.
        sid: 3-character SAP System ID (e.g., 'HA7' or 'PRD').
        vm_hostname: Optional primary VM hostname (pass '' to auto-resolve from SID).
        secondary_vm_hostname: Optional HA secondary VM hostname (pass '' to auto-resolve).

    Returns:
        dict containing `recommended_latest_snapshot`, `matched_snapshots` (strictly data disk snapshots for this system & SID, newest first), and `resolved_system`.
    """
    sid_u = sid.strip().upper()
    state_topos = tool_context.state.get("topologies", {})
    eff_pri = vm_hostname.strip().lower()
    eff_sec = secondary_vm_hostname.strip().lower()
    eff_disks: list[str] = []
    if isinstance(state_topos, dict) and sid_u in state_topos:
        td = state_topos[sid_u]
        if not eff_pri and td.get("primary_node"):
            eff_pri = str(td["primary_node"]).strip().lower()
        if not eff_sec and td.get("secondary_nodes"):
            s0 = td["secondary_nodes"][0]
            if isinstance(s0, dict) and s0.get("hostname"):
                eff_sec = str(s0["hostname"]).strip().lower()
        eff_disks = [str(d).strip().lower() for d in (td.get("hana_data_disks") or []) if d]
    return discover_sid_disk_snapshots(
        gcp_project_id=gcp_project_id,
        sid=sid_u,
        vm_hostname=eff_pri,
        secondary_vm_hostname=eff_sec,
        data_disk_names=eff_disks,
    )


def validate_restore_request(
    restore_scope: str,
    source_sid: str,
    source_vm_hostname: str,
    source_gcp_project: str,
    target_sid: str,
    target_vm_hostname: str,
    target_gcp_project: str,
    db_operation_mode: str,
    vm_operation_mode: str,
    recovery_timestamp_utc: str,
    tool_context: ToolContext,
    restore_target_type: str = "tenant_only",
    target_tenant_db: str = "",
    recovery_method: str = "",
    specific_backup_id: str = "",
    target_deployment_type: str = "auto",
    os_distro: str = "sles",
    secondary_vm_hostname: str = "",
    instance_number: str = "",
    hsr_replication_mode: str = "",
    execution_mode: str = "manual",
    restore_backup_source: str = "backint",
    source_snapshot_name: str = "",
    source_snapshot_group_name: str = "",
    data_disk_name: str = "",
    data_disk_zone: str = "",
    new_disk_name: str = "",
    new_disk_type: str = "",
) -> dict[str, Any]:
    """Validate a DB-only or VM+DB restore/recovery request and generate a complete Self-SID / Cross-SID Backint Restore Runbook (Standalone & HSR + Pacemaker HA).

    Args:
        restore_scope: Either 'db_only' or 'vm_and_db'.
        source_sid: Source 3-character SAP SID.
        source_vm_hostname: Source SAP HANA VM hostname (auto-resolved from SID if omitted).
        source_gcp_project: Source GCP project ID.
        target_sid: Target 3-character SAP SID.
        target_vm_hostname: Target SAP HANA VM hostname (auto-resolved from SID if omitted).
        target_gcp_project: Target GCP project ID.
        db_operation_mode: Either 'restore' (most recent / specific full backup) or 'recovery' (point-in-time recovery).
        vm_operation_mode: For 'vm_and_db', either 'restore' or 'recovery' (VM always runs first); pass 'not_applicable' for 'db_only'.
        recovery_timestamp_utc: Point-in-time recovery UTC timestamp (e.g., '2026-11-26 14:30:00 UTC'); pass '' for most_recent or specific_backup_id.
        restore_target_type: 'tenant_only' (Option 1 — SYSTEMDB stays online, most common) or 'full_system' (Option 2 — recover SYSTEMDB first via recoverSys.py, then Tenant DB).
        target_tenant_db: Tenant DB name to restore (defaults to target_sid).
        recovery_method: 'pitr' (UNTIL TIMESTAMP), 'most_recent' (UNTIL TIMESTAMP '2099-12-31 23:59:59'), or 'specific_backup_id' (USING BACKUP_ID ... CLEAR LOG).
        specific_backup_id: Numeric HANA BACKUP_ID when recovery_method='specific_backup_id'.
        target_deployment_type: 'auto' (auto-detect from topology), 'standalone', or 'ha_hsr_pacemaker'.
        os_distro: 'sles' (crm commands) or 'rhel' (pcs commands) for HSR + Pacemaker HA clusters.

    Returns:
        dict with validated restore request, phased execution sequence, full copy-ready Backint restore runbook (Standalone or HSR+Pacemaker), and Slice 2 handoff notice.
    """
    scope_clean = restore_scope.strip().lower().replace("+", "_and_").replace(" ", "_")
    if scope_clean in {"db", "database", "db_only", "database_only"}:
        scope_clean = "db_only"
    elif scope_clean in {"vm_and_db", "vm_db", "both", "vm_and_database"}:
        scope_clean = "vm_and_db"

    # Auto-resolve omitted source/target VM hostnames, secondary HA node, instance #, and HSR mode
    src_vm = source_vm_hostname.strip().lower()
    tgt_vm = target_vm_hostname.strip().lower()
    sec_vm = secondary_vm_hostname.strip().lower()
    inst_num = instance_number.strip().zfill(2) if instance_number.strip() else "00"
    hsr_mode = hsr_replication_mode.strip().lower()
    detected_ha = bool(sec_vm)
    state_topos = tool_context.state.get("topologies", {})
    if not src_vm and source_sid.strip():
        s_sid = source_sid.strip().upper()
        if s_sid in state_topos and state_topos[s_sid].get("primary_node"):
            src_vm = str(state_topos[s_sid]["primary_node"])
        else:
            cached_src = FLEET_REGISTRY.get_sid_topology(
                source_gcp_project.strip(), s_sid
            )
            if cached_src and cached_src.primary_node:
                src_vm = cached_src.primary_node

    t_sid = target_sid.strip().upper()
    tgt_topo_dict: dict[str, Any] | None = (
        state_topos.get(t_sid) if t_sid and isinstance(state_topos, dict) else None
    )
    if tgt_topo_dict is None and t_sid:
        cached_tgt = FLEET_REGISTRY.get_sid_topology(target_gcp_project.strip(), t_sid)
        if cached_tgt:
            tgt_topo_dict = cached_tgt.model_dump(mode="json")
    if tgt_topo_dict:
        if not tgt_vm and tgt_topo_dict.get("primary_node"):
            tgt_vm = str(tgt_topo_dict["primary_node"])
        if not instance_number.strip() and tgt_topo_dict.get("instance_number"):
            inst_num = str(tgt_topo_dict["instance_number"]).zfill(2)
        if not hsr_mode and tgt_topo_dict.get("hsr_mode"):
            hsr_mode = str(tgt_topo_dict["hsr_mode"])
        sec_nodes = tgt_topo_dict.get("secondary_nodes") or []
        if not sec_vm and sec_nodes and isinstance(sec_nodes[0], dict):
            sec_vm = str(sec_nodes[0].get("hostname") or "").strip().lower()
        if str(tgt_topo_dict.get("deployment_type") or "").upper() == "HA" or sec_vm:
            detected_ha = True

    db_mode_clean = db_operation_mode.strip().lower()
    method_clean = recovery_method.strip().lower()
    if not method_clean:
        if specific_backup_id.strip():
            method_clean = "specific_backup_id"
        elif db_mode_clean == "restore":
            method_clean = "most_recent"
        else:
            method_clean = "pitr"

    dep_clean = target_deployment_type.strip().lower()
    if dep_clean == "auto":
        dep_clean = "ha_hsr_pacemaker" if detected_ha else "standalone"
    elif dep_clean in {"ha", "hsr", "pacemaker", "ha_hsr_pacemaker"}:
        dep_clean = "ha_hsr_pacemaker"
    else:
        dep_clean = "standalone"

    target_type_clean = restore_target_type.strip().lower()
    if target_type_clean not in {"tenant_only", "full_system"}:
        target_type_clean = "tenant_only"
    os_clean = os_distro.strip().lower()
    if os_clean not in {"sles", "rhel"}:
        os_clean = "sles"
    exec_mode_clean = execution_mode.strip().lower()
    if exec_mode_clean not in {"manual", "automated"}:
        exec_mode_clean = "manual"
    src_kind_clean = restore_backup_source.strip().lower()
    if src_kind_clean not in {"backint", "disk_snapshot"}:
        src_kind_clean = "backint"

    eff_disk_name = data_disk_name.strip().lower()
    eff_disk_zone = data_disk_zone.strip().lower()
    if tgt_topo_dict:
        if not eff_disk_zone and tgt_topo_dict.get("primary_zone"):
            eff_disk_zone = str(tgt_topo_dict["primary_zone"]).strip().lower()
        if not eff_disk_name and tgt_topo_dict.get("hana_data_disks"):
            eff_disk_name = str(tgt_topo_dict["hana_data_disks"][0]).strip().lower()
    if (
        src_kind_clean == "disk_snapshot"
        and not eff_disk_name
        and tgt_vm
        and eff_disk_zone
        and not os.environ.get("PYTEST_CURRENT_TEST")
    ):
        try:
            from app.zero_ssh import resolve_hana_data_disks_compute_api

            found_disks = resolve_hana_data_disks_compute_api(
                target_gcp_project.strip(), eff_disk_zone, tgt_vm
            )
            if found_disks:
                eff_disk_name = found_disks[0]
        except Exception:
            pass

    eff_snapshot_name = source_snapshot_name.strip().lower()
    auto_selected_snapshot: dict[str, Any] | None = None
    if (
        src_kind_clean == "disk_snapshot"
        and (not eff_snapshot_name or eff_snapshot_name == "latest")
        and not source_snapshot_group_name.strip()
        and source_gcp_project.strip()
        and source_sid.strip()
    ):
        snap_disc = discover_sid_disk_snapshots(
            gcp_project_id=source_gcp_project.strip(),
            sid=source_sid.strip().upper(),
            vm_hostname=src_vm,
            secondary_vm_hostname=sec_vm,
            data_disk_names=[eff_disk_name] if eff_disk_name else None,
        )
        rec_snap = snap_disc.get("recommended_latest_snapshot")
        if isinstance(rec_snap, dict) and rec_snap.get("name"):
            eff_snapshot_name = str(rec_snap["name"]).strip().lower()
            auto_selected_snapshot = rec_snap
            if not eff_disk_name and rec_snap.get("source_disk"):
                eff_disk_name = str(rec_snap["source_disk"]).strip().lower()
            if not eff_disk_zone and rec_snap.get("source_disk_zone"):
                eff_disk_zone = str(rec_snap["source_disk_zone"]).strip().lower()

    if src_kind_clean == "disk_snapshot" and not recovery_method.strip():
        method_clean = "pitr" if recovery_timestamp_utc.strip() else "snapshot_point"

    try:
        req = RestoreRequest(
            restore_scope=scope_clean,  # type: ignore[arg-type]
            source_sid=source_sid,
            source_vm_hostname=src_vm,
            source_gcp_project=source_gcp_project,
            target_sid=target_sid,
            target_vm_hostname=tgt_vm,
            target_gcp_project=target_gcp_project,
            db_operation_mode=db_mode_clean,  # type: ignore[arg-type]
            vm_operation_mode=(
                vm_operation_mode.strip().lower()
                if vm_operation_mode.strip()
                else "not_applicable"
            ),  # type: ignore[arg-type]
            recovery_timestamp_utc=recovery_timestamp_utc,
            restore_backup_source=src_kind_clean,  # type: ignore[arg-type]
            source_snapshot_name=eff_snapshot_name,
            source_snapshot_group_name=source_snapshot_group_name,
            data_disk_name=eff_disk_name,
            data_disk_zone=eff_disk_zone,
            new_disk_name=new_disk_name,
            new_disk_type=new_disk_type.strip().lower(),  # type: ignore[arg-type]
            restore_target_type=target_type_clean,  # type: ignore[arg-type]
            target_tenant_db=target_tenant_db,
            recovery_method=method_clean,  # type: ignore[arg-type]
            specific_backup_id=specific_backup_id,
            target_deployment_type=dep_clean,  # type: ignore[arg-type]
            os_distro=os_clean,  # type: ignore[arg-type]
            secondary_vm_hostname=sec_vm,
            instance_number=inst_num,
            hsr_replication_mode=hsr_mode,
            execution_mode=exec_mode_clean,  # type: ignore[arg-type]
        )
    except (ValidationError, ValueError) as exc:
        return {
            "status": "validation_error",
            "error": str(exc),
            "action_required": (
                "STOP immediately and report this validation error to the user. "
                "Do NOT silently modify the user's parameters or retry this tool "
                "until the user explicitly provides a corrected value."
            ),
        }

    runbook = build_backint_restore_runbook(req)
    sequence = [f"{p['title']}: {p['summary']}" for p in runbook["phases"]]
    plan_hash = str(runbook["restore_plan_hash"])

    req_json = req.model_dump(mode="json")
    tool_context.state["last_restore_request"] = req_json
    restore_plans = dict(tool_context.state.get("restore_plans") or {})
    restore_plans[plan_hash] = {
        "restore_plan_hash": plan_hash,
        "restore_request": req_json,
        "backint_restore_runbook": runbook,
        "planned_sequence": sequence,
    }
    if len(restore_plans) > 20:
        for old_k in list(restore_plans.keys())[:-20]:
            restore_plans.pop(old_k, None)
    tool_context.state["restore_plans"] = restore_plans

    return {
        "status": "validated_slice1_handoff",
        "restore_plan_hash": plan_hash,
        "execution_mode": exec_mode_clean,
        "automated_supported": bool(runbook.get("automated_supported", False)),
        "automated_block_reason": str(runbook.get("automated_block_reason") or ""),
        "automated_stages": runbook.get("automated_stages") or [],
        "auto_selected_snapshot": auto_selected_snapshot,
        "restore_request": req_json,
        "planned_sequence": sequence,
        "backint_restore_runbook": runbook,
        "slice_notice": (
            "Restore plan validated (zero live destructive actions executed yet). "
            "Choose Manual Recovery (copy and run the phased commands yourself) OR "
            "Automated Recovery via Tool (`execute_hana_restore` with explicit destructive confirmation "
            "and target SID verification over Zero-SSH Private Pub/Sub)."
        ),
    }


def set_sid_restore_owners(
    gcp_project_id: str,
    sid: str,
    owner_email: str,
    tool_context: ToolContext,
    subowner_email: str = "",
) -> dict[str, Any]:
    """Configure or update the Primary Owner and optional Sub-Owner emails for a SAP SID (same organization domain). Any ONE approval from either Owner or Sub-Owner unlocks restore."""
    from app.mfa import upsert_sid_owners

    actor = str(
        (tool_context.state or {}).get("verified_actor")
        or ((tool_context.state or {}).get("_audit_context") or {}).get("actor_email")
        or "operator"
    ).strip()
    try:
        return upsert_sid_owners(
            gcp_project_id=gcp_project_id.strip(),
            sid=sid.strip().upper(),
            owner_email=owner_email.strip(),
            subowner_email=subowner_email.strip(),
            actor=actor,
        )
    except ValueError as exc:
        return {"status": "validation_error", "error": str(exc)}


def delete_sid_restore_owners(
    gcp_project_id: str,
    sid: str,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Delete configured Primary Owner and Sub-Owner emails for a SAP SID (persists tombstone in Cloud Logging)."""
    from app.mfa import delete_sid_owners

    actor = str(
        (tool_context.state or {}).get("verified_actor")
        or ((tool_context.state or {}).get("_audit_context") or {}).get("actor_email")
        or "operator"
    ).strip()
    try:
        return delete_sid_owners(
            gcp_project_id=gcp_project_id.strip(),
            sid=sid.strip().upper(),
            actor=actor,
        )
    except ValueError as exc:
        return {"status": "validation_error", "error": str(exc)}


def get_sid_restore_owners(
    gcp_project_id: str,
    sid: str = "",
) -> dict[str, Any]:
    """Retrieve the configured 4-Eyes Primary Owner & Sub-Owner emails for a SAP SID (or all SIDs in the project)."""
    from app.mfa import get_sid_owners, list_sid_owners

    proj = gcp_project_id.strip()
    if sid.strip():
        rec = get_sid_owners(proj, sid.strip().upper(), force_sync=False)
        return {
            "status": "ok",
            "gcp_project_id": proj,
            "sid": sid.strip().upper(),
            "configured": rec is not None,
            "sid_owners": rec,
        }
    items = list_sid_owners(proj, force_sync=False)
    return {
        "status": "ok",
        "gcp_project_id": proj,
        "count": len(items),
        "sid_owners": items,
    }


def send_restore_mfa_email(
    gcp_project_id: str,
    target_sid: str,
    restore_plan_hash: str,
    tool_context: ToolContext,
    recovery_summary: str = "",
    change_ticket: str = "",
) -> dict[str, Any]:
    """Send a single-use 6-digit 4-Eyes Restore MFA authorization code via email to the SID's configured Primary Owner and Sub-Owner.

    The 6-digit code is delivered out-of-band to the Owner & Sub-Owner emails and is NEVER returned in chat.
    Pass the returned `mfa_challenge_token` (as `mfa_challenge_id`), `approval_id`, and the 6-digit `mfa_code`
    provided by the Owner/Sub-Owner to `execute_hana_restore`.
    """
    from app.mfa import dispatch_sid_owner_restore_mfa

    actor = str(
        (tool_context.state or {}).get("verified_actor")
        or ((tool_context.state or {}).get("_audit_context") or {}).get("actor_email")
        or "operator"
    ).strip()
    try:
        return dispatch_sid_owner_restore_mfa(
            gcp_project_id=gcp_project_id.strip(),
            target_sid=target_sid.strip().upper(),
            plan_hash=restore_plan_hash.strip(),
            requester=actor,
            recovery_summary=recovery_summary.strip(),
            change_ticket=change_ticket.strip().upper(),
        )
    except ValueError as exc:
        return {"status": "blocked", "error": str(exc)}


def request_restore_approval(
    gcp_project_id: str,
    restore_plan_hash: str,
    target_sid: str,
    target_summary: str,
    tool_context: ToolContext,
    change_ticket: str = "",
) -> dict[str, Any]:
    """Submit a 4-Eyes Dual-Approval request bound to a validated restore plan before live recovery execution."""
    from app.governance import create_dual_approval_request

    actor = str(
        (tool_context.state or {}).get("verified_actor")
        or ((tool_context.state or {}).get("_audit_context") or {}).get("actor_email")
        or "requester"
    )
    rec = create_dual_approval_request(
        gcp_project_id=gcp_project_id.strip(),
        action_name="execute_hana_restore",
        target_sid=target_sid.strip().upper(),
        target_summary=target_summary.strip(),
        plan_hash=restore_plan_hash.strip(),
        requester=actor,
        change_ticket=change_ticket.strip().upper(),
    )
    return {
        "status": "pending_approval",
        "approval": rec,
        "message": (
            f"Created 4-Eyes Restore Approval request '{rec['approval_id']}' for SID {rec['target_sid']} "
            f"(plan {rec['plan_hash']}). A second operator with Recovery Approver role must sign off with MFA "
            "via `review_restore_approval` or the Dashboard AI & Governance -> Backup Guardrails & Approvals tab."
        ),
    }


def list_pending_restore_approvals(
    gcp_project_id: str,
    status_filter: str = "",
) -> dict[str, Any]:
    """List 4-Eyes Restore Approval requests (pending, approved, rejected, consumed) for a GCP project."""
    from app.governance import list_dual_approval_requests

    items = list_dual_approval_requests(
        gcp_project_id.strip(), status_filter=status_filter.strip().lower()
    )
    return {
        "status": "ok",
        "gcp_project_id": gcp_project_id.strip(),
        "count": len(items),
        "approvals": items,
    }


def review_restore_approval(
    gcp_project_id: str,
    approval_id: str,
    decision: str,
    tool_context: ToolContext,
    mfa_code: str = "",
    mfa_challenge_id: str = "",
    comment: str = "",
) -> dict[str, Any]:
    """Approve or reject a pending 4-Eyes Restore Approval request (approver != requester, with MFA verification)."""
    from app.governance import review_dual_approval_request

    dec = decision.strip().lower()
    if dec not in {"approved", "rejected"}:
        return {
            "status": "validation_error",
            "error": "decision must be 'approved' or 'rejected'.",
        }
    actor = str(
        (tool_context.state or {}).get("verified_actor")
        or ((tool_context.state or {}).get("_audit_context") or {}).get("actor_email")
        or ""
    ).strip()
    if not actor:
        return {
            "status": "blocked",
            "error": "Verified approver identity is required to review a 4-Eyes restore approval.",
        }
    try:
        updated = review_dual_approval_request(
            gcp_project_id=gcp_project_id.strip(),
            approval_id=approval_id.strip(),
            approver=actor,
            decision=dec,  # type: ignore[arg-type]
            note=comment.strip(),
            mfa_code=mfa_code.strip(),
            mfa_challenge_id=mfa_challenge_id.strip(),
        )
    except (KeyError, ValueError, PermissionError) as exc:
        return {"status": "blocked", "error": str(exc)}
    return {
        "status": updated["status"],
        "approval": updated,
        "message": f"Approval '{updated['approval_id']}' marked '{updated['status']}' by {updated['approver']}.",
    }


def request_restore_mfa_challenge(
    gcp_project_id: str,
    target_sid: str,
    tool_context: ToolContext,
    restore_plan_hash: str = "",
    purpose: str = "restore_execute",
) -> dict[str, Any]:
    """Issue a single-use 5-minute 6-digit MFA verification challenge bound to the operator, SID, and restore plan."""
    from app.mfa import get_actor_mfa_status, issue_mfa_challenge

    actor = str(
        (tool_context.state or {}).get("verified_actor")
        or ((tool_context.state or {}).get("_audit_context") or {}).get("actor_email")
        or "operator"
    ).strip()
    mfa_status = get_actor_mfa_status(actor)
    challenge = issue_mfa_challenge(
        gcp_project_id=gcp_project_id.strip(),
        actor=actor,
        purpose=purpose.strip().lower() or "restore_execute",
        target_sid=target_sid.strip().upper(),
        plan_hash=restore_plan_hash.strip(),
    )
    return {
        **challenge,
        "totp_enrolled": mfa_status["totp_enrolled"],
    }


def execute_hana_restore(
    restore_plan_hash: str,
    execution_mode: str,
    user_confirmed: bool,
    apps_stopped_confirmed: bool,
    confirm_target_sid: str,
    dry_run: bool,
    tool_context: ToolContext,
    pre_hook_ids: list[str] | None = None,
    post_hook_ids: list[str] | None = None,
    approval_id: str = "",
    change_ticket: str = "",
    mfa_code: str = "",
    mfa_challenge_id: str = "",
    emergency_override: bool = False,
    emergency_reason: str = "",
) -> dict[str, Any]:
    """Execute a validated SAP HANA Backint restore in either Manual Runbook mode or Automated Zero-SSH mode.

    Args:
        restore_plan_hash: Hash returned by `validate_restore_request`.
        execution_mode: 'manual' (returns the complete copy-ready manual runbook with zero mutations)
            or 'automated' (orchestrates Zero-SSH Backint restore on Primary and, for HSR + Pacemaker,
            coordinates Secondary stop/unregister and re-register via Private Cloud Pub/Sub).
        user_confirmed: Must be True for live automated execution after explicit user approval.
        apps_stopped_confirmed: Must be True confirming SAP Application Servers are stopped & scheduled backups paused.
        confirm_target_sid: Operator must type the exact target SID (e.g., 'HA7') to confirm destructive DB overwrite.
        dry_run: False to execute live; True to preview the automated Zero-SSH stage plan without dispatching.

    Returns:
        dict with either manual runbook output or automated Zero-SSH restore_job_id and live stage orchestration metadata.
    """
    mode = execution_mode.strip().lower()
    plan_hash = restore_plan_hash.strip()
    restore_plans = tool_context.state.get("restore_plans") or {}
    plan_entry = restore_plans.get(plan_hash)
    if not plan_entry:
        return {
            "status": "error",
            "error": (
                f"Restore plan '{plan_hash}' not found in current session. "
                "Run validate_restore_request first."
            ),
        }

    req_dict = plan_entry["restore_request"]
    runbook = plan_entry["backint_restore_runbook"]
    target_sid = str(req_dict["target_sid"]).upper()
    target_proj = str(req_dict["target_gcp_project"])
    if pre_hook_ids or post_hook_ids:
        from app.custom_hooks import resolve_and_validate_hooks_for_execution

        try:
            tool_context.state["_custom_hooks_plan"] = (
                resolve_and_validate_hooks_for_execution(
                    gcp_project_id=target_proj,
                    activity="restore",
                    sid=target_sid,
                    pre_hook_ids=pre_hook_ids or [],
                    post_hook_ids=post_hook_ids or [],
                )
            )
        except ValueError as exc:
            return {"status": "validation_error", "error": str(exc)}
    tenant = str(runbook.get("target_tenant_db") or target_sid)
    dep_mode = str(runbook.get("deployment_mode") or "standalone")

    if mode == "manual":
        return {
            "status": "manual_runbook_ready",
            "execution_mode": "manual",
            "restore_plan_hash": plan_hash,
            "target_sid": target_sid,
            "target_tenant_db": tenant,
            "deployment_mode": dep_mode,
            "live_mutation_executed": False,
            "message": (
                f"Manual Recovery selected for {target_sid}/{tenant}. Follow the copy-ready phased "
                "Backint restore runbook below in strict phase order (zero automated changes were triggered)."
            ),
            "backint_restore_runbook": runbook,
        }

    if mode != "automated":
        return {
            "status": "error",
            "error": "execution_mode must be either 'manual' or 'automated'.",
        }

    if not runbook.get("automated_supported", False):
        return {
            "status": "blocked",
            "error": str(
                runbook.get("automated_block_reason")
                or "Automated recovery is not supported for this restore plan; select Manual Recovery."
            ),
        }

    stages: list[dict[str, Any]] = list(runbook.get("automated_stages") or [])
    if not stages:
        return {
            "status": "error",
            "error": "No automated execution stages were planned for this restore request.",
        }

    custom_hooks_plan = (
        tool_context.state.get("_custom_hooks_plan")
        if isinstance(tool_context.state, dict)
        else None
    )
    if not custom_hooks_plan and isinstance(plan_entry, dict):
        custom_hooks_plan = plan_entry.get("custom_hooks_plan")
    if isinstance(custom_hooks_plan, dict) and (
        custom_hooks_plan.get("pre_hooks") or custom_hooks_plan.get("post_hooks")
    ):
        already_injected = any(
            str(st.get("stage_id") or "").startswith(("pre_hook_", "post_hook_"))
            for st in stages
        )
        if not already_injected:
            default_vm = str(
                stages[0].get("target_vm_hostname")
                or runbook.get("target_primary_vm")
                or ""
            )
            pre_stages: list[dict[str, Any]] = []
            for idx, hook in enumerate(custom_hooks_plan.get("pre_hooks") or [], start=1):
                h_id = str(hook.get("hook_id") or f"pre_{idx}")
                h_name = str(hook.get("name") or h_id)
                pre_stages.append(
                    {
                        "stage_id": f"pre_hook_{idx}_{h_id}",
                        "title": f"Pre-Restore Hook: {h_name}",
                        "action": "run_custom_hook",
                        "target_vm_hostname": default_vm,
                        "abort_on_failure": bool(hook.get("abort_on_failure", True)),
                        "params": {
                            "hook_id": h_id,
                            "hook_name": h_name,
                            "phase": "pre",
                            "activity": "restore",
                            "script_path": str(hook.get("script_path") or ""),
                            "run_as_user": str(hook.get("run_as_user") or "sidadm"),
                            "timeout_seconds": int(hook.get("timeout_seconds") or 300),
                            "sha256_checksum": str(hook.get("sha256_checksum") or ""),
                            "abort_on_failure": bool(hook.get("abort_on_failure", True)),
                            "args": list(hook.get("args") or []),
                            "env_vars": dict(hook.get("env_vars") or {}),
                        },
                    }
                )
            post_stages: list[dict[str, Any]] = []
            for idx, hook in enumerate(custom_hooks_plan.get("post_hooks") or [], start=1):
                h_id = str(hook.get("hook_id") or f"post_{idx}")
                h_name = str(hook.get("name") or h_id)
                post_stages.append(
                    {
                        "stage_id": f"post_hook_{idx}_{h_id}",
                        "title": f"Post-Restore Hook: {h_name}",
                        "action": "run_custom_hook",
                        "target_vm_hostname": default_vm,
                        "abort_on_failure": bool(hook.get("abort_on_failure", False)),
                        "params": {
                            "hook_id": h_id,
                            "hook_name": h_name,
                            "phase": "post",
                            "activity": "restore",
                            "script_path": str(hook.get("script_path") or ""),
                            "run_as_user": str(hook.get("run_as_user") or "sidadm"),
                            "timeout_seconds": int(hook.get("timeout_seconds") or 300),
                            "sha256_checksum": str(hook.get("sha256_checksum") or ""),
                            "abort_on_failure": bool(hook.get("abort_on_failure", False)),
                            "args": list(hook.get("args") or []),
                            "env_vars": dict(hook.get("env_vars") or {}),
                        },
                    }
                )
            combined = pre_stages + stages + post_stages
            stages = [
                {**st, "stage_index": i} for i, st in enumerate(combined, start=1)
            ]

    if dry_run:
        return {
            "status": "dry_run_preview",
            "execution_mode": "automated",
            "restore_plan_hash": plan_hash,
            "target_sid": target_sid,
            "target_tenant_db": tenant,
            "deployment_mode": dep_mode,
            "live_mutation_executed": False,
            "stages": stages,
            "message": (
                f"DRY-RUN preview: {len(stages)} automated Zero-SSH stage(s) ready for {target_sid}/{tenant} "
                f"({dep_mode}). Re-run with dry_run=False after user confirmation to execute live."
            ),
        }

    # Belt-and-suspenders destructive approval verification (mirrors guardrails.py)
    if (
        not user_confirmed
        or not apps_stopped_confirmed
        or confirm_target_sid.strip().upper() != target_sid
    ):
        return {
            "status": "approval_required",
            "error": (
                f"Explicit destructive confirmation required for {target_sid}: set user_confirmed=True, "
                f"apps_stopped_confirmed=True, and confirm_target_sid='{target_sid}'."
            ),
        }

    audit_ctx = (
        tool_context.state.get("_audit_context")
        if isinstance(tool_context.state, dict)
        else {}
    ) or {}
    initiated_by = str(audit_ctx.get("actor_email") or "")
    audit_id = str(audit_ctx.get("audit_id") or "")
    restore_job_id = (
        f"restore-{target_sid.lower()}-{int(time.time())}-{secrets.token_hex(3)}"
    )
    started_iso = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    plan_meta = {
        "event_type": "restore_orchestration_plan",
        "restore_job_id": restore_job_id,
        "restore_plan_hash": plan_hash,
        "gcp_project_id": target_proj,
        "sid": target_sid,
        "target_tenant_db": tenant,
        "deployment_mode": dep_mode,
        "restore_target_type": runbook.get("restore_target_type", "tenant_only"),
        "recovery_method": runbook.get("recovery_method", "pitr"),
        "initiated_by": initiated_by,
        "audit_id": audit_id,
        "started_at_utc": started_iso,
        "stage_total": len(stages),
        "stages": stages,
    }
    register_restore_job_plan(restore_job_id, plan_meta)
    write_restore_orchestration_event(
        gcp_project_id=target_proj,
        payload=plan_meta,
    )

    stage1 = stages[0]
    stage1_params = dict(stage1.get("params") or {})
    stage1_params.update(
        {
            "restore_job_id": restore_job_id,
            "stage_id": stage1["stage_id"],
            "stage_index": stage1["stage_index"],
            "stage_total": len(stages),
            "stage_title": stage1["title"],
            "initiated_by": initiated_by,
            "audit_id": audit_id,
        }
    )

    try:
        dispatch = publish_backup_action_pubsub(
            gcp_project_id=target_proj,
            sid=target_sid,
            action=str(stage1["action"]),
            target_vm_hostname=str(stage1["target_vm_hostname"]),
            initiated_by=initiated_by,
            audit_id=audit_id,
            payload=stage1_params,
        )
    except Exception as exc:
        write_restore_orchestration_event(
            gcp_project_id=target_proj,
            severity="ERROR",
            payload={
                "event_type": "restore_stage_event",
                "restore_job_id": restore_job_id,
                "audit_id": audit_id,
                "initiated_by": initiated_by,
                "sid": target_sid,
                "stage_index": 1,
                "stage_total": len(stages),
                "stage_id": stage1["stage_id"],
                "stage_title": stage1["title"],
                "action": stage1["action"],
                "vm_hostname": stage1["target_vm_hostname"],
                "state": "failed",
                "current_step": "Pub/Sub Dispatch Failed",
                "message": f"Failed to publish Stage 1 via Pub/Sub: {exc}",
                "updated_at_utc": started_iso,
            },
        )
        return {
            "status": "error",
            "restore_job_id": restore_job_id,
            "error": f"Failed to dispatch automated restore via Zero-SSH Pub/Sub: {exc}",
        }

    write_restore_orchestration_event(
        gcp_project_id=target_proj,
        payload={
            "event_type": "restore_stage_dispatched",
            "restore_job_id": restore_job_id,
            "audit_id": audit_id,
            "initiated_by": initiated_by,
            "sid": target_sid,
            "stage_index": 1,
            "stage_total": len(stages),
            "stage_id": stage1["stage_id"],
            "stage_title": stage1["title"],
            "action": stage1["action"],
            "target_vm_hostname": stage1["target_vm_hostname"],
            "pubsub_message_id": dispatch.get("message_id", ""),
            "dispatched_at_utc": started_iso,
            "message": f"Dispatched {stage1['title']} to {stage1['target_vm_hostname']}.",
        },
    )

    return {
        "status": "dispatched_automated_restore",
        "execution_mode": "automated",
        "transport": "cloud_pubsub_pull_zero_ssh",
        "restore_job_id": restore_job_id,
        "restore_plan_hash": plan_hash,
        "gcp_project_id": target_proj,
        "target_sid": target_sid,
        "target_tenant_db": tenant,
        "deployment_mode": dep_mode,
        "started_at_utc": started_iso,
        "stage_total": len(stages),
        "stages": stages,
        "first_stage_dispatch": dispatch,
        "message": (
            f"Automated Zero-SSH Backint restore dispatched (Job ID: {restore_job_id}). "
            f"Stage 1/{len(stages)} ({stage1['title']}) sent to {stage1['target_vm_hostname']} via Private Pub/Sub. "
            "Pre-flight privilege & Backint checks run FIRST before touching Pacemaker or stopping databases."
        ),
    }


def execute_hana_restore_steps(
    restore_plan_hash: str,
    step_ids: list[str],
    user_confirmed: bool,
    apps_stopped_confirmed: bool,
    confirm_target_sid: str,
    dry_run: bool,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Execute one or more selected manual runbook steps automatically via Zero-SSH Pub/Sub in runbook order."""
    plan_hash = restore_plan_hash.strip().lower()
    restore_plans = tool_context.state.get("restore_plans", {})
    if not plan_hash or plan_hash not in restore_plans:
        return {
            "status": "blocked",
            "error": (
                f"No validated restore plan found for restore_plan_hash '{plan_hash}'. "
                "Generate a restore plan first."
            ),
        }

    requested_set = {str(s).strip() for s in (step_ids or []) if str(s).strip()}
    if not requested_set:
        return {
            "status": "blocked",
            "error": "Select at least one manual execution step to run.",
        }

    plan_entry = restore_plans[plan_hash]
    req_dict = plan_entry.get("restore_request") or {}
    runbook = plan_entry.get("backint_restore_runbook") or {}
    target_sid = str(req_dict.get("target_sid") or "").strip().upper()
    target_proj = str(req_dict.get("target_gcp_project") or "").strip()
    tenant = str(runbook.get("target_tenant_db") or target_sid)
    dep_mode = str(runbook.get("deployment_mode") or "standalone")

    phases = [p for p in (runbook.get("phases") or []) if isinstance(p, dict)]
    known_ids = {str(p.get("id") or "") for p in phases}
    unknown = sorted(requested_set - known_ids)
    if unknown:
        return {
            "status": "blocked",
            "error": f"Unknown manual step ID(s): {', '.join(unknown)}.",
        }

    # Preserve strict runbook phase ordering regardless of checkbox click order
    ordered_phases = [p for p in phases if str(p.get("id") or "") in requested_set]
    for ph in ordered_phases:
        if not ph.get("automatable", False) or not ph.get("action"):
            return {
                "status": "blocked",
                "error": str(
                    ph.get("block_reason")
                    or f"Step '{ph.get('title', ph.get('id'))}' must be executed manually."
                ),
            }

    total = len(ordered_phases)
    stages: list[dict[str, Any]] = []
    for idx, ph in enumerate(ordered_phases, start=1):
        stages.append(
            {
                "stage_index": idx,
                "stage_total": total,
                "stage_id": str(ph["id"]),
                "title": f"Step {idx}/{total}: {ph.get('title', ph['id'])}",
                "action": str(ph["action"]),
                "target_vm_hostname": str(
                    ph.get("target_vm_hostname")
                    or req_dict.get("target_vm_hostname")
                    or ""
                ),
                "node_role": str(ph.get("node_role") or "PRIMARY"),
                "risk_level": str(ph.get("risk_level") or "mutating"),
                "params": dict(ph.get("params") or {}),
            }
        )

    ordered_ids = [s["stage_id"] for s in stages]
    if dry_run:
        return {
            "status": "dry_run_preview",
            "execution_mode": "automated_selected_steps",
            "restore_plan_hash": plan_hash,
            "target_sid": target_sid,
            "target_tenant_db": tenant,
            "deployment_mode": dep_mode,
            "selected_step_ids": ordered_ids,
            "live_mutation_executed": False,
            "stages": stages,
            "message": (
                f"DRY-RUN preview: {total} selected step(s) ready for {target_sid}/{tenant}."
            ),
        }

    has_destructive = any(s["risk_level"] == "destructive" for s in stages)
    if not user_confirmed:
        return {
            "status": "approval_required",
            "error": f"Explicit operator confirmation required for selected step(s) on {target_sid}.",
        }
    if has_destructive and (
        not apps_stopped_confirmed or confirm_target_sid.strip().upper() != target_sid
    ):
        return {
            "status": "approval_required",
            "error": (
                f"Destructive DB restore step requires apps_stopped_confirmed=True and confirm_target_sid='{target_sid}'."
            ),
        }

    audit_ctx = (
        tool_context.state.get("_audit_context")
        if isinstance(tool_context.state, dict)
        else {}
    ) or {}
    initiated_by = str(audit_ctx.get("actor_email") or "")
    audit_id = str(audit_ctx.get("audit_id") or "")
    restore_job_id = (
        f"restore-step-{target_sid.lower()}-{int(time.time())}-{secrets.token_hex(3)}"
    )
    started_iso = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    plan_meta = {
        "event_type": "restore_orchestration_plan",
        "restore_job_id": restore_job_id,
        "restore_plan_hash": plan_hash,
        "gcp_project_id": target_proj,
        "sid": target_sid,
        "target_tenant_db": tenant,
        "deployment_mode": dep_mode,
        "restore_target_type": runbook.get("restore_target_type", "tenant_only"),
        "recovery_method": runbook.get("recovery_method", "pitr"),
        "selected_step_ids": ordered_ids,
        "initiated_by": initiated_by,
        "audit_id": audit_id,
        "started_at_utc": started_iso,
        "stage_total": total,
        "stages": stages,
    }
    register_restore_job_plan(restore_job_id, plan_meta)
    write_restore_orchestration_event(gcp_project_id=target_proj, payload=plan_meta)

    stage1 = stages[0]
    stage1_params = dict(stage1.get("params") or {})
    stage1_params.update(
        {
            "restore_job_id": restore_job_id,
            "stage_id": stage1["stage_id"],
            "stage_index": stage1["stage_index"],
            "stage_total": total,
            "stage_title": stage1["title"],
            "initiated_by": initiated_by,
            "audit_id": audit_id,
        }
    )

    try:
        dispatch = publish_backup_action_pubsub(
            gcp_project_id=target_proj,
            sid=target_sid,
            action=str(stage1["action"]),
            target_vm_hostname=str(stage1["target_vm_hostname"]),
            initiated_by=initiated_by,
            audit_id=audit_id,
            payload=stage1_params,
        )
    except Exception as exc:
        write_restore_orchestration_event(
            gcp_project_id=target_proj,
            severity="ERROR",
            payload={
                "event_type": "restore_stage_event",
                "restore_job_id": restore_job_id,
                "audit_id": audit_id,
                "initiated_by": initiated_by,
                "sid": target_sid,
                "stage_index": 1,
                "stage_total": total,
                "stage_id": stage1["stage_id"],
                "stage_title": stage1["title"],
                "action": stage1["action"],
                "vm_hostname": stage1["target_vm_hostname"],
                "state": "failed",
                "current_step": "Pub/Sub Dispatch Failed",
                "message": f"Failed to publish selected step via Pub/Sub: {exc}",
                "updated_at_utc": started_iso,
            },
        )
        return {
            "status": "error",
            "restore_job_id": restore_job_id,
            "error": f"Failed to dispatch selected step via Zero-SSH Pub/Sub: {exc}",
        }

    write_restore_orchestration_event(
        gcp_project_id=target_proj,
        payload={
            "event_type": "restore_stage_dispatched",
            "restore_job_id": restore_job_id,
            "audit_id": audit_id,
            "initiated_by": initiated_by,
            "sid": target_sid,
            "stage_index": 1,
            "stage_total": total,
            "stage_id": stage1["stage_id"],
            "stage_title": stage1["title"],
            "action": stage1["action"],
            "target_vm_hostname": stage1["target_vm_hostname"],
            "pubsub_message_id": dispatch.get("message_id", ""),
            "dispatched_at_utc": started_iso,
            "message": f"Dispatched {stage1['title']} to {stage1['target_vm_hostname']}.",
        },
    )

    return {
        "status": "dispatched_automated_restore",
        "execution_mode": "automated_selected_steps",
        "transport": "cloud_pubsub_pull_zero_ssh",
        "restore_job_id": restore_job_id,
        "restore_plan_hash": plan_hash,
        "gcp_project_id": target_proj,
        "target_sid": target_sid,
        "target_tenant_db": tenant,
        "deployment_mode": dep_mode,
        "selected_step_ids": ordered_ids,
        "started_at_utc": started_iso,
        "stage_total": total,
        "stages": stages,
        "first_stage_dispatch": dispatch,
        "message": (
            f"Dispatched {total} selected restore step(s) (Job ID: {restore_job_id}). "
            f"Running {stage1['title']} on {stage1['target_vm_hostname']} via Private Pub/Sub..."
        ),
    }


def get_restore_job_status(
    gcp_project_id: str,
    restore_job_id: str,
    sid: str = "",
    auto_advance: bool = True,
    include_live_logs: bool = True,
) -> dict[str, Any]:
    """Poll live automated Backint restore progress from Cloud Logging (`sap_restore_jobs`) and advance HSR stages."""
    try:
        return fetch_and_advance_restore_job(
            gcp_project_id=gcp_project_id,
            restore_job_id=restore_job_id,
            sid=sid,
            auto_advance=auto_advance,
            include_live_logs=include_live_logs,
        )
    except Exception as exc:
        return {
            "status": "error",
            "gcp_project_id": gcp_project_id,
            "restore_job_id": restore_job_id,
            "error": f"Unable to check restore job status: {exc}",
        }


_TIME_HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
_STORAGE_LOC_RE = re.compile(r"^[a-zA-Z0-9-]{2,32}$")
_DISK_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")


def _get_known_live_topos_for_fast_path(
    proj: str,
    sid_filter: str,
    tool_context: ToolContext,
) -> list[dict[str, Any]]:
    """Return known live-SSH cluster topologies for a project strictly as single-hop HSR probe hints.

    Returns an empty list on cold start or if any explicitly requested SID is not yet known,
    triggering full project discovery.
    """
    merged: dict[str, dict[str, Any]] = {}
    for raw_map in (
        FLEET_REGISTRY.get_known_cluster_topologies(proj),
        tool_context.state.get("topologies") or {},
    ):
        if not isinstance(raw_map, dict):
            continue
        for sid_k, t_dict in raw_map.items():
            if not isinstance(t_dict, dict):
                continue
            if str(t_dict.get("gcp_project_id", "")).strip() != proj:
                continue
            if str(t_dict.get("source", "")) != "live_ssh":
                continue
            if not t_dict.get("primary_node") or not t_dict.get("primary_zone"):
                continue
            merged[str(sid_k).strip().upper()] = dict(t_dict)

    if not merged:
        return []

    if sid_filter.strip():
        wanted = [
            s.strip().upper()
            for s in re.split(r"[,;\s]+", sid_filter.strip())
            if s.strip()
        ]
        if not wanted or any(s not in merged for s in wanted):
            return []
        return [merged[s] for s in wanted]

    return [merged[s] for s in sorted(merged)]


def _build_fast_status_ssh_cmd(
    *,
    sid_u: str,
    key: str,
    is_ha: bool,
) -> str:
    """Build a real-time, in-database SQL Backup Status probe (latest successful + last failed within 30 days).

    Executes ONE single hdbsql batch directly inside SAP HANA using ROW_NUMBER() window
    functions over SYS_DATABASES.M_BACKUP_CATALOG (zero slow hdbnsutil -sr_state runtime,
    zero row-limit truncation). On an HSR secondary or offline node, hdbsql rejects the
    connection immediately in ~0.1s and emits NOT_PRIMARY so the caller auto-fails over to the peer.
    """
    # Verified directly in-database via M_SERVICE_REPLICATION + hdbsql connectability.
    del is_ha
    sid_lc = sid_u.lower()
    q_adm = shlex.quote(f"{sid_lc}adm")
    q_key = shlex.quote(key)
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
    proj_cols = (
        "DATABASE_NAME || '|' || ENTRY_TYPE_NAME || '|' || STATE_NAME "
        "|| '|' || TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS') "
        "|| '|' || COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), '') "
        "|| '|' || COALESCE(REPLACE(MESSAGE, '|', ' '), '')"
    )
    inner_cols = (
        "DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, UTC_END_TIME, MESSAGE, "
        "ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN"
    )
    # Single-line-per-statement SQL batch (executes cleanly in one hdbsql -x -a -j session in ~80ms)
    queries = [
        "SELECT 'HSR|' || COALESCE(MAX(CASE WHEN REPLICATION_STATUS IS NOT NULL THEN 'primary' END), 'standalone') FROM M_SERVICE_REPLICATION;",
        "SELECT 'DB|' || DATABASE_NAME FROM M_DATABASES WHERE ACTIVE_STATUS = 'YES' ORDER BY DATABASE_NAME;",
        f"SELECT 'FULL_OK|' || {proj_cols} FROM (SELECT {inner_cols} FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE LOWER(STATE_NAME) = 'successful' AND {full_filter}) WHERE RN = 1;",
        f"SELECT 'LOG_OK|' || {proj_cols} FROM (SELECT {inner_cols} FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE LOWER(STATE_NAME) = 'successful' AND LOWER(ENTRY_TYPE_NAME) LIKE '%log backup%') WHERE RN = 1;",
        f"SELECT 'FULL_FAIL30|' || {proj_cols} FROM (SELECT {inner_cols} FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE {fail_filter} AND UTC_START_TIME >= ADD_DAYS(CURRENT_UTCTIMESTAMP, -30) AND {full_filter}) WHERE RN = 1;",
        f"SELECT 'LOG_FAIL30|' || {proj_cols} FROM (SELECT {inner_cols} FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE {fail_filter} AND UTC_START_TIME >= ADD_DAYS(CURRENT_UTCTIMESTAMP, -30) AND LOWER(ENTRY_TYPE_NAME) LIKE '%log backup%') WHERE RN = 1;",
    ]
    sql_b64 = base64.b64encode(("\n".join(queries) + "\n").encode("utf-8")).decode(
        "ascii"
    )
    return (
        "set -u; "
        f"OUT=$(printf '%s' {shlex.quote(sql_b64)} | base64 -d | sudo -i -u {q_adm} hdbsql -U {q_key} -x -a -j 2>/dev/null | tr -d '\"' || true); "
        "if ! printf '%s\\n' \"$OUT\" | grep -qE '^(HSR|DB)\\|'; then "
        '  echo "NOT_PRIMARY|reason=hdbsql_not_primary_or_offline"; exit 0; '
        "fi; "
        'printf "%s\\n" "$OUT"'
    )


def _parse_fast_status_output(stdout: str) -> dict[str, Any]:
    """Parse real-time in-DB tagged output (FULL_OK/LOG_OK/FULL_FAIL30/LOG_FAIL30) as well as legacy formats."""
    not_primary = False
    hsr_role = ""
    discovered_dbs: list[str] = []
    full_ok_by_db: dict[str, dict[str, str]] = {}
    log_ok_by_db: dict[str, dict[str, str]] = {}
    full_fail_by_db: dict[str, dict[str, str]] = {}
    log_fail_by_db: dict[str, dict[str, str]] = {}
    catalog_rows: list[dict[str, str]] = []
    full_catalog_rows: list[dict[str, str]] = []
    failed_catalog_rows: list[dict[str, str]] = []
    log_pct: int | None = None
    listener_state = "unknown"
    cat_section = ""

    def _row_from_parts(parts: list[str]) -> dict[str, str]:
        return {
            "database": parts[0].strip().upper(),
            "entry_type": parts[1].strip(),
            "state": parts[2].strip(),
            "start_utc": parts[3].strip(),
            "end_utc": parts[4].strip(),
            "message": parts[5].strip()[:180],
        }

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("NOT_PRIMARY"):
            not_primary = True
            continue
        if line.startswith("HSR|"):
            hsr_role = line.split("|", 1)[1].strip().lower()
            continue
        if line.startswith("LOG_USAGE_PCT="):
            val = line.split("=", 1)[1].strip()
            if val.isdigit():
                log_pct = int(val)
            continue
        if line.startswith("LISTENER_STATUS="):
            listener_state = line.split("=", 1)[1].strip() or "inactive"
            continue
        if line.startswith("DB|"):
            db_cand = line.split("|", 1)[1].strip().upper()
            if (
                re.match(r"^[A-Z][A-Z0-9_]{0,29}$", db_cand)
                and db_cand not in discovered_dbs
            ):
                discovered_dbs.append(db_cand)
            continue
        if line.startswith(("FULL_OK|", "LOG_OK|", "FULL_FAIL30|", "LOG_FAIL30|")):
            tag, rest = line.split("|", 1)
            parts = rest.split("|")
            if len(parts) >= 6:
                parsed = _row_from_parts(parts)
                db_k = parsed["database"]
                if tag == "FULL_OK":
                    if (
                        db_k not in full_ok_by_db
                        or parsed["start_utc"] > full_ok_by_db[db_k]["start_utc"]
                    ):
                        full_ok_by_db[db_k] = parsed
                elif tag == "LOG_OK":
                    if (
                        db_k not in log_ok_by_db
                        or parsed["start_utc"] > log_ok_by_db[db_k]["start_utc"]
                    ):
                        log_ok_by_db[db_k] = parsed
                elif tag == "FULL_FAIL30":
                    if (
                        db_k not in full_fail_by_db
                        or parsed["start_utc"] > full_fail_by_db[db_k]["start_utc"]
                    ):
                        full_fail_by_db[db_k] = parsed
                elif tag == "LOG_FAIL30":
                    if (
                        db_k not in log_fail_by_db
                        or parsed["start_utc"] > log_fail_by_db[db_k]["start_utc"]
                    ):
                        log_fail_by_db[db_k] = parsed
            continue
        if line.startswith(("RECENT|", "FULL|", "FAILED|")):
            tag, rest = line.split("|", 1)
            parts = rest.split("|")
            if len(parts) >= 6:
                parsed = _row_from_parts(parts)
                if tag == "RECENT":
                    catalog_rows.append(parsed)
                elif tag == "FULL":
                    full_catalog_rows.append(parsed)
                elif tag == "FAILED":
                    failed_catalog_rows.append(parsed)
            continue
        if line == "---CATALOG_START---":
            cat_section = "recent"
            continue
        if line == "---FULL_CATALOG_START---":
            cat_section = "full"
            continue
        if line == "---FAILED_CATALOG_START---":
            cat_section = "failed"
            continue
        if line in {
            "---CATALOG_END---",
            "---FULL_CATALOG_END---",
            "---FAILED_CATALOG_END---",
        }:
            cat_section = ""
            continue
        if cat_section and "|" in line:
            parts = line.split("|")
            if len(parts) >= 6:
                parsed = _row_from_parts(parts)
                if cat_section == "recent":
                    catalog_rows.append(parsed)
                elif cat_section == "full":
                    full_catalog_rows.append(parsed)
                elif cat_section == "failed":
                    failed_catalog_rows.append(parsed)

    return {
        "not_primary": not_primary,
        "hsr_role": hsr_role,
        "discovered_dbs": discovered_dbs,
        "full_ok_by_db": full_ok_by_db,
        "log_ok_by_db": log_ok_by_db,
        "full_fail_by_db": full_fail_by_db,
        "log_fail_by_db": log_fail_by_db,
        "catalog_rows": catalog_rows,
        "full_catalog_rows": full_catalog_rows,
        "failed_catalog_rows": failed_catalog_rows,
        "log_pct": log_pct,
        "listener_state": listener_state,
    }


def _swap_topology_primary_after_failover(
    topo: dict[str, Any],
    new_primary_host: str,
    new_primary_zone: str,
    proj: str,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Update topology dict, session state, and FleetRegistry when live fast-path detects HA failover."""
    updated = dict(topo)
    old_host = str(topo.get("primary_node", "")).strip().lower()
    old_zone = str(topo.get("primary_zone", "")).strip().lower()
    new_secondaries = [
        n
        for n in (topo.get("secondary_nodes") or [])
        if str(n.get("hostname", "")).strip().lower() != new_primary_host
    ]
    if old_host and old_host != new_primary_host:
        new_secondaries.insert(0, {"hostname": old_host, "zone": old_zone})
    updated["primary_node"] = new_primary_host
    updated["primary_zone"] = new_primary_zone
    updated["secondary_nodes"] = new_secondaries
    updated["cluster_health"] = "HEALTHY"
    try:
        t_obj = TopologyResult.model_validate(updated)
        FLEET_REGISTRY.upsert_topologies(proj, {t_obj.sid: t_obj})
        state_topos = dict(tool_context.state.get("topologies") or {})
        state_topos[t_obj.sid] = t_obj.model_dump(mode="json")
        tool_context.state["topologies"] = state_topos
        return t_obj.model_dump(mode="json")
    except Exception:
        return updated


def get_all_databases_backup_status(
    gcp_project_id: str,
    vm_hostname: str,
    secondary_vm_hostname: str,
    hdbuserstore_key: str,
    dry_run: bool,
    tool_context: ToolContext,
    sid_filter: str = "",
) -> dict[str, Any]:
    """Read-only fleet backup status across ALL discovered HANA SIDs and tenant databases (SYSTEMDB + tenants), including M_BACKUP_CATALOG full/log status and last full/log failure dates.

    Optimized with a single-hop live-HSR-verified fast path + single batched hdbsql query per SID
    with automatic HA peer failover fallback (no redundant gcloud list / Backint / Scheduler calls).
    """
    t_start = time.monotonic()
    proj = gcp_project_id.strip()

    if dry_run:
        if vm_hostname.strip():
            disc = discover_hana_topology(
                gcp_project_id=proj,
                vm_hostname=vm_hostname,
                secondary_vm_hostname=secondary_vm_hostname,
                dry_run=True,
                mock_cluster_state="healthy",
                tool_context=tool_context,
            )
        else:
            disc = discover_sap_hana_fleet(
                gcp_project_id=proj,
                sid_filter=sid_filter,
                force_refresh=False,
                dry_run=True,
                tool_context=tool_context,
            )
        if disc.get("status") in {"error", "not_found"}:
            return disc
        discovered_sids = disc.get("discovered_sids", [])
        if sid_filter.strip() and vm_hostname.strip():
            wanted = {
                s.strip().upper()
                for s in re.split(r"[,;\s]+", sid_filter.strip())
                if s.strip()
            }
            discovered_sids = [
                t for t in discovered_sids if str(t.get("sid", "")).upper() in wanted
            ]
        now = datetime.datetime.now(datetime.UTC)
        databases_status: list[dict[str, Any]] = []
        scheduler_summary: list[dict[str, Any]] = []
        for s_idx, topo in enumerate(discovered_sids):
            sid_u = topo["sid"]
            dbs = ordered_hana_databases(sid_u, topo.get("tenants"))
            for idx, db_name in enumerate(dbs):
                start_dt = now - datetime.timedelta(
                    hours=4, minutes=30 * (len(dbs) - idx) + s_idx * 15
                )
                dur_sec = 22 if db_name == "SYSTEMDB" else 340 + idx * 95
                end_dt = start_dt + datetime.timedelta(seconds=dur_sec)
                databases_status.append(
                    {
                        "sid": sid_u,
                        "database": db_name,
                        "database_type": "SAP HANA",
                        "role": "SYSTEMDB" if db_name == "SYSTEMDB" else "TENANT",
                        "primary_node": topo["primary_node"],
                        "primary_zone": topo["primary_zone"],
                        "cluster_health": topo["cluster_health"],
                        "last_full_type": "complete data backup (Backint)",
                        "last_full_state": "successful",
                        "last_full_start_utc": start_dt.strftime(
                            "%Y-%m-%d %H:%M:%S UTC"
                        ),
                        "last_full_end_utc": end_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
                        "last_full_failed_utc": "",
                        "last_full_failed_type": "",
                        "last_full_failed_state": "",
                        "duration_seconds": dur_sec,
                        "last_log_state": "successful",
                        "last_log_time_utc": (
                            now - datetime.timedelta(minutes=8)
                        ).strftime("%Y-%m-%d %H:%M:%S UTC"),
                        "last_log_failed_utc": "",
                        "last_log_failed_state": "",
                        "destination": "BACKINT",
                        "hana_log_usage_pct": 12 + s_idx * 4,
                        "backint_status": "Fully Functional",
                        "iam_status": "All granted",
                        "listener_status": "active",
                        "message": "Preview fixture - switch to Live Mode to query SYS_DATABASES.M_BACKUP_CATALOG via IAP SSH.",
                    }
                )
            scheduler_summary.append(
                {
                    "job_name": f"sap-hana-{sid_u.lower()}-daily-backint-full",
                    "schedule": stagger_cron("0 2 * * *", s_idx * 30),
                    "time_zone": "UTC",
                    "state": "ENABLED",
                    "last_attempt_status": "OK",
                    "execution_mode": "sequential_wait_for_completion",
                    "sequence": " -> ".join(dbs),
                }
            )
        return {
            "status": "success",
            "mode": "dry_run_preview",
            "resolution_tier": disc.get("resolution_tier", "dry_run_fixture"),
            "gcp_project_id": proj,
            "discovered_sids": discovered_sids,
            "databases": databases_status,
            "scheduler_jobs": scheduler_summary,
            "fast_path_used": False,
            "failover_detected": False,
            "refresh_elapsed_ms": int((time.monotonic() - t_start) * 1000),
            "checked_at_utc": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

    # LIVE PATH: In Cloud Zero-SSH mode, prefer Outbound Multi-Engine Telemetry Hub first
    # (zero inbound ports, supports HANA + MaxDB + SAP ASE + Oracle + Db2 + SQL Server across VPCs!).
    if is_cloud_zero_ssh_mode():
        tel = fetch_fleet_telemetry_from_cloud_logging(
            gcp_project_id=proj,
            sid_filter=sid_filter,
        )
        host_filter = vm_hostname.strip().lower()
        if tel.get("status") == "success" and tel.get("records_by_sid"):
            recs = dict(tel["records_by_sid"])
            if host_filter:
                matched_recs: dict[str, Any] = {}
                for s_k, s_rec in recs.items():
                    p_h = str(s_rec.get("vm_hostname", "")).strip().lower()
                    sec_hosts = {
                        str(sn.get("hostname", "")).strip().lower()
                        for sn in (s_rec.get("secondary_nodes") or [])
                        if isinstance(sn, dict)
                    }
                    if host_filter == p_h or host_filter in sec_hosts:
                        matched_recs[s_k] = s_rec
                tel = {
                    **tel,
                    "records_by_sid": matched_recs,
                    "sid_count": len(matched_recs),
                }
            if tel.get("records_by_sid"):
                out = build_backup_status_from_telemetry(tel)
                if out.get("discovered_sids"):
                    _sync_fleet_topologies_into_state(
                        tool_context, out["discovered_sids"]
                    )
                out["refresh_elapsed_ms"] = int((time.monotonic() - t_start) * 1000)
                return out
        if not is_direct_tls_fallback_enabled():
            return {
                "status": "not_found",
                "mode": "live",
                "transport": "outbound_telemetry_hub_zero_inbound",
                "iap_ssh_used": False,
                "hdbuserstore_used": False,
                "inbound_db_ports_used": False,
                "gcp_project_id": proj,
                "discovered_sids": [],
                "databases": [],
                "error": (
                    f"No outbound backup telemetry records found in Cloud Logging for project '{proj}'. "
                    "Deploy the outbound VM collector (vm_agent/sap_backup_agent.py via OS Config) on your HANA / Non-HANA VMs."
                ),
            }

    # LIVE PATH: Try single-hop live-HSR-verified fast path on known cluster nodes first!
    fast_path_used = False
    resolution_tier = "live_ssh"
    discovered_sids: list[dict[str, Any]] = []

    if not vm_hostname.strip():
        known_topos = _get_known_live_topos_for_fast_path(
            proj, sid_filter, tool_context
        )
        if known_topos:
            fast_path_used = True
            resolution_tier = "fast_single_hop_hsr"
            discovered_sids = known_topos

    if not discovered_sids:
        if vm_hostname.strip():
            disc = discover_hana_topology(
                gcp_project_id=proj,
                vm_hostname=vm_hostname,
                secondary_vm_hostname=secondary_vm_hostname,
                dry_run=False,
                mock_cluster_state="healthy",
                tool_context=tool_context,
            )
        else:
            disc = discover_sap_hana_fleet(
                gcp_project_id=proj,
                sid_filter=sid_filter,
                force_refresh=True,
                dry_run=False,
                tool_context=tool_context,
            )
        if disc.get("status") in {"error", "not_found"}:
            return disc
        resolution_tier = str(disc.get("resolution_tier", "live_ssh"))
        discovered_sids = disc.get("discovered_sids", [])
        if sid_filter.strip() and vm_hostname.strip():
            wanted = {
                s.strip().upper()
                for s in re.split(r"[,;\s]+", sid_filter.strip())
                if s.strip()
            }
            discovered_sids = [
                t for t in discovered_sids if str(t.get("sid", "")).upper() in wanted
            ]

    def _is_full_entry(entry_type: str) -> bool:
        low = entry_type.lower()
        return any(
            tok in low
            for tok in ("complete data", "snapshot", "differential", "incremental")
        )

    def _is_log_entry(entry_type: str) -> bool:
        return "log backup" in entry_type.lower()

    def _probe_sid_status(
        topo: dict[str, Any],
    ) -> tuple[str, dict[str, Any], list[dict[str, Any]], bool, bool]:
        """Returns (sid, updated_topo, db_rows, failover_detected, needs_full_rediscovery)."""
        sid_u = str(topo["sid"]).strip().upper()
        is_ha = str(topo.get("deployment_type", "HA")).upper() == "HA"
        key = _resolve_default_userstore_key(
            hdbuserstore_key, sid_u, tool_context.state
        )

        # Ordered live-HSR candidates: last-known primary first, then HA secondary peer(s)
        candidates: list[tuple[str, str]] = []
        p_host = str(topo.get("primary_node", "")).strip().lower()
        p_zone = str(topo.get("primary_zone", "")).strip().lower()
        if p_host and p_zone:
            candidates.append((p_host, p_zone))
        for sec in topo.get("secondary_nodes") or []:
            sh = str(sec.get("hostname", "")).strip().lower()
            sz = str(sec.get("zone", "")).strip().lower()
            if sh and sz and (sh, sz) not in candidates:
                candidates.append((sh, sz))

        zero_ssh_active = is_cloud_zero_ssh_mode()
        inst_num = str(topo.get("instance_number") or "00").zfill(2)
        probe_cmd = (
            ""
            if zero_ssh_active
            else _build_fast_status_ssh_cmd(sid_u=sid_u, key=key, is_ha=is_ha)
        )
        parsed: dict[str, Any] | None = None
        active_host = p_host
        active_zone = p_zone
        failover_detected = False

        for idx, (cand_host, cand_zone) in enumerate(candidates):
            if zero_ssh_active:
                cand_parsed = probe_hana_backup_status_zero_ssh(
                    gcp_project_id=proj,
                    sid=sid_u,
                    instance_number=inst_num,
                    zone=cand_zone,
                    vm_hostname=cand_host,
                    timeout_s=20,
                )
            else:
                res = _run_fast_iap_ssh(
                    proj, cand_zone, cand_host, probe_cmd, timeout=45
                )
                if res["returncode"] != 0:
                    continue
                cand_parsed = _parse_fast_status_output(res["stdout"])
            if cand_parsed["not_primary"]:
                continue
            parsed = cand_parsed
            active_host = cand_host
            active_zone = cand_zone
            if idx > 0:
                failover_detected = True
                topo = _swap_topology_primary_after_failover(
                    topo, cand_host, cand_zone, proj, tool_context
                )
            break

        if parsed is None:
            if fast_path_used:
                return sid_u, topo, [], False, True
            parsed = {
                "discovered_dbs": [],
                "full_ok_by_db": {},
                "log_ok_by_db": {},
                "full_fail_by_db": {},
                "log_fail_by_db": {},
                "catalog_rows": [],
                "full_catalog_rows": [],
                "failed_catalog_rows": [],
                "log_pct": None,
                "listener_state": "unknown",
            }

        dbs = ordered_hana_databases(
            sid_u, parsed["discovered_dbs"] or topo.get("tenants")
        )
        if parsed["discovered_dbs"]:
            topo = {**topo, "tenants": dbs}

        full_ok_by_db: dict[str, dict[str, str]] = parsed.get("full_ok_by_db") or {}
        log_ok_by_db: dict[str, dict[str, str]] = parsed.get("log_ok_by_db") or {}
        full_fail_by_db: dict[str, dict[str, str]] = parsed.get("full_fail_by_db") or {}
        log_fail_by_db: dict[str, dict[str, str]] = parsed.get("log_fail_by_db") or {}
        running_by_db: dict[str, dict[str, str]] = parsed.get("running_by_db") or {}
        catalog_rows = parsed["catalog_rows"]
        full_search_rows = parsed["full_catalog_rows"] or catalog_rows
        failed_catalog_rows = parsed["failed_catalog_rows"]

        cutoff_30d_utc = (
            datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=30)
        ).strftime("%Y-%m-%d %H:%M:%S")

        def _within_30d(row_obj: dict[str, str] | None) -> dict[str, str] | None:
            if not row_obj:
                return None
            ts = str(row_obj.get("start_utc", "")).strip()
            if len(ts) >= 10 and ts[:4].isdigit() and ts < cutoff_30d_utc:
                return None
            return row_obj

        def _pick_latest_within_30d(
            candidates_list: list[dict[str, str]],
        ) -> dict[str, str] | None:
            recent = [r for r in candidates_list if _within_30d(r) is not None]
            if not recent:
                return None
            return max(recent, key=lambda r: str(r.get("start_utc", "")))

        rows: list[dict[str, Any]] = []
        for db_name in dbs:
            # Latest SUCCESSFUL full/data/snapshot backup (prefer real-time ROW_NUMBER() SQL result)
            db_full = full_ok_by_db.get(db_name) or next(
                (
                    r
                    for r in full_search_rows
                    if r["database"] == db_name
                    and _is_full_entry(r["entry_type"])
                    and "success" in r["state"].lower()
                ),
                None,
            )
            # Latest SUCCESSFUL log backup
            db_log = log_ok_by_db.get(db_name) or next(
                (
                    r
                    for r in catalog_rows
                    if r["database"] == db_name
                    and _is_log_entry(r["entry_type"])
                    and "success" in r["state"].lower()
                ),
                None,
            )
            # Single LATEST FAILED full/data/snapshot backup strictly within last 30 days
            db_full_failed = _within_30d(
                full_fail_by_db.get(db_name)
            ) or _pick_latest_within_30d(
                [
                    r
                    for r in failed_catalog_rows
                    if r["database"] == db_name and _is_full_entry(r["entry_type"])
                ]
            )
            # Single LATEST FAILED log backup strictly within last 30 days
            db_log_failed = _within_30d(
                log_fail_by_db.get(db_name)
            ) or _pick_latest_within_30d(
                [
                    r
                    for r in failed_catalog_rows
                    if r["database"] == db_name and _is_log_entry(r["entry_type"])
                ]
            )

            db_running = running_by_db.get(db_name)
            full_ok_ts = db_full["start_utc"] if db_full else ""
            full_fail_ts = db_full_failed["start_utc"] if db_full_failed else ""
            log_ok_ts = db_log["start_utc"] if db_log else ""
            log_fail_ts = db_log_failed["start_utc"] if db_log_failed else ""

            full_actively_failing = bool(
                full_fail_ts and (not full_ok_ts or full_fail_ts > full_ok_ts)
            )
            log_actively_failing = bool(
                log_fail_ts and (not log_ok_ts or log_fail_ts > log_ok_ts)
            )

            rows.append(
                {
                    "sid": sid_u,
                    "database": db_name,
                    "database_type": "SAP HANA",
                    "role": "SYSTEMDB" if db_name == "SYSTEMDB" else "TENANT",
                    "primary_node": active_host,
                    "primary_zone": active_zone,
                    "cluster_health": topo.get("cluster_health", "HEALTHY"),
                    "last_full_type": db_full["entry_type"]
                    if db_full
                    else "none_recorded",
                    "last_full_state": db_full["state"] if db_full else "no_backup",
                    "last_full_start_utc": full_ok_ts,
                    "last_full_end_utc": db_full["end_utc"] if db_full else "",
                    "running_backup_state": db_running["state"] if db_running else "",
                    "running_backup_type": db_running["entry_type"]
                    if db_running
                    else "",
                    "running_backup_start_utc": db_running["start_utc"]
                    if db_running
                    else "",
                    "last_full_failed_utc": full_fail_ts,
                    "last_full_failed_type": db_full_failed["entry_type"]
                    if db_full_failed
                    else "",
                    "last_full_failed_state": db_full_failed["state"]
                    if db_full_failed
                    else "",
                    "full_backup_actively_failing": full_actively_failing,
                    "last_log_state": db_log["state"] if db_log else "no_log_backup",
                    "last_log_time_utc": log_ok_ts,
                    "last_log_failed_utc": log_fail_ts,
                    "last_log_failed_state": db_log_failed["state"]
                    if db_log_failed
                    else "",
                    "log_backup_actively_failing": log_actively_failing,
                    "destination": "SNAPSHOT"
                    if db_full and "snapshot" in db_full["entry_type"].lower()
                    else "BACKINT",
                    "hana_log_usage_pct": parsed["log_pct"],
                    "backint_status": "configured",
                    "iam_status": "verified",
                    "listener_status": parsed["listener_state"],
                    "message": db_full["message"] if db_full else "",
                }
            )
        return sid_u, topo, rows, failover_detected, False

    def _run_probes(
        topos_to_probe: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool, bool]:
        by_sid_rows: dict[str, list[dict[str, Any]]] = {}
        updated_topos_map: dict[str, dict[str, Any]] = {}
        any_failover = False
        any_needs_rediscovery = False
        if topos_to_probe:
            workers = max(1, min(6, len(topos_to_probe)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_probe_sid_status, t) for t in topos_to_probe]
                for fut in as_completed(futs):
                    sid_k, u_topo, s_rows, did_failover, need_re = fut.result()
                    by_sid_rows[sid_k] = s_rows
                    updated_topos_map[sid_k] = u_topo
                    any_failover = any_failover or did_failover
                    any_needs_rediscovery = any_needs_rediscovery or need_re
        out_topos = [updated_topos_map.get(t["sid"], t) for t in topos_to_probe]
        out_rows: list[dict[str, Any]] = []
        for t in out_topos:
            out_rows.extend(by_sid_rows.get(t["sid"], []))
        return out_topos, out_rows, any_failover, any_needs_rediscovery

    discovered_sids, databases_status, any_failover, need_rediscovery = _run_probes(
        discovered_sids
    )

    # Automatic fallback: if fast-path nodes were all unreachable or replaced, run full discovery once
    if fast_path_used and need_rediscovery:
        fast_path_used = False
        disc = discover_sap_hana_fleet(
            gcp_project_id=proj,
            sid_filter=sid_filter,
            force_refresh=True,
            dry_run=False,
            tool_context=tool_context,
        )
        if disc.get("status") in {"error", "not_found"}:
            return disc
        resolution_tier = str(disc.get("resolution_tier", "live_ssh"))
        discovered_sids = disc.get("discovered_sids", [])
        discovered_sids, databases_status, fo2, _ = _run_probes(discovered_sids)
        any_failover = any_failover or fo2

    zero_ssh_used = is_cloud_zero_ssh_mode()
    return {
        "status": "success",
        "mode": "live",
        "transport": (
            "zero_ssh_tls_sql_secret_manager" if zero_ssh_used else "local_iap_ssh_mux"
        ),
        "iap_ssh_used": not zero_ssh_used,
        "hdbuserstore_used": not zero_ssh_used,
        "query_mode": "in_database_realtime_sql",
        "failure_window_days": 30,
        "resolution_tier": resolution_tier,
        "fast_path_used": fast_path_used,
        "failover_detected": any_failover,
        "refresh_elapsed_ms": int((time.monotonic() - t_start) * 1000),
        "gcp_project_id": proj,
        "discovered_sids": discovered_sids,
        "databases": databases_status,
        "scheduler_jobs": [],
        "checked_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }


def plan_vm_backup_setup(
    gcp_project_id: str,
    vm_hostname: str,
    zone: str,
    disks_csv: str,
    schedule_frequency: str,
    start_time_utc: str,
    retention_days: int,
    storage_location: str,
    include_data_disks: bool,
    dry_run: bool,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Build a deterministic GCE VM disk snapshot schedule (Resource Policy) backup plan with SHA-256 plan_hash."""
    proj = gcp_project_id.strip()
    host = vm_hostname.strip().lower()
    z = zone.strip().lower()
    start = start_time_utc.strip() or "03:00"
    loc = storage_location.strip().lower() or "us"
    if not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "error": f"Invalid GCP project ID '{gcp_project_id}'.",
        }
    if not HOSTNAME_RE.match(host):
        return {"status": "error", "error": f"Invalid VM hostname '{vm_hostname}'."}
    if not _TIME_HHMM_RE.match(start):
        return {
            "status": "error",
            "error": "start_time_utc must be HH:MM (00:00-23:59).",
        }
    if not _STORAGE_LOC_RE.match(loc):
        return {
            "status": "error",
            "error": f"Invalid storage_location '{storage_location}'.",
        }

    disks: list[str] = [d.strip().lower() for d in disks_csv.split(",") if d.strip()]
    for d in disks:
        if not _DISK_NAME_RE.match(d):
            return {"status": "error", "error": f"Invalid disk name '{d}'."}

    if not z or not disks:
        if dry_run:
            z = z or "us-central1-a"
            disks = disks or [f"{host}-boot", f"{host}-shared", f"{host}-usrsap"]
        elif is_cloud_zero_ssh_mode():
            vms_rest, rest_err = list_gce_instances_zero_ssh(proj, timeout_s=25)
            if rest_err:
                return {
                    "status": "error",
                    "error": f"Failed to inspect GCE VM '{host}': {rest_err}",
                }
            matched = next(
                (
                    item
                    for item in vms_rest
                    if str(item.get("name", "")).lower() == host
                ),
                None,
            )
            if not matched:
                return {
                    "status": "error",
                    "error": f"Could not find GCE VM '{host}' in project '{proj}'.",
                }
            z = z or str(matched.get("zone", "")).rsplit("/", 1)[-1].lower()
            if not disks:
                disks = [
                    str(d.get("source", "")).rsplit("/", 1)[-1].lower()
                    for d in matched.get("disks", [])
                    if isinstance(d, dict)
                    and d.get("source")
                    and (
                        include_data_disks
                        or not any(
                            tok in str(d.get("source", "")).lower()
                            for tok in ("hana-data", "hanadata", "-data")
                        )
                    )
                ]
        else:
            res = _run_subprocess(
                [
                    "gcloud",
                    "compute",
                    "instances",
                    "list",
                    f"--project={proj}",
                    "--quiet",
                    "--format=json(name,zone,disks)",
                ],
                timeout=30,
            )
            if res["returncode"] != 0:
                return {
                    "status": "error",
                    "error": f"Failed to inspect GCE VM '{host}': {res['stderr'][:400]}",
                }
            matched = next(
                (
                    item
                    for item in json.loads(res["stdout"] or "[]")
                    if str(item.get("name", "")).lower() == host
                ),
                None,
            )
            if not matched:
                return {
                    "status": "error",
                    "error": f"Could not find GCE VM '{host}' in project '{proj}'.",
                }
            z = z or str(matched.get("zone", "")).rsplit("/", 1)[-1].lower()
            if not disks:
                disks = [
                    str(d.get("source", "")).rsplit("/", 1)[-1].lower()
                    for d in matched.get("disks", [])
                    if d.get("source")
                ]

    if not ZONE_RE.match(z):
        return {"status": "error", "error": f"Invalid GCP zone '{z}'."}

    try:
        plan = generate_vm_backup_plan(
            gcp_project_id=proj,
            vm_hostname=host,
            zone=z,
            disks=disks,
            schedule_frequency=schedule_frequency,
            start_time_utc=start,
            retention_days=retention_days,
            storage_location=loc,
            include_data_disks=include_data_disks,
        )
    except ValueError as exc:
        return {"status": "validation_error", "error": str(exc)}

    vm_plans = dict(tool_context.state.get("vm_plans", {}))
    vm_plans[host] = plan
    tool_context.state["vm_plans"] = vm_plans
    return {"status": "success", "plan_hash": plan["plan_hash"], "plan": plan}


def apply_vm_backup_setup(
    vm_hostname: str,
    plan_hash: str,
    dry_run: bool,
    user_confirmed: bool,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Apply (or dry-run preview) a validated GCE VM snapshot schedule plan after explicit user confirmation."""
    host = vm_hostname.strip().lower()
    plan = (tool_context.state.get("vm_plans") or {}).get(host)
    if not plan:
        return {"status": "error", "error": f"No VM backup plan found for '{host}'."}
    if plan_hash.strip() != plan["plan_hash"]:
        return {"status": "blocked", "error": "VM backup plan_hash mismatch."}
    if not dry_run and not user_confirmed:
        return {
            "status": "approval_required",
            "error": "Explicit user confirmation required before applying VM snapshot schedule.",
        }

    if dry_run:
        return {
            "status": "dry_run_preview",
            "plan_hash": plan["plan_hash"],
            "create_policy_command": plan["create_policy_command"],
            "attach_disk_commands": plan["attach_disk_commands"],
        }

    p_res = _run_subprocess(plan["create_policy_command"], timeout=60)
    p_exists = p_res["returncode"] != 0 and "already exists" in p_res["stderr"].lower()
    p_ok = p_res["returncode"] == 0 or p_exists

    disk_results: list[dict[str, Any]] = []
    if p_ok:
        for cmd in plan["attach_disk_commands"]:
            d_res = _run_subprocess(cmd, timeout=60)
            d_exists = (
                d_res["returncode"] != 0
                and "already attached" in d_res["stderr"].lower()
            )
            disk_results.append(
                {
                    "disk": cmd[4],
                    "status": "already_attached"
                    if d_exists
                    else ("attached" if d_res["returncode"] == 0 else "failed"),
                    "returncode": 0
                    if (d_res["returncode"] == 0 or d_exists)
                    else d_res["returncode"],
                    "stderr": ""
                    if (d_res["returncode"] == 0 or d_exists)
                    else d_res["stderr"][:400],
                }
            )
    all_ok = p_ok and all(r["returncode"] == 0 for r in disk_results)
    return {
        "status": "live_apply_completed" if all_ok else "live_apply_partial_or_failed",
        "plan_hash": plan["plan_hash"],
        "policy": {
            "name": plan["policy_name"],
            "status": "already_exists"
            if p_exists
            else ("created" if p_res["returncode"] == 0 else "failed"),
            "stderr": "" if p_ok else p_res["stderr"][:500],
        },
        "disk_attachments": disk_results,
    }


def _sync_fleet_topologies_into_state(
    tool_context: ToolContext,
    topologies_dicts: list[dict[str, Any]],
) -> None:
    """Persist discovered fleet topologies and userstore keys into ADK session state."""
    saved_topos = dict(tool_context.state.get("topologies", {}))
    saved_keys = dict(tool_context.state.get("discovered_userstore_keys", {}))
    for topo in topologies_dicts:
        sid_u = str(topo.get("sid", "")).upper()
        if not sid_u:
            continue
        saved_topos[sid_u] = topo
        keys = topo.get("discovered_userstore_keys") or []
        if keys:
            saved_keys[sid_u] = list(keys)
    tool_context.state["topologies"] = saved_topos
    if saved_keys:
        tool_context.state["discovered_userstore_keys"] = saved_keys


def resolve_vms_by_sid(
    gcp_project_id: str,
    sid: str,
    force_refresh: bool,
    dry_run: bool,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Identify the Primary and Secondary GCE VM(s), zones, tenants, and disks hosting a SAP HANA SID using ONLY GCP Project ID and SID (no VM hostnames required).

    Uses a 4-tier waterfall: (1) warm FleetRegistry TTL cache, (2) single-call GCE labels/metadata/tags/disks candidate scoring, (3) bounded parallel IAP SSH probing, and (4) automatic registry & session indexing.

    Args:
        gcp_project_id: Target GCP project ID (e.g., 'my-sap-prod-project').
        sid: 3-character SAP HANA System ID (e.g., 'PRD', 'QAS', 'DEV').
        force_refresh: True to bypass warm FleetRegistry cache and re-probe live VMs; False to use warm cache when fresh.
        dry_run: False (default) to query live GCP Compute Engine and IAP SSH; True only for dry-run fixture preview.

    Returns:
        dict with resolved primary_node, primary_zone, secondary_nodes, full HANA topology, resolution_tier, and optional gcloud add-labels commands for unlabeled VMs.
    """
    if not dry_run and is_cloud_zero_ssh_mode():
        z_fleet: dict[str, Any] = {}
        tel = fetch_fleet_telemetry_from_cloud_logging(
            gcp_project_id=gcp_project_id,
            sid_filter=sid,
        )
        if tel.get("status") == "success" and tel.get("records_by_sid"):
            z_fleet = build_fleet_discovery_from_telemetry(tel)
        elif is_direct_tls_fallback_enabled():
            z_fleet = discover_sap_hana_fleet_zero_ssh(
                gcp_project_id=gcp_project_id,
                sid_filter=sid,
            )
        if z_fleet.get("discovered_sids"):
            _sync_fleet_topologies_into_state(tool_context, z_fleet["discovered_sids"])
            topo = z_fleet["discovered_sids"][0]
            used_hub = z_fleet.get("transport") == "outbound_telemetry_hub_zero_inbound"
            return {
                "status": "success",
                "sid": topo["sid"],
                "gcp_project_id": z_fleet["gcp_project_id"],
                "resolution_tier": (
                    "outbound_telemetry_hub_zero_inbound"
                    if used_hub
                    else z_fleet.get("resolution_tier", "zero_ssh_compute_rest_tls")
                ),
                "primary_node": topo["primary_node"],
                "primary_zone": topo["primary_zone"],
                "secondary_nodes": topo.get("secondary_nodes", []),
                "matched_vms": [
                    topo["primary_node"],
                    *[s["hostname"] for s in topo.get("secondary_nodes", [])],
                ],
                "candidates_scanned": z_fleet.get("vms_scanned", 0),
                "elapsed_ms": 0,
                "topology": topo,
                "recommended_label_commands": [],
                "notes": [
                    (
                        "Resolved via Outbound Telemetry Hub (Zero-SSH, Zero-Inbound Ports)."
                        if used_hub
                        else "Resolved via Zero-SSH Compute Engine API + private-VPC TLS SQL."
                    )
                ],
            }
        return {
            "status": "not_found",
            "sid": sid.strip().upper(),
            "gcp_project_id": gcp_project_id.strip(),
            "resolution_tier": "outbound_telemetry_hub_zero_inbound",
            "candidates_scanned": z_fleet.get("vms_scanned", 0),
            "error": z_fleet.get("error", f"SID '{sid}' not found."),
            "other_discovered_sids": [],
        }

    try:
        res, all_topos, _vm_map = resolve_sid_to_vms(
            gcp_project_id=gcp_project_id,
            sid=sid,
            force_refresh=force_refresh,
            dry_run=dry_run,
        )
    except (ValueError, RuntimeError) as exc:
        return {"status": "error", "error": str(exc)}

    if all_topos:
        _sync_fleet_topologies_into_state(
            tool_context, [t.model_dump(mode="json") for t in all_topos.values()]
        )

    if not res.found or res.topology is None:
        return {
            "status": "not_found",
            "sid": res.sid,
            "gcp_project_id": res.gcp_project_id,
            "resolution_tier": res.resolution_tier,
            "candidates_scanned": res.candidates_scanned,
            "error": " ".join(res.notes),
            "other_discovered_sids": sorted(all_topos.keys()),
        }

    return {
        "status": "success",
        "sid": res.sid,
        "gcp_project_id": res.gcp_project_id,
        "resolution_tier": res.resolution_tier,
        "primary_node": res.primary_node,
        "primary_zone": res.primary_zone,
        "secondary_nodes": res.secondary_nodes,
        "matched_vms": res.matched_vms,
        "candidates_scanned": res.candidates_scanned,
        "elapsed_ms": res.elapsed_ms,
        "topology": res.topology.model_dump(mode="json"),
        "recommended_label_commands": res.recommended_label_commands,
        "notes": res.notes,
    }


def discover_sap_hana_fleet(
    gcp_project_id: str,
    sid_filter: str,
    force_refresh: bool,
    dry_run: bool,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Scan a GCP project in parallel to auto-discover ALL SAP HANA SIDs, tenant databases, and HA/standalone VMs (or filter to specific SIDs) without requiring VM hostnames.

    Args:
        gcp_project_id: Target GCP project ID.
        sid_filter: Optional comma-separated SAP SIDs to resolve (e.g., 'HA7,PRD'), or '' to discover the entire project fleet.
        force_refresh: True to bypass FleetRegistry TTL cache and re-probe live VMs; False to use warm cache.
        dry_run: False (default) for live GCP + parallel IAP SSH discovery; True only for dry-run multi-SID fleet preview.

    Returns:
        dict with all discovered SIDs, per-VM inventory scores, resolution_tier, reusable backup policy profiles, and optional GCE label commands.
    """
    fleet: dict[str, Any]
    if not dry_run and is_cloud_zero_ssh_mode():
        tel = fetch_fleet_telemetry_from_cloud_logging(
            gcp_project_id=gcp_project_id,
            sid_filter=sid_filter,
        )
        if tel.get("status") == "success" and tel.get("records_by_sid"):
            fleet = build_fleet_discovery_from_telemetry(tel)
        elif is_direct_tls_fallback_enabled():
            fleet = discover_sap_hana_fleet_zero_ssh(
                gcp_project_id=gcp_project_id,
                sid_filter=sid_filter,
            )
        else:
            fleet = {
                "status": "not_found",
                "transport": "outbound_telemetry_hub_zero_inbound",
                "iap_ssh_used": False,
                "hdbuserstore_used": False,
                "inbound_db_ports_used": False,
                "gcp_project_id": gcp_project_id.strip(),
                "discovered_sid_count": 0,
                "discovered_sids": [],
                "error": (
                    f"No outbound telemetry found in Cloud Logging for project '{gcp_project_id}'. "
                    "Roll out vm_agent/sap_backup_agent.py to your SAP VMs via VM Manager (OS Config)."
                ),
            }
    else:
        fleet = discover_project_fleet(
            gcp_project_id=gcp_project_id,
            sid_filter=sid_filter,
            force_refresh=force_refresh,
            dry_run=dry_run,
        )
    if fleet.get("discovered_sids"):
        _sync_fleet_topologies_into_state(tool_context, fleet["discovered_sids"])
        tool_context.state["fleet_inventory"] = {
            "gcp_project_id": fleet["gcp_project_id"],
            "sids": [t["sid"] for t in fleet["discovered_sids"]],
            "vms_scanned": fleet.get("vms_scanned", 0),
        }
    fleet["available_backup_profiles"] = list_backup_profiles()
    return fleet


def plan_fleet_backup_setup(
    gcp_project_id: str,
    sids_csv: str,
    bucket_name: str,
    profile_name: str,
    timezone: str,
    alert_notification_channel: str,
    hdbuserstore_key: str,
    create_bucket_if_missing: bool,
    bucket_location: str,
    stagger_minutes_between_sids: int,
    dry_run: bool,
    tool_context: ToolContext,
    weekly_bucket_name: str = "",
    monthly_bucket_name: str = "",
    monthly_schedule_cron: str = "",
    monthly_full_retention_count: int = -1,
    weekly_storage_class: str = "",
    monthly_storage_class: str = "",
) -> dict[str, Any]:
    """Generate standardized, cron-staggered backup plans for MULTIPLE SAP HANA SIDs at once using a reusable policy profile, auto-resolving VMs by SID.

    Args:
        gcp_project_id: Target GCP project ID.
        sids_csv: 'ALL' to plan every discovered SID in the project, or comma-separated SIDs such as 'HA7,PRD,DEV'.
        bucket_name: Target Cloud Storage bucket name (without gs://).
        profile_name: Reusable backup policy profile: 'prod_gold', 'prod_fast_rto_hybrid', or 'nonprod_silver'.
        timezone: IANA timezone (e.g., 'UTC', 'America/New_York').
        alert_notification_channel: Cloud Monitoring notification channel resource or email (pass '' if not configured yet).
        hdbuserstore_key: HANA hdbuserstore key alias (pass '' to auto-use discovered key per SID).
        create_bucket_if_missing: True ONLY if the user explicitly confirmed creating the bucket when missing.
        bucket_location: GCS location when creating a missing bucket (e.g., 'us-east4', 'US').
        stagger_minutes_between_sids: Minutes to stagger Cloud Scheduler start times between consecutive SIDs (default 30 if <= 0) to prevent fleet-wide I/O or quota spikes.
        dry_run: False (default) for live fleet resolution and GCS bucket check; True for dry-run simulation.

    Returns:
        dict containing per-SID deterministic backup plans, staggered schedule summary, skipped unhealthy SIDs, and combined fleet_plan_hash.
    """
    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "error": f"Invalid GCP project ID '{gcp_project_id}'.",
        }

    prof_key = profile_name.strip().lower() or "prod_gold"
    profile = BACKUP_PROFILES.get(prof_key)
    if profile is None:
        return {
            "status": "validation_error",
            "error": (
                f"Unknown backup profile '{profile_name}'. "
                f"Supported reusable profiles: {sorted(BACKUP_PROFILES.keys())}."
            ),
        }

    raw_sids = sids_csv.strip().upper()
    sid_filter = "" if (not raw_sids or raw_sids == "ALL") else raw_sids

    # Resolve/discover any missing SIDs automatically via SID-first fleet discovery
    state_topos = dict(tool_context.state.get("topologies", {}))
    requested_list = (
        [s.strip().upper() for s in re.split(r"[,;\s]+", sid_filter) if s.strip()]
        if sid_filter
        else []
    )
    needs_discovery = (not requested_list) or any(
        s not in state_topos for s in requested_list
    )
    if needs_discovery:
        fleet = discover_sap_hana_fleet(
            gcp_project_id=proj,
            sid_filter=sid_filter,
            force_refresh=False,
            dry_run=dry_run,
            tool_context=tool_context,
        )
        if fleet.get("status") in {"error", "not_found"}:
            return fleet
        state_topos = dict(tool_context.state.get("topologies", {}))

    target_sids = (
        [s for s in requested_list if s in state_topos]
        if requested_list
        else sorted(state_topos.keys())
    )
    if not target_sids:
        return {
            "status": "not_found",
            "error": f"No SAP HANA SIDs resolved in project '{proj}' for '{sids_csv}'.",
        }

    # Check primary + any distinct weekly/monthly GCS buckets once for the fleet batch
    bname = bucket_name.strip().removeprefix("gs://").rstrip("/")
    w_bname = weekly_bucket_name.strip().removeprefix("gs://").rstrip("/")
    m_bname = monthly_bucket_name.strip().removeprefix("gs://").rstrip("/")
    bcheck = check_gcs_bucket(
        gcp_project_id=proj,
        bucket_name=bname,
        dry_run=dry_run,
        mock_bucket_exists=True,
        tool_context=tool_context,
    )
    if bcheck.get("status") == "error":
        return bcheck
    for extra_bkt in (w_bname, m_bname):
        if extra_bkt and extra_bkt != bname:
            extra_chk = check_gcs_bucket(
                gcp_project_id=proj,
                bucket_name=extra_bkt,
                dry_run=dry_run,
                mock_bucket_exists=True,
                tool_context=tool_context,
            )
            if extra_chk.get("status") == "error":
                return extra_chk

    eff_monthly_cron_base = (
        monthly_schedule_cron.strip() or profile.monthly_schedule_cron
    )
    eff_monthly_ret = (
        monthly_full_retention_count
        if monthly_full_retention_count >= 0
        else profile.monthly_full_retention_count
    )
    eff_w_cls = weekly_storage_class.strip().upper() or profile.weekly_storage_class
    eff_m_cls = monthly_storage_class.strip().upper() or profile.monthly_storage_class

    offset_step = (
        stagger_minutes_between_sids
        if stagger_minutes_between_sids > 0
        else profile.stagger_offset_minutes
    )

    planned_sids: list[dict[str, Any]] = []
    skipped_sids: list[dict[str, Any]] = []
    tz = timezone.strip() or "UTC"

    for idx, sid_u in enumerate(target_sids):
        topo = state_topos[sid_u]
        if topo.get("cluster_health") in {"SPLIT_BRAIN", "UNKNOWN"}:
            skipped_sids.append(
                {
                    "sid": sid_u,
                    "reason": (
                        f"Skipped due to unsafe HA cluster health '{topo.get('cluster_health')}'."
                    ),
                }
            )
            continue

        daily_cron = (
            stagger_cron(profile.daily_schedule_cron, idx * offset_step)
            if profile.daily_schedule_cron
            else ""
        )
        weekly_cron = (
            stagger_cron(profile.weekly_schedule_cron, idx * offset_step)
            if profile.weekly_schedule_cron
            else ""
        )
        monthly_cron = (
            stagger_cron(eff_monthly_cron_base, idx * offset_step)
            if eff_monthly_cron_base
            else ""
        )
        sid_plan = plan_backup_setup(
            sid=sid_u,
            bucket_name=bname,
            backup_strategy=profile.backup_strategy.value,
            daily_schedule_cron=daily_cron,
            weekly_schedule_cron=weekly_cron,
            timezone=tz,
            weekly_full_retention_count=profile.weekly_full_retention_count,
            daily_full_retention_count=profile.daily_full_retention_count,
            log_retention_days=profile.log_retention_days,
            alert_notification_channel=alert_notification_channel,
            scheduler_target=profile.scheduler_target,
            hdbuserstore_key=hdbuserstore_key,
            folder_prefix="",
            create_bucket_if_missing=create_bucket_if_missing,
            bucket_location=bucket_location or "US",
            bucket_storage_class="STANDARD",
            tool_context=tool_context,
            monthly_schedule_cron=monthly_cron,
            monthly_full_retention_count=eff_monthly_ret,
            weekly_bucket_name=w_bname,
            monthly_bucket_name=m_bname,
            weekly_storage_class=eff_w_cls,
            monthly_storage_class=eff_m_cls,
            db_engine=profile.db_engine,
            staging_dir=profile.staging_dir,
            disk_retention_count=profile.disk_retention_count,
            max_disk_usage_pct=profile.max_disk_usage_pct,
        )
        if sid_plan.get("status") != "success":
            skipped_sids.append(
                {
                    "sid": sid_u,
                    "reason": sid_plan.get("error", "Plan validation failed."),
                }
            )
            continue
        planned_sids.append(
            {
                "sid": sid_u,
                "plan_hash": sid_plan["plan_hash"],
                "primary_node": topo.get("primary_node", ""),
                "primary_zone": topo.get("primary_zone", ""),
                "secondary_nodes": topo.get("secondary_nodes", []),
                "tenants": topo.get("tenants", []),
                "daily_schedule_cron": daily_cron,
                "weekly_schedule_cron": weekly_cron,
                "monthly_schedule_cron": monthly_cron,
                "all_target_buckets": sid_plan["plan"].get(
                    "all_target_buckets", [bname]
                ),
                "backup_strategy": profile.backup_strategy.value,
                "plan": sid_plan["plan"],
            }
        )

    fleet_hash = compute_plan_hash(
        {
            "gcp_project_id": proj,
            "profile_id": profile.profile_id,
            "bucket_name": bname,
            "sid_hashes": {p["sid"]: p["plan_hash"] for p in planned_sids},
        }
    )

    return {
        "status": "success" if planned_sids else "error",
        "gcp_project_id": proj,
        "profile": profile.model_dump(mode="json"),
        "bucket": bcheck,
        "stagger_minutes_between_sids": offset_step,
        "fleet_plan_hash": fleet_hash,
        "planned_count": len(planned_sids),
        "planned_sids": planned_sids,
        "skipped_sids": skipped_sids,
        "next_step": (
            "Review each SID's staggered schedule and plan_hash, then explicitly approve "
            "each SID to execute apply_backup_setup(sid=..., plan_hash=..., user_confirmed=True)."
        ),
    }


def _infer_backup_type_from_entry(
    entry_type: str,
) -> Literal["backint_full", "backint_log", "hana_disk_snapshot", "unknown"]:
    low = entry_type.strip().lower()
    if "log" in low:
        return "backint_log"
    if "snapshot" in low:
        return "hana_disk_snapshot"
    if any(tok in low for tok in ("data", "complete", "differential", "incremental")):
        return "backint_full"
    return "unknown"


def _parse_failed_backup_probe_output(
    stdout: str,
) -> dict[str, Any]:
    """Parse structured M_BACKUP_CATALOG failures and per-database HANA trace/agent logs."""
    failed_rows: list[dict[str, str]] = []
    latest_rows: list[dict[str, str]] = []
    db_backup_logs: dict[str, list[str]] = {}
    db_backint_logs: dict[str, list[str]] = {}
    db_log_files: dict[str, list[str]] = {}
    agent_logs: list[str] = []
    log_pct: int | None = None

    section = ""
    current_db = ""
    current_log_kind = ""
    not_primary = False

    def _parse_catalog_line(line: str) -> dict[str, str] | None:
        parts = line.split("|")
        if len(parts) < 6:
            return None
        return {
            "database": parts[0].strip().upper(),
            "backup_id": parts[1].strip(),
            "entry_type": parts[2].strip(),
            "state": parts[3].strip(),
            "start_time_utc": parts[4].strip(),
            "end_time_utc": parts[5].strip(),
            "message": parts[6].strip() if len(parts) > 6 else "",
            "comment": parts[7].strip() if len(parts) > 7 else "",
        }

    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("NOT_PRIMARY"):
            not_primary = True
            continue
        if line.startswith("FAILROW|"):
            row = _parse_catalog_line(line.split("|", 1)[1])
            if row and row["database"]:
                failed_rows.append(row)
            continue
        if line.startswith("LATROW|"):
            row = _parse_catalog_line(line.split("|", 1)[1])
            if row and row["database"]:
                latest_rows.append(row)
            continue
        if line.startswith("LOG_USAGE_PCT="):
            val = line.split("=", maxsplit=1)[1].strip()
            if val.isdigit():
                log_pct = int(val)
            continue
        if line.startswith("LOG_FILE_PATH|"):
            segs = line.split("|", maxsplit=2)
            if len(segs) == 3 and segs[1].strip() and segs[2].strip():
                db_k = segs[1].strip().upper()
                db_log_files.setdefault(db_k, [])
                if segs[2].strip() not in db_log_files[db_k]:
                    db_log_files[db_k].append(segs[2].strip())
            continue
        if line == "---FAILED_CATALOG_START---":
            section = "failed_catalog"
            continue
        if line == "---FAILED_CATALOG_END---":
            section = ""
            continue
        if line == "---LATEST_CATALOG_START---":
            section = "latest_catalog"
            continue
        if line == "---LATEST_CATALOG_END---":
            section = ""
            continue
        if line.startswith("---DB_LOG_START|") and line.endswith("---"):
            inner = line[len("---DB_LOG_START|") : -len("---")]
            segs = inner.split("|", maxsplit=1)
            if len(segs) == 2:
                section = "db_log"
                current_db = segs[0].strip().upper()
                current_log_kind = segs[1].strip().lower()
            continue
        if line == "---DB_LOG_END---":
            section = ""
            current_db = ""
            current_log_kind = ""
            continue
        if line == "---AGENT_LOGS_START---":
            section = "agent_logs"
            continue
        if line == "---AGENT_LOGS_END---":
            section = ""
            continue

        if section == "failed_catalog":
            row = _parse_catalog_line(line)
            if row and row["database"]:
                failed_rows.append(row)
        elif section == "latest_catalog":
            row = _parse_catalog_line(line)
            if row and row["database"]:
                latest_rows.append(row)
        elif section == "db_log" and current_db:
            if current_log_kind == "backint.log":
                db_backint_logs.setdefault(current_db, []).append(line)
            else:
                db_backup_logs.setdefault(current_db, []).append(line)
        elif section == "agent_logs":
            agent_logs.append(line)

    return {
        "not_primary": not_primary,
        "log_usage_pct": log_pct,
        "failed_rows": failed_rows,
        "latest_rows": latest_rows,
        "db_backup_logs": db_backup_logs,
        "db_backint_logs": db_backint_logs,
        "db_log_files": db_log_files,
        "agent_logs": agent_logs,
    }


def _build_failed_backup_probe_cmd(
    *,
    sid_u: str,
    inst_num: str,
    key: str,
    databases: list[str],
    is_ha: bool = True,
) -> str:
    """Build a single-hop, live-HSR-verified, single-hdbsql-login SSH script for failed backup detection and per-DB HANA trace logs."""
    # Verified directly in-database via hdbsql connectability + M_SERVICE_REPLICATION.
    del is_ha
    sid_lc = sid_u.lower()
    q_adm = shlex.quote(f"{sid_lc}adm")
    q_key = shlex.quote(key)
    cols = (
        "DATABASE_NAME || '|' || TO_VARCHAR(BACKUP_ID) || '|' || ENTRY_TYPE_NAME "
        "|| '|' || STATE_NAME "
        "|| '|' || COALESCE(TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), '') "
        "|| '|' || COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), '') "
        "|| '|' || COALESCE(REPLACE(REPLACE(MESSAGE, '|', ' '), CHAR(10), ' '), '') "
        "|| '|' || COALESCE(REPLACE(COMMENT, '|', ' '), '') "
    )
    # Single most recent failed backup across the entire SID within the last 30 days
    sid_fail_inner_cols = (
        "DATABASE_NAME, BACKUP_ID, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, UTC_END_TIME, MESSAGE, COMMENT, "
        "ROW_NUMBER() OVER (ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN"
    )
    inner_cols = (
        "DATABASE_NAME, BACKUP_ID, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, UTC_END_TIME, MESSAGE, COMMENT, "
        "ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN"
    )
    sql_batch = (
        "\n".join(
            [
                "SELECT 'HSR|' || COALESCE(MAX(CASE WHEN REPLICATION_STATUS IS NOT NULL THEN 'primary' END), 'standalone') FROM M_SERVICE_REPLICATION;",
                f"SELECT 'FAILROW|' || {cols} FROM (SELECT {sid_fail_inner_cols} FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE (LOWER(STATE_NAME) LIKE '%fail%' OR LOWER(STATE_NAME) LIKE '%error%' OR LOWER(STATE_NAME) LIKE '%cancel%') AND UTC_START_TIME >= ADD_DAYS(CURRENT_UTCTIMESTAMP, -30)) WHERE RN = 1;",
                f"SELECT 'LATROW|' || {cols} FROM (SELECT {inner_cols} FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE LOWER(STATE_NAME) = 'successful' AND LOWER(ENTRY_TYPE_NAME) NOT LIKE '%log%') WHERE RN = 1;",
                f"SELECT 'LATROW|' || {cols} FROM (SELECT {inner_cols} FROM SYS_DATABASES.M_BACKUP_CATALOG WHERE LOWER(STATE_NAME) = 'successful' AND LOWER(ENTRY_TYPE_NAME) LIKE '%log%') WHERE RN = 1;",
            ]
        )
        + "\n"
    )
    sql_b64 = base64.b64encode(sql_batch.encode("utf-8")).decode("ascii")
    # Strict error-only fallback regex: NEVER match routine healthy `INFO LOGBCKUP ... EBID ...`
    # or `INFO LOGBCKUP to backint:` lines!
    err_rx = (
        "ERROR|FATAL|EXCEPTION|403|429|TIMEOUT|TIMED OUT|#NOTFOUND|NOT FOUND|"
        "PERMISSION DENIED|DENIED|CANCEL|ABORT|EXITED WITH|BROKEN PIPE|ORPHAN|"
        "NO SPACE|DISK FULL|AUTHENTICATION FAILED|SQLSTATE: 28000|"
        "\\[447\\]|\\[110[0-9]{3}\\]|ALREADY PREPARED|ALREADY RUNNING|RATE.?LIMIT"
    )
    agent_err_rx = (
        "ERROR|FATAL|EXCEPTION|403|429|TIMEOUT|TIMED OUT|#NOTFOUND|DENIED|"
        "CANCEL|ABORT|EXITED WITH|BROKEN PIPE|ORPHAN|RATE.?LIMIT|EXIT CODE 256|"
        "6 SNAPSHOTS|SUDOERS|XFS_FREEZE"
    )
    db_snippets: list[str] = []
    for db in databases:
        if not re.match(r"^[A-Z][A-Z0-9_]{1,29}$", db):
            continue
        sub_dir = "" if db == "SYSTEMDB" else f"/DB_{db}"
        db_snippets.append(
            f'FAIL_ID=$(printf "%s\\n" "$OUT" | awk -F"|" -v d="{db}" \'$1=="FAILROW" && $2==d {{print $3; exit}}\'); '
            f'FAIL_DATE=$(printf "%s\\n" "$OUT" | awk -F"|" -v d="{db}" \'$1=="FAILROW" && $2==d {{print substr($6, 1, 10); exit}}\'); '
            f'if [ -n "$FAIL_ID" ] && [ -n "$TRACE_BASE" ]; then '
            f'  LF="$TRACE_BASE{sub_dir}/backup.log"; '
            f'  if sudo test -f "$LF"; then '
            f'    echo "LOG_FILE_PATH|{db}|$LF"; '
            f'    echo "---DB_LOG_START|{db}|backup.log---"; '
            f'    OP_ID=$(sudo awk -v id="$FAIL_ID" \'index($0, id) {{op=$3}} END{{print op}}\' "$LF" 2>/dev/null || true); '
            f'    MATCHES=""; '
            f'    if [ -n "$OP_ID" ] && printf "%s" "$OP_ID" | grep -qE "^[0-9a-fA-F]{{6,16}}$"; then '
            f'      MATCHES=$(sudo grep -F "$OP_ID" "$LF" 2>/dev/null | grep -iE "started|command:|to[[:space:]]+(file|backint)|ERROR|WARN|FATAL|Cancel|Abort|BackupError|finished|fail|403|429|denied|timeout|\\[447\\]|\\[110" | tail -n 25 || true); '
            f'      if [ -z "$MATCHES" ]; then MATCHES=$(sudo grep -F "$OP_ID" "$LF" 2>/dev/null | tail -n 25 || true); fi; '
            f"    else "
            f'      MATCHES=$(sudo grep -F -C 2 "$FAIL_ID" "$LF" 2>/dev/null | tail -n 25 || true); '
            f"    fi; "
            f'    if [ -z "$MATCHES" ]; then '
            f'      MATCHES=$(sudo grep -iE "{err_rx}" "$LF" 2>/dev/null | grep -vE "[[:space:]]INFO[[:space:]]+(LOGBCKUP|BACKUP)[[:space:]]" | tail -n 20 || true); '
            f"    fi; "
            f'    if [ -n "$MATCHES" ]; then printf "%s\\n" "$MATCHES"; fi; '
            f'    echo "---DB_LOG_END---"; '
            f"  fi; "
            f'  LF="$TRACE_BASE{sub_dir}/backint.log"; '
            f'  if sudo test -f "$LF"; then '
            f'    echo "LOG_FILE_PATH|{db}|$LF"; '
            f'    echo "---DB_LOG_START|{db}|backint.log---"; '
            f'    MATCHES=$(sudo grep -F -C 3 "$FAIL_ID" "$LF" 2>/dev/null | tail -n 25 || true); '
            f'    if [ -z "$MATCHES" ] && [ -n "$FAIL_DATE" ]; then '
            f'      MATCHES=$(sudo grep -F "$FAIL_DATE" "$LF" 2>/dev/null | grep -iE "{err_rx}" | grep -vE "^#SAVED|[[:space:]]INFO[[:space:]]" | tail -n 15 || true); '
            f"    fi; "
            f'    if [ -n "$MATCHES" ]; then printf "%s\\n" "$MATCHES"; fi; '
            f'    echo "---DB_LOG_END---"; '
            f"  fi; "
            f"fi"
        )

    return (
        "set -u; "
        f"OUT=$(printf '%s' {shlex.quote(sql_b64)} | base64 -d | sudo -i -u {q_adm} hdbsql -U {q_key} -x -a -j 2>/dev/null | tr -d '\"' || true); "
        "if ! printf '%s\\n' \"$OUT\" | grep -qE '^HSR\\|'; then "
        '  echo "NOT_PRIMARY|reason=hdbsql_not_primary_or_offline"; exit 0; '
        "fi; "
        'printf "%s\\n" "$OUT"; '
        "LOG_PCT=$(df -P /hana/log 2>/dev/null | awk 'NR==2{gsub(/%/,\"\",$5); print $5}'); "
        'echo "LOG_USAGE_PCT=${LOG_PCT:-unknown}"; '
        + f"TRACE_BASE=$(sudo sh -c 'ls -1d /usr/sap/{sid_u}/HDB{inst_num}/*/trace 2>/dev/null | head -n 1' || true); "
        + ("; ".join(db_snippets) + "; " if db_snippets else "")
        + 'echo "---AGENT_LOGS_START---"; '
        + "if printf '%s\\n' \"$OUT\" | grep -qE '^FAILROW\\|'; then "
        + "  for LF in /var/log/google-cloud-sap-agent-backint.log /var/log/google-cloud-sap-agent/hanadiskbackup.log /var/log/google-cloud-sap-agent/sap-hana-backup-scheduler.log; do "
        + '    if sudo test -f "$LF"; then '
        + f'      sudo grep -iE "{agent_err_rx}" "$LF" 2>/dev/null | grep -vE "[[:space:]]INFO[[:space:]]" | tail -n 15 || true; '
        + "    fi; "
        + "  done; "
        + "fi; "
        + 'echo "---AGENT_LOGS_END---"'
    )


def scan_failed_backups_with_rca(
    gcp_project_id: str,
    sid_filter: str,
    vm_hostname: str,
    hdbuserstore_key: str,
    dry_run: bool,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Automatically detect the last failed backup for every SAP HANA database (SYSTEMDB + tenants), inspect each database's HANA backup.log/backint.log and agent logs on the live active PRIMARY node, and return side-by-side RCA per failed database.

    Uses a single-hop live-HSR-verified fast path + single batched hdbsql login + parallel Cloud Logging fetch.
    """
    t_start = time.monotonic()
    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "error": f"Invalid gcp_project_id '{gcp_project_id}'.",
        }

    def _merge_failed_restores(
        base_payload: dict[str, Any],
        topos_list: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        topo_map = {
            str(t.get("sid") or "").upper(): t
            for t in (topos_list or base_payload.get("discovered_sids") or [])
            if isinstance(t, dict) and t.get("sid")
        }
        restore_failures = fetch_failed_restores_for_rca(
            gcp_project_id=proj,
            sid_filter=sid_filter,
            lookback_days=30,
            limit=10,
            topologies_by_sid=topo_map,
        )
        backup_items = list(base_payload.get("failed_backups") or [])
        for it in backup_items:
            it.setdefault("incident_type", "backup")
        combined = [*backup_items, *restore_failures]
        active_items = sorted(
            [e for e in combined if e.get("is_latest_failed")],
            key=lambda e: str(e.get("start_time_utc", "")),
            reverse=True,
        )
        past_items = sorted(
            [e for e in combined if not e.get("is_latest_failed")],
            key=lambda e: str(e.get("start_time_utc", "")),
            reverse=True,
        )
        ordered = [*active_items, *past_items]
        base_payload["failed_backups"] = ordered
        base_payload["failed_count"] = len(ordered)
        base_payload["failed_backup_count"] = len(backup_items)
        base_payload["failed_restore_count"] = len(restore_failures)
        base_payload["active_failure_count"] = len(active_items)
        return base_payload

    if not dry_run and is_cloud_zero_ssh_mode() and not vm_hostname.strip():
        tel = fetch_fleet_telemetry_from_cloud_logging(
            gcp_project_id=proj,
            sid_filter=sid_filter,
        )
        if tel.get("status") == "success" and tel.get("records_by_sid"):
            out_rca = build_failed_backups_rca_from_telemetry(tel)
            if out_rca.get("discovered_sids"):
                _sync_fleet_topologies_into_state(
                    tool_context, out_rca["discovered_sids"]
                )
            _merge_failed_restores(out_rca, out_rca.get("discovered_sids"))
            out_rca["scan_elapsed_ms"] = int((time.monotonic() - t_start) * 1000)
            return out_rca
        if not is_direct_tls_fallback_enabled():
            empty_res: dict[str, Any] = {
                "status": "success",
                "mode": "live",
                "transport": "outbound_telemetry_hub_zero_inbound",
                "iap_ssh_used": False,
                "hdbuserstore_used": False,
                "inbound_db_ports_used": False,
                "rca_scope": "latest_per_sid_30d",
                "failure_window_days": 30,
                "gcp_project_id": proj,
                "total_sids_scanned": 0,
                "total_databases_scanned": 0,
                "failed_count": 0,
                "failed_backup_count": 0,
                "failed_restore_count": 0,
                "active_failure_count": 0,
                "discovered_sids": [],
                "failed_backups": [],
                "checked_at_utc": datetime.datetime.now(datetime.UTC).strftime(
                    "%Y-%m-%d %H:%M:%S UTC"
                ),
            }
            _merge_failed_restores(empty_res, [])
            empty_res["scan_elapsed_ms"] = int((time.monotonic() - t_start) * 1000)
            return empty_res

    fast_path_used = False
    discovered_sids: list[dict[str, Any]] = []
    if not dry_run and not vm_hostname.strip():
        known_topos = _get_known_live_topos_for_fast_path(
            proj, sid_filter, tool_context
        )
        if known_topos:
            fast_path_used = True
            discovered_sids = known_topos

    if not discovered_sids:
        if vm_hostname.strip():
            disc = discover_hana_topology(
                gcp_project_id=proj,
                vm_hostname=vm_hostname.strip(),
                secondary_vm_hostname="",
                dry_run=dry_run,
                mock_cluster_state="healthy",
                tool_context=tool_context,
            )
        else:
            disc = discover_sap_hana_fleet(
                gcp_project_id=proj,
                sid_filter=sid_filter,
                force_refresh=not dry_run,
                dry_run=dry_run,
                tool_context=tool_context,
            )
        if disc.get("status") in {"error", "not_found"}:
            return disc

        discovered_sids = disc.get("discovered_sids", [])
        if sid_filter.strip() and vm_hostname.strip():
            wanted = {
                s.strip().upper()
                for s in re.split(r"[,;\s]+", sid_filter.strip())
                if s.strip()
            }
            discovered_sids = [
                t for t in discovered_sids if str(t.get("sid", "")).upper() in wanted
            ]

    now = datetime.datetime.now(datetime.UTC)
    total_dbs_scanned = sum(
        len(ordered_hana_databases(str(t["sid"]), t.get("tenants")))
        for t in discovered_sids
    )

    if dry_run:
        # Offline deterministic fixture for unit tests
        failed_entries: list[dict[str, Any]] = []
        for topo_dict in discovered_sids:
            topo = TopologyResult.model_validate(topo_dict)
            dbs = ordered_hana_databases(topo.sid, topo.tenants)
            target_db = dbs[1] if len(dbs) > 1 else dbs[0]
            log_lines = [
                f"[M_BACKUP_CATALOG {target_db} backup_id=1764500100000 type=complete data backup] "
                "SQL Error 447: backup could not be completed: [110507] Backint exited with exit code 1: "
                "googleapi: Error 403: Permission 'storage.objects.create' denied (403 Forbidden).",
                f"ERROR backint.log ({target_db}): googleapi: Error 403: Caller does not have storage.objects.create access.",
            ]
            rca = classify_backup_failure(
                sid=topo.sid,
                gcp_project_id=proj,
                backup_type="backint_full",
                log_lines=log_lines,
                topology=topo,
                hana_log_usage_pct=42,
                diagnostics_source="dry_run_fixture",
            )
            failed_entries.append(
                {
                    "sid": topo.sid,
                    "database": target_db,
                    "database_type": "SAP HANA",
                    "role": "SYSTEMDB" if target_db == "SYSTEMDB" else "TENANT",
                    "primary_node": topo.primary_node,
                    "primary_zone": topo.primary_zone,
                    "cluster_health": topo.cluster_health,
                    "backup_id": "1764500100000",
                    "entry_type": "complete data backup",
                    "backup_type": "backint_full",
                    "state": "failed",
                    "start_time_utc": (now - datetime.timedelta(hours=2)).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    "end_time_utc": (
                        now - datetime.timedelta(hours=1, minutes=58)
                    ).strftime("%Y-%m-%d %H:%M:%S"),
                    "is_latest_failed": True,
                    "later_success_utc": "",
                    "catalog_message": log_lines[0],
                    "hana_log_usage_pct": 42,
                    "log_files_checked": [
                        f"/usr/sap/{topo.sid}/HDB{topo.instance_number}/{topo.primary_node}/trace/DB_{target_db}/backup.log",
                        f"/usr/sap/{topo.sid}/HDB{topo.instance_number}/{topo.primary_node}/trace/DB_{target_db}/backint.log",
                        "/var/log/google-cloud-sap-agent-backint.log",
                    ],
                    "hana_backup_log_excerpt": [log_lines[0]],
                    "hana_backint_log_excerpt": [log_lines[1]],
                    "agent_log_excerpt": [],
                    "rca": rca.model_dump(mode="json"),
                }
            )
        dry_out = {
            "status": "success",
            "mode": "dry_run_preview",
            "gcp_project_id": proj,
            "checked_at_utc": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "fast_path_used": False,
            "scan_elapsed_ms": int((time.monotonic() - t_start) * 1000),
            "total_sids_scanned": len(discovered_sids),
            "total_databases_scanned": total_dbs_scanned,
            "failed_count": len(failed_entries),
            "failed_backup_count": len(failed_entries),
            "failed_restore_count": 0,
            "active_failure_count": sum(
                1 for e in failed_entries if e["is_latest_failed"]
            ),
            "discovered_sids": discovered_sids,
            "failed_backups": failed_entries,
        }
        return _merge_failed_restores(dry_out, discovered_sids)

    def _fetch_cloud_logs() -> list[str]:
        lines: list[str] = []
        try:
            from google.cloud import logging as cloud_logging

            logging_client = cloud_logging.Client(project=proj)
            flt = (
                'resource.type="gce_instance" '
                'AND logName:"google-cloud-sap-agent" '
                "AND severity>=ERROR"
            )
            for entry in logging_client.list_entries(filter_=flt, max_results=20):
                payload = getattr(entry, "payload", "")
                if payload:
                    lines.append(str(payload))
        except Exception:
            pass
        return lines

    def _probe_sid_raw(
        topo_dict: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any] | None, bool]:
        """Run single-hop live-HSR-verified RCA log probe; automatically tries HA peer on failover."""
        topo = TopologyResult.model_validate(topo_dict)
        sid_u = topo.sid
        if (
            topo.cluster_health in {"SPLIT_BRAIN", "UNKNOWN"}
            or not topo.primary_node
            or not topo.primary_zone
        ):
            return topo_dict, None, False

        dbs = ordered_hana_databases(sid_u, topo.tenants)
        key = _resolve_default_userstore_key(
            hdbuserstore_key, sid_u, tool_context.state
        )
        candidates: list[tuple[str, str]] = [(topo.primary_node, topo.primary_zone)]
        for sec in topo.secondary_nodes:
            sh = str(sec.get("hostname", "")).strip().lower()
            sz = str(sec.get("zone", "")).strip().lower()
            if sh and sz and (sh, sz) not in candidates:
                candidates.append((sh, sz))

        zero_ssh_active = is_cloud_zero_ssh_mode()
        probe_cmd = (
            ""
            if zero_ssh_active
            else _build_failed_backup_probe_cmd(
                sid_u=sid_u,
                inst_num=topo.instance_number,
                key=key,
                databases=dbs,
                is_ha=topo.deployment_type == "HA",
            )
        )
        for idx, (cand_host, cand_zone) in enumerate(candidates):
            if zero_ssh_active:
                parsed = probe_hana_failed_backup_zero_ssh(
                    gcp_project_id=proj,
                    sid=sid_u,
                    instance_number=topo.instance_number,
                    zone=cand_zone,
                    vm_hostname=cand_host,
                    timeout_s=20,
                )
            else:
                res = _run_fast_iap_ssh(
                    proj, cand_zone, cand_host, probe_cmd, timeout=60
                )
                if res["returncode"] != 0:
                    continue
                parsed = _parse_failed_backup_probe_output(res["stdout"])
            if parsed["not_primary"]:
                continue
            updated = topo_dict
            if idx > 0:
                updated = _swap_topology_primary_after_failover(
                    topo_dict, cand_host, cand_zone, proj, tool_context
                )
            return updated, parsed, False
        return topo_dict, None, fast_path_used

    # Run Cloud Logging fetch IN PARALLEL with per-SID SSH probes so logging adds 0ms!
    raw_results: list[tuple[dict[str, Any], dict[str, Any] | None, bool]] = []
    cloud_log_lines: list[str] = []
    workers = max(2, min(7, len(discovered_sids) + 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        cloud_fut = pool.submit(_fetch_cloud_logs)
        probe_futs = [pool.submit(_probe_sid_raw, td) for td in discovered_sids]
        for fut in probe_futs:
            raw_results.append(fut.result())
        try:
            cloud_log_lines = cloud_fut.result(timeout=4)
        except Exception:
            cloud_log_lines = []

    if fast_path_used and any(need_re for _, _, need_re in raw_results):
        fast_path_used = False
        disc = discover_sap_hana_fleet(
            gcp_project_id=proj,
            sid_filter=sid_filter,
            force_refresh=True,
            dry_run=False,
            tool_context=tool_context,
        )
        if disc.get("status") in {"error", "not_found"}:
            return disc
        discovered_sids = disc.get("discovered_sids", [])
        with ThreadPoolExecutor(
            max_workers=max(1, min(6, len(discovered_sids)))
        ) as pool:
            raw_results = list(pool.map(_probe_sid_raw, discovered_sids))

    discovered_sids = [u_topo for u_topo, _, _ in raw_results]

    cutoff_30d_utc = (now - datetime.timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
    all_failed: list[dict[str, Any]] = []
    for topo_dict, parsed, _ in raw_results:
        topo = TopologyResult.model_validate(topo_dict)
        sid_u = topo.sid
        p_host = topo.primary_node
        p_zone = topo.primary_zone

        if (
            topo.cluster_health in {"SPLIT_BRAIN", "UNKNOWN"}
            or not p_host
            or not p_zone
        ):
            rca = classify_backup_failure(
                sid=sid_u,
                gcp_project_id=proj,
                backup_type="unknown",
                log_lines=list(topo.diagnostics)
                or [f"HA cluster health is {topo.cluster_health}"],
                topology=topo,
                hana_log_usage_pct=None,
                diagnostics_source="live_hsr_probe",
            )
            all_failed.append(
                {
                    "sid": sid_u,
                    "database": "ALL_DATABASES",
                    "database_type": "SAP HANA",
                    "role": "CLUSTER",
                    "primary_node": p_host or "unresolved",
                    "primary_zone": p_zone or "unresolved",
                    "cluster_health": topo.cluster_health,
                    "backup_id": "",
                    "entry_type": "cluster health check",
                    "backup_type": "unknown",
                    "state": topo.cluster_health.lower(),
                    "start_time_utc": now.strftime("%Y-%m-%d %H:%M:%S"),
                    "end_time_utc": "",
                    "is_latest_failed": True,
                    "later_success_utc": "",
                    "catalog_message": "; ".join(topo.diagnostics[:2])
                    or f"Cluster health is {topo.cluster_health}",
                    "hana_log_usage_pct": None,
                    "log_files_checked": [],
                    "hana_backup_log_excerpt": [],
                    "hana_backint_log_excerpt": [],
                    "agent_log_excerpt": [],
                    "rca": rca.model_dump(mode="json"),
                }
            )
            continue

        if parsed is None:
            continue

        failed_rows: list[dict[str, str]] = parsed["failed_rows"]
        latest_rows: list[dict[str, str]] = parsed["latest_rows"]
        log_pct: int | None = parsed["log_usage_pct"]
        db_backup_logs: dict[str, list[str]] = parsed["db_backup_logs"]
        db_backint_logs: dict[str, list[str]] = parsed["db_backint_logs"]
        db_log_files: dict[str, list[str]] = parsed["db_log_files"]
        agent_logs: list[str] = parsed["agent_logs"]

        # Enforce strictly 30-day window and ONLY the single most recent failed backup per SID
        recent_failed_rows = [
            row
            for row in failed_rows
            if not (
                len(str(row.get("start_time_utc", "")).strip()) >= 10
                and str(row.get("start_time_utc", "")).strip()[:4].isdigit()
                and str(row.get("start_time_utc", "")).strip() < cutoff_30d_utc
            )
        ]
        if not recent_failed_rows:
            continue

        recent_failed_rows.sort(
            key=lambda r: (
                str(r.get("start_time_utc", "")),
                str(r.get("backup_id", "")),
            ),
            reverse=True,
        )
        latest_sid_failure = recent_failed_rows[0]
        sid_other_failed_count = max(0, len(recent_failed_rows) - 1)

        latest_success_by_db_cat: dict[tuple[str, str], str] = {}
        for row in latest_rows:
            if "success" in row["state"].lower():
                cat = "log" if "log" in row["entry_type"].lower() else "data"
                k = (row["database"], cat)
                if k not in latest_success_by_db_cat or (
                    row["start_time_utc"] > latest_success_by_db_cat[k]
                ):
                    latest_success_by_db_cat[k] = row["start_time_utc"]

        sid_cloud_logs = [
            ln
            for ln in cloud_log_lines
            if sid_u.lower() in ln.lower() or p_host.lower() in ln.lower()
        ][:8]

        for frow in (latest_sid_failure,):
            db_name = frow["database"]
            btype = _infer_backup_type_from_entry(frow["entry_type"])
            cat = "log" if btype == "backint_log" else "data"
            later_succ = latest_success_by_db_cat.get((db_name, cat), "")
            is_latest_failed = not (later_succ and later_succ > frow["start_time_utc"])

            backup_excerpt = db_backup_logs.get(db_name, [])[-20:]
            backint_excerpt = db_backint_logs.get(db_name, [])[-20:]
            is_local_file_backup = any(
                "using file" in ln.lower()
                or "to  file:" in ln.lower()
                or "to file:" in ln.lower()
                for ln in backup_excerpt
            ) and not any(
                "using backint" in ln.lower() or "to backint:" in ln.lower()
                for ln in backup_excerpt
            )
            if is_local_file_backup:
                backint_excerpt = [
                    ln
                    for ln in backint_excerpt
                    if frow["backup_id"] and frow["backup_id"] in ln
                ]
            db_specific_agent = [
                ln
                for ln in agent_logs
                if (frow["backup_id"] and frow["backup_id"] in ln)
                or (not is_local_file_backup and db_name.lower() in ln.lower())
            ]
            agent_excerpt = (
                db_specific_agent
                if is_local_file_backup
                else (db_specific_agent or agent_logs)
            )[-15:]

            combined_logs: list[str] = []
            if frow["message"]:
                combined_logs.append(
                    f"[M_BACKUP_CATALOG {db_name} backup_id={frow['backup_id']} "
                    f"type={frow['entry_type']}] {frow['message']}"
                )
            elif frow["state"]:
                combined_logs.append(
                    f"[M_BACKUP_CATALOG {db_name} backup_id={frow['backup_id']} "
                    f"type={frow['entry_type']}] state={frow['state']}"
                )
            combined_logs.extend(backup_excerpt)
            combined_logs.extend(backint_excerpt)
            combined_logs.extend(agent_excerpt)
            if not is_local_file_backup:
                combined_logs.extend(sid_cloud_logs)

            checked_files = list(db_log_files.get(db_name, []))
            if agent_excerpt:
                checked_files.append("/var/log/google-cloud-sap-agent-backint.log")

            rca = classify_backup_failure(
                sid=sid_u,
                gcp_project_id=proj,
                backup_type=btype,
                log_lines=combined_logs
                or [f"Backup {frow['backup_id']} failed with state '{frow['state']}'."],
                topology=topo,
                hana_log_usage_pct=log_pct,
                diagnostics_source="live_hana_catalog_and_db_trace_logs",
            )
            all_failed.append(
                {
                    "sid": sid_u,
                    "database": db_name,
                    "database_type": "SAP HANA",
                    "role": "SYSTEMDB" if db_name == "SYSTEMDB" else "TENANT",
                    "primary_node": p_host,
                    "primary_zone": p_zone,
                    "cluster_health": topo.cluster_health,
                    "backup_id": frow["backup_id"],
                    "entry_type": frow["entry_type"],
                    "backup_type": btype,
                    "state": frow["state"],
                    "start_time_utc": frow["start_time_utc"],
                    "end_time_utc": frow["end_time_utc"],
                    "is_latest_failed": is_latest_failed,
                    "later_success_utc": "" if is_latest_failed else later_succ,
                    "catalog_message": frow["message"]
                    or frow["comment"]
                    or f"Backup state: {frow['state']}",
                    "hana_log_usage_pct": log_pct,
                    "sid_other_failed_count": sid_other_failed_count,
                    "log_files_checked": checked_files,
                    "hana_backup_log_excerpt": backup_excerpt,
                    "hana_backint_log_excerpt": backint_excerpt,
                    "agent_log_excerpt": agent_excerpt,
                    "rca": rca.model_dump(mode="json"),
                }
            )

    active_items = sorted(
        [e for e in all_failed if e.get("is_latest_failed")],
        key=lambda e: str(e.get("start_time_utc", "")),
        reverse=True,
    )
    past_items = sorted(
        [e for e in all_failed if not e.get("is_latest_failed")],
        key=lambda e: str(e.get("start_time_utc", "")),
        reverse=True,
    )
    ordered_failed = [*active_items, *past_items]

    zero_ssh_used = is_cloud_zero_ssh_mode()
    live_out = {
        "status": "success",
        "mode": "live",
        "transport": (
            "zero_ssh_tls_sql_cloud_logging" if zero_ssh_used else "local_iap_ssh_mux"
        ),
        "iap_ssh_used": not zero_ssh_used,
        "hdbuserstore_used": not zero_ssh_used,
        "rca_scope": "latest_per_sid_30d",
        "failure_window_days": 30,
        "gcp_project_id": proj,
        "checked_at_utc": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "fast_path_used": fast_path_used,
        "scan_elapsed_ms": int((time.monotonic() - t_start) * 1000),
        "total_sids_scanned": len(discovered_sids),
        "total_databases_scanned": total_dbs_scanned,
        "failed_count": len(ordered_failed),
        "failed_backup_count": len(ordered_failed),
        "failed_restore_count": 0,
        "active_failure_count": len(active_items),
        "discovered_sids": discovered_sids,
        "failed_backups": ordered_failed,
    }
    return _merge_failed_restores(live_out, discovered_sids)
