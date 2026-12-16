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

"""Zero-SSH, Zero-hdbuserstore cloud transport for SAP HANA on Google Cloud.

When running on managed Google Cloud runtimes (Vertex AI Agent Runtime or Cloud Run)
or when `SAP_HANA_EXECUTION_MODE=cloud_zero_ssh` is set:
- ALL IAP SSH (`gcloud compute ssh`, `IapSshMuxPool`) and `hdbuserstore` key usage
  are hard-blocked (fail-closed `PermissionError`).
- Read-only backup status & catalog queries execute directly over private-VPC TLS
  (`hdbcli` on port `3<NN>13` with `encrypt=True` and `sslValidateCertificate=True`)
  using a dedicated read-only `BACKUP_MONITOR` HANA user fetched from GCP Secret
  Manager (`CATALOG READ` + `MONITORING` only).
- HANA trace logs (`backup.log`, `backint.log`) and `/hana/log` utilization metrics
  are read via Cloud Logging & Cloud Monitoring APIs (populated by Ops Agent).
- Backup triggers, retries, and `hanadiskbackup` (configured with `-password-secret`)
  are dispatched via strictly allow-listed Cloud Pub/Sub pull messages using the
  `BACKUP_OPERATOR` Secret Manager secret name (zero `hdbuserstore`, zero shell).
"""

from __future__ import annotations

import base64
import datetime
import ipaddress
import json
import logging
import os
import re
import threading
import time
from typing import Any, Literal

from app.guardrails import contains_secret_material
from app.models import HOSTNAME_RE, PROJECT_ID_RE, SID_RE, ZONE_RE

logger = logging.getLogger(__name__)

SECRET_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,255}$")
SECRET_VERSION_RE = re.compile(r"^(latest|[1-9][0-9]{0,9})$")
INST_NUM_RE = re.compile(r"^[0-9]{2}$")
DB_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,29}$")
BACKUP_ID_RE = re.compile(r"^[0-9]{1,25}$")
TOPIC_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._~+%-]{2,254}$")

ALLOWED_PUBSUB_ACTIONS = frozenset(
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
        "run_custom_hook",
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

# ---------------------------------------------------------------------------
# Hardcoded, Read-Only SQL Allow-list (ZERO dynamic SQL concatenation!)
# ---------------------------------------------------------------------------

_SQL_HSR_ROLE = (
    "SELECT COALESCE("
    "MAX(CASE WHEN REPLICATION_STATUS IS NOT NULL THEN 'primary' END), "
    "'standalone') FROM M_SERVICE_REPLICATION"
)

_SQL_ACTIVE_DBS = (
    "SELECT DATABASE_NAME FROM M_DATABASES "
    "WHERE ACTIVE_STATUS = 'YES' ORDER BY DATABASE_NAME"
)

_FULL_ENTRY_SQL_FILTER = (
    "(LOWER(ENTRY_TYPE_NAME) LIKE '%complete data%' "
    "OR LOWER(ENTRY_TYPE_NAME) LIKE '%snapshot%' "
    "OR LOWER(ENTRY_TYPE_NAME) LIKE '%differential%' "
    "OR LOWER(ENTRY_TYPE_NAME) LIKE '%incremental%')"
)

_FAIL_STATE_SQL_FILTER = (
    "(LOWER(STATE_NAME) LIKE '%fail%' "
    "OR LOWER(STATE_NAME) LIKE '%error%' "
    "OR LOWER(STATE_NAME) LIKE '%cancel%')"
)

_SQL_STATUS_FULL_OK = (
    "SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, "
    "TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), "
    "COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(MESSAGE, '') "
    "FROM ("
    "  SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, UTC_END_TIME, MESSAGE, "
    "  ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
    "  FROM SYS_DATABASES.M_BACKUP_CATALOG "
    f"  WHERE LOWER(STATE_NAME) = 'successful' AND {_FULL_ENTRY_SQL_FILTER}"
    ") WHERE RN = 1"
)

_SQL_STATUS_LOG_OK = (
    "SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, "
    "TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), "
    "COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(MESSAGE, '') "
    "FROM ("
    "  SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, UTC_END_TIME, MESSAGE, "
    "  ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
    "  FROM SYS_DATABASES.M_BACKUP_CATALOG "
    "  WHERE LOWER(STATE_NAME) = 'successful' AND LOWER(ENTRY_TYPE_NAME) LIKE '%log backup%'"
    ") WHERE RN = 1"
)

_SQL_STATUS_FULL_FAIL30 = (
    "SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, "
    "TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), "
    "COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(MESSAGE, '') "
    "FROM ("
    "  SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, UTC_END_TIME, MESSAGE, "
    "  ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
    "  FROM SYS_DATABASES.M_BACKUP_CATALOG "
    f"  WHERE {_FAIL_STATE_SQL_FILTER} "
    "  AND UTC_START_TIME >= ADD_DAYS(CURRENT_UTCTIMESTAMP, -30) "
    f"  AND {_FULL_ENTRY_SQL_FILTER}"
    ") WHERE RN = 1"
)

_SQL_STATUS_LOG_FAIL30 = (
    "SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, "
    "TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), "
    "COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(MESSAGE, '') "
    "FROM ("
    "  SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, UTC_END_TIME, MESSAGE, "
    "  ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
    "  FROM SYS_DATABASES.M_BACKUP_CATALOG "
    f"  WHERE {_FAIL_STATE_SQL_FILTER} "
    "  AND UTC_START_TIME >= ADD_DAYS(CURRENT_UTCTIMESTAMP, -30) "
    "  AND LOWER(ENTRY_TYPE_NAME) LIKE '%log backup%'"
    ") WHERE RN = 1"
)

_SQL_STATUS_RUNNING = (
    "SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, "
    "TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), '', "
    "COALESCE(MESSAGE, '') "
    "FROM ("
    "  SELECT DATABASE_NAME, ENTRY_TYPE_NAME, STATE_NAME, UTC_START_TIME, MESSAGE, "
    "  ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
    "  FROM SYS_DATABASES.M_BACKUP_CATALOG "
    f"  WHERE LOWER(STATE_NAME) = 'running' AND {_FULL_ENTRY_SQL_FILTER}"
    ") WHERE RN = 1"
)

# Strictly 1 single most recent failed backup across the entire SID within 30 days
_SQL_RCA_LATEST_SID_FAILURE_30D = (
    "SELECT DATABASE_NAME, TO_VARCHAR(BACKUP_ID), ENTRY_TYPE_NAME, STATE_NAME, "
    "COALESCE(TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(MESSAGE, ''), COALESCE(COMMENT, '') "
    "FROM ("
    "  SELECT DATABASE_NAME, BACKUP_ID, ENTRY_TYPE_NAME, STATE_NAME, "
    "  UTC_START_TIME, UTC_END_TIME, MESSAGE, COMMENT, "
    "  ROW_NUMBER() OVER (ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
    "  FROM SYS_DATABASES.M_BACKUP_CATALOG "
    f"  WHERE {_FAIL_STATE_SQL_FILTER} "
    "  AND UTC_START_TIME >= ADD_DAYS(CURRENT_UTCTIMESTAMP, -30)"
    ") WHERE RN = 1"
)

_SQL_RCA_LATEST_SUCCESS_DATA = (
    "SELECT DATABASE_NAME, TO_VARCHAR(BACKUP_ID), ENTRY_TYPE_NAME, STATE_NAME, "
    "COALESCE(TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(MESSAGE, ''), COALESCE(COMMENT, '') "
    "FROM ("
    "  SELECT DATABASE_NAME, BACKUP_ID, ENTRY_TYPE_NAME, STATE_NAME, "
    "  UTC_START_TIME, UTC_END_TIME, MESSAGE, COMMENT, "
    "  ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
    "  FROM SYS_DATABASES.M_BACKUP_CATALOG "
    "  WHERE LOWER(STATE_NAME) = 'successful' AND LOWER(ENTRY_TYPE_NAME) NOT LIKE '%log%'"
    ") WHERE RN = 1"
)

_SQL_RCA_LATEST_SUCCESS_LOG = (
    "SELECT DATABASE_NAME, TO_VARCHAR(BACKUP_ID), ENTRY_TYPE_NAME, STATE_NAME, "
    "COALESCE(TO_VARCHAR(UTC_START_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(TO_VARCHAR(UTC_END_TIME, 'YYYY-MM-DD HH24:MI:SS'), ''), "
    "COALESCE(MESSAGE, ''), COALESCE(COMMENT, '') "
    "FROM ("
    "  SELECT DATABASE_NAME, BACKUP_ID, ENTRY_TYPE_NAME, STATE_NAME, "
    "  UTC_START_TIME, UTC_END_TIME, MESSAGE, COMMENT, "
    "  ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME ORDER BY UTC_START_TIME DESC, BACKUP_ID DESC) AS RN "
    "  FROM SYS_DATABASES.M_BACKUP_CATALOG "
    "  WHERE LOWER(STATE_NAME) = 'successful' AND LOWER(ENTRY_TYPE_NAME) LIKE '%log%'"
    ") WHERE RN = 1"
)


# ---------------------------------------------------------------------------
# Execution Mode & Fail-Closed Security Guards
# ---------------------------------------------------------------------------


def is_managed_cloud_runtime() -> bool:
    """Return True when running inside Cloud Run or Vertex AI Agent Runtime."""
    return bool(
        os.environ.get("K_SERVICE", "").strip()
        or os.environ.get("GOOGLE_CLOUD_AGENT_ENGINE_ID", "").strip()
    )


def get_execution_mode() -> Literal["cloud_zero_ssh", "local_iap_ssh"]:
    """Resolve active HANA transport mode (defaults to cloud_zero_ssh on GCP runtimes)."""
    raw = os.environ.get("SAP_HANA_EXECUTION_MODE", "").strip().lower()
    if raw in {"cloud_zero_ssh", "zero_ssh", "cloud"}:
        return "cloud_zero_ssh"
    if raw in {"local_iap_ssh", "local"}:
        # Fail-closed: never allow local IAP SSH inside managed GCP runtimes!
        if is_managed_cloud_runtime():
            logger.warning(
                "Ignoring SAP_HANA_EXECUTION_MODE=%s on managed GCP runtime; enforcing cloud_zero_ssh.",
                raw,
            )
            return "cloud_zero_ssh"
        return "local_iap_ssh"
    return "cloud_zero_ssh" if is_managed_cloud_runtime() else "local_iap_ssh"


def is_cloud_zero_ssh_mode() -> bool:
    """Return True when IAP SSH and hdbuserstore are hard-blocked."""
    return get_execution_mode() == "cloud_zero_ssh"


def assert_iap_ssh_permitted(operation: str) -> None:
    """Fail-closed guard blocking all IAP SSH / OS Login calls in cloud_zero_ssh mode."""
    if is_cloud_zero_ssh_mode():
        raise PermissionError(
            f"Blocked '{operation}': IAP SSH and VM login are strictly disabled in "
            "cloud_zero_ssh security mode. Use private-VPC TLS SQL (hdbcli), Cloud Logging, "
            "Cloud Monitoring, and Cloud Pub/Sub pull transport instead."
        )


def assert_hdbuserstore_permitted(operation: str) -> None:
    """Fail-closed guard blocking all hdbuserstore key usage in cloud_zero_ssh mode."""
    if is_cloud_zero_ssh_mode():
        raise PermissionError(
            f"Blocked '{operation}': hdbuserstore keys are strictly disabled in "
            "cloud_zero_ssh security mode. Use GCP Secret Manager split least-privilege "
            "HANA credentials (BACKUP_MONITOR / BACKUP_OPERATOR) and -password-secret instead."
        )


def get_security_posture() -> dict[str, Any]:
    """Return non-secret security posture metadata for the dashboard & audit trails."""
    from app.telemetry_hub import SUPPORTED_DB_ENGINES, is_direct_tls_fallback_enabled

    zero_ssh = is_cloud_zero_ssh_mode()
    managed = is_managed_cloud_runtime()
    auth_mode_raw = os.environ.get("DASHBOARD_AUTH_MODE", "").strip().lower()
    auth_mode = (
        "cloud_iap" if (auth_mode_raw == "cloud_iap" or managed) else "local_loopback"
    )
    outbound_only = zero_ssh and not is_direct_tls_fallback_enabled()
    return {
        "execution_mode": "cloud_zero_ssh" if zero_ssh else "local_iap_ssh",
        "hub_architecture": (
            "outbound_telemetry_zero_inbound"
            if outbound_only
            else ("hybrid_telemetry_and_tls" if zero_ssh else "local_dev_loopback")
        ),
        "running_on_gcp_managed_runtime": managed,
        "iap_ssh_blocked": zero_ssh,
        "hdbuserstore_blocked": zero_ssh,
        "inbound_db_ports_blocked": outbound_only,
        "cloud_holds_db_credentials": False if outbound_only else zero_ssh,
        "hana_tls_enforced": zero_ssh,
        "supported_db_engines": list(SUPPORTED_DB_ENGINES.keys()),
        "hana_split_least_privilege_users": (
            [
                "BACKUP_MONITOR (CATALOG READ, MONITORING)",
                "BACKUP_OPERATOR (BACKUP OPERATOR, CATALOG READ)",
            ]
            if zero_ssh
            else []
        ),
        "secret_manager_enabled": zero_ssh,
        "logs_transport": "cloud_logging_api" if zero_ssh else "iap_ssh_trace_read",
        "metrics_transport": "cloud_monitoring_api" if zero_ssh else "iap_ssh_df",
        "backup_trigger_transport": (
            "private_pubsub_pull_with_secret_manager"
            if zero_ssh
            else "iap_ssh_local_dev"
        ),
        "dashboard_auth_mode": auth_mode,
    }


# ---------------------------------------------------------------------------
# Authenticated GCP REST Client (ADC, zero external CLI dependencies)
# ---------------------------------------------------------------------------


def _get_gcp_authorized_session() -> Any:
    """Build an ADC-authenticated HTTPS session for Google Cloud REST APIs."""
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    creds, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )
    return AuthorizedSession(creds)


# ---------------------------------------------------------------------------
# GCP Secret Manager (Split Least-Privilege HANA Users — RAM-only TTL Cache)
# ---------------------------------------------------------------------------

_SECRET_CACHE_LOCK = threading.Lock()
_SECRET_CACHE: dict[tuple[str, str, str], tuple[float, str]] = {}
_SECRET_CACHE_TTL_S = 120.0


def clear_secret_cache() -> None:
    """Clear in-memory Secret Manager cache (used on rotation or in unit tests)."""
    with _SECRET_CACHE_LOCK:
        _SECRET_CACHE.clear()


def secret_name_for_hana_role(
    sid: str,
    role: Literal["monitor", "operator", "tls_ca"],
) -> str:
    """Return canonical GCP Secret Manager secret ID for a SID and least-privilege role."""
    sid_u = sid.strip().upper()
    if not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    prefix = os.environ.get("HANA_SECRET_PREFIX", "sap-hana").strip() or "sap-hana"
    if not re.match(r"^[a-z0-9-]{2,40}$", prefix):
        raise ValueError("Invalid HANA_SECRET_PREFIX environment configuration.")
    sid_lc = sid_u.lower()
    if role == "monitor":
        return f"{prefix}-{sid_lc}-backup-monitor"
    if role == "operator":
        return f"{prefix}-{sid_lc}-backup-operator"
    if role == "tls_ca":
        return f"{prefix}-{sid_lc}-tls-ca"
    raise ValueError(f"Unsupported HANA secret role '{role}'.")


def access_secret_payload(
    gcp_project_id: str,
    secret_id: str,
    version: str = "latest",
    *,
    timeout_s: int = 15,
) -> str:
    """Fetch a secret payload directly from GCP Secret Manager into memory (never written to disk)."""
    proj = gcp_project_id.strip()
    sec = secret_id.strip()
    ver = version.strip() or "latest"
    if not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid gcp_project_id '{gcp_project_id}'.")
    if not SECRET_ID_RE.match(sec):
        raise ValueError(f"Invalid secret_id '{secret_id}'.")
    if not SECRET_VERSION_RE.match(ver):
        raise ValueError(f"Invalid secret version '{version}'.")

    cache_key = (proj, sec, ver)
    now = time.monotonic()
    with _SECRET_CACHE_LOCK:
        cached = _SECRET_CACHE.get(cache_key)
        if cached and (now - cached[0]) < _SECRET_CACHE_TTL_S:
            return cached[1]

    url = (
        f"https://secretmanager.googleapis.com/v1/projects/{proj}"
        f"/secrets/{sec}/versions/{ver}:access"
    )
    session = _get_gcp_authorized_session()
    resp = session.get(url, timeout=timeout_s)
    if resp.status_code != 200:
        raise RuntimeError(
            f"Secret Manager access denied or unavailable for secret '{sec}' "
            f"(HTTP {resp.status_code}). Verify roles/secretmanager.secretAccessor on runtime SA."
        )
    data = resp.json()
    b64_payload = str((data.get("payload") or {}).get("data") or "")
    if not b64_payload:
        raise RuntimeError(f"Secret '{sec}' returned an empty payload.")
    decoded = base64.b64decode(b64_payload).decode("utf-8")

    with _SECRET_CACHE_LOCK:
        _SECRET_CACHE[cache_key] = (now, decoded)
    return decoded


def fetch_hana_db_credentials(
    gcp_project_id: str,
    sid: str,
    role: Literal["monitor", "operator"],
) -> tuple[str, str]:
    """Fetch split least-privilege HANA username/password pair from GCP Secret Manager.

    - role='monitor'  -> BACKUP_MONITOR (CATALOG READ + MONITORING only; read-only)
    - role='operator' -> BACKUP_OPERATOR (BACKUP OPERATOR + CATALOG READ only;
      accepts either JSON or raw plaintext password for native `hanadiskbackup -password-secret`)
    """
    sec_id = secret_name_for_hana_role(sid, role)
    raw = access_secret_payload(gcp_project_id, sec_id)
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        if role == "operator" and raw.strip():
            return "BACKUP_OPERATOR", raw.strip()
        raise RuntimeError(
            f"Secret '{sec_id}' must contain JSON with 'username' and 'password' keys."
        ) from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Secret '{sec_id}' must be a JSON object.")
    username = str(parsed.get("username", "")).strip()
    password = str(parsed.get("password", ""))
    if not username or not password:
        raise RuntimeError(
            f"Secret '{sec_id}' is missing required 'username' or 'password'."
        )
    if username.upper() == "SYSTEM":
        raise PermissionError(
            f"Security policy violation: Secret '{sec_id}' must NEVER use the SAP HANA "
            "SYSTEM superuser account. Use dedicated BACKUP_MONITOR or BACKUP_OPERATOR users."
        )
    return username, password


def fetch_hana_tls_ca_pem(gcp_project_id: str, sid: str) -> str:
    """Fetch the PEM CA certificate used to verify SAP HANA TLS server identity."""
    override_secret = os.environ.get("HANA_TLS_CA_CERT_SECRET", "").strip()
    sec_id = override_secret or secret_name_for_hana_role(sid, "tls_ca")
    pem = access_secret_payload(gcp_project_id, sec_id).strip()
    if "-----BEGIN CERTIFICATE-----" not in pem:
        raise RuntimeError(
            f"Secret '{sec_id}' does not contain a valid PEM X.509 CA certificate."
        )
    return pem


# ---------------------------------------------------------------------------
# Private RFC1918 IP Lookup + Direct TLS HANA SQL (hdbcli over port 3<NN>13)
# ---------------------------------------------------------------------------


def resolve_vm_internal_ip(
    gcp_project_id: str,
    zone: str,
    vm_hostname: str,
    *,
    timeout_s: int = 15,
) -> str:
    """Resolve a GCE VM's internal RFC1918 IP via Compute Engine API (zero SSH/CLI)."""
    proj = gcp_project_id.strip()
    z = zone.strip().lower()
    host = vm_hostname.strip().lower()
    if not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid gcp_project_id '{gcp_project_id}'.")
    if not ZONE_RE.match(z):
        raise ValueError(f"Invalid zone '{zone}'.")
    if not HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid vm_hostname '{vm_hostname}'.")

    url = (
        f"https://compute.googleapis.com/compute/v1/projects/{proj}"
        f"/zones/{z}/instances/{host}"
    )
    session = _get_gcp_authorized_session()
    resp = session.get(url, timeout=timeout_s)
    if resp.status_code != 200:
        raise RuntimeError(
            f"Unable to inspect GCE VM '{host}' in zone '{z}' (HTTP {resp.status_code})."
        )
    body = resp.json()
    for nic in body.get("networkInterfaces") or []:
        ip_str = str(nic.get("networkIP", "")).strip()
        if not ip_str:
            continue
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private and not ip_obj.is_loopback:
            return ip_str
    raise RuntimeError(
        f"GCE VM '{host}' has no private RFC1918 internal IP; refusing non-private HANA SQL connection."
    )


_DISK_NAME_RE = re.compile(r"^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$")


def resolve_hana_data_disks_compute_api(
    gcp_project_id: str,
    zone: str,
    vm_hostname: str,
    *,
    timeout_s: int = 12,
) -> list[str]:
    """Auto-discover GCE persistent disk name(s) backing SAP HANA /hana/data via Compute Engine API (zero SSH)."""
    proj = gcp_project_id.strip()
    z = zone.strip().lower()
    host = vm_hostname.strip().lower()
    if not (
        PROJECT_ID_RE.match(proj) and ZONE_RE.match(z) and HOSTNAME_RE.match(host)
    ):
        return []

    url = (
        f"https://compute.googleapis.com/compute/v1/projects/{proj}"
        f"/zones/{z}/instances/{host}"
    )
    try:
        session = _get_gcp_authorized_session()
        resp = session.get(url, timeout=timeout_s)
        if resp.status_code != 200:
            return []
        body = resp.json()
    except Exception as exc:
        logger.warning(
            "Compute API HANA data disk lookup failed for %s (%s)",
            host,
            type(exc).__name__,
        )
        return []

    excluded_tokens = ("log", "shared", "usrsap", "backup", "swap", "boot")
    data_matches: list[str] = []
    generic_non_boot: list[str] = []
    for disk in body.get("disks") or []:
        if not isinstance(disk, dict) or disk.get("boot"):
            continue
        source_url = str(disk.get("source") or "").strip()
        disk_name = (
            source_url.rsplit("/", 1)[-1].strip().lower()
            if source_url
            else str(disk.get("deviceName") or "").strip().lower()
        )
        dev_name = str(disk.get("deviceName") or "").strip().lower()
        if not disk_name or not _DISK_NAME_RE.match(disk_name):
            continue
        combined = f"{disk_name} {dev_name}"
        if "data" in combined and not any(
            re.search(rf"(?:^|[-_]){tok}(?:$|[-_])", combined)
            for tok in excluded_tokens
        ):
            if disk_name not in data_matches:
                data_matches.append(disk_name)
        elif not any(
            re.search(rf"(?:^|[-_]){tok}(?:$|[-_])", combined)
            for tok in excluded_tokens
        ):
            if disk_name not in generic_non_boot:
                generic_non_boot.append(disk_name)

    return data_matches or generic_non_boot


def _open_hana_tls_connection(
    *,
    host_ip: str,
    instance_number: str,
    username: str,
    password: str,
    tls_ca_pem: str,
    expected_hostname: str = "",
    timeout_s: int = 15,
) -> Any:
    """Open a strictly TLS-verified `hdbcli` connection to HANA SYSTEMDB port 3<NN>13."""
    ip_obj = ipaddress.ip_address(host_ip.strip())
    if not ip_obj.is_private:
        raise PermissionError(
            f"Refusing HANA SQL connection to non-private IP '{host_ip}'."
        )
    inst = instance_number.strip()
    if not INST_NUM_RE.match(inst):
        raise ValueError(f"Invalid HANA instance_number '{instance_number}'.")
    sql_port = int(f"3{inst}13")
    if "-----BEGIN CERTIFICATE-----" not in tls_ca_pem:
        raise PermissionError(
            "HANA TLS CA certificate is required; refusing unverified SQL connection."
        )

    try:
        from hdbcli import dbapi  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "SAP HANA Python driver 'hdbcli' is not installed in this environment. "
            "Install hdbcli in the cloud container image for direct private-VPC TLS SQL."
        ) from exc

    connect_kwargs: dict[str, Any] = {
        "address": host_ip.strip(),
        "port": sql_port,
        "user": username,
        "password": password,
        "encrypt": True,
        "sslValidateCertificate": True,
        "sslCryptoProvider": "openssl",
        "sslTrustStore": tls_ca_pem,
        "connectTimeout": timeout_s * 1000,
    }
    if expected_hostname.strip():
        connect_kwargs["sslHostNameInCertificate"] = expected_hostname.strip()
    return dbapi.connect(**connect_kwargs)


def _exec_readonly_sql_batch(
    *,
    gcp_project_id: str,
    sid: str,
    host_ip: str,
    instance_number: str,
    queries: dict[str, str],
    expected_hostname: str = "",
    timeout_s: int = 15,
) -> dict[str, list[tuple[Any, ...]]]:
    """Execute a named batch of hardcoded read-only SQL queries via BACKUP_MONITOR over TLS."""
    username, password = fetch_hana_db_credentials(gcp_project_id, sid, role="monitor")
    tls_ca_pem = fetch_hana_tls_ca_pem(gcp_project_id, sid)
    conn = _open_hana_tls_connection(
        host_ip=host_ip,
        instance_number=instance_number,
        username=username,
        password=password,
        tls_ca_pem=tls_ca_pem,
        expected_hostname=expected_hostname,
        timeout_s=timeout_s,
    )
    results: dict[str, list[tuple[Any, ...]]] = {}
    try:
        cursor = conn.cursor()
        try:
            for name, sql in queries.items():
                cursor.execute(sql)
                results[name] = list(cursor.fetchall() or [])
        finally:
            cursor.close()
    finally:
        conn.close()
    return results


def _rows_to_status_map(rows: list[tuple[Any, ...]]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for tup in rows:
        if len(tup) < 6:
            continue
        db_k = str(tup[0] or "").strip().upper()
        if not db_k:
            continue
        rec = {
            "database": db_k,
            "entry_type": str(tup[1] or "").strip(),
            "state": str(tup[2] or "").strip(),
            "start_utc": str(tup[3] or "").strip(),
            "end_utc": str(tup[4] or "").strip(),
            "message": str(tup[5] or "").strip()[:180],
        }
        if db_k not in out or rec["start_utc"] > out[db_k]["start_utc"]:
            out[db_k] = rec
    return out


def probe_hana_backup_status_zero_ssh(
    *,
    gcp_project_id: str,
    sid: str,
    instance_number: str,
    zone: str,
    vm_hostname: str,
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Probe real-time HANA Backup Status via direct private-VPC TLS SQL (zero SSH, zero hdbuserstore)."""
    try:
        host_ip = resolve_vm_internal_ip(
            gcp_project_id, zone, vm_hostname, timeout_s=timeout_s
        )
        expected_fqdn = f"{vm_hostname.strip().lower()}.{zone.strip().lower()}.c.{gcp_project_id.strip()}.internal"
        batch = _exec_readonly_sql_batch(
            gcp_project_id=gcp_project_id,
            sid=sid,
            host_ip=host_ip,
            instance_number=instance_number,
            queries={
                "hsr": _SQL_HSR_ROLE,
                "dbs": _SQL_ACTIVE_DBS,
                "full_ok": _SQL_STATUS_FULL_OK,
                "log_ok": _SQL_STATUS_LOG_OK,
                "full_fail30": _SQL_STATUS_FULL_FAIL30,
                "log_fail30": _SQL_STATUS_LOG_FAIL30,
                "running": _SQL_STATUS_RUNNING,
            },
            expected_hostname=expected_fqdn,
            timeout_s=timeout_s,
        )
    except PermissionError:
        raise
    except Exception as exc:
        logger.warning(
            "Zero-SSH TLS SQL probe skipped/failed on %s (%s): %s",
            vm_hostname,
            sid,
            type(exc).__name__,
        )
        return {
            "not_primary": True,
            "hsr_role": "",
            "discovered_dbs": [],
            "full_ok_by_db": {},
            "log_ok_by_db": {},
            "full_fail_by_db": {},
            "log_fail_by_db": {},
            "running_by_db": {},
            "catalog_rows": [],
            "full_catalog_rows": [],
            "failed_catalog_rows": [],
            "log_pct": None,
            "listener_state": "pubsub_pull_zero_ssh",
        }

    hsr_role = (
        str(batch["hsr"][0][0]).strip().lower()
        if batch.get("hsr") and batch["hsr"][0]
        else "standalone"
    )
    discovered_dbs = [
        str(r[0]).strip().upper()
        for r in batch.get("dbs") or []
        if r and DB_NAME_RE.match(str(r[0]).strip().upper())
    ]
    return {
        "not_primary": False,
        "hsr_role": hsr_role,
        "discovered_dbs": discovered_dbs,
        "full_ok_by_db": _rows_to_status_map(batch.get("full_ok") or []),
        "log_ok_by_db": _rows_to_status_map(batch.get("log_ok") or []),
        "full_fail_by_db": _rows_to_status_map(batch.get("full_fail30") or []),
        "log_fail_by_db": _rows_to_status_map(batch.get("log_fail30") or []),
        "running_by_db": _rows_to_status_map(batch.get("running") or []),
        "catalog_rows": [],
        "full_catalog_rows": [],
        "failed_catalog_rows": [],
        "log_pct": None,
        "listener_state": "pubsub_pull_zero_ssh",
    }


# ---------------------------------------------------------------------------
# Cloud Logging & Cloud Monitoring (Zero-SSH HANA Trace Logs & /hana/log %)
# ---------------------------------------------------------------------------


def fetch_hana_logs_from_cloud_logging(
    *,
    gcp_project_id: str,
    sid: str,
    database_name: str,
    backup_id: str,
    start_time_utc: str,
    primary_node: str,
    timeout_s: int = 15,
) -> dict[str, list[str]]:
    """Fetch Ops-Agent-streamed HANA backup.log, backint.log, and agent logs via Cloud Logging API (zero SSH)."""
    proj = gcp_project_id.strip()
    sid_u = sid.strip().upper()
    db_u = database_name.strip().upper()
    bid = backup_id.strip()
    host = primary_node.strip().lower()
    if not (
        PROJECT_ID_RE.match(proj) and SID_RE.match(sid_u) and DB_NAME_RE.match(db_u)
    ):
        return {"backup_log": [], "backint_log": [], "agent_log": [], "sources": []}
    if bid and not BACKUP_ID_RE.match(bid):
        bid = ""
    if host and not HOSTNAME_RE.match(host):
        host = ""

    # Narrow time window around failure timestamp (or last 30 days)
    now_utc = datetime.datetime.now(datetime.UTC)
    start_iso = (now_utc - datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if start_time_utc:
        try:
            dt = datetime.datetime.strptime(
                start_time_utc[:19], "%Y-%m-%d %H:%M:%S"
            ).replace(tzinfo=datetime.UTC)
            start_iso = (dt - datetime.timedelta(minutes=15)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except ValueError:
            pass

    def _query_entries(filter_expr: str, page_size: int = 40) -> list[str]:
        session = _get_gcp_authorized_session()
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:list",
            json={
                "resourceNames": [f"projects/{proj}"],
                "filter": filter_expr,
                "orderBy": "timestamp desc",
                "pageSize": page_size,
            },
            timeout=timeout_s,
        )
        if resp.status_code != 200:
            return []
        lines: list[str] = []
        for entry in resp.json().get("entries") or []:
            txt = entry.get("textPayload")
            if not txt:
                jp = entry.get("jsonPayload")
                if isinstance(jp, dict):
                    txt = str(jp.get("message") or jp.get("msg") or json.dumps(jp))
            if txt:
                lines.append(str(txt).strip()[:400])
        lines.reverse()
        return lines

    host_clause = (
        f' AND labels."compute.googleapis.com/resource_name"="{host}"' if host else ""
    )
    if db_u == "SYSTEMDB":
        db_path_clause = (
            ' AND labels."agent.googleapis.com/log_file_path":"/trace/backup.log"'
        )
    else:
        db_path_clause = (
            f' AND (labels."agent.googleapis.com/log_file_path":"DB_{db_u}/backup.log"'
            f' OR "{db_u}")'
        )

    backup_bid_filter = (
        f'logName:"sap_hana_backup_log" AND timestamp>="{start_iso}"'
        f'{host_clause} AND "{bid}"'
        if bid
        else ""
    )
    backup_filter = (
        f'logName:"sap_hana_backup_log" AND timestamp>="{start_iso}"'
        f"{host_clause}{db_path_clause}"
    )
    backint_filter = (
        f'logName:"sap_hana_backint_log" AND timestamp>="{start_iso}"'
        f'{host_clause} AND ("{bid}" OR severity>=ERROR)'
        if bid
        else f'logName:"sap_hana_backint_log" AND timestamp>="{start_iso}"{host_clause}'
    )
    agent_filter = (
        f'logName:"google-cloud-sap-agent" AND severity>=ERROR '
        f'AND timestamp>="{start_iso}"{host_clause}'
    )

    backup_lines: list[str] = []
    backint_lines: list[str] = []
    agent_lines: list[str] = []
    try:
        if backup_bid_filter:
            backup_lines = _query_entries(backup_bid_filter, page_size=30)
        if not backup_lines:
            backup_lines = _query_entries(backup_filter, page_size=30)
        backint_lines = _query_entries(backint_filter, page_size=20)
        agent_lines = _query_entries(agent_filter, page_size=15)
    except Exception as exc:
        logger.warning("Zero-SSH Cloud Logging query failed: %s", type(exc).__name__)

    return {
        "backup_log": backup_lines,
        "backint_log": backint_lines,
        "agent_log": agent_lines,
        "sources": [
            f"cloud_logging://projects/{proj}/logs/sap_hana_backup_log ({sid_u}/{db_u})",
            f"cloud_logging://projects/{proj}/logs/sap_hana_backint_log ({sid_u}/{db_u})",
            f"cloud_logging://projects/{proj}/logs/google-cloud-sap-agent",
        ],
    }


def fetch_hana_log_disk_usage_from_monitoring(
    *,
    gcp_project_id: str,
    primary_node: str,
    timeout_s: int = 15,
) -> int | None:
    """Query Ops Agent /hana/log disk utilization % via Cloud Monitoring API (zero SSH)."""
    proj = gcp_project_id.strip()
    host = primary_node.strip().lower()
    if not PROJECT_ID_RE.match(proj) or not HOSTNAME_RE.match(host):
        return None
    now_utc = datetime.datetime.now(datetime.UTC)
    start_iso = (now_utc - datetime.timedelta(minutes=20)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    end_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    flt = (
        'metric.type="agent.googleapis.com/disk/percent_used" '
        'AND metric.labels.state="used" '
        'AND metric.labels.device=monitoring.regex.full_match(".*hana.*log.*") '
        f'AND metadata.system_labels.name="{host}"'
    )
    try:
        session = _get_gcp_authorized_session()
        resp = session.get(
            f"https://monitoring.googleapis.com/v3/projects/{proj}/timeSeries",
            params={
                "filter": flt,
                "interval.startTime": start_iso,
                "interval.endTime": end_iso,
                "pageSize": 5,
            },
            timeout=timeout_s,
        )
        if resp.status_code != 200:
            return None
        for series in resp.json().get("timeSeries") or []:
            points = series.get("points") or []
            if not points:
                continue
            val_obj = points[0].get("value") or {}
            raw_val = val_obj.get("doubleValue", val_obj.get("int64Value"))
            if raw_val is not None:
                return max(0, min(100, round(float(raw_val))))
    except Exception as exc:
        logger.warning("Zero-SSH Cloud Monitoring query failed: %s", type(exc).__name__)
    return None


def probe_hana_failed_backup_zero_ssh(
    *,
    gcp_project_id: str,
    sid: str,
    instance_number: str,
    zone: str,
    vm_hostname: str,
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Probe single most recent 30d failed backup per SID via TLS SQL + Cloud Logging + Cloud Monitoring."""
    try:
        host_ip = resolve_vm_internal_ip(
            gcp_project_id, zone, vm_hostname, timeout_s=timeout_s
        )
        expected_fqdn = f"{vm_hostname.strip().lower()}.{zone.strip().lower()}.c.{gcp_project_id.strip()}.internal"
        batch = _exec_readonly_sql_batch(
            gcp_project_id=gcp_project_id,
            sid=sid,
            host_ip=host_ip,
            instance_number=instance_number,
            queries={
                "hsr": _SQL_HSR_ROLE,
                "failrow": _SQL_RCA_LATEST_SID_FAILURE_30D,
                "lat_data": _SQL_RCA_LATEST_SUCCESS_DATA,
                "lat_log": _SQL_RCA_LATEST_SUCCESS_LOG,
            },
            expected_hostname=expected_fqdn,
            timeout_s=timeout_s,
        )
    except PermissionError:
        raise
    except Exception as exc:
        logger.warning(
            "Zero-SSH RCA TLS probe failed on %s (%s): %s",
            vm_hostname,
            sid,
            type(exc).__name__,
        )
        return {
            "not_primary": True,
            "log_usage_pct": None,
            "failed_rows": [],
            "latest_rows": [],
            "db_backup_logs": {},
            "db_backint_logs": {},
            "db_log_files": {},
            "agent_logs": [],
        }

    def _to_rca_rows(tups: list[tuple[Any, ...]]) -> list[dict[str, str]]:
        items: list[dict[str, str]] = []
        for t in tups:
            if len(t) < 8:
                continue
            items.append(
                {
                    "database": str(t[0] or "").strip().upper(),
                    "backup_id": str(t[1] or "").strip(),
                    "entry_type": str(t[2] or "").strip(),
                    "state": str(t[3] or "").strip(),
                    "start_time_utc": str(t[4] or "").strip(),
                    "end_time_utc": str(t[5] or "").strip(),
                    "message": str(t[6] or "").strip()[:500],
                    "comment": str(t[7] or "").strip()[:200],
                }
            )
        return items

    failed_rows = _to_rca_rows(batch.get("failrow") or [])
    latest_rows = _to_rca_rows(batch.get("lat_data") or []) + _to_rca_rows(
        batch.get("lat_log") or []
    )
    db_backup_logs: dict[str, list[str]] = {}
    db_backint_logs: dict[str, list[str]] = {}
    db_log_files: dict[str, list[str]] = {}
    agent_logs: list[str] = []
    log_pct: int | None = None

    if failed_rows:
        top_fail = failed_rows[0]
        db_n = top_fail["database"]
        logs_bundle = fetch_hana_logs_from_cloud_logging(
            gcp_project_id=gcp_project_id,
            sid=sid,
            database_name=db_n,
            backup_id=top_fail["backup_id"],
            start_time_utc=top_fail["start_time_utc"],
            primary_node=vm_hostname,
            timeout_s=timeout_s,
        )
        db_backup_logs[db_n] = logs_bundle["backup_log"]
        db_backint_logs[db_n] = logs_bundle["backint_log"]
        db_log_files[db_n] = logs_bundle["sources"]
        agent_logs = logs_bundle["agent_log"]
        log_pct = fetch_hana_log_disk_usage_from_monitoring(
            gcp_project_id=gcp_project_id,
            primary_node=vm_hostname,
            timeout_s=timeout_s,
        )

    return {
        "not_primary": False,
        "log_usage_pct": log_pct,
        "failed_rows": failed_rows,
        "latest_rows": latest_rows,
        "db_backup_logs": db_backup_logs,
        "db_backint_logs": db_backint_logs,
        "db_log_files": db_log_files,
        "agent_logs": agent_logs,
    }


# ---------------------------------------------------------------------------
# Zero-SSH Cloud Pub/Sub Pull Dispatch (Strictly Allow-listed Actions Only)
# ---------------------------------------------------------------------------


def publish_backup_action_pubsub(
    *,
    gcp_project_id: str,
    sid: str,
    action: str,
    payload: dict[str, Any],
    topic_name: str = "",
    target_vm_hostname: str = "",
    initiated_by: str = "",
    audit_id: str = "",
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Publish a strictly allow-listed backup action to private Cloud Pub/Sub (zero SSH, zero hdbuserstore)."""
    proj = gcp_project_id.strip()
    sid_u = sid.strip().upper()
    if not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid gcp_project_id '{gcp_project_id}'.")
    if not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    if action not in ALLOWED_PUBSUB_ACTIONS:
        raise PermissionError(
            f"Blocked Pub/Sub action '{action}': not in strict allow-list {sorted(ALLOWED_PUBSUB_ACTIONS)}."
        )
    secret_err = contains_secret_material(payload)
    if secret_err:
        raise PermissionError(secret_err)
    if payload.get("hdbuserstore_key"):
        raise PermissionError(
            "Blocked Pub/Sub payload containing hdbuserstore_key; use Secret Manager secret name instead."
        )

    topic = (
        topic_name.strip()
        or os.environ.get("SAP_HANA_BACKUP_PUBSUB_TOPIC", "").strip()
        or "sap-hana-backup-triggers"
    )
    if not TOPIC_NAME_RE.match(topic):
        raise ValueError(f"Invalid Pub/Sub topic name '{topic}'.")

    target_vm = target_vm_hostname.strip().lower()
    if target_vm and not HOSTNAME_RE.match(target_vm):
        raise ValueError(f"Invalid target_vm_hostname '{target_vm_hostname}'.")

    actor_clean = initiated_by.strip().lower()[:128]
    audit_clean = audit_id.strip()[:64]
    operator_secret = secret_name_for_hana_role(sid_u, "operator")
    envelope: dict[str, Any] = {
        "schema_version": "2.0-zero-ssh",
        "action": action,
        "gcp_project_id": proj,
        "sid": sid_u,
        "password_secret_name": operator_secret,
        "verify_live_hsr_primary": not bool(target_vm),
        "dispatched_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "params": payload,
    }
    if target_vm:
        envelope["target_vm_hostname"] = target_vm
    if actor_clean:
        envelope["initiated_by"] = actor_clean
    if audit_clean:
        envelope["audit_id"] = audit_clean
    encoded = base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("ascii")
    url = f"https://pubsub.googleapis.com/v1/projects/{proj}/topics/{topic}:publish"
    session = _get_gcp_authorized_session()
    attrs = {
        "sid": sid_u,
        "action": action,
        "auth_mode": "secret_manager_zero_hdbuserstore",
    }
    if actor_clean:
        attrs["initiated_by"] = actor_clean
    if audit_clean:
        attrs["audit_id"] = audit_clean
    from app.observability import inject_trace_attributes

    resp = session.post(
        url,
        json={
            "messages": [
                {
                    "data": encoded,
                    "attributes": inject_trace_attributes(attrs),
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
        "status": "dispatched_zero_ssh_pubsub",
        "transport": "cloud_pubsub_pull",
        "topic": f"projects/{proj}/topics/{topic}",
        "message_id": msg_ids[0] if msg_ids else "",
        "sid": sid_u,
        "action": action,
        "password_secret_name": operator_secret,
        "hdbuserstore_used": False,
        "iap_ssh_used": False,
    }


# ---------------------------------------------------------------------------
# Audited VM Hardening & hdbuserstore Decommission Runbook Script
# ---------------------------------------------------------------------------


def build_zero_ssh_vm_hardening_script(
    *,
    gcp_project_id: str,
    sid: str,
    instance_number: str = "00",
) -> str:
    """Generate an audited one-time bootstrap script to eliminate hdbuserstore & enable Ops Agent log streaming."""
    proj = gcp_project_id.strip()
    sid_u = sid.strip().upper()
    inst = instance_number.strip() or "00"
    if (
        not PROJECT_ID_RE.match(proj)
        or not SID_RE.match(sid_u)
        or not INST_NUM_RE.match(inst)
    ):
        raise ValueError("Invalid gcp_project_id, sid, or instance_number.")
    sid_lc = sid_u.lower()
    monitor_sec = secret_name_for_hana_role(sid_u, "monitor")
    operator_sec = secret_name_for_hana_role(sid_u, "operator")
    return f"""#!/usr/bin/env bash
# Audited One-Time Zero-SSH / Zero-hdbuserstore Hardening Script for SAP HANA {sid_u}
# Run once during maintenance window BEFORE removing IAP SSH firewall rules.
set -euo pipefail

SID="{sid_u}"
SID_LC="{sid_lc}"
INST="{inst}"
PROJECT="{proj}"
MONITOR_SECRET="{monitor_sec}"
OPERATOR_SECRET="{operator_sec}"

echo "[1/4] Decommissioning local hdbuserstore backup keys on $(hostname)..."
for KEY_NAME in BACKUP BACKUP_KEY SAPHANABACKUP; do
  sudo -i -u "${{SID_LC}}adm" hdbuserstore DELETE "${{KEY_NAME}}" 2>/dev/null || true
done
sudo chmod 700 "/usr/sap/${{SID}}/home/.hdb" 2>/dev/null || true

echo "[2/4] Configuring Google Cloud Ops Agent to stream HANA backup.log & backint.log to Cloud Logging..."
sudo tee /etc/google-cloud-ops-agent/config.yaml >/dev/null <<EOF
logging:
  receivers:
    sap_hana_backup_log:
      type: files
      include_paths:
        - /usr/sap/${{SID}}/HDB${{INST}}/*/trace/backup.log
        - /usr/sap/${{SID}}/HDB${{INST}}/*/trace/DB_*/backup.log
      record_log_file_path: true
    sap_hana_backint_log:
      type: files
      include_paths:
        - /usr/sap/${{SID}}/HDB${{INST}}/*/trace/backint.log
        - /usr/sap/${{SID}}/HDB${{INST}}/*/trace/DB_*/backint.log
      record_log_file_path: true
  service:
    pipelines:
      sap_hana_backup_pipeline:
        receivers:
          - sap_hana_backup_log
          - sap_hana_backint_log
metrics:
  receivers:
    hostmetrics:
      type: hostmetrics
      collection_interval: 60s
  service:
    pipelines:
      default_pipeline:
        receivers: [hostmetrics]
EOF
sudo systemctl restart google-cloud-ops-agent

echo "[3/4] Note: Execute these SQL statements ONCE on SYSTEMDB to create split least-privilege HANA users:"
cat <<'SQL'
-- 1. Read-only monitoring user (Tab 2 Backup Status + Tab 4 Failure RCA ONLY):
--    CREATE USER BACKUP_MONITOR PASSWORD "<strong-random-from-secret-manager>" NO FORCE_FIRST_PASSWORD_CHANGE;
--    GRANT CATALOG READ TO BACKUP_MONITOR;
--    GRANT MONITORING TO BACKUP_MONITOR;
--    ALTER USER BACKUP_MONITOR DISABLE PASSWORD LIFETIME;
--
-- 2. Backup execution user (Backint & hanadiskbackup via -password-secret ONLY):
--    CREATE USER BACKUP_OPERATOR PASSWORD "<strong-random-from-secret-manager>" NO FORCE_FIRST_PASSWORD_CHANGE;
--    GRANT BACKUP OPERATOR TO BACKUP_OPERATOR;
--    GRANT DATABASE BACKUP OPERATOR TO BACKUP_OPERATOR;
--    GRANT CATALOG READ TO BACKUP_OPERATOR;
--    ALTER USER BACKUP_OPERATOR DISABLE PASSWORD LIFETIME;
SQL

echo "[4/4] Verify Secret Manager access for VM SA (hanadiskbackup uses -password-secret=${{OPERATOR_SECRET}}):"
echo "  Monitor secret : projects/${{PROJECT}}/secrets/${{MONITOR_SECRET}}"
echo "  Operator secret: projects/${{PROJECT}}/secrets/${{OPERATOR_SECRET}}"
echo "Done. You can now apply Terraform VPC firewall DENY tcp:22 to disable IAP SSH permanently."
"""


# ---------------------------------------------------------------------------
# Zero-SSH Compute Engine REST + TLS SQL Fleet Discovery (Cold Cloud Container)
# ---------------------------------------------------------------------------

_TAG_SID_RE = re.compile(r"sap-lb-([a-z][a-z0-9]{2})-hc-port", re.IGNORECASE)


def _extract_sids_from_gce_instance_rest(vm_item: dict[str, Any]) -> list[str]:
    """Extract SAP SIDs from Compute Engine REST VM labels, metadata, or sap-lb-<sid> network tags."""
    sids: list[str] = []
    labels = vm_item.get("labels") or {}
    for k, v in labels.items():
        kl = str(k).strip().lower()
        if kl in {"sap-sid", "sap_sid", "hana-sid", "hana_sid", "sid"} or kl.endswith(
            ("-sid", "_sid")
        ):
            for tok in re.split(r"[,;\s_-]+", str(v).strip()):
                cand = tok.strip().upper()
                if SID_RE.match(cand) and cand not in sids:
                    sids.append(cand)
    raw_tags = vm_item.get("tags") or {}
    tag_items = (
        raw_tags.get("items", []) if isinstance(raw_tags, dict) else list(raw_tags)
    )
    for t in tag_items:
        m = _TAG_SID_RE.search(str(t))
        if m:
            cand = m.group(1).upper()
            if SID_RE.match(cand) and cand not in sids:
                sids.append(cand)
    return sids


def list_gce_instances_zero_ssh(
    gcp_project_id: str,
    *,
    running_only: bool = False,
    timeout_s: int = 20,
) -> tuple[list[dict[str, Any]], str | None]:
    """List GCE instances across all zones via Compute Engine REST API (zero gcloud CLI, zero SSH)."""
    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        return [], f"Invalid gcp_project_id '{gcp_project_id}'."

    session = _get_gcp_authorized_session()
    url = f"https://compute.googleapis.com/compute/v1/projects/{proj}/aggregated/instances"
    vms: list[dict[str, Any]] = []
    page_token = ""
    try:
        while True:
            params: dict[str, Any] = {"maxResults": 500}
            if page_token:
                params["pageToken"] = page_token
            resp = session.get(url, params=params, timeout=timeout_s)
            if resp.status_code != 200:
                return (
                    [],
                    f"Compute Engine REST API list instances failed (HTTP {resp.status_code}). "
                    "Verify roles/compute.viewer on the runtime service account.",
                )
            body = resp.json()
            for zone_block in (body.get("items") or {}).values():
                for inst in zone_block.get("instances") or []:
                    if (
                        running_only
                        and str(inst.get("status", "")).upper() != "RUNNING"
                    ):
                        continue
                    vms.append(inst)
            page_token = str(body.get("nextPageToken") or "")
            if not page_token:
                break
    except Exception as exc:
        return (
            [],
            f"Zero-SSH Compute Engine REST API discovery failed: {type(exc).__name__}",
        )
    return vms, None


def discover_sap_hana_fleet_zero_ssh(
    *,
    gcp_project_id: str,
    sid_filter: str = "",
    timeout_s: int = 20,
) -> dict[str, Any]:
    """Discover SAP HANA SIDs, live active PRIMARY, secondaries, and tenants via Compute Engine REST API + TLS SQL (zero gcloud, zero SSH)."""
    from app.fleet import FLEET_REGISTRY
    from app.models import TopologyResult

    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "error": f"Invalid gcp_project_id '{gcp_project_id}'.",
        }

    wanted_sids = {
        s.strip().upper()
        for s in re.split(r"[,;\s]+", sid_filter.strip())
        if s.strip() and SID_RE.match(s.strip().upper())
    }

    vms, list_err = list_gce_instances_zero_ssh(
        proj, running_only=True, timeout_s=timeout_s
    )
    if list_err:
        return {"status": "error", "error": list_err}

    # Group candidate running VMs by SID
    by_sid: dict[str, list[dict[str, Any]]] = {}
    for vm in vms:
        name = str(vm.get("name", "")).strip().lower()
        zone_url = str(vm.get("zone", "")).strip()
        zone = zone_url.rsplit("/", maxsplit=1)[-1].lower() if zone_url else ""
        if not name or not zone:
            continue
        vm_sids = _extract_sids_from_gce_instance_rest(vm)
        data_disks: list[str] = []
        for d in vm.get("disks") or []:
            if isinstance(d, dict) and not d.get("boot"):
                src = str(d.get("source", ""))
                dn = src.rsplit("/", maxsplit=1)[-1].lower() if src else ""
                if dn and ("data" in dn or "hana" in dn):
                    data_disks.append(dn)
        inst_num = str(
            (vm.get("labels") or {}).get("sap-instance-number")
            or (vm.get("labels") or {}).get("hana-instance")
            or "00"
        ).zfill(2)
        if not INST_NUM_RE.match(inst_num):
            inst_num = "00"
        for s in vm_sids:
            if wanted_sids and s not in wanted_sids:
                continue
            by_sid.setdefault(s, []).append(
                {
                    "hostname": name,
                    "zone": zone,
                    "instance_number": inst_num,
                    "data_disks": data_disks,
                }
            )

    discovered_topos: dict[str, TopologyResult] = {}
    for sid_u, nodes in sorted(by_sid.items()):
        nodes_sorted = sorted(nodes, key=lambda n: n["hostname"])
        primary_node = None
        primary_probe: dict[str, Any] | None = None
        for node in nodes_sorted:
            probe = probe_hana_backup_status_zero_ssh(
                gcp_project_id=proj,
                sid=sid_u,
                instance_number=node["instance_number"],
                zone=node["zone"],
                vm_hostname=node["hostname"],
                timeout_s=timeout_s,
            )
            if not probe.get("not_primary"):
                primary_node = node
                primary_probe = probe
                break
        if primary_node is None:
            # Fallback to first labeled node with UNKNOWN health if TLS probe failed on all nodes
            first = nodes_sorted[0]
            secondaries = [
                {"hostname": n["hostname"], "zone": n["zone"]} for n in nodes_sorted[1:]
            ]
            topo = TopologyResult(
                sid=sid_u,
                gcp_project_id=proj,
                instance_number=first["instance_number"],
                tenants=["SYSTEMDB", sid_u],
                deployment_type="HA" if secondaries else "STANDALONE",
                cluster_health="UNKNOWN",
                primary_node=first["hostname"],
                primary_zone=first["zone"],
                secondary_nodes=secondaries,
                hana_data_disks=first["data_disks"],
                source="live_ssh",
                diagnostics=[
                    "Zero-SSH TLS SQL probe could not reach any candidate node on port 3<NN>13."
                ],
            )
        else:
            secondaries = [
                {"hostname": n["hostname"], "zone": n["zone"]}
                for n in nodes_sorted
                if n["hostname"] != primary_node["hostname"]
            ]
            dbs = (primary_probe or {}).get("discovered_dbs") or ["SYSTEMDB", sid_u]
            hsr_role = str((primary_probe or {}).get("hsr_role") or "")
            is_ha = bool(secondaries) or hsr_role == "primary"
            topo = TopologyResult(
                sid=sid_u,
                gcp_project_id=proj,
                instance_number=primary_node["instance_number"],
                tenants=dbs,
                deployment_type="HA" if is_ha else "STANDALONE",
                cluster_health="HEALTHY",
                hsr_mode="sync" if is_ha else "none",
                hsr_status="ACTIVE" if is_ha else "NONE",
                primary_node=primary_node["hostname"],
                primary_zone=primary_node["zone"],
                secondary_nodes=secondaries,
                hana_data_disks=primary_node["data_disks"],
                source="live_ssh",
            )
        discovered_topos[sid_u] = topo

    if discovered_topos:
        FLEET_REGISTRY.upsert_topologies(proj, discovered_topos)

    if not discovered_topos:
        return {
            "status": "not_found",
            "gcp_project_id": proj,
            "resolution_tier": "zero_ssh_compute_rest_tls",
            "vms_scanned": len(vms),
            "discovered_sids": [],
            "error": (
                f"No running SAP HANA VMs with SID labels/tags discovered in project '{proj}' "
                "via Zero-SSH Compute Engine API. Label HANA VMs with sap-sid=<sid>."
            ),
        }

    return {
        "status": "success",
        "gcp_project_id": proj,
        "resolution_tier": "zero_ssh_compute_rest_tls",
        "transport": "zero_ssh_tls_sql_secret_manager",
        "iap_ssh_used": False,
        "hdbuserstore_used": False,
        "vms_scanned": len(vms),
        "discovered_sids": [
            t.model_dump(mode="json") for t in discovered_topos.values()
        ],
    }
