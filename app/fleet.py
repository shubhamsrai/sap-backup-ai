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

"""Reusable Multi-SID / Multi-VM Fleet Inventory, 4-Tier SID->VM Resolver & Profiles.

Architecture highlights:
- Tier 1: Thread-safe TTL FleetRegistry cache (in-memory + optional 0600 local JSON
  cache with zero credentials stored) for instant O(1) repeated SID lookups.
- Tier 2: Single GCP Compute Engine `instances list` call per project inspecting GCE
  labels (`sap-sid`, `sid`, `hana-sid`, `sap-sids`, `goog-sap-sid`), instance metadata,
  network tags, attached disks, and hostnames to score & rank SAP HANA candidate VMs
  without wasting SSH probes on non-SAP infrastructure.
- Tier 3: Bounded `ThreadPoolExecutor` parallel IAP SSH probing across candidate VMs,
  correlating HA Primary & Secondary nodes automatically by SID (supporting both
  multi-SID shared hosts and multi-VM fleets).
- Tier 4: Auto-indexing into FleetRegistry + session state, plus ready-to-run GCE
  label commands so future lookups resolve directly at Tier 2.
- Reusable `BACKUP_PROFILES` templates (`prod_gold`, `prod_fast_rto_hybrid`,
  `nonprod_silver`) for standardized multi-SID batch backup planning.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from app.models import (
    HOSTNAME_RE,
    PROJECT_ID_RE,
    SID_RE,
    USERSTORE_RE,
    BackupProfileTemplate,
    BackupStrategy,
    FleetVMRecord,
    SIDResolutionResult,
    TopologyResult,
)

# Read-only HANA discovery shell payload executed via IAP SSH (zero user interpolation)
LIVE_HANA_DISCOVERY_SCRIPT = (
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
    '  HSR_ONLINE=$(echo "$SR_OUT" | awk -F": " "/^online:/{print tolower(\\$2); exit}"); '
    '  [ -n "$HSR_ONLINE" ] || HSR_ONLINE="unknown"; '
    '  KEYS_LIST=$(sudo -i -u "${SID_LC}adm" hdbuserstore list 2>/dev/null | awk "/^KEY / && \\$2 != \\"FILE\\" {print \\$2}" | tr "\\n" "," || true); '
    '  TENANTS=""; '
    '  for TRY_KEY in BACKUP_KEY BACKUP $(echo "$KEYS_LIST" | tr "," " "); do '
    '    [ -n "$TRY_KEY" ] || continue; '
    '    Q_OUT=$(sudo -i -u "${SID_LC}adm" hdbsql -U "$TRY_KEY" -x -a "SELECT DATABASE_NAME FROM M_DATABASES" 2>/dev/null | tr -d "\\"" | grep -E "^[A-Za-z][A-Za-z0-9_]*$" | tr "\\n" "," || true); '
    '    if [ -n "$Q_OUT" ]; then TENANTS="$Q_OUT"; break; fi; '
    "  done; "
    '  DB_DIRS=$(sudo sh -c \'ls -1d "/usr/sap/$1/SYS/global/hdb/backint"/DB_* "/usr/sap/$1/SYS/global/hdb/custom/config"/DB_* 2>/dev/null\' _ "$SID" | xargs -r -n1 basename | sed "s/^DB_//" | sort -u | tr "\\n" "," || true); '
    '  TENANTS="SYSTEMDB,${TENANTS}${DB_DIRS}"; '
    '  echo "HANA_INSTANCE|SID=$SID|INST=$INST|HSR_MODE=$HSR_MODE|HSR_ONLINE=$HSR_ONLINE|TENANTS=$TENANTS|USERSTORE_KEYS=$KEYS_LIST"; '
    "done"
)

_SID_LABEL_KEYS: frozenset[str] = frozenset(
    {
        "sap-sid",
        "sap_sid",
        "sid",
        "hana-sid",
        "hana_sid",
        "goog-sap-sid",
        "sap-sids",
        "sap_sids",
        "hana-sids",
        "hana_sids",
        "sids",
    }
)

_SAP_MARKER_TOKENS: tuple[str, ...] = (
    "hana",
    "sap-hana",
    "sap_hana",
    "havm",
    "hdb",
    "usrsap",
    "sap-role",
)

_NON_SAP_PREFIXES: tuple[str, ...] = (
    "gke-",
    "gk3-",
    "bastion",
    "jumpbox",
    "nat-",
    "cloud-nat",
    "proxy-",
    "cloudbuild-",
)

DEFAULT_CACHE_TTL_SECONDS = 600
MAX_PARALLEL_PROBES = 6

# ---------------------------------------------------------------------------
# Reusable Enterprise Backup Policy Profiles (Multi-SID Fleet Templates)
# ---------------------------------------------------------------------------

BACKUP_PROFILES: dict[str, BackupProfileTemplate] = {
    "prod_gold": BackupProfileTemplate(
        profile_id="prod_gold",
        display_name="Production Gold (Option A: Backint Full + Continuous Log)",
        description=(
            "Daily + Weekly GCS Backint complete data backups (completion-gated "
            "sequential across SYSTEMDB and all tenants) + continuous Backint logs "
            "with 14 daily / 4 weekly fulls and 30-day PITR log retention."
        ),
        backup_strategy=BackupStrategy.BACKINT_FULL_AND_LOG,
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="0 1 * * 0",
        weekly_full_retention_count=4,
        daily_full_retention_count=14,
        log_retention_days=30,
        scheduler_target="pubsub",
        stagger_offset_minutes=30,
    ),
    "prod_fast_rto_hybrid": BackupProfileTemplate(
        profile_id="prod_fast_rto_hybrid",
        display_name="Production Fast-RTO Hybrid (Option B: Weekly Backint + Daily Disk Snapshot + Log)",
        description=(
            "Fast daily application-consistent HANA Disk Snapshots (hanadiskbackup) "
            "for rapid RTO + weekly Backint full archive + continuous Backint logs "
            "with 14 daily snapshots / 4 weekly Backint fulls and 30-day log retention."
        ),
        backup_strategy=BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="0 1 * * 0",
        weekly_full_retention_count=4,
        daily_full_retention_count=14,
        log_retention_days=30,
        scheduler_target="pubsub",
        stagger_offset_minutes=25,
    ),
    "prod_compliance_tiered": BackupProfileTemplate(
        profile_id="prod_compliance_tiered",
        display_name="Production Compliance Tiered (Daily + Weekly + 12-Month Archive)",
        description=(
            "Full 3-tier enterprise retention: Daily Backint (14d), Weekly Backint "
            "(4w, NEARLINE-ready), and Monthly Backint (12 months = 360d, COLDLINE-ready) "
            "in the same bucket or separate dedicated weekly/monthly buckets + 30d logs."
        ),
        backup_strategy=BackupStrategy.BACKINT_FULL_AND_LOG,
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="0 1 * * 0",
        monthly_schedule_cron="0 1 1 * *",
        daily_full_retention_count=14,
        weekly_full_retention_count=4,
        monthly_full_retention_count=12,
        log_retention_days=30,
        weekly_storage_class="NEARLINE",
        monthly_storage_class="COLDLINE",
        scheduler_target="pubsub",
        stagger_offset_minutes=30,
    ),
    "nonprod_silver": BackupProfileTemplate(
        profile_id="nonprod_silver",
        display_name="Non-Prod Silver (Option C: Daily Disk Snapshot + Backint Log)",
        description=(
            "Cost-efficient daily HANA Disk Snapshots + continuous Backint logs "
            "with 7 daily snapshots and 14-day PITR log retention."
        ),
        backup_strategy=BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
        daily_schedule_cron="0 3 * * *",
        weekly_schedule_cron="",
        weekly_full_retention_count=0,
        daily_full_retention_count=7,
        log_retention_days=14,
        scheduler_target="pubsub",
        stagger_offset_minutes=20,
    ),
    "all_db_native_disk_gcs": BackupProfileTemplate(
        profile_id="all_db_native_disk_gcs",
        display_name="All-DB Native SQL Disk -> GCS -> Purge (Option D)",
        description=(
            "Universal database backup applicable to ALL DB types (SAP HANA, MaxDB, SAP ASE, "
            "Oracle, IBM Db2, SQL Server): (1) disk-space pre-checks & proactive purge of excess "
            "old disk backups, (2) native SQL disk backup, (3) checksum-verified copy to GCS bucket "
            "and disk retention enforcement."
        ),
        backup_strategy=BackupStrategy.NATIVE_DISK_GCS_PURGE,
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="0 1 * * 0",
        daily_full_retention_count=14,
        weekly_full_retention_count=4,
        log_retention_days=30,
        scheduler_target="pubsub",
        stagger_offset_minutes=30,
        db_engine="hana",
        staging_dir="/backup",
        disk_retention_count=1,
        max_disk_usage_pct=85,
    ),
}


def list_backup_profiles() -> list[dict[str, Any]]:
    """Return all reusable backup policy profiles as JSON-serializable dicts."""
    return [p.model_dump(mode="json") for p in BACKUP_PROFILES.values()]


# ---------------------------------------------------------------------------
# Subprocess & IAP SSH Primitives (Shared across Fleet & Tools)
# ---------------------------------------------------------------------------


def run_subprocess(args: list[str], timeout: int = 45) -> dict[str, Any]:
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
        from app.zero_ssh import assert_iap_ssh_permitted

        assert_iap_ssh_permitted("fleet.run_subprocess(ssh)")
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


def iap_ssh_argv(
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


class IapSshMuxPool:
    """Thread-safe OpenSSH ControlMaster pool over gcloud IAP tunnels for sub-second live DB queries.

    Uses `gcloud compute ssh --dry-run` once per (project, zone, host) to obtain gcloud's exact
    `StrictHostKeyChecking=yes` + `google_compute_known_hosts` ssh command, then multiplexes
    subsequent commands over an owner-only (0700) Unix control socket (ControlPersist=300s).
    """

    def __init__(self, persist_seconds: int = 300) -> None:
        self._persist_seconds = persist_seconds
        self._lock = threading.Lock()
        self._base_cmds: dict[tuple[str, str, str], tuple[list[str], str, float]] = {}
        self._mux_dir: Path | None = None
        atexit.register(self.close_all)

    def _ensure_mux_dir(self) -> Path | None:
        if self._mux_dir is not None and self._mux_dir.is_dir():
            return self._mux_dir
        try:
            uid = os.getuid() if hasattr(os, "getuid") else 0
            d = Path(tempfile.gettempdir()) / f"sap-hana-ssh-mux-{uid}"
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(d, 0o700)
            self._mux_dir = d
            return d
        except OSError:
            return None

    def _socket_path(self, key: tuple[str, str, str]) -> str:
        d = self._ensure_mux_dir()
        if d is None:
            return ""
        digest = hashlib.sha256(":".join(key).encode("utf-8")).hexdigest()[:16]
        return str(d / f"h-{digest}.sock")

    def _resolve_base_ssh(
        self, gcp_project_id: str, zone: str, vm_hostname: str
    ) -> tuple[list[str], str] | None:
        key = (gcp_project_id, zone, vm_hostname)
        now = time.time()
        with self._lock:
            cached = self._base_cmds.get(key)
            if cached and now - cached[2] < 1800:
                return cached[0], cached[1]

        dry_res = run_subprocess(
            [
                "gcloud",
                "compute",
                "ssh",
                vm_hostname,
                f"--zone={zone}",
                f"--project={gcp_project_id}",
                "--tunnel-through-iap",
                "--quiet",
                "--dry-run",
                "--command",
                "true",
            ],
            timeout=25,
        )
        if dry_res["returncode"] != 0 or not dry_res["stdout"]:
            return None

        raw_line = next(
            (ln.strip() for ln in dry_res["stdout"].splitlines() if ln.strip()),
            "",
        )
        if not raw_line:
            return None
        try:
            tokens = shlex.split(raw_line)
            sep_idx = tokens.index("--")
            base_ssh = tokens[:sep_idx]
        except ValueError:
            return None
        if len(base_ssh) < 2 or not base_ssh[0].endswith("ssh"):
            return None

        sock = self._socket_path(key)
        if not sock:
            return None

        with self._lock:
            self._base_cmds[key] = (base_ssh, sock, now)
        return base_ssh, sock

    def invalidate(self, gcp_project_id: str, zone: str, vm_hostname: str) -> None:
        key = (gcp_project_id, zone, vm_hostname)
        with self._lock:
            entry = self._base_cmds.pop(key, None)
        if entry:
            base_ssh, sock, _ = entry
            if os.path.exists(sock):
                run_subprocess(
                    [base_ssh[0], "-S", sock, "-O", "exit", base_ssh[-1]],
                    timeout=5,
                )

    def close_all(self) -> None:
        with self._lock:
            entries = list(self._base_cmds.values())
            self._base_cmds.clear()
        for base_ssh, sock, _ in entries:
            if os.path.exists(sock):
                try:
                    subprocess.run(
                        [base_ssh[0], "-S", sock, "-O", "exit", base_ssh[-1]],
                        shell=False,
                        check=False,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        timeout=3,
                    )
                except (OSError, subprocess.SubprocessError):
                    pass

    def run_command(
        self,
        gcp_project_id: str,
        zone: str,
        vm_hostname: str,
        remote_cmd: str,
        timeout: int = 45,
    ) -> dict[str, Any]:
        """Run remote_cmd over a persistent multiplexed IAP SSH socket, falling back cleanly to gcloud compute ssh."""
        from app.zero_ssh import assert_iap_ssh_permitted

        assert_iap_ssh_permitted("IapSshMuxPool.run_command")
        resolved = self._resolve_base_ssh(gcp_project_id, zone, vm_hostname)
        if resolved is None:
            return run_subprocess(
                iap_ssh_argv(gcp_project_id, zone, vm_hostname, remote_cmd),
                timeout=timeout,
            )

        base_ssh, sock = resolved
        mux_cmd = [
            base_ssh[0],
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            "-o",
            "ControlMaster=auto",
            "-o",
            f"ControlPersist={self._persist_seconds}",
            "-o",
            f"ControlPath={sock}",
            *base_ssh[1:],
            "--",
            remote_cmd,
        ]
        res = run_subprocess(mux_cmd, timeout=timeout)
        if res["returncode"] == 0:
            return res

        # If multiplexed connection dropped or IAP token rotated, reset socket and retry once via standard gcloud ssh
        stderr_l = res["stderr"].lower()
        if any(
            tok in stderr_l
            for tok in (
                "mux_client",
                "control socket",
                "broken pipe",
                "connection closed",
                "connection reset",
                "no such file",
            )
        ):
            self.invalidate(gcp_project_id, zone, vm_hostname)
            return run_subprocess(
                iap_ssh_argv(gcp_project_id, zone, vm_hostname, remote_cmd),
                timeout=timeout,
            )
        return res


IAP_SSH_MUX_POOL = IapSshMuxPool()


def parse_live_discovery_output(
    stdout: str,
) -> tuple[str, list[str], list[dict[str, Any]]]:
    """Parse structured key=value lines emitted by LIVE_HANA_DISCOVERY_SCRIPT."""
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
                        "hsr_online": fields.get("HSR_ONLINE", "unknown").lower(),
                        "tenants": tenants,
                        "userstore_keys": list(dict.fromkeys(raw_keys)),
                    }
                )
    return agent_version, data_disks, instances


# ---------------------------------------------------------------------------
# Tier 2: Zero-SSH GCP Metadata / Label Extraction & Candidate Scoring
# ---------------------------------------------------------------------------


def _split_sid_tokens(raw_value: str) -> list[str]:
    """Extract valid 3-char SAP SIDs from label/metadata strings (e.g. 'ha7', 'prd_qas', 'PRD,QAS')."""
    sids: list[str] = []
    for tok in re.split(r"[,;_\-\s/]+", str(raw_value or "").strip()):
        cand = tok.strip().upper()
        if SID_RE.match(cand) and cand not in sids:
            sids.append(cand)
    return sids


def extract_sids_from_vm_metadata(vm_item: dict[str, Any]) -> list[str]:
    """Extract explicit SAP SIDs declared in GCE instance labels or custom metadata."""
    found: list[str] = []

    labels = vm_item.get("labels") or {}
    if isinstance(labels, dict):
        for k, v in labels.items():
            key_l = str(k).strip().lower()
            if (
                key_l in _SID_LABEL_KEYS
                or key_l.endswith("-sid")
                or key_l.endswith("_sid")
            ):
                for sid in _split_sid_tokens(str(v)):
                    if sid not in found:
                        found.append(sid)

    meta = vm_item.get("metadata") or {}
    items = meta.get("items") if isinstance(meta, dict) else []
    if isinstance(items, list):
        for entry in items:
            if not isinstance(entry, dict):
                continue
            key_l = str(entry.get("key", "")).strip().lower()
            if (
                key_l in _SID_LABEL_KEYS
                or key_l.endswith("-sid")
                or key_l.endswith("_sid")
            ):
                for sid in _split_sid_tokens(str(entry.get("value", ""))):
                    if sid not in found:
                        found.append(sid)

    return found


def score_hana_vm_candidate(
    vm_item: dict[str, Any],
    target_sid: str = "",
) -> FleetVMRecord:
    """Score a GCE VM JSON object as a SAP HANA candidate (optionally targeting one SID)."""
    hostname = str(vm_item.get("name", "")).strip().lower()
    zone_url = str(vm_item.get("zone", "")).strip()
    zone = zone_url.rsplit("/", maxsplit=1)[-1].lower() if zone_url else ""
    status = str(vm_item.get("status", "RUNNING")).strip().upper()

    labels = {
        str(k).strip().lower(): str(v).strip().lower()
        for k, v in (vm_item.get("labels") or {}).items()
    }
    raw_tags = vm_item.get("tags") or {}
    tags = [
        str(t).strip().lower()
        for t in (raw_tags.get("items", []) if isinstance(raw_tags, dict) else raw_tags)
        if str(t).strip()
    ]

    all_disks: list[str] = []
    data_disks: list[str] = []
    for d in vm_item.get("disks") or []:
        if not isinstance(d, dict):
            continue
        src = str(d.get("source", ""))
        dname = src.rsplit("/", maxsplit=1)[-1].lower() if src else ""
        if not dname:
            continue
        all_disks.append(dname)
        if not d.get("boot") and ("data" in dname or "hana" in dname):
            data_disks.append(dname)

    explicit_sids = extract_sids_from_vm_metadata(vm_item)
    target_u = target_sid.strip().upper()
    target_l = target_u.lower()

    score = 0
    reasons: list[str] = []

    if status != "RUNNING":
        score -= 50
        reasons.append(f"status={status}")

    # Exact explicit label/metadata SID match
    if target_u and target_u in explicit_sids:
        score += 120
        reasons.append(f"explicit_label_or_metadata_sid={target_u}")
    elif explicit_sids:
        score += 70
        reasons.append(f"explicit_sids={','.join(explicit_sids)}")

    # Target SID token match in hostname, disks, or tags
    if target_l:
        host_tokens = set(re.split(r"[-_.]", hostname))
        if target_l in host_tokens or target_l in hostname:
            score += 65
            reasons.append(f"hostname_matches_{target_u}")
        if any(target_l in d for d in all_disks):
            score += 55
            reasons.append(f"disk_matches_{target_u}")
        if any(target_l in t for t in tags):
            score += 40
            reasons.append(f"tag_matches_{target_u}")

    # General SAP HANA signals
    combined_label_text = " ".join(f"{k}={v}" for k, v in labels.items())
    if any(tok in combined_label_text for tok in _SAP_MARKER_TOKENS):
        score += 45
        reasons.append("sap_hana_label")
    if any(any(tok in t for tok in _SAP_MARKER_TOKENS) for t in tags):
        score += 35
        reasons.append("sap_hana_network_tag")
    if data_disks or any("hana" in d or "usrsap" in d for d in all_disks):
        score += 40
        reasons.append(f"hana_disks={len(data_disks) or len(all_disks)}")
    if any(tok in hostname for tok in ("hana", "havm", "hdb", "sapdb")):
        score += 35
        reasons.append("hana_hostname_pattern")

    # Deprioritize obvious non-SAP infra unless explicitly labeled for SAP
    if not explicit_sids and any(hostname.startswith(p) for p in _NON_SAP_PREFIXES):
        score -= 100
        reasons.append("non_sap_infra_prefix")

    return FleetVMRecord(
        hostname=hostname,
        zone=zone,
        status=status,
        labels=labels,
        tags=tags,
        disks=all_disks,
        data_disks=data_disks,
        explicit_sids=explicit_sids,
        discovered_sids=list(explicit_sids),
        hana_candidate_score=score,
        candidate_reasons=reasons,
    )


def list_project_vms_live(
    gcp_project_id: str,
) -> tuple[list[dict[str, Any]], str | None]:
    """Fetch all GCE instances with labels, metadata, tags, and disks in a single API call."""
    from app.zero_ssh import is_cloud_zero_ssh_mode, list_gce_instances_zero_ssh

    if is_cloud_zero_ssh_mode():
        return list_gce_instances_zero_ssh(gcp_project_id, timeout_s=25)

    cmd = [
        "gcloud",
        "compute",
        "instances",
        "list",
        f"--project={gcp_project_id}",
        "--quiet",
        "--format=json(name,zone,status,labels,tags.items,disks,metadata.items)",
    ]
    res = run_subprocess(cmd, timeout=35)
    if res["returncode"] != 0:
        err_text = res["stderr"] or res["stdout"] or f"exit code {res['returncode']}"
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
                [],
                "gcloud CLI session requires reauthentication. Run `gcloud auth login` "
                "(or `gcloud auth login --no-launch-browser`) on this machine and retry. "
                f"Details: {err_text[:300]}",
            )
        return (
            [],
            f"gcloud compute instances list failed for project '{gcp_project_id}': {err_text[:400]}",
        )
    if not res["stdout"]:
        return [], None
    try:
        items = json.loads(res["stdout"])
        return (items if isinstance(items, list) else []), None
    except json.JSONDecodeError as exc:
        return [], f"Failed to parse gcloud instances output: {exc}"


# ---------------------------------------------------------------------------
# Tier 3: Parallel IAP Probing & Multi-Node HA Topology Correlation
# ---------------------------------------------------------------------------


def probe_single_vm_live(
    gcp_project_id: str,
    vm: FleetVMRecord,
    timeout: int = 50,
) -> dict[str, Any]:
    """Execute read-only HANA SID/HSR/tenant discovery on one GCE VM via IAP SSH."""
    if not vm.hostname or not vm.zone:
        return {
            "hostname": vm.hostname,
            "zone": vm.zone,
            "ok": False,
            "error": "Missing hostname or zone.",
            "instances": [],
            "data_disks": vm.data_disks,
            "agent_version": "unknown",
        }
    cmd = iap_ssh_argv(gcp_project_id, vm.zone, vm.hostname, LIVE_HANA_DISCOVERY_SCRIPT)
    res = run_subprocess(cmd, timeout=timeout)
    if res["returncode"] != 0:
        return {
            "hostname": vm.hostname,
            "zone": vm.zone,
            "ok": False,
            "error": (
                res["stderr"] or res["stdout"] or f"exit code {res['returncode']}"
            )[:400],
            "instances": [],
            "data_disks": vm.data_disks,
            "agent_version": "unknown",
        }
    agent_ver, ssh_disks, instances = parse_live_discovery_output(res["stdout"])
    merged_disks = list(dict.fromkeys([*vm.data_disks, *ssh_disks]))
    return {
        "hostname": vm.hostname,
        "zone": vm.zone,
        "ok": True,
        "error": "",
        "instances": instances,
        "data_disks": merged_disks,
        "agent_version": agent_ver,
    }


def probe_vms_parallel(
    gcp_project_id: str,
    candidates: list[FleetVMRecord],
    max_workers: int = MAX_PARALLEL_PROBES,
) -> list[dict[str, Any]]:
    """Probe multiple candidate GCE VMs concurrently using a bounded ThreadPoolExecutor."""
    if not candidates:
        return []
    workers = max(1, min(max_workers, len(candidates)))
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(probe_single_vm_live, gcp_project_id, vm): vm
            for vm in candidates
        }
        for fut in as_completed(future_map):
            try:
                results.append(fut.result())
            except Exception as exc:
                vm = future_map[fut]
                results.append(
                    {
                        "hostname": vm.hostname,
                        "zone": vm.zone,
                        "ok": False,
                        "error": str(exc)[:300],
                        "instances": [],
                        "data_disks": vm.data_disks,
                        "agent_version": "unknown",
                    }
                )
    # Deterministic order by hostname
    results.sort(key=lambda r: str(r.get("hostname", "")))
    return results


def correlate_node_probes_to_topologies(
    gcp_project_id: str,
    probe_records: list[dict[str, Any]],
    resolution_tier: str = "parallel_iap_probe",
) -> tuple[dict[str, TopologyResult], dict[str, list[str]]]:
    """Correlate parallel VM probe records into unified per-SID HA or Standalone topologies."""
    sid_nodes: dict[str, list[dict[str, Any]]] = {}
    for rec in probe_records:
        if not rec.get("ok"):
            continue
        for inst in rec.get("instances") or []:
            sid_u = str(inst.get("sid", "")).upper()
            if not SID_RE.match(sid_u):
                continue
            sid_nodes.setdefault(sid_u, []).append(
                {
                    "hostname": rec["hostname"],
                    "zone": rec["zone"],
                    "instance_number": inst.get("instance_number", "00"),
                    "hsr_mode": str(inst.get("hsr_mode", "none")).lower(),
                    "hsr_online": str(inst.get("hsr_online", "unknown")).lower(),
                    "tenants": list(inst.get("tenants") or ["SYSTEMDB"]),
                    "userstore_keys": list(inst.get("userstore_keys") or []),
                    "data_disks": list(rec.get("data_disks") or []),
                    "agent_version": rec.get("agent_version", "unknown"),
                }
            )

    topologies: dict[str, TopologyResult] = {}
    userstore_keys_by_sid: dict[str, list[str]] = {}

    for sid_u, nodes in sorted(sid_nodes.items()):
        primaries = [
            n
            for n in nodes
            if n["hsr_mode"] == "primary" and n.get("hsr_online", "unknown") != "false"
        ]
        offline_primaries = [
            n
            for n in nodes
            if n["hsr_mode"] == "primary" and n.get("hsr_online", "unknown") == "false"
        ]
        secondaries = [n for n in nodes if n["hsr_mode"] not in {"primary", "none"}]
        standalones = [
            n
            for n in nodes
            if n["hsr_mode"] == "none" and n.get("hsr_online", "unknown") != "false"
        ]

        all_tenants: list[str] = ["SYSTEMDB"]
        all_keys: list[str] = []
        all_disks: list[str] = []
        for n in nodes:
            for t in n["tenants"]:
                if t not in all_tenants:
                    all_tenants.append(t)
            for k in n["userstore_keys"]:
                if k not in all_keys:
                    all_keys.append(k)
            for d in n["data_disks"]:
                if d not in all_disks:
                    all_disks.append(d)

        inst_num = nodes[0]["instance_number"]
        agent_ver = next(
            (n["agent_version"] for n in nodes if n["agent_version"] != "unknown"),
            "unknown",
        )
        is_ha = len(nodes) > 1 or bool(primaries and secondaries)

        if len(primaries) > 1:
            topo = TopologyResult(
                sid=sid_u,
                gcp_project_id=gcp_project_id,
                instance_number=inst_num,
                tenants=all_tenants,
                deployment_type="HA",
                cluster_health="SPLIT_BRAIN",
                hsr_mode="primary",
                hsr_status="SPLIT_BRAIN",
                primary_node="",
                primary_zone="",
                secondary_nodes=[
                    {"hostname": n["hostname"], "zone": n["zone"]} for n in nodes
                ],
                hana_data_disks=all_disks,
                sap_agent_version=agent_ver,
                source="live_ssh",
                discovered_userstore_keys=all_keys,
                resolution_tier=resolution_tier,
                diagnostics=[
                    f"CRITICAL: Multiple nodes report HSR mode=primary for SID {sid_u} (SPLIT_BRAIN)."
                ],
            )
        elif len(primaries) == 1:
            p = primaries[0]
            sec_list = [
                {"hostname": n["hostname"], "zone": n["zone"]}
                for n in nodes
                if n["hostname"] != p["hostname"]
            ]
            sec_mode = secondaries[0]["hsr_mode"] if secondaries else "primary"
            diag_lines = [
                f"Fleet auto-resolution ({resolution_tier}): SID {sid_u} (HDB{inst_num}), "
                f"PRIMARY={p['hostname']} ({p['zone']}), "
                f"SECONDARIES={[s['hostname'] for s in sec_list]}, tenants={all_tenants}."
            ]
            if offline_primaries:
                diag_lines.append(
                    f"NOTE: Former primary node(s) {[o['hostname'] for o in offline_primaries]} report "
                    "mode=primary with online=false (stopped/fenced post-failover); active backups "
                    f"target live online PRIMARY '{p['hostname']}'. Re-register offline node(s) as HSR secondary."
                )
            topo = TopologyResult(
                sid=sid_u,
                gcp_project_id=gcp_project_id,
                instance_number=inst_num,
                tenants=all_tenants,
                deployment_type="HA" if sec_list else "STANDALONE",
                cluster_health="HEALTHY",
                hsr_mode=sec_mode,
                hsr_status="ACTIVE"
                if secondaries
                else (
                    "DEGRADED_POST_FAILOVER" if offline_primaries else "PRIMARY_ONLY"
                ),
                primary_node=p["hostname"],
                primary_zone=p["zone"],
                secondary_nodes=sec_list,
                hana_data_disks=list(p["data_disks"]) or all_disks,
                sap_agent_version=agent_ver,
                source="live_ssh",
                discovered_userstore_keys=all_keys,
                resolution_tier=resolution_tier,
                diagnostics=diag_lines,
            )
        elif standalones and not is_ha:
            s = standalones[0]
            topo = TopologyResult(
                sid=sid_u,
                gcp_project_id=gcp_project_id,
                instance_number=inst_num,
                tenants=all_tenants,
                deployment_type="STANDALONE",
                cluster_health="HEALTHY",
                hsr_mode="none",
                hsr_status="STANDALONE",
                primary_node=s["hostname"],
                primary_zone=s["zone"],
                secondary_nodes=[],
                hana_data_disks=all_disks,
                sap_agent_version=agent_ver,
                source="live_ssh",
                discovered_userstore_keys=all_keys,
                resolution_tier=resolution_tier,
                diagnostics=[
                    f"Fleet auto-resolution ({resolution_tier}): Standalone SID {sid_u} "
                    f"(HDB{inst_num}) on {s['hostname']} ({s['zone']}), tenants={all_tenants}."
                ],
            )
        else:
            topo = TopologyResult(
                sid=sid_u,
                gcp_project_id=gcp_project_id,
                instance_number=inst_num,
                tenants=all_tenants,
                deployment_type="HA" if len(nodes) > 1 else "STANDALONE",
                cluster_health="UNKNOWN",
                hsr_mode="unknown",
                hsr_status="UNKNOWN",
                primary_node="",
                primary_zone="",
                secondary_nodes=[
                    {"hostname": n["hostname"], "zone": n["zone"]} for n in nodes
                ],
                hana_data_disks=all_disks,
                sap_agent_version=agent_ver,
                source="live_ssh",
                discovered_userstore_keys=all_keys,
                resolution_tier=resolution_tier,
                diagnostics=[
                    f"Could not identify a single active HSR PRIMARY node for SID {sid_u} across {[n['hostname'] for n in nodes]}."
                ],
            )

        topologies[sid_u] = topo
        if all_keys:
            userstore_keys_by_sid[sid_u] = all_keys

    return topologies, userstore_keys_by_sid


def build_sid_label_commands(
    gcp_project_id: str,
    topologies: dict[str, TopologyResult],
    vm_records: dict[str, FleetVMRecord],
) -> list[str]:
    """Build optional `gcloud compute instances add-labels` commands for unlabeled HANA VMs."""
    vm_to_sids: dict[str, tuple[str, list[str]]] = {}
    for sid_u, topo in sorted(topologies.items()):
        if topo.primary_node and topo.primary_zone:
            z, sids = vm_to_sids.get(topo.primary_node, (topo.primary_zone, []))
            if sid_u not in sids:
                sids.append(sid_u)
            vm_to_sids[topo.primary_node] = (z, sids)
        for sec in topo.secondary_nodes:
            sh = sec.get("hostname", "")
            sz = sec.get("zone", "")
            if sh and sz:
                z, sids = vm_to_sids.get(sh, (sz, []))
                if sid_u not in sids:
                    sids.append(sid_u)
                vm_to_sids[sh] = (z, sids)

    commands: list[str] = []
    for host, (zone, sids) in sorted(vm_to_sids.items()):
        rec = vm_records.get(host)
        existing_explicit = set(rec.explicit_sids) if rec else set()
        if set(sids).issubset(existing_explicit):
            continue
        label_val = "_".join(s.lower() for s in sorted(sids))
        label_key = "sap-sid" if len(sids) == 1 else "sap-sids"
        commands.append(
            f"gcloud compute instances add-labels {shlex.quote(host)} "
            f"--zone={shlex.quote(zone)} --project={shlex.quote(gcp_project_id)} "
            f"--labels={label_key}={label_val},sap-role=hana"
        )
    return commands


# ---------------------------------------------------------------------------
# Tier 1: Thread-Safe TTL FleetRegistry (In-Memory + Optional 0600 Disk Cache)
# ---------------------------------------------------------------------------


def _default_cache_path() -> Path:
    custom = os.environ.get("SAP_HANA_FLEET_CACHE_PATH", "").strip()
    if custom:
        return Path(custom)
    return Path.home() / ".cache" / "sap-hana-backup-agent" / "fleet_inventory.json"


class FleetRegistry:
    """Reusable, thread-safe multi-project SAP HANA SID->VM topology registry with TTL."""

    def __init__(
        self,
        ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
        cache_path: Path | None = None,
        enable_disk_cache: bool = True,
    ) -> None:
        self._ttl = ttl_seconds
        self._cache_path = cache_path or _default_cache_path()
        self._enable_disk_cache = enable_disk_cache
        self._lock = threading.Lock()
        self._projects: dict[str, dict[str, Any]] = {}
        if self._enable_disk_cache:
            self._load_disk_cache()

    def _load_disk_cache(self) -> None:
        try:
            if not self._cache_path.is_file():
                return
            raw = json.loads(self._cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                now = time.time()
                for proj, entry in raw.items():
                    if not isinstance(entry, dict):
                        continue
                    updated = float(entry.get("updated_at", 0.0))
                    if now - updated <= self._ttl:
                        self._projects[proj] = entry
        except (OSError, ValueError, TypeError):
            pass

    def _save_disk_cache_locked(self) -> None:
        if not self._enable_disk_cache:
            return
        try:
            self._cache_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix="fleet_", suffix=".tmp", dir=str(self._cache_path.parent)
            )
            try:
                os.chmod(tmp_name, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(self._projects, fh, indent=2)
                os.replace(tmp_name, self._cache_path)
            except OSError:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
        except OSError:
            # Read-only sandbox or ephemeral container: fall back silently to memory-only cache
            pass

    def get_project_entry(self, gcp_project_id: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            entry = self._projects.get(gcp_project_id)
            if not entry:
                return None
            if now - float(entry.get("updated_at", 0.0)) > self._ttl:
                self._projects.pop(gcp_project_id, None)
                return None
            return json.loads(json.dumps(entry))

    def get_known_cluster_topologies(
        self, gcp_project_id: str
    ) -> dict[str, dict[str, Any]]:
        """Return last-known cluster topologies (even past TTL) strictly as live-HSR probe hints."""
        with self._lock:
            entry = self._projects.get(gcp_project_id)
            if entry and isinstance(entry.get("topologies"), dict):
                return json.loads(json.dumps(entry["topologies"]))
        if self._enable_disk_cache:
            try:
                if self._cache_path.is_file():
                    raw = json.loads(self._cache_path.read_text(encoding="utf-8"))
                    disk_entry = (
                        raw.get(gcp_project_id) if isinstance(raw, dict) else None
                    )
                    if isinstance(disk_entry, dict) and isinstance(
                        disk_entry.get("topologies"), dict
                    ):
                        return json.loads(json.dumps(disk_entry["topologies"]))
            except (OSError, ValueError, TypeError):
                pass
        return {}

    def get_sid_topology(self, gcp_project_id: str, sid: str) -> TopologyResult | None:
        entry = self.get_project_entry(gcp_project_id)
        if not entry:
            return None
        raw_topo = (entry.get("topologies") or {}).get(sid.strip().upper())
        if not raw_topo:
            return None
        try:
            return TopologyResult.model_validate(raw_topo)
        except Exception:
            return None

    def upsert_topologies(
        self,
        gcp_project_id: str,
        topologies: dict[str, TopologyResult],
        vm_records: dict[str, FleetVMRecord] | None = None,
        userstore_keys: dict[str, list[str]] | None = None,
    ) -> None:
        now = time.time()
        with self._lock:
            entry = self._projects.setdefault(
                gcp_project_id,
                {"updated_at": now, "topologies": {}, "vms": {}, "userstore_keys": {}},
            )
            entry["updated_at"] = now
            for sid_u, topo in topologies.items():
                entry["topologies"][sid_u] = topo.model_dump(mode="json")
            if vm_records:
                for host, rec in vm_records.items():
                    entry["vms"][host] = rec.model_dump(mode="json")
            if userstore_keys:
                for sid_u, keys in userstore_keys.items():
                    entry["userstore_keys"][sid_u] = list(keys)
            self._save_disk_cache_locked()

    def invalidate(self, gcp_project_id: str = "") -> None:
        with self._lock:
            if gcp_project_id:
                self._projects.pop(gcp_project_id, None)
            else:
                self._projects.clear()
            self._save_disk_cache_locked()


# Process-wide singleton registry shared by ADK tools & Dashboard BFF
FLEET_REGISTRY = FleetRegistry()


# ---------------------------------------------------------------------------
# Realistic Multi-SID / Multi-VM Dry-Run Fleet Fixtures
# ---------------------------------------------------------------------------


def build_dry_run_fleet(
    gcp_project_id: str,
    requested_sid: str = "",
) -> tuple[dict[str, TopologyResult], dict[str, FleetVMRecord]]:
    """Return a rich 3-SID / 5-VM dry-run enterprise landscape (plus custom SID support)."""
    topologies: dict[str, TopologyResult] = {
        "HA7": TopologyResult(
            sid="HA7",
            gcp_project_id=gcp_project_id,
            instance_number="00",
            tenants=["SYSTEMDB", "HA7", "FIN"],
            deployment_type="HA",
            cluster_health="HEALTHY",
            hsr_mode="sync",
            hsr_status="ACTIVE",
            primary_node="hana-ha7-01",
            primary_zone="us-east4-a",
            secondary_nodes=[{"hostname": "hana-ha7-02", "zone": "us-east4-b"}],
            hana_data_disks=["hana-ha7-01-hana-data"],
            sap_agent_version="3.8.0",
            source="mock_fixture",
            discovered_userstore_keys=["BACKUP"],
            resolution_tier="dry_run_fixture",
            diagnostics=[
                "Dry-run fleet fixture: SID HA7 resolved to HA pair hana-ha7-01 (PRIMARY, us-east4-a) + hana-ha7-02 (SECONDARY, us-east4-b)."
            ],
        ),
        "PRD": TopologyResult(
            sid="PRD",
            gcp_project_id=gcp_project_id,
            instance_number="00",
            tenants=["SYSTEMDB", "PRD", "ERP"],
            deployment_type="HA",
            cluster_health="HEALTHY",
            hsr_mode="sync",
            hsr_status="ACTIVE",
            primary_node="hana-prd-01",
            primary_zone="us-central1-a",
            secondary_nodes=[{"hostname": "hana-prd-02", "zone": "us-central1-b"}],
            hana_data_disks=["hana-prd-data"],
            sap_agent_version="3.8.0",
            source="mock_fixture",
            discovered_userstore_keys=["BACKUP_KEY"],
            resolution_tier="dry_run_fixture",
            diagnostics=[
                "Dry-run fleet fixture: SID PRD resolved to HA pair hana-prd-01 (PRIMARY) + hana-prd-02 (SECONDARY)."
            ],
        ),
        "DEV": TopologyResult(
            sid="DEV",
            gcp_project_id=gcp_project_id,
            instance_number="10",
            tenants=["SYSTEMDB", "DEV"],
            deployment_type="STANDALONE",
            cluster_health="HEALTHY",
            hsr_mode="none",
            hsr_status="STANDALONE",
            primary_node="hana-dev-01",
            primary_zone="us-central1-a",
            secondary_nodes=[],
            hana_data_disks=["hana-dev-data"],
            sap_agent_version="3.8.0",
            source="mock_fixture",
            discovered_userstore_keys=["BACKUP_KEY"],
            resolution_tier="dry_run_fixture",
            diagnostics=[
                "Dry-run fleet fixture: Standalone SID DEV resolved to hana-dev-01."
            ],
        ),
    }

    vm_records: dict[str, FleetVMRecord] = {
        "hana-ha7-01": FleetVMRecord(
            hostname="hana-ha7-01",
            zone="us-east4-a",
            labels={"sap-sid": "ha7", "sap-role": "hana"},
            tags=["sap-hana"],
            disks=["hana-ha7-01-boot", "hana-ha7-01-hana-data", "hana-ha7-01-hana-shared"],
            data_disks=["hana-ha7-01-hana-data"],
            explicit_sids=["HA7"],
            discovered_sids=["HA7"],
            hana_candidate_score=195,
            candidate_reasons=["explicit_label_or_metadata_sid=HA7", "sap_hana_label"],
        ),
        "hana-ha7-02": FleetVMRecord(
            hostname="hana-ha7-02",
            zone="us-east4-b",
            labels={"sap-sid": "ha7", "sap-role": "hana"},
            tags=["sap-hana"],
            disks=["hana-ha7-02-boot", "hana-ha7-02-hana-data", "hana-ha7-02-hana-shared"],
            data_disks=["hana-ha7-02-hana-data"],
            explicit_sids=["HA7"],
            discovered_sids=["HA7"],
            hana_candidate_score=195,
            candidate_reasons=["explicit_label_or_metadata_sid=HA7", "sap_hana_label"],
        ),
        "hana-prd-01": FleetVMRecord(
            hostname="hana-prd-01",
            zone="us-central1-a",
            labels={"sap-sid": "prd", "sap-role": "hana"},
            tags=["sap-hana"],
            disks=["hana-prd-01-boot", "hana-prd-data"],
            data_disks=["hana-prd-data"],
            explicit_sids=["PRD"],
            discovered_sids=["PRD"],
            hana_candidate_score=220,
            candidate_reasons=[
                "explicit_label_or_metadata_sid=PRD",
                "hostname_matches_PRD",
            ],
        ),
        "hana-prd-02": FleetVMRecord(
            hostname="hana-prd-02",
            zone="us-central1-b",
            labels={"sap-sid": "prd", "sap-role": "hana"},
            tags=["sap-hana"],
            disks=["hana-prd-02-boot", "hana-prd-data"],
            data_disks=["hana-prd-data"],
            explicit_sids=["PRD"],
            discovered_sids=["PRD"],
            hana_candidate_score=220,
            candidate_reasons=[
                "explicit_label_or_metadata_sid=PRD",
                "hostname_matches_PRD",
            ],
        ),
        "hana-dev-01": FleetVMRecord(
            hostname="hana-dev-01",
            zone="us-central1-a",
            labels={"sap-sid": "dev", "sap-role": "hana"},
            tags=["sap-hana"],
            disks=["hana-dev-01-boot", "hana-dev-data"],
            data_disks=["hana-dev-data"],
            explicit_sids=["DEV"],
            discovered_sids=["DEV"],
            hana_candidate_score=220,
            candidate_reasons=[
                "explicit_label_or_metadata_sid=DEV",
                "hostname_matches_DEV",
            ],
        ),
    }

    req_u = requested_sid.strip().upper()
    if req_u and SID_RE.match(req_u) and req_u not in topologies:
        req_l = req_u.lower()
        p_host = f"hana-{req_l}-01"
        s_host = f"hana-{req_l}-02"
        topologies[req_u] = TopologyResult(
            sid=req_u,
            gcp_project_id=gcp_project_id,
            instance_number="00",
            tenants=["SYSTEMDB", req_u],
            deployment_type="HA",
            cluster_health="HEALTHY",
            hsr_mode="sync",
            hsr_status="ACTIVE",
            primary_node=p_host,
            primary_zone="us-central1-a",
            secondary_nodes=[{"hostname": s_host, "zone": "us-central1-b"}],
            hana_data_disks=[f"hana-{req_l}-data"],
            sap_agent_version="3.8.0",
            source="mock_fixture",
            discovered_userstore_keys=["BACKUP_KEY"],
            resolution_tier="dry_run_fixture",
            diagnostics=[
                f"Dry-run fleet fixture: SID {req_u} auto-resolved to {p_host} (PRIMARY) + {s_host} (SECONDARY)."
            ],
        )
        vm_records[p_host] = FleetVMRecord(
            hostname=p_host,
            zone="us-central1-a",
            labels={"sap-sid": req_l, "sap-role": "hana"},
            tags=["sap-hana"],
            disks=[f"{p_host}-boot", f"hana-{req_l}-data"],
            data_disks=[f"hana-{req_l}-data"],
            explicit_sids=[req_u],
            discovered_sids=[req_u],
            hana_candidate_score=220,
            candidate_reasons=[f"explicit_label_or_metadata_sid={req_u}"],
        )
        vm_records[s_host] = FleetVMRecord(
            hostname=s_host,
            zone="us-central1-b",
            labels={"sap-sid": req_l, "sap-role": "hana"},
            tags=["sap-hana"],
            disks=[f"{s_host}-boot", f"hana-{req_l}-data"],
            data_disks=[f"hana-{req_l}-data"],
            explicit_sids=[req_u],
            discovered_sids=[req_u],
            hana_candidate_score=220,
            candidate_reasons=[f"explicit_label_or_metadata_sid={req_u}"],
        )

    return topologies, vm_records


# ---------------------------------------------------------------------------
# High-Level Orchestrators: SID->VM Resolution & Full-Project Fleet Discovery
# ---------------------------------------------------------------------------


def resolve_sid_to_vms(
    *,
    gcp_project_id: str,
    sid: str,
    force_refresh: bool = False,
    dry_run: bool = False,
    registry: FleetRegistry = FLEET_REGISTRY,
) -> tuple[SIDResolutionResult, dict[str, TopologyResult], dict[str, FleetVMRecord]]:
    """Resolve GCE VM(s) and full HANA topology using ONLY GCP Project ID + SAP SID.

    Executes the 4-tier waterfall:
      1. Warm FleetRegistry cache (unless force_refresh=True)
      2. Single GCP `compute instances list` with GCE label/metadata/disk/tag scoring
      3. Bounded parallel IAP SSH probing (high-priority exact matches first, then remaining HANA candidates)
      4. Registry indexing + GCE label tagging recommendations
    """
    t0 = time.monotonic()
    proj = gcp_project_id.strip()
    sid_u = sid.strip().upper()
    if not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid GCP project ID '{gcp_project_id}'.")
    if not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")

    # Dry-run fixture mode
    if dry_run:
        topos, vm_recs = build_dry_run_fleet(proj, requested_sid=sid_u)
        topo = topos[sid_u]
        matched = [
            topo.primary_node,
            *[s["hostname"] for s in topo.secondary_nodes if s.get("hostname")],
        ]
        matched = [m for m in matched if m]
        res = SIDResolutionResult(
            sid=sid_u,
            gcp_project_id=proj,
            found=True,
            resolution_tier="dry_run_fixture",
            primary_node=topo.primary_node,
            primary_zone=topo.primary_zone,
            secondary_nodes=topo.secondary_nodes,
            matched_vms=matched,
            candidates_scanned=len(vm_recs),
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            topology=topo,
            recommended_label_commands=[],
            notes=[
                "Dry-run preview mode: resolved using simulated multi-SID enterprise fleet fixture."
            ],
        )
        return res, {sid_u: topo}, vm_recs

    # Tier 1: Warm FleetRegistry Cache
    if not force_refresh:
        cached = registry.get_sid_topology(proj, sid_u)
        if cached is not None and cached.source == "live_ssh":
            matched = [
                cached.primary_node,
                *[s["hostname"] for s in cached.secondary_nodes if s.get("hostname")],
            ]
            matched = [m for m in matched if m]
            res = SIDResolutionResult(
                sid=sid_u,
                gcp_project_id=proj,
                found=True,
                resolution_tier="cache",
                primary_node=cached.primary_node,
                primary_zone=cached.primary_zone,
                secondary_nodes=cached.secondary_nodes,
                matched_vms=matched,
                candidates_scanned=0,
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                topology=cached,
                recommended_label_commands=[],
                notes=[
                    f"Resolved SID {sid_u} instantaneously from warm FleetRegistry cache (pass force_refresh=True to re-probe live VMs)."
                ],
            )
            return res, {sid_u: cached}, {}

    # Tier 2: Single GCP Compute API list + smart candidate scoring
    raw_vms, list_err = list_project_vms_live(proj)
    if list_err:
        raise RuntimeError(list_err)

    scored = [score_hana_vm_candidate(item, target_sid=sid_u) for item in raw_vms]
    scored = [r for r in scored if r.hostname and HOSTNAME_RE.match(r.hostname)]
    scored.sort(key=lambda r: (-r.hana_candidate_score, r.hostname))
    vm_map = {r.hostname: r for r in scored}

    # Partition into Tier-2 exact SID matches vs. broader SAP HANA candidates
    exact_candidates = [
        r
        for r in scored
        if r.status == "RUNNING"
        and (sid_u in r.explicit_sids or r.hana_candidate_score >= 60)
    ]
    broader_candidates = [
        r
        for r in scored
        if r.status == "RUNNING"
        and r.hostname not in {c.hostname for c in exact_candidates}
        and r.hana_candidate_score >= 0
    ]

    probed_records: list[dict[str, Any]] = []
    resolution_tier: str = "parallel_iap_probe"

    # Tier 3A: Probe exact-match candidates first in parallel
    if exact_candidates:
        probed_records.extend(probe_vms_parallel(proj, exact_candidates))
        topos, keys_map = correlate_node_probes_to_topologies(
            proj,
            probed_records,
            resolution_tier="gcp_labels_metadata"
            if any(sid_u in c.explicit_sids for c in exact_candidates)
            else "parallel_iap_probe",
        )
        if sid_u in topos:
            resolution_tier = topos[sid_u].resolution_tier or "gcp_labels_metadata"
        else:
            topos = {}
            keys_map = {}
    else:
        topos = {}
        keys_map = {}

    # Tier 3B: If exact-match candidates didn't host SID (e.g. unlabeled VMs like hana-ha7-01/hana-ha7-02),
    # probe remaining candidate VMs in parallel!
    if sid_u not in topos and broader_candidates:
        probed_records.extend(probe_vms_parallel(proj, broader_candidates))
        topos, keys_map = correlate_node_probes_to_topologies(
            proj, probed_records, resolution_tier="parallel_iap_probe"
        )
        resolution_tier = "parallel_iap_probe"

    # Update VM discovered_sids from probe output
    for rec in probed_records:
        host = rec.get("hostname", "")
        if host in vm_map and rec.get("ok"):
            vm_map[host].discovered_sids = sorted(
                {
                    *vm_map[host].discovered_sids,
                    *[
                        str(inst.get("sid", "")).upper()
                        for inst in rec.get("instances") or []
                        if inst.get("sid")
                    ],
                }
            )

    # Tier 4: Index ALL discovered SIDs into FleetRegistry (free bonus cache for neighboring SIDs!)
    if topos:
        registry.upsert_topologies(
            proj, topos, vm_records=vm_map, userstore_keys=keys_map
        )

    if sid_u not in topos:
        probe_errors = [
            f"{r['hostname']}: {r['error']}" for r in probed_records if not r.get("ok")
        ]
        res = SIDResolutionResult(
            sid=sid_u,
            gcp_project_id=proj,
            found=False,
            resolution_tier="not_found",
            candidates_scanned=len(probed_records),
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            notes=[
                f"No running GCE VM in project '{proj}' reported installed SAP HANA SID '{sid_u}'.",
                f"Other SIDs discovered in project: {sorted(topos.keys()) or 'none'}.",
                *(
                    [f"SSH probe warnings: {'; '.join(probe_errors[:4])}"]
                    if probe_errors
                    else []
                ),
            ],
        )
        return res, topos, vm_map

    topo = topos[sid_u]
    matched = [
        topo.primary_node,
        *[s["hostname"] for s in topo.secondary_nodes if s.get("hostname")],
    ]
    matched = [m for m in matched if m]
    label_cmds = build_sid_label_commands(proj, {sid_u: topo}, vm_map)

    res = SIDResolutionResult(
        sid=sid_u,
        gcp_project_id=proj,
        found=True,
        resolution_tier=(
            "gcp_labels_metadata"
            if resolution_tier == "gcp_labels_metadata"
            else "parallel_iap_probe"
        ),
        primary_node=topo.primary_node,
        primary_zone=topo.primary_zone,
        secondary_nodes=topo.secondary_nodes,
        matched_vms=matched,
        candidates_scanned=len(probed_records),
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        topology=topo,
        recommended_label_commands=label_cmds,
        notes=[
            f"Resolved SID {sid_u} across {len(matched)} VM(s) via {resolution_tier} "
            f"(scanned {len(probed_records)} candidate VM(s) in parallel)."
        ],
    )
    return res, topos, vm_map


def discover_project_fleet(
    *,
    gcp_project_id: str,
    sid_filter: str = "",
    force_refresh: bool = False,
    dry_run: bool = False,
    registry: FleetRegistry = FLEET_REGISTRY,
) -> dict[str, Any]:
    """Discover ALL SAP HANA SIDs, tenants, and HA/standalone VMs across a GCP project in parallel."""
    t0 = time.monotonic()
    proj = gcp_project_id.strip()
    if not PROJECT_ID_RE.match(proj):
        return {
            "status": "error",
            "error": f"Invalid GCP project ID '{gcp_project_id}'.",
        }

    wanted_sids = _split_sid_tokens(sid_filter)

    if dry_run:
        topos, vm_map = build_dry_run_fleet(
            proj, requested_sid=wanted_sids[0] if len(wanted_sids) == 1 else ""
        )
        for req_sid in wanted_sids:
            if req_sid not in topos:
                extra_topos, extra_vms = build_dry_run_fleet(
                    proj, requested_sid=req_sid
                )
                topos[req_sid] = extra_topos[req_sid]
                vm_map.update(extra_vms)
        filtered = (
            {k: v for k, v in topos.items() if k in wanted_sids}
            if wanted_sids
            else topos
        )
        return {
            "status": "success",
            "mode": "dry_run_preview",
            "resolution_tier": "dry_run_fixture",
            "gcp_project_id": proj,
            "sids_count": len(filtered),
            "vms_scanned": len(vm_map),
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "discovered_sids": [t.model_dump(mode="json") for t in filtered.values()],
            "fleet_vms": [v.model_dump(mode="json") for v in vm_map.values()],
            "recommended_label_commands": [],
        }

    # If a single SID filter is given, delegate to fast SID-targeted waterfall!
    if len(wanted_sids) == 1:
        try:
            res, all_topos, vm_map = resolve_sid_to_vms(
                gcp_project_id=proj,
                sid=wanted_sids[0],
                force_refresh=force_refresh,
                dry_run=False,
                registry=registry,
            )
        except (ValueError, RuntimeError) as exc:
            return {"status": "error", "error": str(exc)}
        if not res.found or res.topology is None:
            return {
                "status": "not_found",
                "gcp_project_id": proj,
                "error": " ".join(res.notes),
                "discovered_sids": [
                    t.model_dump(mode="json") for t in all_topos.values()
                ],
            }
        return {
            "status": "success",
            "mode": "live",
            "resolution_tier": res.resolution_tier,
            "gcp_project_id": proj,
            "sids_count": 1,
            "vms_scanned": res.candidates_scanned,
            "elapsed_ms": res.elapsed_ms,
            "discovered_sids": [res.topology.model_dump(mode="json")],
            "fleet_vms": [v.model_dump(mode="json") for v in vm_map.values()],
            "recommended_label_commands": res.recommended_label_commands,
        }

    # Tier 1: Project-wide warm cache
    if not force_refresh:
        cached_entry = registry.get_project_entry(proj)
        if cached_entry and cached_entry.get("topologies"):
            cached_topos = {
                k: TopologyResult.model_validate(v)
                for k, v in cached_entry["topologies"].items()
                if v.get("source") == "live_ssh"
            }
            if cached_topos and (
                not wanted_sids or all(s in cached_topos for s in wanted_sids)
            ):
                filtered = (
                    {k: v for k, v in cached_topos.items() if k in wanted_sids}
                    if wanted_sids
                    else cached_topos
                )
                return {
                    "status": "success",
                    "mode": "live",
                    "resolution_tier": "cache",
                    "gcp_project_id": proj,
                    "sids_count": len(filtered),
                    "vms_scanned": 0,
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "discovered_sids": [
                        t.model_dump(mode="json") for t in filtered.values()
                    ],
                    "fleet_vms": list((cached_entry.get("vms") or {}).values()),
                    "recommended_label_commands": [],
                }

    # Tier 2 + 3: Full project VM list -> score candidates -> bounded parallel IAP probes
    raw_vms, list_err = list_project_vms_live(proj)
    if list_err:
        return {"status": "error", "error": list_err}

    scored = [score_hana_vm_candidate(item) for item in raw_vms]
    scored = [r for r in scored if r.hostname and HOSTNAME_RE.match(r.hostname)]
    scored.sort(key=lambda r: (-r.hana_candidate_score, r.hostname))
    vm_map = {r.hostname: r for r in scored}

    candidates = [
        r for r in scored if r.status == "RUNNING" and r.hana_candidate_score >= 0
    ]
    probe_records = probe_vms_parallel(proj, candidates)
    topos, keys_map = correlate_node_probes_to_topologies(
        proj, probe_records, resolution_tier="parallel_iap_probe"
    )

    for rec in probe_records:
        host = rec.get("hostname", "")
        if host in vm_map and rec.get("ok"):
            vm_map[host].discovered_sids = sorted(
                {
                    *vm_map[host].discovered_sids,
                    *[
                        str(inst.get("sid", "")).upper()
                        for inst in rec.get("instances") or []
                        if inst.get("sid")
                    ],
                }
            )

    if topos:
        registry.upsert_topologies(
            proj, topos, vm_records=vm_map, userstore_keys=keys_map
        )

    filtered = (
        {k: v for k, v in topos.items() if k in wanted_sids} if wanted_sids else topos
    )
    label_cmds = build_sid_label_commands(proj, filtered, vm_map)

    return {
        "status": "success" if filtered else "not_found",
        "mode": "live",
        "resolution_tier": "parallel_iap_probe",
        "gcp_project_id": proj,
        "sids_count": len(filtered),
        "vms_scanned": len(probe_records),
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "discovered_sids": [t.model_dump(mode="json") for t in filtered.values()],
        "fleet_vms": [v.model_dump(mode="json") for v in vm_map.values()],
        "recommended_label_commands": label_cmds,
    }
