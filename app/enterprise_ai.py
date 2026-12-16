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

"""Enterprise Agentic AI Engines & ADK Skill Tools: SLA Governor, Cyber-Resilience, DR Fire-Drill & FinOps.

Every function in this module separates deterministic cloud/telemetry computation from
LLM synthesis so the Agentic Control Plane always operates on verified ground truth.
"""

from __future__ import annotations

import csv
import datetime
import hashlib
import io
import logging
import os
import re
import statistics
from typing import Any

from google.adk.tools import ToolContext

from app.governance import get_governance_policy
from app.models import PROJECT_ID_RE, SID_RE
from app.planning import stagger_cron
from app.rca_archive import find_similar_rca_archives
from app.zero_ssh import is_cloud_zero_ssh_mode

logger = logging.getLogger("sap_enterprise_ai")

_CRON_HHMM_RE = re.compile(r"^\s*(\d{1,2})\s+(\d{1,2})\s+(\S+)\s+(\S+)\s+(\S+)\s*$")
_ISOLATED_SUBNET_HINT_RE = re.compile(
    r"(?:drill|sandbox|isolated|recovery|nonprod|test|dev|lab|stage|staging|qa)",
    re.IGNORECASE,
)
_PROD_SUBNET_HINT_RE = re.compile(r"(?:^|[-_])prod(?:$|[-_])", re.IGNORECASE)
_GCE_SNAPSHOT_USD_PER_GIB_MONTH = 0.05


def _parse_utc_ts(raw: str) -> datetime.datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    cleaned = text.replace(" UTC", "").replace("Z", "+00:00")
    try:
        dt = datetime.datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.UTC)
        return dt.astimezone(datetime.UTC)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
            try:
                return datetime.datetime.strptime(cleaned[:19], fmt).replace(
                    tzinfo=datetime.UTC
                )
            except ValueError:
                continue
    return None


def _cron_start_minutes(cron_expr: str) -> tuple[int, str] | None:
    m = _CRON_HHMM_RE.match(str(cron_expr or ""))
    if not m:
        return None
    minute = int(m.group(1))
    hour = int(m.group(2))
    if not (0 <= minute <= 59 and 0 <= hour <= 23):
        return None
    dow = m.group(5)
    dom = m.group(3)
    cadence = "daily" if (dom == "*" and dow == "*") else f"dom={dom},dow={dow}"
    return hour * 60 + minute, cadence


# ---------------------------------------------------------------------------
# 1. SLA COMPLIANCE & SCHEDULE COLLISION GOVERNOR
# ---------------------------------------------------------------------------


def evaluate_fleet_sla_and_collisions(
    *,
    gcp_project_id: str,
    saved_configs: list[dict[str, Any]] | None = None,
    databases: list[dict[str, Any]] | None = None,
    now_utc: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate fleet-wide RPO/SLA compliance and cron schedule collisions."""
    proj = str(gcp_project_id or "").strip()
    now = now_utc or datetime.datetime.now(datetime.UTC)
    policy = get_governance_policy(proj)
    max_full_hours = int(policy.get("min_rpo_hours_prod") or 24)
    max_log_mins = int(policy.get("min_log_rpo_minutes_prod") or 60)

    configs = list(saved_configs or [])
    dbs = list(databases or [])

    db_assessments: list[dict[str, Any]] = []
    compliant = 0
    at_risk = 0
    breached = 0
    pending = 0

    for row in dbs:
        sid = str(row.get("sid") or "").upper()
        db_name = str(row.get("database") or sid).upper()
        engine = str(row.get("database_type") or row.get("engine_id") or "SAP HANA")
        full_state = str(row.get("last_full_state") or "").lower()
        log_state = str(row.get("last_log_state") or "").lower()
        full_ts = _parse_utc_ts(
            str(row.get("last_full_end_utc") or row.get("last_full_start_utc") or "")
        )
        log_ts = _parse_utc_ts(str(row.get("last_log_time_utc") or ""))

        full_age_h = (
            round(max(0.0, (now - full_ts).total_seconds() / 3600.0), 1)
            if full_ts
            else None
        )
        log_age_m = (
            round(max(0.0, (now - log_ts).total_seconds() / 60.0), 1)
            if log_ts
            else None
        )

        reasons: list[str] = []
        if full_state == "failed" or log_state == "failed":
            verdict = "breached"
            reasons.append("Latest backup execution failed")
        elif full_age_h is None and log_age_m is None:
            verdict = "pending"
            reasons.append("No verified backup recorded yet")
        elif full_age_h is not None and full_age_h > max_full_hours * 1.5:
            verdict = "breached"
            reasons.append(
                f"Full/Snapshot age ({full_age_h}h) exceeds 1.5x SLA target ({max_full_hours}h)"
            )
        elif (full_age_h is not None and full_age_h > max_full_hours) or (
            log_age_m is not None and log_age_m > max_log_mins * 2
        ):
            verdict = "at_risk"
            if full_age_h is not None and full_age_h > max_full_hours:
                reasons.append(
                    f"Full/Snapshot age ({full_age_h}h) exceeds {max_full_hours}h target"
                )
            if log_age_m is not None and log_age_m > max_log_mins * 2:
                reasons.append(
                    f"Log RPO age ({log_age_m}m) exceeds {max_log_mins * 2}m threshold"
                )
        else:
            verdict = "compliant"
            reasons.append("Within RPO and backup health SLA targets")

        if verdict == "compliant":
            compliant += 1
        elif verdict == "at_risk":
            at_risk += 1
        elif verdict == "breached":
            breached += 1
        else:
            pending += 1

        db_assessments.append(
            {
                "sid": sid,
                "database": db_name,
                "engine": engine,
                "primary_node": str(row.get("primary_node") or ""),
                "full_age_hours": full_age_h,
                "log_age_minutes": log_age_m,
                "sla_status": verdict,
                "reasons": reasons,
            }
        )

    # Detect Cloud Scheduler cron window collisions across saved configs
    schedule_slots: list[dict[str, Any]] = []
    for rec in configs:
        cfg = rec.get("config") if isinstance(rec.get("config"), dict) else rec
        if not isinstance(cfg, dict):
            continue
        sid = str(rec.get("sid") or cfg.get("sid") or "").upper()
        vm = str(cfg.get("vm_hostname") or "").lower()
        for tier_key, field_name in (
            ("daily", "daily_schedule_cron"),
            ("weekly", "weekly_schedule_cron"),
            ("monthly", "monthly_schedule_cron"),
        ):
            expr = str(cfg.get(field_name) or "").strip()
            parsed = _cron_start_minutes(expr)
            if parsed is not None:
                mins, cadence = parsed
                schedule_slots.append(
                    {
                        "sid": sid,
                        "vm_hostname": vm,
                        "tier": tier_key,
                        "cron": expr,
                        "start_minutes": mins,
                        "cadence": cadence,
                    }
                )

    collisions: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str, str]] = set()
    for i, a in enumerate(schedule_slots):
        for b in schedule_slots[i + 1 :]:
            if a["sid"] == b["sid"] and a["tier"] == b["tier"]:
                continue
            if a["cadence"] != b["cadence"] and a["cadence"] != "daily" and b["cadence"] != "daily":
                continue
            diff = abs(a["start_minutes"] - b["start_minutes"])
            diff = min(diff, 1440 - diff)
            if diff <= 30:
                pair_key = (
                    min(f"{a['sid']}:{a['tier']}", f"{b['sid']}:{b['tier']}"),
                    max(f"{a['sid']}:{a['tier']}", f"{b['sid']}:{b['tier']}"),
                    a["cadence"],
                )
                if pair_key in seen_pairs:
                    continue
                seen_pairs.add(pair_key)
                suggested = stagger_cron(b["cron"], offset_minutes=45)
                same_host = bool(a["vm_hostname"] and a["vm_hostname"] == b["vm_hostname"])
                collisions.append(
                    {
                        "severity": "HIGH" if same_host else "MEDIUM",
                        "sid_a": a["sid"],
                        "tier_a": a["tier"],
                        "cron_a": a["cron"],
                        "sid_b": b["sid"],
                        "tier_b": b["tier"],
                        "cron_b": b["cron"],
                        "gap_minutes": diff,
                        "same_host": same_host,
                        "recommended_cron_for_b": suggested,
                        "recommendation": (
                            f"Stagger {b['sid']} ({b['tier']}) from '{b['cron']}' to '{suggested}' "
                            f"to avoid GCS/network/CPU contention with {a['sid']} ({a['tier']})."
                        ),
                    }
                )

    total_dbs = len(db_assessments)
    sla_pct = round((compliant / total_dbs) * 100, 1) if total_dbs > 0 else None

    # Generate CSV compliance attestation export
    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf)
    writer.writerow(
        [
            "GCP Project",
            "SID",
            "Database",
            "Engine",
            "Primary Node",
            "Full Backup Age (h)",
            "Log RPO Age (m)",
            "SLA Target Full (h)",
            "SLA Status",
            "Details",
        ]
    )
    for item in db_assessments:
        writer.writerow(
            [
                proj,
                item["sid"],
                item["database"],
                item["engine"],
                item["primary_node"],
                item["full_age_hours"] if item["full_age_hours"] is not None else "",
                item["log_age_minutes"] if item["log_age_minutes"] is not None else "",
                max_full_hours,
                item["sla_status"].upper(),
                "; ".join(item["reasons"]),
            ]
        )

    return {
        "status": "ok",
        "gcp_project_id": proj,
        "evaluated_at_utc": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "sla_targets": {
            "max_full_rpo_hours": max_full_hours,
            "max_log_rpo_minutes": max_log_mins,
        },
        "summary": {
            "fleet_sla_pct": sla_pct,
            "total_databases": total_dbs,
            "compliant": compliant,
            "at_risk": at_risk,
            "breached": breached,
            "pending": pending,
            "configured_policies": len(configs),
            "schedule_collisions": len(collisions),
        },
        "databases": db_assessments,
        "collisions": collisions,
        "compliance_csv": csv_buf.getvalue(),
    }


# ---------------------------------------------------------------------------
# 2. CYBER-RESILIENCE & RANSOMWARE SENTINEL
# ---------------------------------------------------------------------------


def _fetch_gcs_bucket_security_metadata(
    bucket_name: str, *, timeout_s: int = 8
) -> dict[str, Any] | None:
    clean = str(bucket_name or "").strip().removeprefix("gs://").split("/", 1)[0]
    if not clean or os.environ.get("PYTEST_CURRENT_TEST"):
        return None
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        resp = session.get(
            f"https://storage.googleapis.com/storage/v1/b/{clean}",
            params={"projection": "noAcl"},
            timeout=timeout_s,
        )
        if resp.status_code == 200 and isinstance(resp.json(), dict):
            return resp.json()
    except Exception:
        pass
    return None


def scan_cyber_resilience_posture_engine(
    *,
    gcp_project_id: str,
    sid: str = "",
    saved_configs: list[dict[str, Any]] | None = None,
    bucket_metadata_map: dict[str, dict[str, Any]] | None = None,
    snapshots_discovery: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assess WORM immutability, Zero-SSH lockdown, and snapshot anomaly baselines."""
    proj = str(gcp_project_id or "").strip()
    sid_u = str(sid or "").strip().upper()
    configs = list(saved_configs or [])
    findings: list[dict[str, Any]] = []
    score = 100

    # A. Transport & Credential Security Posture
    zero_ssh = is_cloud_zero_ssh_mode()
    if zero_ssh:
        findings.append(
            {
                "id": "CYBER_ZERO_SSH",
                "severity": "PASS",
                "control": "Zero-SSH & Outbound-Only Control Plane",
                "detail": "IAP SSH and hdbuserstore are hard-blocked; commands flow exclusively over Private Pub/Sub with Secret Manager split DB roles.",
                "remediation": "",
            }
        )
    else:
        score -= 10
        findings.append(
            {
                "id": "CYBER_LOCAL_MODE",
                "severity": "INFO",
                "control": "Execution Mode Posture",
                "detail": "Running in local loopback development mode. Production deployments automatically enforce fail-closed cloud_zero_ssh.",
                "remediation": "Deploy to Cloud Run with SAP_HANA_EXECUTION_MODE=cloud_zero_ssh.",
            }
        )

    # B. GCS Bucket Immutability (WORM Bucket Lock), Uniform Access & Versioning
    buckets: list[str] = []
    for rec in configs:
        cfg = rec.get("config") if isinstance(rec.get("config"), dict) else rec
        if not isinstance(cfg, dict):
            continue
        if sid_u and str(rec.get("sid") or cfg.get("sid") or "").upper() != sid_u:
            continue
        for bk in ("bucket_name", "weekly_bucket_name", "monthly_bucket_name"):
            val = str(cfg.get(bk) or "").strip().removeprefix("gs://").split("/", 1)[0]
            if val and val not in buckets:
                buckets.append(val)

    bucket_reports: list[dict[str, Any]] = []
    for bkt in buckets[:6]:
        meta = (
            (bucket_metadata_map or {}).get(bkt)
            if bucket_metadata_map is not None
            else _fetch_gcs_bucket_security_metadata(bkt)
        )
        if not isinstance(meta, dict):
            bucket_reports.append(
                {
                    "bucket": bkt,
                    "inspected": False,
                    "worm_locked": False,
                    "uniform_access": False,
                    "public_access_prevented": False,
                    "versioning_enabled": False,
                }
            )
            continue
        ret_raw = meta.get("retentionPolicy")
        ret: dict[str, Any] = ret_raw if isinstance(ret_raw, dict) else {}
        iam_raw = meta.get("iamConfiguration")
        iam_cfg: dict[str, Any] = iam_raw if isinstance(iam_raw, dict) else {}
        ubla_raw = iam_cfg.get("uniformBucketLevelAccess")
        ubla: dict[str, Any] = ubla_raw if isinstance(ubla_raw, dict) else {}
        ver_raw = meta.get("versioning")
        ver: dict[str, Any] = ver_raw if isinstance(ver_raw, dict) else {}

        worm_locked = bool(ret.get("isLocked"))
        ret_secs = int(ret.get("retentionPeriod") or 0)
        uniform_ok = bool(ubla.get("enabled"))
        pap_ok = str(iam_cfg.get("publicAccessPrevention") or "").lower() == "enforced"
        ver_ok = bool(ver.get("enabled"))

        bucket_reports.append(
            {
                "bucket": bkt,
                "inspected": True,
                "worm_locked": worm_locked,
                "retention_days": round(ret_secs / 86400.0, 1) if ret_secs else 0,
                "uniform_access": uniform_ok,
                "public_access_prevented": pap_ok,
                "versioning_enabled": ver_ok,
            }
        )

        if worm_locked:
            findings.append(
                {
                    "id": f"WORM_LOCKED_{bkt}",
                    "severity": "PASS",
                    "control": f"WORM Bucket Lock (gs://{bkt})",
                    "detail": f"Retention policy is cryptographically locked ({round(ret_secs / 86400.0, 1)}d) — immune to ransomware deletion.",
                    "remediation": "",
                }
            )
        else:
            score -= 20
            findings.append(
                {
                    "id": f"WORM_UNLOCKED_{bkt}",
                    "severity": "WARN",
                    "control": f"WORM Immutability Missing (gs://{bkt})",
                    "detail": "GCS Bucket Lock (retentionPolicy.isLocked) is not locked; a compromised credential with storage.objects.delete could delete backups.",
                    "remediation": f"Set and lock a retention policy or Soft Delete on gs://{bkt} for ransomware immutability.",
                }
            )
        if not pap_ok or not uniform_ok:
            score -= 10
            findings.append(
                {
                    "id": f"IAM_HARDENING_{bkt}",
                    "severity": "WARN",
                    "control": f"GCS IAM Hardening (gs://{bkt})",
                    "detail": f"Uniform Bucket-Level Access={uniform_ok}, Public Access Prevention enforced={pap_ok}.",
                    "remediation": f"Enable Uniform Bucket-Level Access and enforce Public Access Prevention on gs://{bkt}.",
                }
            )

    # C. Snapshot Anomaly Baseline & Verified Clean Recovery Point
    disc = snapshots_discovery
    if disc is None and proj and not os.environ.get("PYTEST_CURRENT_TEST"):
        from app.tools import discover_sid_disk_snapshots

        disc = discover_sid_disk_snapshots(gcp_project_id=proj, sid=sid_u)
    matched = list((disc or {}).get("matched_snapshots") or [])
    ready_matched = [s for s in matched if str(s.get("status") or "").upper() == "READY"]

    anomalies: list[dict[str, Any]] = []
    sizes_gb = [
        int(s["disk_size_gb"])
        for s in ready_matched
        if str(s.get("disk_size_gb") or "").isdigit() and int(s["disk_size_gb"]) > 0
    ]
    if len(sizes_gb) >= 3:
        median_sz = statistics.median(sizes_gb)
        latest_sz = sizes_gb[0]
        if median_sz > 0 and latest_sz >= median_sz * 2.5:
            score -= 25
            anomalies.append(
                {
                    "type": "UNEXPECTED_DISK_SIZE_SPIKE",
                    "severity": "CRITICAL",
                    "snapshot": ready_matched[0].get("name", ""),
                    "detail": f"Latest snapshot size ({latest_sz} GiB) is {round(latest_sz / median_sz, 1)}x baseline median ({median_sz} GiB).",
                }
            )

    # Check rapid snapshot burst (> 6 READY snapshots in last 24h for same system)
    now_dt = datetime.datetime.now(datetime.UTC)
    recent_24h = 0
    for s in ready_matched:
        dt = _parse_utc_ts(
            str(s.get("creation_timestamp_utc") or s.get("creation_timestamp") or "")
        )
        if dt and (now_dt - dt).total_seconds() <= 86400:
            recent_24h += 1
    if recent_24h > 6:
        score -= 15
        anomalies.append(
            {
                "type": "ABNORMAL_SNAPSHOT_BURST",
                "severity": "WARN",
                "snapshot": ready_matched[0].get("name", "") if ready_matched else "",
                "detail": f"{recent_24h} snapshots created in the last 24h — verify scheduled cadence vs. unauthorized churn.",
            }
        )

    for anom in anomalies:
        findings.append(
            {
                "id": anom["type"],
                "severity": anom["severity"],
                "control": "Backup Anomaly Baseline",
                "detail": anom["detail"],
                "remediation": "Inspect recent backup activity and verify data integrity before promoting this snapshot.",
            }
        )

    # Tag the newest READY matched snapshot that isn't flagged as CRITICAL anomaly
    flagged_critical = {
        a["snapshot"] for a in anomalies if a.get("severity") == "CRITICAL"
    }
    verified_clean = next(
        (s for s in ready_matched if s.get("name") not in flagged_critical),
        None,
    )
    if verified_clean:
        findings.append(
            {
                "id": "VERIFIED_CLEAN_POINT",
                "severity": "PASS",
                "control": "Verified Clean Recovery Point",
                "detail": f"Latest clean snapshot '{verified_clean.get('name')}' ({verified_clean.get('creation_timestamp_utc') or ''}) passed baseline anomaly checks.",
                "remediation": "",
            }
        )

    score = max(0, min(100, score))
    posture_grade = (
        "STRONG" if score >= 85 else "MODERATE" if score >= 65 else "AT_RISK"
    )
    return {
        "status": "ok",
        "gcp_project_id": proj,
        "sid": sid_u,
        "scanned_at_utc": now_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "resilience_score": score,
        "posture_grade": posture_grade,
        "zero_ssh_enforced": zero_ssh,
        "buckets": bucket_reports,
        "anomalies": anomalies,
        "verified_clean_recovery_point": verified_clean,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 3. AUTONOMOUS ISOLATED SANDBOX DR FIRE-DRILL PLANNER
# ---------------------------------------------------------------------------


def build_sandbox_dr_drill_plan(
    *,
    gcp_project_id: str,
    sid: str,
    drill_vpc: str,
    drill_subnet: str,
    drill_zone: str = "",
    vm_hostname: str = "",
    source_snapshot_name: str = "",
    production_subnet: str = "",
    ttl_minutes: int = 90,
    snapshots_discovery: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a strictly isolated, non-disruptive DR Fire-Drill plan & Recovery Certificate preview."""
    proj = str(gcp_project_id or "").strip()
    sid_u = str(sid or "").strip().upper()
    vpc_clean = str(drill_vpc or "").strip().lower()
    sub_clean = str(drill_subnet or "").strip().lower()
    prod_sub = str(production_subnet or "").strip().lower()

    if not proj or not PROJECT_ID_RE.match(proj):
        return {"status": "validation_error", "error": f"Invalid GCP project ID '{proj}'."}
    if not sid_u or not SID_RE.match(sid_u):
        return {"status": "validation_error", "error": f"Invalid 3-char SAP SID '{sid_u}'."}
    if not vpc_clean or not sub_clean:
        return {
            "status": "validation_error",
            "error": "Isolated drill_vpc and drill_subnet are required so DR drills never touch production networks.",
        }

    # HARD SAFETY GUARDRAIL: Never allow a DR drill to launch into a production subnet!
    if prod_sub and sub_clean == prod_sub:
        return {
            "status": "blocked_prod_isolation",
            "error": (
                f"Blocked by DR Isolation Guardrail: drill_subnet '{sub_clean}' matches the live "
                "production subnet. Use a dedicated isolated sandbox/drill subnet with zero route to SAP app servers."
            ),
        }
    if _PROD_SUBNET_HINT_RE.search(sub_clean) and not _ISOLATED_SUBNET_HINT_RE.search(sub_clean):
        return {
            "status": "blocked_prod_isolation",
            "error": (
                f"Blocked by DR Isolation Guardrail: subnet '{sub_clean}' appears to be a production network. "
                "Provide an isolated non-production drill/sandbox subnet name."
            ),
        }

    # Resolve latest READY snapshot for this SID when blank or "latest"
    snap_name = str(source_snapshot_name or "").strip().lower()
    chosen_snap: dict[str, Any] | None = None
    disc = snapshots_discovery
    if (not snap_name or snap_name == "latest") and disc is None and not os.environ.get("PYTEST_CURRENT_TEST"):
        from app.tools import discover_sid_disk_snapshots

        disc = discover_sid_disk_snapshots(
            gcp_project_id=proj, sid=sid_u, vm_hostname=vm_hostname
        )
    if disc and (not snap_name or snap_name == "latest"):
        rec = disc.get("recommended_latest_snapshot")
        if isinstance(rec, dict) and rec.get("name"):
            chosen_snap = rec
            snap_name = str(rec["name"]).strip().lower()

    if not snap_name or snap_name == "latest":
        return {
            "status": "validation_error",
            "error": (
                f"No READY /hana/data disk snapshot found for SID '{sid_u}' in project '{proj}'. "
                "Take a disk snapshot backup first or provide an explicit source_snapshot_name."
            ),
        }

    eff_zone = (
        str(drill_zone or "").strip().lower()
        or str((chosen_snap or {}).get("source_disk_zone") or "").strip().lower()
        or "us-east4-b"
    )
    disk_gb = int((chosen_snap or {}).get("disk_size_gb") or 512)
    ts_tag = datetime.datetime.now(datetime.UTC).strftime("%Y%m%d%H%M")
    drill_vm = f"drill-{sid_u.lower()}-{ts_tag}"
    drill_disk = f"{drill_vm}-data"
    est_rto_mins = max(12, min(90, round(10 + disk_gb / 65.0)))
    ttl_clamped = max(30, min(240, int(ttl_minutes or 90)))

    plan_digest = hashlib.sha256(
        f"{proj}:{sid_u}:{snap_name}:{vpc_clean}:{sub_clean}:{eff_zone}".encode()
    ).hexdigest()[:16]

    phases = [
        {
            "step": 1,
            "title": "Provision Isolated Sandbox VM",
            "detail": f"Create ephemeral VM '{drill_vm}' in {eff_zone} on {vpc_clean}/{sub_clean} (--no-address, isolated firewall tag, TTL={ttl_clamped}m).",
        },
        {
            "step": 2,
            "title": "Hydrate /hana/data Disk from Verified Snapshot",
            "detail": f"Create temporary disk '{drill_disk}' ({disk_gb} GiB) from snapshot '{snap_name}' and attach to '{drill_vm}'.",
        },
        {
            "step": 3,
            "title": "Execute Automated Offline Recovery",
            "detail": f"Run Agent for SAP hanadiskrestore + recoverSys.py (SYSTEMDB) + RECOVER DATABASE FOR {sid_u} USING SNAPSHOT CLEAR LOG.",
        },
        {
            "step": 4,
            "title": "Verify SQL Integrity & Measure Actual RTO",
            "detail": "Run read-only verification queries (M_DATABASE ACTIVE_STATUS='YES', M_BACKUP_CATALOG check, tenant SQL connectivity).",
        },
        {
            "step": 5,
            "title": "Auto-Teardown & Issue Recovery Readiness Certificate",
            "detail": f"Delete ephemeral VM '{drill_vm}' and disk '{drill_disk}', then archive signed Recovery Proof Certificate to Cloud Logging.",
        },
    ]

    return {
        "status": "planned",
        "drill_plan_hash": plan_digest,
        "autonomy_tier": "L2",
        "gcp_project_id": proj,
        "sid": sid_u,
        "source_snapshot_name": snap_name,
        "source_snapshot_utc": str((chosen_snap or {}).get("creation_timestamp_utc") or ""),
        "drill_vm_name": drill_vm,
        "drill_disk_name": drill_disk,
        "drill_zone": eff_zone,
        "drill_vpc": vpc_clean,
        "drill_subnet": sub_clean,
        "ttl_minutes": ttl_clamped,
        "estimated_rto_minutes": est_rto_mins,
        "isolation_verified": True,
        "phases": phases,
        "certificate_preview": {
            "certificate_id": f"drcert-{sid_u.lower()}-{plan_digest[:8]}",
            "scope": f"Isolated Sandbox Recovery Verification for {proj}/{sid_u}",
            "snapshot_tested": snap_name,
            "expected_rto_minutes": est_rto_mins,
            "status": "PENDING_EXECUTION",
        },
    }


# ---------------------------------------------------------------------------
# 4. BACKUP FINOPS & ORPHANED SNAPSHOT OPTIMIZER
# ---------------------------------------------------------------------------


def analyze_backup_finops_engine(
    *,
    gcp_project_id: str,
    sid: str = "",
    saved_configs: list[dict[str, Any]] | None = None,
    snapshots_discovery: dict[str, Any] | None = None,
    now_utc: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Analyze snapshot storage footprint, orphaned snapshots beyond retention floors, and GCS cold-tier savings."""
    proj = str(gcp_project_id or "").strip()
    sid_u = str(sid or "").strip().upper()
    now = now_utc or datetime.datetime.now(datetime.UTC)
    configs = list(saved_configs or [])

    # Determine max configured PITR/retention safety floor across matching configs (never recommend deleting inside it!)
    safety_floor_days = 14
    for rec in configs:
        cfg = rec.get("config") if isinstance(rec.get("config"), dict) else rec
        if not isinstance(cfg, dict):
            continue
        if sid_u and str(rec.get("sid") or cfg.get("sid") or "").upper() != sid_u:
            continue
        daily_ret = int(cfg.get("daily_full_retention_count") or 14)
        log_ret = int(cfg.get("log_retention_days") or 30)
        safety_floor_days = max(safety_floor_days, daily_ret, log_ret)

    disc = snapshots_discovery
    if disc is None and proj and not os.environ.get("PYTEST_CURRENT_TEST"):
        from app.tools import discover_sid_disk_snapshots

        disc = discover_sid_disk_snapshots(gcp_project_id=proj, sid=sid_u)

    matched = list((disc or {}).get("matched_snapshots") or [])
    other = list((disc or {}).get("other_snapshots") or [])
    all_snaps = matched + other

    total_gib = 0
    matched_gib = 0
    other_gib = 0
    prune_candidates: list[dict[str, Any]] = []
    protected_count = 0

    for idx, s in enumerate(all_snaps):
        sz = int(s["disk_size_gb"]) if str(s.get("disk_size_gb") or "").isdigit() else 0
        total_gib += sz
        is_matched = bool(s.get("matched_system"))
        if is_matched:
            matched_gib += sz
        else:
            other_gib += sz

        dt = _parse_utc_ts(
            str(s.get("creation_timestamp_utc") or s.get("creation_timestamp") or "")
        )
        age_days = round(max(0.0, (now - dt).total_seconds() / 86400.0), 1) if dt else 0.0

        # Never flag the latest matched snapshot or anything inside the safety_floor_days PITR window!
        if is_matched and (idx == 0 or age_days <= safety_floor_days):
            protected_count += 1
            continue
        if age_days > safety_floor_days:
            est_mo = round(sz * _GCE_SNAPSHOT_USD_PER_GIB_MONTH, 2)
            prune_candidates.append(
                {
                    "name": s.get("name", ""),
                    "source_disk": s.get("source_disk", ""),
                    "age_days": age_days,
                    "disk_size_gb": sz,
                    "category": "Aged HANA Data Snapshot"
                    if is_matched
                    else "Unmatched / Non-Data Snapshot",
                    "est_monthly_usd": est_mo,
                    "reason": f"Age ({age_days}d) exceeds safety retention floor ({safety_floor_days}d).",
                }
            )

    # GCS Storage Class tiering opportunities from saved configs
    tier_recs: list[dict[str, Any]] = []
    for rec in configs:
        cfg = rec.get("config") if isinstance(rec.get("config"), dict) else rec
        if not isinstance(cfg, dict):
            continue
        rec_sid = str(rec.get("sid") or cfg.get("sid") or "").upper()
        if sid_u and rec_sid != sid_u:
            continue
        w_cron = str(cfg.get("weekly_schedule_cron") or "").strip()
        w_cls = str(cfg.get("weekly_storage_class") or cfg.get("bucket_storage_class") or "STANDARD").upper()
        m_cron = str(cfg.get("monthly_schedule_cron") or "").strip()
        m_cls = str(cfg.get("monthly_storage_class") or cfg.get("bucket_storage_class") or "STANDARD").upper()
        if w_cron and w_cls == "STANDARD":
            tier_recs.append(
                {
                    "sid": rec_sid,
                    "tier": "weekly",
                    "current_class": w_cls,
                    "recommended_class": "NEARLINE",
                    "estimated_savings_pct": 50,
                    "detail": f"Move {rec_sid} weekly backups from STANDARD to NEARLINE (~50% GCS storage savings).",
                }
            )
        if m_cron and m_cls in {"STANDARD", "NEARLINE"}:
            tier_recs.append(
                {
                    "sid": rec_sid,
                    "tier": "monthly",
                    "current_class": m_cls,
                    "recommended_class": "COLDLINE",
                    "estimated_savings_pct": 70,
                    "detail": f"Move {rec_sid} monthly compliance backups from {m_cls} to COLDLINE (~70% GCS storage savings).",
                }
            )

    reclaimable_gib = sum(int(c["disk_size_gb"]) for c in prune_candidates)
    reclaimable_usd = round(
        sum(float(c["est_monthly_usd"]) for c in prune_candidates), 2
    )

    return {
        "status": "ok",
        "gcp_project_id": proj,
        "sid": sid_u,
        "analyzed_at_utc": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "safety_floor_days": safety_floor_days,
        "summary": {
            "total_snapshots": len(all_snaps),
            "matched_system_snapshots": len(matched),
            "other_project_snapshots": len(other),
            "protected_within_pitr_floor": protected_count,
            "total_provisioned_disk_gib": total_gib,
            "prune_candidate_count": len(prune_candidates),
            "reclaimable_disk_gib": reclaimable_gib,
            "est_monthly_savings_usd": reclaimable_usd,
            "gcs_tiering_opportunities": len(tier_recs),
        },
        "prune_candidates": prune_candidates[:20],
        "gcs_tier_recommendations": tier_recs,
        "safety_note": (
            f"Read-only FinOps analysis (zero deletions executed). All snapshots within the "
            f"{safety_floor_days}-day PITR/retention floor and the latest matched snapshot are strictly protected."
        ),
    }


# ---------------------------------------------------------------------------
# 5. ADK SKILL FUNCTION TOOLS (Registered in app/agent.py DOMAIN_TOOLS)
# ---------------------------------------------------------------------------


def evaluate_fleet_sla(
    gcp_project_id: str,
    tool_context: ToolContext,
    sid_filter: str = "",
) -> dict[str, Any]:
    """Evaluate RPO/SLA compliance and Cloud Scheduler cron collisions across all databases in a GCP project.

    Args:
        gcp_project_id: GCP Project ID containing SAP/database workloads.
        sid_filter: Optional SAP SID filter (leave blank for all SIDs).
    """
    from app.tools import get_all_databases_backup_status

    status_res = get_all_databases_backup_status(
        gcp_project_id=gcp_project_id,
        vm_hostname="",
        secondary_vm_hostname="",
        hdbuserstore_key="",
        sid_filter=sid_filter,
        dry_run=False,
        tool_context=tool_context,
    )
    dbs = list(status_res.get("databases") or [])
    res = evaluate_fleet_sla_and_collisions(
        gcp_project_id=gcp_project_id,
        saved_configs=[],
        databases=dbs,
    )
    tool_context.state["last_sla_audit"] = res["summary"]
    return res


def scan_cyber_resilience_posture(
    gcp_project_id: str,
    tool_context: ToolContext,
    sid: str = "",
) -> dict[str, Any]:
    """Scan GCS WORM Bucket Lock immutability, Zero-SSH posture, backup anomaly baselines, and Verified Clean Recovery Points.

    Args:
        gcp_project_id: GCP Project ID to scan.
        sid: Optional 3-character SAP SID to scope snapshot anomaly checks.
    """
    res = scan_cyber_resilience_posture_engine(
        gcp_project_id=gcp_project_id,
        sid=sid,
    )
    tool_context.state["last_cyber_scan"] = {
        "score": res["resilience_score"],
        "grade": res["posture_grade"],
    }
    return res


def plan_sandbox_dr_drill(
    gcp_project_id: str,
    sid: str,
    drill_vpc: str,
    drill_subnet: str,
    tool_context: ToolContext,
    drill_zone: str = "",
    vm_hostname: str = "",
    source_snapshot_name: str = "latest",
) -> dict[str, Any]:
    """Plan an isolated, non-disruptive sandbox DR fire-drill to prove backup recoverability without touching production.

    Args:
        gcp_project_id: GCP Project ID.
        sid: 3-character SAP SID (e.g. 'PRD').
        drill_vpc: Isolated non-production VPC network name.
        drill_subnet: Isolated non-production drill/sandbox subnet name (production subnets are hard-blocked).
        drill_zone: Optional GCE zone for the ephemeral drill VM.
        vm_hostname: Optional source Primary VM hostname to refine snapshot matching.
        source_snapshot_name: Snapshot name or 'latest' to auto-select the newest READY /hana/data snapshot.
    """
    res = build_sandbox_dr_drill_plan(
        gcp_project_id=gcp_project_id,
        sid=sid,
        drill_vpc=drill_vpc,
        drill_subnet=drill_subnet,
        drill_zone=drill_zone,
        vm_hostname=vm_hostname,
        source_snapshot_name=source_snapshot_name,
    )
    if res.get("status") == "planned":
        tool_context.state["last_dr_drill_plan"] = res
    return res


def analyze_backup_finops(
    gcp_project_id: str,
    tool_context: ToolContext,
    sid: str = "",
) -> dict[str, Any]:
    """Identify aged/orphaned GCE snapshots outside the PITR safety floor and GCS cold-tiering savings opportunities.

    Args:
        gcp_project_id: GCP Project ID.
        sid: Optional 3-character SAP SID filter.
    """
    res = analyze_backup_finops_engine(
        gcp_project_id=gcp_project_id,
        sid=sid,
    )
    tool_context.state["last_finops_audit"] = res["summary"]
    return res


def search_similar_past_incidents(
    gcp_project_id: str,
    sid: str,
    root_cause_or_error: str,
    tool_context: ToolContext,
    engine_id: str = "hana",
    limit: int = 3,
) -> dict[str, Any]:
    """Search Episodic RCA Memory (Cloud Logging sap_rca_archives) for historically similar resolved backup/restore incidents.

    Args:
        gcp_project_id: GCP Project ID.
        sid: 3-character SAP SID.
        root_cause_or_error: Error message, root cause category, or log snippet to match against past archives.
        engine_id: Database engine ('hana', 'oracle', 'db2', 'ase', 'maxdb', 'mssql').
        limit: Maximum number of matching past incidents (1-5).
    """
    matches = find_similar_rca_archives(
        gcp_project_id=gcp_project_id,
        failed_backup={
            "sid": sid.upper(),
            "engine_id": engine_id.lower(),
            "catalog_message": root_cause_or_error,
            "rca": {"root_cause_category": root_cause_or_error.strip().upper()},
        },
        limit=max(1, min(5, int(limit or 3))),
    )
    tool_context.state["last_episodic_matches"] = matches
    return {
        "status": "ok",
        "gcp_project_id": gcp_project_id,
        "sid": sid.upper(),
        "match_count": len(matches),
        "similar_incidents": matches,
    }
