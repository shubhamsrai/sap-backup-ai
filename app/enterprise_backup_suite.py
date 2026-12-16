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

"""100% Deterministic (0-Token) Enterprise Backup Tooling Suite.

Provides core enterprise data-protection capabilities without spending LLM tokens:
  1. Reusable SLA Policy Templates (Gold, Fast-RTO Snapshot, Non-Prod Silver, 7-Yr WORM)
     and Fleet Policy Drift Detection.
  2. 3-2-1-1-0 Cyber & Cross-Region Vault Compliance Evaluation (3 copies, 2 tiers,
     1 cross-region DR copy, 1 immutable WORM + CMEK copy, 0 unverified DR errors).
  3. Recovery Point Legal Hold Management (prevents retention/FinOps expiry of pinned points).
  4. Planned Maintenance Blackout Windows (suppresses false SLA alerts during SAP patching).
  5. SHA-256 Checksummed Auditor-Ready Compliance Evidence Packs (SOC2 / ISO-27001 / SOX).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import os
import secrets
import threading
from typing import Any

from pydantic import BaseModel, Field

from app.audit_log import sanitize_audit_value
from app.models import PROJECT_ID_RE, SID_RE

logger = logging.getLogger("sap_enterprise_backup_suite")

LEGAL_HOLDS_LOG = "sap_backup_legal_holds"
MAINTENANCE_WINDOWS_LOG = "sap_backup_maintenance_windows"

# Built-in reusable enterprise SLA Policy Templates (Rubrik SLA Domain / Cohesity Policy equivalent)
SLA_POLICY_TEMPLATES: list[dict[str, Any]] = [
    {
        "template_id": "prod_gold_15m",
        "name": "Production Gold (15m Log RPO · Backint + WORM)",
        "tier": "GOLD",
        "environment": "PROD",
        "recommended_strategy": "backint_full_diff_log",
        "strategy_label": "Option A · Backint Full + Diff + Log",
        "rpo_full_hours": 24,
        "rpo_log_minutes": 15,
        "rto_target_minutes": 60,
        "daily_retention_days": 30,
        "weekly_retention_weeks": 12,
        "monthly_retention_months": 12,
        "log_retention_days": 35,
        "require_worm_lock": True,
        "require_cross_region_vault": True,
        "require_cmek": True,
        "storage_class": "STANDARD",
        "archive_storage_class": "COLDLINE",
        "summary": "Mission-critical ERP production template: 15-min PITR log RPO, 30d daily / 12w weekly / 12m monthly retention, dual-region GCS vault with WORM lock.",
    },
    {
        "template_id": "prod_fast_rto_snapshot",
        "name": "Production Fast-RTO Hybrid (Disk Snapshot + Log)",
        "tier": "PLATINUM",
        "environment": "PROD",
        "recommended_strategy": "hana_disk_snapshot_plus_backint_log",
        "strategy_label": "Option B · HANA Disk Snapshot + Backint Log",
        "rpo_full_hours": 24,
        "rpo_log_minutes": 15,
        "rto_target_minutes": 20,
        "daily_retention_days": 14,
        "weekly_retention_weeks": 8,
        "monthly_retention_months": 6,
        "log_retention_days": 30,
        "require_worm_lock": True,
        "require_cross_region_vault": True,
        "require_cmek": False,
        "storage_class": "STANDARD",
        "archive_storage_class": "NEARLINE",
        "summary": "Large-memory (>1 TiB) SAP HANA production template: near-instant GCE disk snapshot restore (<20m RTO) paired with Backint log PITR and cross-region snapshot replication.",
    },
    {
        "template_id": "nonprod_silver_24h",
        "name": "Non-Prod Silver (QAS / DEV Cost-Optimized)",
        "tier": "SILVER",
        "environment": "NONPROD",
        "recommended_strategy": "hana_disk_snapshot_plus_backint_log",
        "strategy_label": "Option B · HANA Disk Snapshot + Backint Log",
        "rpo_full_hours": 24,
        "rpo_log_minutes": 60,
        "rto_target_minutes": 120,
        "daily_retention_days": 7,
        "weekly_retention_weeks": 4,
        "monthly_retention_months": 0,
        "log_retention_days": 14,
        "require_worm_lock": False,
        "require_cross_region_vault": False,
        "require_cmek": False,
        "storage_class": "NEARLINE",
        "archive_storage_class": "COLDLINE",
        "summary": "Balanced QAS/DEV protection: 7-day daily + 4-week weekly retention with NEARLINE/COLDLINE cost optimization and 60-min log RPO.",
    },
    {
        "template_id": "compliance_worm_7yr",
        "name": "Regulatory Vault (7-Year Immutable WORM Archive)",
        "tier": "REGULATORY",
        "environment": "PROD",
        "recommended_strategy": "hybrid_snapshot_backint_archive",
        "strategy_label": "Option C · Hybrid Snapshot + Backint Archive",
        "rpo_full_hours": 24,
        "rpo_log_minutes": 15,
        "rto_target_minutes": 30,
        "daily_retention_days": 30,
        "weekly_retention_weeks": 12,
        "monthly_retention_months": 84,
        "log_retention_days": 35,
        "require_worm_lock": True,
        "require_cross_region_vault": True,
        "require_cmek": True,
        "storage_class": "STANDARD",
        "archive_storage_class": "ARCHIVE",
        "summary": "SOX / Financial / Regulated SAP template: fast snapshot RTO + 84-month (7-year) ARCHIVE tier immutable WORM GCS vault with mandatory CMEK encryption.",
    },
]

_TEMPLATE_BY_ID: dict[str, dict[str, Any]] = {
    t["template_id"]: t for t in SLA_POLICY_TEMPLATES
}


class LegalHoldRecord(BaseModel):
    """Immutable audit record pinning a recovery point against expiry/FinOps deletion."""

    hold_id: str = ""
    gcp_project_id: str = ""
    sid: str = Field(..., min_length=3, max_length=3)
    recovery_point_name: str = Field(..., min_length=3, max_length=160)
    recovery_point_type: str = Field(default="disk_snapshot", max_length=40)
    case_reference: str = Field(default="", max_length=80)
    reason: str = Field(..., min_length=5, max_length=300)
    created_by: str = ""
    created_at_utc: str = ""
    active: bool = True
    released_by: str = ""
    released_at_utc: str = ""


class MaintenanceWindowRecord(BaseModel):
    """Planned SAP patching/upgrade blackout window that suppresses false SLA alerts."""

    window_id: str = ""
    gcp_project_id: str = ""
    sids: list[str] = Field(default_factory=lambda: ["*"])
    start_utc: str = Field(..., min_length=10, max_length=40)
    end_utc: str = Field(..., min_length=10, max_length=40)
    reason: str = Field(..., min_length=4, max_length=240)
    change_ticket: str = Field(default="", max_length=40)
    created_by: str = ""
    created_at_utc: str = ""
    deleted: bool = False


_SUITE_LOCK = threading.Lock()
_LEGAL_HOLDS_CACHE: dict[str, dict[str, dict[str, Any]]] = {}
_MAINT_WINDOWS_CACHE: dict[str, dict[str, dict[str, Any]]] = {}


def reset_in_memory_enterprise_suite() -> None:
    """Clear in-memory legal holds and maintenance windows caches (for isolated tests)."""
    with _SUITE_LOCK:
        _LEGAL_HOLDS_CACHE.clear()
        _MAINT_WINDOWS_CACHE.clear()


def _parse_utc(raw: str) -> datetime.datetime | None:
    s = str(raw or "").strip()
    if not s:
        return None
    cleaned = s.replace(" UTC", "").replace("Z", "+00:00")
    try:
        dt = datetime.datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.UTC)
        return dt.astimezone(datetime.UTC)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.datetime.strptime(cleaned[:19], fmt).replace(
                    tzinfo=datetime.UTC
                )
            except ValueError:
                continue
    return None


def _write_suite_log(
    *, gcp_project_id: str, log_name: str, payload: dict[str, Any], timeout_s: int = 8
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
                "logName": f"projects/{proj}/logs/{log_name}",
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


def _read_suite_logs(
    *, gcp_project_id: str, log_name: str, limit: int = 100, timeout_s: int = 8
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
                "filter": f'logName="projects/{proj}/logs/{log_name}"',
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


# ---------------------------------------------------------------------------
# 1. SLA Policy Templates & Fleet Drift Detection (0 Tokens)
# ---------------------------------------------------------------------------


def list_sla_policy_templates() -> list[dict[str, Any]]:
    """Return all built-in reusable enterprise SLA Policy Templates."""
    return [dict(t) for t in SLA_POLICY_TEMPLATES]


def detect_fleet_policy_drift(
    *,
    gcp_project_id: str,
    saved_configs: list[dict[str, Any]],
    default_template_id: str = "prod_fast_rto_snapshot",
) -> dict[str, Any]:
    """Deterministically compare each protected database config against its target SLA template."""
    proj = str(gcp_project_id or "").strip()
    default_tpl = _TEMPLATE_BY_ID.get(default_template_id) or SLA_POLICY_TEMPLATES[1]
    items: list[dict[str, Any]] = []
    drifted_count = 0

    for cfg in saved_configs or []:
        sid = str(cfg.get("sid") or "").strip().upper() or "UNK"
        cfg_proj = str(cfg.get("gcp_project_id") or proj).strip()
        if proj and cfg_proj and cfg_proj != proj:
            continue

        tpl_id = str(cfg.get("sla_template_id") or "").strip()
        if tpl_id not in _TEMPLATE_BY_ID:
            # Infer reasonable template based on strategy/SID
            strategy = str(cfg.get("backup_strategy") or "").lower()
            if "hybrid" in strategy:
                tpl = _TEMPLATE_BY_ID["compliance_worm_7yr"]
            elif "snapshot" in strategy:
                tpl = default_tpl
            elif sid.startswith(("D", "Q", "S", "T")):
                tpl = _TEMPLATE_BY_ID["nonprod_silver_24h"]
            else:
                tpl = _TEMPLATE_BY_ID["prod_gold_15m"]
        else:
            tpl = _TEMPLATE_BY_ID[tpl_id]

        drifts: list[dict[str, str]] = []
        actual_strat = str(cfg.get("backup_strategy") or "unset")
        if actual_strat != tpl["recommended_strategy"]:
            drifts.append(
                {
                    "field": "backup_strategy",
                    "expected": tpl["recommended_strategy"],
                    "actual": actual_strat,
                    "severity": "MEDIUM",
                }
            )

        actual_daily = int(cfg.get("daily_retention_days") or 0)
        if actual_daily < int(tpl["daily_retention_days"]):
            drifts.append(
                {
                    "field": "daily_retention_days",
                    "expected": f">= {tpl['daily_retention_days']}d",
                    "actual": f"{actual_daily}d",
                    "severity": "HIGH",
                }
            )

        actual_log = int(cfg.get("log_retention_days") or 0)
        if actual_log < int(tpl["log_retention_days"]):
            drifts.append(
                {
                    "field": "log_retention_days",
                    "expected": f">= {tpl['log_retention_days']}d",
                    "actual": f"{actual_log}d",
                    "severity": "HIGH",
                }
            )

        status_val = str(cfg.get("status") or "draft").lower()
        if status_val not in {"applied", "active"}:
            drifts.append(
                {
                    "field": "deployment_state",
                    "expected": "applied",
                    "actual": status_val,
                    "severity": "HIGH",
                }
            )

        if not str(cfg.get("alert_email") or cfg.get("alert_notification_channel") or "").strip():
            drifts.append(
                {
                    "field": "failure_alert_channel",
                    "expected": "configured",
                    "actual": "missing",
                    "severity": "MEDIUM",
                }
            )

        is_drifted = len(drifts) > 0
        if is_drifted:
            drifted_count += 1

        items.append(
            {
                "sid": sid,
                "gcp_project_id": cfg_proj,
                "db_engine": str(cfg.get("db_engine") or "sap_hana"),
                "template_id": tpl["template_id"],
                "template_name": tpl["name"],
                "template_tier": tpl["tier"],
                "in_sync": not is_drifted,
                "drift_count": len(drifts),
                "drifts": drifts,
            }
        )

    total = len(items)
    compliance_pct = round(((total - drifted_count) / total) * 100.0, 1) if total else 100.0
    return {
        "status": "ok",
        "gcp_project_id": proj,
        "evaluated_count": total,
        "in_sync_count": total - drifted_count,
        "drifted_count": drifted_count,
        "policy_compliance_pct": compliance_pct,
        "items": items,
        "evaluated_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }


# ---------------------------------------------------------------------------
# 2. 3-2-1-1-0 Resilience & Cross-Region Vault Scorecard (0 Tokens)
# ---------------------------------------------------------------------------


def evaluate_32110_resilience(
    *,
    gcp_project_id: str,
    saved_configs: list[dict[str, Any]],
    cyber_scan_result: dict[str, Any] | None = None,
    legal_holds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate 3-2-1-1-0 enterprise backup resilience per SID."""
    proj = str(gcp_project_id or "").strip()
    holds = legal_holds if legal_holds is not None else list_legal_holds(proj)
    cyber = cyber_scan_result or {}
    findings = cyber.get("findings") or []

    worm_locked = any(
        "worm" in str(f.get("check") or f.get("title") or "").lower()
        and str(f.get("status") or "").upper() in {"PASS", "OK"}
        for f in findings
    )
    clean_pt = cyber.get("verified_clean_recovery_point") or {}
    has_clean_point = bool(clean_pt.get("snapshot_name"))

    sid_results: list[dict[str, Any]] = []
    total_score = 0
    for cfg in saved_configs or []:
        sid = str(cfg.get("sid") or "").strip().upper() or "UNK"
        cfg_proj = str(cfg.get("gcp_project_id") or proj).strip()
        if proj and cfg_proj and cfg_proj != proj:
            continue

        strategy = str(cfg.get("backup_strategy") or "").lower()
        bucket = str(cfg.get("gcs_bucket_name") or cfg.get("gcs_bucket") or "").strip()
        region = str(cfg.get("gcs_bucket_location") or cfg.get("region") or "").upper()
        has_ha = bool(str(cfg.get("secondary_vm_hostname") or "").strip())

        # 3 copies: live primary (+ HA secondary) + disk snapshot / Backint full + GCS archive/log
        c3_copies = bool(bucket) and (has_ha or "snapshot" in strategy or "hybrid" in strategy)
        # 2 distinct media/tiers: GCE persistent disk snapshots + GCS object storage (or Standard + Coldline/Archive)
        c2_tiers = bool(bucket) and (
            "snapshot" in strategy
            or "hybrid" in strategy
            or bool(cfg.get("weekly_storage_class"))
            or bool(cfg.get("monthly_storage_class"))
        )
        # 1 cross-region / multi-region / dual-region off-site DR copy
        c1_offsite = region in {"US", "EU", "ASIA", "NAM4", "EUR4"} or (
            "-" not in region and len(region) >= 2
        ) or bool(cfg.get("dr_replica_region"))
        # 1 immutable WORM / air-gapped / legal-hold protected copy
        sid_holds = [h for h in holds if str(h.get("sid") or "").upper() == sid and h.get("active")]
        c1_immutable = worm_locked or len(sid_holds) > 0
        # 0 unverified DR errors (verified clean recovery point or applied healthy config)
        c0_verified = has_clean_point or str(cfg.get("status") or "").lower() in {"applied", "active"}

        passed = sum([c3_copies, c2_tiers, c1_offsite, c1_immutable, c0_verified])
        score = passed * 20
        total_score += score
        grade = "GOLD_32110" if score == 100 else ("MODERATE" if score >= 60 else "AT_RISK")

        gaps: list[str] = []
        if not c3_copies:
            gaps.append("Ensure >=3 data copies (Primary + Snapshot/Backint + GCS).")
        if not c2_tiers:
            gaps.append("Use 2 distinct media/tiers (e.g., Disk Snapshot + GCS Backint or Coldline tier).")
        if not c1_offsite:
            gaps.append("Configure Dual-Region/Multi-Region GCS bucket or cross-region DR snapshot copy.")
        if not c1_immutable:
            gaps.append("Enable GCS WORM Bucket Retention Lock or pin a Legal Hold recovery point.")
        if not c0_verified:
            gaps.append("Run an isolated Sandbox DR Fire-Drill to verify zero recovery errors.")

        sid_results.append(
            {
                "sid": sid,
                "gcp_project_id": cfg_proj,
                "score": score,
                "grade": grade,
                "checks": {
                    "three_copies": c3_copies,
                    "two_tiers": c2_tiers,
                    "one_offsite_dr": c1_offsite,
                    "one_immutable_worm": c1_immutable,
                    "zero_unverified_errors": c0_verified,
                },
                "active_legal_holds": len(sid_holds),
                "bucket": bucket or "—",
                "gaps": gaps,
            }
        )

    avg_score = round(total_score / len(sid_results), 1) if sid_results else 0.0
    return {
        "status": "ok",
        "gcp_project_id": proj,
        "fleet_32110_score": avg_score,
        "evaluated_sids": len(sid_results),
        "full_compliant_sids": sum(1 for s in sid_results if s["score"] == 100),
        "active_legal_hold_count": sum(1 for h in holds if h.get("active")),
        "sids": sid_results,
        "evaluated_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }


# ---------------------------------------------------------------------------
# 3. Recovery Point Legal Holds (Prevents Accidental / FinOps Deletion)
# ---------------------------------------------------------------------------


def _load_legal_holds(gcp_project_id: str, *, force_sync: bool = False) -> dict[str, dict[str, Any]]:
    proj = str(gcp_project_id or "").strip() or "_default"
    with _SUITE_LOCK:
        cached = dict(_LEGAL_HOLDS_CACHE.get(proj) or {})
    if proj != "_default" and (force_sync or not cached):
        entries = _read_suite_logs(gcp_project_id=proj, log_name=LEGAL_HOLDS_LOG, limit=100)
        rebuilt: dict[str, dict[str, Any]] = {}
        for item in entries:
            hid = str(item.get("hold_id") or "").strip()
            if hid and hid not in rebuilt:
                rebuilt[hid] = item
        if rebuilt:
            with _SUITE_LOCK:
                merged = rebuilt if force_sync else {**rebuilt, **(_LEGAL_HOLDS_CACHE.get(proj) or {})}
                _LEGAL_HOLDS_CACHE[proj] = merged
                cached = dict(merged)
    return cached


def list_legal_holds(
    gcp_project_id: str = "", *, force_sync: bool = False, include_released: bool = False
) -> list[dict[str, Any]]:
    """List recovery point legal holds for a project."""
    records = list(_load_legal_holds(gcp_project_id, force_sync=force_sync).values())
    out = [r for r in records if include_released or bool(r.get("active", True))]
    out.sort(key=lambda r: str(r.get("created_at_utc") or ""), reverse=True)
    return out


def create_legal_hold(
    *,
    gcp_project_id: str,
    sid: str,
    recovery_point_name: str,
    reason: str,
    actor: str,
    recovery_point_type: str = "disk_snapshot",
    case_reference: str = "",
) -> dict[str, Any]:
    """Pin a recovery point under immutable Legal Hold so lifecycle/FinOps rules never expire it."""
    proj = str(gcp_project_id or "").strip() or "_default"
    sid_clean = str(sid or "").strip().upper()
    if not SID_RE.match(sid_clean):
        raise ValueError(f"Invalid SAP SID '{sid}'. Expected 3-character SID (e.g. PRD).")

    hid = f"lh-{secrets.token_hex(4)}"
    rec = LegalHoldRecord(
        hold_id=hid,
        gcp_project_id="" if proj == "_default" else proj,
        sid=sid_clean,
        recovery_point_name=str(recovery_point_name or "").strip(),
        recovery_point_type=str(recovery_point_type or "disk_snapshot").strip(),
        case_reference=str(case_reference or "").strip()[:80],
        reason=str(reason or "").strip()[:300],
        created_by=str(actor or "admin").strip()[:120],
        created_at_utc=datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        active=True,
    ).model_dump(mode="json")

    with _SUITE_LOCK:
        _LEGAL_HOLDS_CACHE.setdefault(proj, {})[hid] = rec
    persisted = False
    if proj != "_default":
        persisted = _write_suite_log(
            gcp_project_id=proj, log_name=LEGAL_HOLDS_LOG, payload=rec
        )
    return {
        "status": "placed",
        "hold": rec,
        "persisted_to_cloud_logging": persisted,
        "holds": list_legal_holds(proj),
    }


def release_legal_hold(
    *, gcp_project_id: str, hold_id: str, actor: str
) -> dict[str, Any]:
    """Release an active legal hold with full actor & timestamp audit trail."""
    proj = str(gcp_project_id or "").strip() or "_default"
    hid = str(hold_id or "").strip()
    holds = _load_legal_holds(proj)
    rec = holds.get(hid)
    if not rec:
        raise KeyError(f"Legal hold '{hid}' not found.")
    updated = {
        **rec,
        "active": False,
        "released_by": str(actor or "admin").strip()[:120],
        "released_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }
    with _SUITE_LOCK:
        _LEGAL_HOLDS_CACHE.setdefault(proj, {})[hid] = updated
    if proj != "_default":
        _write_suite_log(gcp_project_id=proj, log_name=LEGAL_HOLDS_LOG, payload=updated)
    return {
        "status": "released",
        "hold_id": hid,
        "holds": list_legal_holds(proj),
    }


# ---------------------------------------------------------------------------
# 4. Planned Maintenance Blackout Windows (Suppress False SLA Alerts)
# ---------------------------------------------------------------------------


def _load_maint_windows(
    gcp_project_id: str, *, force_sync: bool = False
) -> dict[str, dict[str, Any]]:
    proj = str(gcp_project_id or "").strip() or "_default"
    with _SUITE_LOCK:
        cached = dict(_MAINT_WINDOWS_CACHE.get(proj) or {})
    if proj != "_default" and (force_sync or not cached):
        entries = _read_suite_logs(
            gcp_project_id=proj, log_name=MAINTENANCE_WINDOWS_LOG, limit=100
        )
        rebuilt: dict[str, dict[str, Any]] = {}
        for item in entries:
            wid = str(item.get("window_id") or "").strip()
            if wid and wid not in rebuilt:
                rebuilt[wid] = item
        if rebuilt:
            with _SUITE_LOCK:
                merged = (
                    rebuilt
                    if force_sync
                    else {**rebuilt, **(_MAINT_WINDOWS_CACHE.get(proj) or {})}
                )
                _MAINT_WINDOWS_CACHE[proj] = merged
                cached = dict(merged)
    return cached


def list_maintenance_windows(
    gcp_project_id: str = "", *, force_sync: bool = False
) -> list[dict[str, Any]]:
    """List planned maintenance blackout windows with live active/scheduled/completed status."""
    records = list(_load_maint_windows(gcp_project_id, force_sync=force_sync).values())
    now = datetime.datetime.now(datetime.UTC)
    out: list[dict[str, Any]] = []
    for raw in records:
        if raw.get("deleted"):
            continue
        st = _parse_utc(str(raw.get("start_utc") or ""))
        en = _parse_utc(str(raw.get("end_utc") or ""))
        if st and en:
            if st <= now <= en:
                status = "active_now"
            elif now < st:
                status = "scheduled"
            else:
                status = "completed"
        else:
            status = "scheduled"
        out.append({**raw, "status": status})
    out.sort(key=lambda r: str(r.get("start_utc") or ""), reverse=True)
    return out


def create_maintenance_window(
    *,
    gcp_project_id: str,
    sids: list[str],
    start_utc: str,
    end_utc: str,
    reason: str,
    actor: str,
    change_ticket: str = "",
) -> dict[str, Any]:
    """Create a planned maintenance blackout window for one or more SAP SIDs."""
    proj = str(gcp_project_id or "").strip() or "_default"
    st_dt = _parse_utc(start_utc)
    en_dt = _parse_utc(end_utc)
    if st_dt is None or en_dt is None:
        raise ValueError(
            "Invalid start_utc or end_utc. Use 'YYYY-MM-DD HH:MM:SS UTC' or ISO-8601."
        )
    if en_dt <= st_dt:
        raise ValueError("Maintenance window end_utc must be after start_utc.")

    norm_sids: list[str] = []
    for item in sids or ["*"]:
        s = str(item or "").strip().upper()
        if not s:
            continue
        if s == "*":
            norm_sids = ["*"]
            break
        if not SID_RE.match(s):
            raise ValueError(f"Invalid SAP SID '{item}' in maintenance window.")
        if s not in norm_sids:
            norm_sids.append(s)
    if not norm_sids:
        norm_sids = ["*"]

    wid = f"mw-{secrets.token_hex(4)}"
    rec = MaintenanceWindowRecord(
        window_id=wid,
        gcp_project_id="" if proj == "_default" else proj,
        sids=norm_sids,
        start_utc=st_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        end_utc=en_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        reason=str(reason or "").strip()[:240],
        change_ticket=str(change_ticket or "").strip()[:40],
        created_by=str(actor or "operator").strip()[:120],
        created_at_utc=datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        deleted=False,
    ).model_dump(mode="json")

    with _SUITE_LOCK:
        _MAINT_WINDOWS_CACHE.setdefault(proj, {})[wid] = rec
    persisted = False
    if proj != "_default":
        persisted = _write_suite_log(
            gcp_project_id=proj, log_name=MAINTENANCE_WINDOWS_LOG, payload=rec
        )
    return {
        "status": "scheduled",
        "window": rec,
        "persisted_to_cloud_logging": persisted,
        "windows": list_maintenance_windows(proj),
    }


def delete_maintenance_window(
    *, gcp_project_id: str, window_id: str, actor: str
) -> dict[str, Any]:
    """Cancel/delete a maintenance blackout window."""
    proj = str(gcp_project_id or "").strip() or "_default"
    wid = str(window_id or "").strip()
    windows = _load_maint_windows(proj)
    rec = windows.get(wid)
    if not rec:
        raise KeyError(f"Maintenance window '{wid}' not found.")
    updated = {
        **rec,
        "deleted": True,
        "deleted_by": str(actor or "operator").strip()[:120],
        "deleted_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }
    with _SUITE_LOCK:
        _MAINT_WINDOWS_CACHE.setdefault(proj, {})[wid] = updated
    if proj != "_default":
        _write_suite_log(
            gcp_project_id=proj, log_name=MAINTENANCE_WINDOWS_LOG, payload=updated
        )
    return {
        "status": "deleted",
        "window_id": wid,
        "windows": list_maintenance_windows(proj),
    }


def is_sid_in_maintenance(
    gcp_project_id: str, sid: str, *, now_utc: datetime.datetime | None = None
) -> dict[str, Any] | None:
    """Return the active maintenance window if `sid` is currently in a blackout window."""
    sid_clean = str(sid or "").strip().upper()
    now = now_utc or datetime.datetime.now(datetime.UTC)
    for w in list_maintenance_windows(gcp_project_id):
        st = _parse_utc(str(w.get("start_utc") or ""))
        en = _parse_utc(str(w.get("end_utc") or ""))
        if not (st and en and st <= now <= en):
            continue
        w_sids = [str(x).upper() for x in (w.get("sids") or ["*"])]
        if "*" in w_sids or sid_clean in w_sids:
            return w
    return None


# ---------------------------------------------------------------------------
# 5. SHA-256 Checksummed Auditor-Ready Compliance Evidence Pack (0 Tokens)
# ---------------------------------------------------------------------------


def generate_compliance_evidence_pack(
    *,
    gcp_project_id: str,
    actor: str,
    saved_configs: list[dict[str, Any]],
    security_posture: dict[str, Any],
    governance_policy: dict[str, Any],
    rbac_sync: dict[str, Any],
    ai_finops_summary: dict[str, Any],
) -> dict[str, Any]:
    """Assemble a deterministic, SHA-256 checksummed SOC2/ISO-27001/SOX audit evidence pack."""
    proj = str(gcp_project_id or "").strip()
    drift = detect_fleet_policy_drift(
        gcp_project_id=proj, saved_configs=saved_configs
    )
    holds = list_legal_holds(proj)
    resilience = evaluate_32110_resilience(
        gcp_project_id=proj, saved_configs=saved_configs, legal_holds=holds
    )
    maint = list_maintenance_windows(proj)

    body: dict[str, Any] = {
        "schema_version": "sap-enterprise-compliance-pack/v1",
        "generated_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
        "generated_by": str(actor or "auditor").strip(),
        "gcp_project_id": proj,
        "operating_model": {
            "deterministic_plane": [
                "SLA Policy Templates & Drift Detection",
                "3-2-1-1-0 Vault Resilience & Legal Holds",
                "Maintenance Blackout Windows",
                "Zero-SSH Pub/Sub Backup & Restore Execution",
                "Native GCP IAM v3 RBAC & L0-L4 Governance",
            ],
            "agentic_ai_plane": [
                "Multi-Stream Unstructured Failure RCA & Episodic Memory",
                "Natural-Language Cross-Skill Copilot (LAZY + Role-Scoped)",
                "Executive & CAB Narrative Synthesis (On-Demand Tier 1/2)",
            ],
        },
        "security_posture": security_posture,
        "gcp_iam_rbac": {
            "rbac_source": rbac_sync.get("rbac_source", "gcp_iam"),
            "custom_roles_provisioned": rbac_sync.get("custom_roles_provisioned_count", 0),
            "custom_roles_total": rbac_sync.get("custom_roles_total", 7),
            "etag": rbac_sync.get("etag", ""),
        },
        "governance_policy": governance_policy,
        "policy_drift_summary": {
            "evaluated_count": drift["evaluated_count"],
            "in_sync_count": drift["in_sync_count"],
            "drifted_count": drift["drifted_count"],
            "policy_compliance_pct": drift["policy_compliance_pct"],
            "items": drift["items"],
        },
        "resilience_32110": resilience,
        "active_legal_holds": holds,
        "maintenance_windows": maint,
        "ai_token_finops": ai_finops_summary.get("metrics") or {},
    }
    canonical = json.dumps(body, sort_keys=True, default=str).encode("utf-8")
    sha256 = hashlib.sha256(canonical).hexdigest()
    return {
        "status": "ok",
        "evidence_pack_id": f"evp-{sha256[:12]}",
        "sha256": sha256,
        "pack": body,
    }
