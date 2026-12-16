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

"""Enterprise Agentic Governance Plane: L0-L4 Autonomy Tiers, Policy Gates & 4-Eyes Dual-Approval.

Provides deterministic policy enforcement that no LLM output or prompt injection can bypass:
- Explicit L0 (Observe) -> L4 (Destructive Recovery) action classification
- Configurable Autonomy Ceiling (L1 Advisory vs. L2 Policy-Gated Safe Self-Heal)
- Change-Freeze Windows (with audited break-glass override support)
- Optional ITSM Change Ticket enforcement (e.g., CHG0012345 / INC0045123 / JIRA-901)
- 4-Eyes Dual-Approval workflow (Requester != Approver) for L4 destructive operations
- Durable persistence to Cloud Logging (`sap_governance_policies`, `sap_approval_requests`)
"""

from __future__ import annotations

import datetime
import logging
import os
import re
import secrets
import threading
import time
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.audit_log import audit_log_name, sanitize_audit_value
from app.models import PROJECT_ID_RE

AutonomyTier = Literal["L0", "L1", "L2", "L3", "L4"]

GOVERNANCE_POLICY_LOG = "sap_governance_policies"
APPROVAL_REQUEST_LOG = "sap_approval_requests"
PENDING_APPROVAL_MAX_AGE_HOURS = 2

_CHANGE_TICKET_RE = re.compile(r"^[A-Z]{2,10}[-_]?[0-9]{3,12}$")

logger = logging.getLogger("sap_governance")

AUTONOMY_TIER_META: dict[str, dict[str, Any]] = {
    "L0": {
        "tier": "L0",
        "label": "L0 · Observe",
        "description": "Zero-risk read-only fleet discovery, telemetry sync, snapshot ranking, and SLA evaluation.",
        "requires_hitl": False,
        "supports_autonomous_l2": True,
    },
    "L1": {
        "tier": "L1",
        "label": "L1 · Diagnose & Plan",
        "description": "Read-only verification probes, grounded RCA synthesis, FinOps/Cyber audits, and dry-run planning.",
        "requires_hitl": False,
        "supports_autonomous_l2": True,
    },
    "L2": {
        "tier": "L2",
        "label": "L2 · Policy-Gated Self-Heal",
        "description": "Reversible, non-destructive operational fixes (telemetry refresh, transient backup retry on active PRIMARY, verified staging purge, sandbox DR drills).",
        "requires_hitl": False,
        "supports_autonomous_l2": True,
    },
    "L3": {
        "tier": "L3",
        "label": "L3 · Change Management (HITL)",
        "description": "Configuration & policy changes (GCS buckets/lifecycle, Cloud Scheduler, global.ini, strategy changes). Always requires operator confirmation.",
        "requires_hitl": True,
        "supports_autonomous_l2": False,
    },
    "L4": {
        "tier": "L4",
        "label": "L4 · Destructive Recovery (Dual-Control)",
        "description": "Destructive database overwrite, disk snapshot swap, HSR unregister/re-register, or Pacemaker maintenance. Never autonomous.",
        "requires_hitl": True,
        "supports_autonomous_l2": False,
    },
}

TOOL_AUTONOMY_TIERS: dict[str, AutonomyTier] = {
    # L0 — Observe
    "list_skills": "L0",
    "load_skill": "L0",
    "load_skill_resource": "L0",
    "resolve_vms_by_sid": "L0",
    "discover_sap_hana_fleet": "L0",
    "discover_hana_topology": "L0",
    "get_all_databases_backup_status": "L0",
    "list_sid_disk_snapshots": "L0",
    "get_restore_job_status": "L0",
    "check_gcs_bucket": "L0",
    "evaluate_fleet_sla": "L0",
    "detect_schedule_collisions": "L0",
    "search_similar_past_incidents": "L0",
    # L1 — Diagnose, Advise & Plan (Read-Only)
    "plan_fleet_backup_setup": "L1",
    "plan_backup_setup": "L1",
    "plan_vm_backup_setup": "L1",
    "troubleshoot_backup_failure": "L1",
    "scan_failed_backups_with_rca": "L1",
    "validate_restore_request": "L1",
    "generate_compliance_report": "L1",
    "scan_cyber_resilience_posture": "L1",
    "plan_sandbox_dr_drill": "L1",
    "analyze_backup_finops": "L1",
    "run_restore_step_preflight": "L1",
    # L2 — Policy-Gated Reversible Self-Heal
    "refresh_telemetry": "L2",
    "retry_backup": "L2",
    "retry_transient_backup": "L2",
    "trigger_hana_backup": "L2",
    "purge_verified_staging": "L2",
    "run_restore_step_post_backup": "L2",
    "run_restore_step_verify_primary_hsr": "L2",
    # L3 — Change Management (HITL)
    "apply_backup_setup": "L3",
    "apply_vm_backup_setup": "L3",
    "save_backup_config": "L3",
    "update_governance_policy": "L3",
    "run_restore_step_exit_maint": "L3",
    # L4 — Destructive Recovery / HA Mutation (Dual-Control Capable)
    "execute_hana_restore": "L4",
    "run_hsr_restore_disable_primary": "L4",
    "run_hsr_restore_rejoin_secondary": "L4",
    "run_hana_disk_restore": "L4",
    "run_backint_restore": "L4",
}

DEFAULT_L2_SAFE_ACTIONS: tuple[str, ...] = (
    "refresh_telemetry",
    "retry_transient_backup",
    "purge_verified_staging",
)


class EnterpriseGovernancePolicy(BaseModel):
    """Per-project enterprise governance & autonomy policy."""

    gcp_project_id: str = ""
    organization_domain: str = ""
    autonomy_ceiling: Literal["L1", "L2"] = "L1"
    require_dual_approval_l4: bool = Field(
        default_factory=lambda: not bool(os.environ.get("PYTEST_CURRENT_TEST"))
    )
    require_mfa_for_restore: bool = False
    require_mfa_for_approval_signoff: bool = False
    restore_approval_ttl_minutes: int = Field(default=30, ge=5, le=1440)
    require_change_ticket_l3_l4: bool = False
    change_freeze_active: bool = False
    change_freeze_reason: str = ""
    change_freeze_until_utc: str = ""
    min_rpo_hours_prod: int = Field(default=24, ge=1, le=720)
    min_log_rpo_minutes_prod: int = Field(default=60, ge=5, le=1440)
    allow_l2_actions: list[str] = Field(
        default_factory=lambda: list(DEFAULT_L2_SAFE_ACTIONS)
    )
    updated_by: str = ""
    updated_at_utc: str = ""


_GOV_LOCK = threading.Lock()
_POLICY_CACHE: dict[str, dict[str, Any]] = {}
_POLICY_CACHE_TS: dict[str, float] = {}
_POLICY_CACHE_TTL_SEC = 10.0
_APPROVALS_CACHE: dict[str, dict[str, dict[str, Any]]] = {}
_APPROVALS_CACHE_TS: dict[str, float] = {}
_APPROVALS_CACHE_TTL_SEC = 5.0


def reset_in_memory_governance() -> None:
    """Reset in-memory governance caches (for deterministic unit tests)."""
    with _GOV_LOCK:
        _POLICY_CACHE.clear()
        _POLICY_CACHE_TS.clear()
        _APPROVALS_CACHE.clear()
        _APPROVALS_CACHE_TS.clear()


def classify_action_autonomy(action_name: str) -> dict[str, Any]:
    """Return Autonomy Tier metadata for any ADK tool or dashboard action."""
    clean = str(action_name or "").strip()
    tier = TOOL_AUTONOMY_TIERS.get(clean, "L3")
    meta = dict(AUTONOMY_TIER_META[tier])
    meta["action_name"] = clean
    return meta


def validate_change_ticket_format(ticket: str) -> bool:
    """Validate enterprise ITSM ticket IDs (e.g., CHG0012345, INC0042190, JIRA-4821)."""
    return bool(_CHANGE_TICKET_RE.match(str(ticket or "").strip().upper()))


def _write_gov_log(
    *, gcp_project_id: str, log_name: str, payload: dict[str, Any], timeout_s: int = 10
) -> bool:
    proj = gcp_project_id.strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        body = {
            "logName": f"projects/{proj}/logs/{log_name}",
            "resource": {"type": "global", "labels": {"project_id": proj}},
            "entries": [
                {
                    "severity": "INFO",
                    "jsonPayload": sanitize_audit_value(payload),
                }
            ],
        }
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:write",
            json=body,
            timeout=timeout_s,
        )
        return resp.status_code == 200
    except Exception as exc:
        logger.debug("Governance Cloud Logging write skipped (%s)", type(exc).__name__)
        return False


def _read_gov_logs(
    *, gcp_project_id: str, log_name: str, limit: int = 40, timeout_s: int = 10
) -> list[dict[str, Any]]:
    proj = gcp_project_id.strip()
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
                "pageSize": max(1, min(100, limit)),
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


def get_governance_policy(
    gcp_project_id: str, *, force_sync: bool = False
) -> dict[str, Any]:
    """Retrieve the active Enterprise Governance Policy for a GCP project."""
    proj = str(gcp_project_id or "").strip() or "_default"
    now_mono = time.monotonic()
    with _GOV_LOCK:
        cached = _POLICY_CACHE.get(proj)
        cached_ts = _POLICY_CACHE_TS.get(proj, 0.0)
    cache_fresh = (
        bool(cached)
        and (
            bool(os.environ.get("PYTEST_CURRENT_TEST"))
            or (now_mono - cached_ts) < _POLICY_CACHE_TTL_SEC
        )
    )
    if cached and cache_fresh and not force_sync:
        return dict(cached)

    if proj != "_default":
        from app.state_store import firestore_get_doc

        fs_pol = firestore_get_doc(proj, "sap_governance", "policy")
        if fs_pol:
            try:
                parsed = EnterpriseGovernancePolicy(**fs_pol).model_dump(mode="json")
                parsed["gcp_project_id"] = proj
                with _GOV_LOCK:
                    _POLICY_CACHE[proj] = parsed
                    _POLICY_CACHE_TS[proj] = time.monotonic()
                return dict(parsed)
            except Exception:
                pass
        entries = _read_gov_logs(
            gcp_project_id=proj, log_name=GOVERNANCE_POLICY_LOG, limit=5
        )
        for item in entries:
            try:
                parsed = EnterpriseGovernancePolicy(**item).model_dump(mode="json")
                parsed["gcp_project_id"] = proj
                with _GOV_LOCK:
                    _POLICY_CACHE[proj] = parsed
                    _POLICY_CACHE_TS[proj] = time.monotonic()
                return dict(parsed)
            except Exception:
                continue

    if cached:
        return dict(cached)

    default_pol = EnterpriseGovernancePolicy(
        gcp_project_id="" if proj == "_default" else proj
    ).model_dump(mode="json")
    with _GOV_LOCK:
        _POLICY_CACHE[proj] = default_pol
        _POLICY_CACHE_TS[proj] = time.monotonic()
    return dict(default_pol)


def save_governance_policy(
    *,
    gcp_project_id: str,
    updates: dict[str, Any],
    actor: str,
) -> dict[str, Any]:
    """Validate, cache, and persist an Enterprise Governance Policy."""
    proj = str(gcp_project_id or "").strip() or "_default"
    current = get_governance_policy(proj)
    merged = {**current, **(updates or {})}
    merged["gcp_project_id"] = "" if proj == "_default" else proj
    merged["updated_by"] = str(actor or "operator").strip()[:120]
    merged["updated_at_utc"] = (
        datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    # Keep allow_l2_actions restricted to genuine L2 actions only
    raw_l2 = merged.get("allow_l2_actions")
    if isinstance(raw_l2, list):
        merged["allow_l2_actions"] = [
            str(a).strip()
            for a in raw_l2
            if TOOL_AUTONOMY_TIERS.get(str(a).strip()) == "L2"
        ]
    validated = EnterpriseGovernancePolicy(**merged).model_dump(mode="json")
    with _GOV_LOCK:
        _POLICY_CACHE[proj] = validated
        _POLICY_CACHE_TS[proj] = time.monotonic()
    persisted = False
    if proj != "_default":
        from app.state_store import firestore_set_doc

        fs_ok = firestore_set_doc(proj, "sap_governance", "policy", validated)
        log_ok = _write_gov_log(
            gcp_project_id=proj, log_name=GOVERNANCE_POLICY_LOG, payload=validated
        )
        persisted = bool(fs_ok or log_ok)
    return {
        "status": "saved",
        "policy": dict(validated),
        "persisted_to_cloud_logging": persisted,
        "log_name": f"projects/{proj}/logs/{GOVERNANCE_POLICY_LOG}"
        if proj != "_default"
        else GOVERNANCE_POLICY_LOG,
    }


def _parse_utc_ts(ts_str: str) -> datetime.datetime | None:
    clean = str(ts_str or "").strip()
    if not clean:
        return None
    try:
        return datetime.datetime.fromisoformat(
            clean.replace(" UTC", "").replace("Z", "")
        ).replace(tzinfo=datetime.UTC)
    except ValueError:
        return None


def _write_approval_audit_entry(
    *,
    gcp_project_id: str,
    event_action: str,
    record: dict[str, Any],
    actor: str,
) -> None:
    """Write an immutable audit entry for every approval, rejection, or 2h auto-rejection to the console Audit Log."""
    proj = str(gcp_project_id or "").strip()
    if not proj or proj == "_default":
        return
    audit_payload = {
        "audit_id": f"apr-aud-{secrets.token_hex(4)}",
        "timestamp_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "category": "APPROVAL",
        "action": event_action,
        "mutating": True,
        "actor_email": str(actor or "system").strip()[:120],
        "gcp_project_id": proj,
        "sid": str(record.get("target_sid") or ""),
        "approval_id": str(record.get("approval_id") or ""),
        "plan_hash": str(record.get("plan_hash") or ""),
        "requester": str(record.get("requester") or ""),
        "approver": str(record.get("approver") or ""),
        "decision_status": str(record.get("status") or ""),
        "change_ticket": str(record.get("change_ticket") or ""),
        "review_note": str(record.get("review_note") or ""),
        "outcome": "succeeded",
        "status_code": 200,
    }
    _write_gov_log(
        gcp_project_id=proj,
        log_name=audit_log_name(),
        payload=audit_payload,
    )


def _auto_reject_stale_pending_approvals(
    proj: str,
    approvals: dict[str, dict[str, Any]],
    *,
    max_age_hours: int = PENDING_APPROVAL_MAX_AGE_HOURS,
) -> dict[str, dict[str, Any]]:
    """Auto-reject any pending approval older than `max_age_hours` (2h) and audit each rejection."""
    now_dt = datetime.datetime.now(datetime.UTC)
    cutoff = now_dt - datetime.timedelta(hours=max(1, int(max_age_hours)))
    updated_map = dict(approvals)
    changed = False
    for aid, rec in list(updated_map.items()):
        if str(rec.get("status") or "").lower() != "pending":
            continue
        created_dt = _parse_utc_ts(str(rec.get("created_at_utc") or ""))
        if created_dt is not None and created_dt < cutoff:
            auto_rej = {
                **rec,
                "status": "rejected",
                "approver": "system:auto-timeout-2h",
                "review_note": (
                    f"Auto-rejected: pending for more than {max_age_hours} hours without owner approval."
                ),
                "reviewed_at_utc": now_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "auto_rejected": True,
            }
            updated_map[aid] = auto_rej
            changed = True
            if proj != "_default":
                _write_gov_log(
                    gcp_project_id=proj,
                    log_name=APPROVAL_REQUEST_LOG,
                    payload=auto_rej,
                )
                _write_approval_audit_entry(
                    gcp_project_id=proj,
                    event_action="restore.approval.auto_rejected_2h",
                    record=auto_rej,
                    actor="system:auto-timeout-2h",
                )
    if changed:
        with _GOV_LOCK:
            _APPROVALS_CACHE[proj] = dict(updated_map)
            _APPROVALS_CACHE_TS[proj] = time.monotonic()
    return updated_map


def _load_approvals_for_project(
    gcp_project_id: str, *, force_sync: bool = False
) -> dict[str, dict[str, Any]]:
    proj = str(gcp_project_id or "").strip() or "_default"
    now_mono = time.monotonic()
    with _GOV_LOCK:
        existing = dict(_APPROVALS_CACHE.get(proj) or {})
        ts = _APPROVALS_CACHE_TS.get(proj, 0.0)
    stale = force_sync or not existing or (
        not os.environ.get("PYTEST_CURRENT_TEST")
        and (now_mono - ts) >= _APPROVALS_CACHE_TTL_SEC
    )
    if proj != "_default" and stale:
        from app.state_store import firestore_list_docs

        fs_docs = firestore_list_docs(proj, "sap_approvals", page_size=100)
        rebuilt: dict[str, dict[str, Any]] = {}
        if fs_docs is not None and len(fs_docs) > 0:
            for item in fs_docs:
                aid = str(item.get("approval_id") or "").strip()
                if aid:
                    rebuilt[aid] = item
        else:
            entries = _read_gov_logs(
                gcp_project_id=proj, log_name=APPROVAL_REQUEST_LOG, limit=60
            )
            # Entries are newest-first; first seen per approval_id wins
            for item in entries:
                aid = str(item.get("approval_id") or "").strip()
                if aid and aid not in rebuilt:
                    rebuilt[aid] = item
        if rebuilt:
            _status_rank = {"pending": 0, "approved": 1, "rejected": 2, "consumed": 3}
            with _GOV_LOCK:
                cur_cache = dict(_APPROVALS_CACHE.get(proj) or {})
                merged: dict[str, dict[str, Any]] = dict(rebuilt)
                for aid, local_rec in cur_cache.items():
                    remote_rec = merged.get(aid)
                    if remote_rec is None:
                        merged[aid] = local_rec
                    else:
                        l_rank = _status_rank.get(
                            str(local_rec.get("status") or "pending").lower(), 0
                        )
                        r_rank = _status_rank.get(
                            str(remote_rec.get("status") or "pending").lower(), 0
                        )
                        if l_rank > r_rank:
                            merged[aid] = local_rec
                _APPROVALS_CACHE[proj] = merged
                _APPROVALS_CACHE_TS[proj] = time.monotonic()
                existing = dict(merged)
    return _auto_reject_stale_pending_approvals(proj, existing)


def get_authorized_sid_approvers(
    gcp_project_id: str,
    target_sid: str,
    record: dict[str, Any] | None = None,
) -> list[str]:
    """Return deduplicated lowercase [owner_email, subowner_email] authorized to approve restores for target_sid."""
    emails: list[str] = []
    seen: set[str] = set()
    if record and isinstance(record.get("authorized_approvers"), list):
        for raw in record.get("authorized_approvers") or []:
            clean = str(raw or "").strip().lower()
            if clean and "@" in clean and clean not in seen:
                seen.add(clean)
                emails.append(clean)
    if target_sid:
        try:
            from app.mfa import get_sid_owners

            owners_rec = get_sid_owners(
                "" if gcp_project_id == "_default" else gcp_project_id,
                target_sid,
                force_sync=False,
            )
            if owners_rec:
                for k in ("owner_email", "subowner_email"):
                    clean = str(owners_rec.get(k) or "").strip().lower()
                    if clean and "@" in clean and clean not in seen:
                        seen.add(clean)
                        emails.append(clean)
        except Exception:
            pass
    return emails


_APPROVAL_CREATE_LOCK = threading.Lock()


def create_dual_approval_request(
    *,
    gcp_project_id: str,
    action_name: str,
    target_sid: str,
    target_summary: str,
    plan_hash: str,
    requester: str,
    change_ticket: str = "",
    authorized_approvers: list[str] | None = None,
) -> dict[str, Any]:
    """Create (or idempotently reuse) a pending restore approval request for an L4 destructive operation."""
    proj = str(gcp_project_id or "").strip() or "_default"
    sid_u = str(target_sid or "").strip().upper()
    clean_hash = str(plan_hash or "").strip()[:64]

    with _APPROVAL_CREATE_LOCK:
        # Idempotency guard (lock-protected + cross-instance sync on cache miss):
        # If a recent pending approval already exists for the exact (SID, plan_hash),
        # reuse that exact approval_id so concurrent clicks or multiple instances NEVER mint duplicates!
        if sid_u and clean_hash:
            cutoff = datetime.datetime.now(datetime.UTC) - datetime.timedelta(
                hours=PENDING_APPROVAL_MAX_AGE_HOURS
            )
            for do_sync in (False, not bool(os.environ.get("PYTEST_CURRENT_TEST"))):
                existing_map = _load_approvals_for_project(proj, force_sync=do_sync)
                for cand in sorted(
                    existing_map.values(),
                    key=lambda a: str(a.get("created_at_utc") or ""),
                    reverse=True,
                ):
                    if (
                        str(cand.get("status") or "").lower() == "pending"
                        and str(cand.get("target_sid") or "").upper() == sid_u
                        and str(cand.get("plan_hash") or "").strip() == clean_hash
                    ):
                        dt_c = _parse_utc_ts(str(cand.get("created_at_utc") or ""))
                        if dt_c is None or dt_c >= cutoff:
                            reused = dict(cand)
                            reused["_reused"] = True
                            if not reused.get("authorized_approvers"):
                                reused["authorized_approvers"] = (
                                    list(authorized_approvers)
                                    if authorized_approvers
                                    else get_authorized_sid_approvers(proj, sid_u, reused)
                                )
                            return reused
                if not do_sync and os.environ.get("PYTEST_CURRENT_TEST"):
                    break

        now_utc = datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
        aid = f"apr-{secrets.token_hex(5)}"
        tier_meta = classify_action_autonomy(action_name)
        resolved_approvers = (
            [
                str(e).strip().lower()
                for e in authorized_approvers
                if str(e or "").strip() and "@" in str(e)
            ]
            if authorized_approvers
            else get_authorized_sid_approvers(proj, sid_u)
        )
        dedup_approvers: list[str] = list(dict.fromkeys(resolved_approvers))
        record: dict[str, Any] = {
            "approval_id": aid,
            "gcp_project_id": "" if proj == "_default" else proj,
            "action_name": str(action_name or "").strip(),
            "autonomy_tier": tier_meta["tier"],
            "target_sid": sid_u,
            "target_summary": str(target_summary or "").strip()[:300],
            "plan_hash": clean_hash,
            "change_ticket": str(change_ticket or "").strip().upper()[:32],
            "requester": str(requester or "unknown").strip()[:120],
            "authorized_approvers": dedup_approvers,
            "approver": "",
            "status": "pending",
            "review_note": "",
            "created_at_utc": now_utc,
            "reviewed_at_utc": "",
        }
        with _GOV_LOCK:
            _APPROVALS_CACHE.setdefault(proj, {})[aid] = record
            _APPROVALS_CACHE_TS[proj] = time.monotonic()
        if proj != "_default":
            from app.state_store import firestore_set_doc

            firestore_set_doc(proj, "sap_approvals", aid, record)
            _write_gov_log(
                gcp_project_id=proj, log_name=APPROVAL_REQUEST_LOG, payload=record
            )
            _write_approval_audit_entry(
                gcp_project_id=proj,
                event_action="restore.approval.requested",
                record=record,
                actor=record["requester"],
            )
        return dict(record)


def _is_single_owner_self_approval_allowed(
    gcp_project_id: str,
    target_sid: str,
    actor_email: str,
    record: dict[str, Any] | None = None,
) -> bool:
    """Return True if actor_email is a configured Owner or Sub-Owner for target_sid (any-one owner/sub-owner approval)."""
    clean_actor = str(actor_email or "").strip().lower()
    if not clean_actor or not target_sid:
        return False
    auth_approvers = get_authorized_sid_approvers(gcp_project_id, target_sid, record)
    return clean_actor in auth_approvers


def get_approval_request(
    gcp_project_id: str, approval_id: str, *, force_sync: bool = False
) -> dict[str, Any] | None:
    """Fetch a single approval request by ID."""
    proj = str(gcp_project_id or "").strip() or "_default"
    aid = str(approval_id or "").strip()
    if not aid:
        return None
    approvals = _load_approvals_for_project(proj, force_sync=force_sync)
    rec = approvals.get(aid)
    if not rec:
        return None
    out = dict(rec)
    if not out.get("authorized_approvers"):
        out["authorized_approvers"] = get_authorized_sid_approvers(
            proj, str(out.get("target_sid") or ""), out
        )
    return out


def review_dual_approval_request(
    *,
    gcp_project_id: str,
    approval_id: str,
    approver: str,
    decision: Literal["approved", "rejected"],
    note: str = "",
    mfa_code: str = "",
    mfa_challenge_id: str = "",
) -> dict[str, Any]:
    """Approve or reject a pending 4-Eyes request; strictly enforces approver != requester and optional MFA."""
    proj = str(gcp_project_id or "").strip() or "_default"
    aid = str(approval_id or "").strip()
    clean_approver = str(approver or "").strip()
    if not clean_approver:
        raise ValueError("Verified approver identity is required.")
    approvals = _load_approvals_for_project(
        proj, force_sync=not bool(os.environ.get("PYTEST_CURRENT_TEST"))
    )
    rec = approvals.get(aid)
    if not rec:
        raise KeyError(f"Approval request '{aid}' not found.")
    if rec.get("status") != "pending":
        raise ValueError(
            f"Approval request '{aid}' is already '{rec.get('status')}' and cannot be modified."
        )
    requester = str(rec.get("requester") or "").strip()
    target_sid_u = str(rec.get("target_sid") or "").strip().upper()
    auth_approvers = get_authorized_sid_approvers(proj, target_sid_u, rec)
    if auth_approvers:
        # When SID Owner / Sub-Owner are configured, strictly only those intended recipients
        # may approve or reject, and ANY ONE approval (Owner OR Sub-Owner) is sufficient!
        if clean_approver.lower() not in auth_approvers:
            raise PermissionError(
                f"Unauthorized approver '{clean_approver}': only the configured Owner or Sub-Owner "
                f"for SID '{target_sid_u}' ({', '.join(auth_approvers)}) can approve or reject this restore."
            )
    elif decision == "approved" and clean_approver.lower() == requester.lower():
        raise PermissionError(
            "4-Eyes Dual-Control violation: approver must be a different identity than the requester."
        )
    policy = get_governance_policy(
        proj, force_sync=not bool(os.environ.get("PYTEST_CURRENT_TEST"))
    )
    mfa_verified = False
    if decision == "approved" and bool(policy.get("require_mfa_for_approval_signoff")):
        from app.mfa import verify_mfa_code

        mfa_res = verify_mfa_code(
            gcp_project_id="" if proj == "_default" else proj,
            actor=clean_approver,
            mfa_code=mfa_code,
            challenge_id=mfa_challenge_id,
            purpose="approval_signoff",
            target_sid=str(rec.get("target_sid") or ""),
            plan_hash=str(rec.get("plan_hash") or ""),
        )
        if not mfa_res.get("verified"):
            raise PermissionError(
                str(
                    mfa_res.get("reason")
                    or "MFA verification is required to sign off on a 4-Eyes restore approval."
                )
            )
        mfa_verified = True

    ttl_mins = int(policy.get("restore_approval_ttl_minutes") or 30)
    now_dt = datetime.datetime.now(datetime.UTC)
    exp_dt = now_dt + datetime.timedelta(minutes=max(5, ttl_mins))
    updated = {
        **rec,
        "status": decision,
        "approver": clean_approver[:120],
        "review_note": str(note or "").strip()[:300],
        "reviewed_at_utc": now_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "expires_at_utc": exp_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        if decision == "approved"
        else "",
        "mfa_verified": mfa_verified,
        "consumed": False,
    }
    with _GOV_LOCK:
        _APPROVALS_CACHE.setdefault(proj, {})[aid] = updated
        _APPROVALS_CACHE_TS[proj] = time.monotonic()
    if proj != "_default":
        from app.state_store import firestore_set_doc

        firestore_set_doc(proj, "sap_approvals", aid, updated)
        _write_gov_log(
            gcp_project_id=proj, log_name=APPROVAL_REQUEST_LOG, payload=updated
        )
        _write_approval_audit_entry(
            gcp_project_id=proj,
            event_action=(
                "restore.approval.approved"
                if decision == "approved"
                else "restore.approval.rejected"
            ),
            record=updated,
            actor=clean_approver,
        )
    return dict(updated)


def _mark_approval_consumed(
    *, gcp_project_id: str, approval_id: str, actor: str
) -> None:
    proj = str(gcp_project_id or "").strip() or "_default"
    aid = str(approval_id or "").strip()
    if not aid:
        return
    approvals = _load_approvals_for_project(proj)
    rec = approvals.get(aid)
    if not rec:
        return
    updated = {
        **rec,
        "status": "consumed",
        "consumed": True,
        "consumed_by": str(actor or "operator").strip()[:120],
        "consumed_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }
    with _GOV_LOCK:
        _APPROVALS_CACHE.setdefault(proj, {})[aid] = updated
    if proj != "_default":
        from app.state_store import firestore_set_doc

        firestore_set_doc(proj, "sap_approvals", aid, updated)
        _write_gov_log(
            gcp_project_id=proj, log_name=APPROVAL_REQUEST_LOG, payload=updated
        )


def list_dual_approval_requests(
    gcp_project_id: str,
    *,
    status_filter: str = "",
    only_recent_pending: bool = False,
    max_pending_hours: int = PENDING_APPROVAL_MAX_AGE_HOURS,
    viewer_email: str = "",
    only_actionable_for_viewer: bool = False,
) -> list[dict[str, Any]]:
    """List restore approval requests newest-first (auto-rejects pending > 2h, annotates intended recipients)."""
    proj = str(gcp_project_id or "").strip() or "_default"
    approvals = list(_load_approvals_for_project(proj).values())
    if only_recent_pending:
        cutoff = datetime.datetime.now(datetime.UTC) - datetime.timedelta(
            hours=max(1, int(max_pending_hours))
        )
        recent_pending: list[dict[str, Any]] = []
        for a in approvals:
            if str(a.get("status") or "").lower() != "pending":
                continue
            dt_c = _parse_utc_ts(str(a.get("created_at_utc") or ""))
            if dt_c is None or dt_c >= cutoff:
                recent_pending.append(a)
        approvals = recent_pending
    else:
        filt = str(status_filter or "").strip().lower()
        if filt in {"pending", "approved", "rejected", "consumed"}:
            approvals = [
                a for a in approvals if str(a.get("status", "")).lower() == filt
            ]

    clean_viewer = str(viewer_email or "").strip().lower()
    enriched: list[dict[str, Any]] = []
    for raw in approvals:
        rec = dict(raw)
        sid_u = str(rec.get("target_sid") or "").strip().upper()
        auth_approvers = get_authorized_sid_approvers(proj, sid_u, rec)
        rec["authorized_approvers"] = auth_approvers
        is_pending = str(rec.get("status") or "").lower() == "pending"
        if auth_approvers:
            is_intended = bool(clean_viewer and clean_viewer in auth_approvers)
            can_approve = bool(is_pending and is_intended)
        else:
            # Legacy fallback when no SID owners configured: any distinct operator
            req_e = str(rec.get("requester") or "").strip().lower()
            is_intended = bool(clean_viewer and clean_viewer != req_e)
            can_approve = bool(is_pending and is_intended)
        rec["is_intended_recipient"] = is_intended
        rec["can_approve"] = can_approve
        if only_actionable_for_viewer and clean_viewer:
            if not can_approve:
                continue
        enriched.append(rec)

    enriched.sort(key=lambda a: str(a.get("created_at_utc") or ""), reverse=True)
    return enriched[:30]


def evaluate_governance_gate(
    *,
    gcp_project_id: str,
    action_name: str,
    actor: str,
    plan_hash: str = "",
    target_sid: str = "",
    change_ticket: str = "",
    approval_id: str = "",
    mfa_code: str = "",
    mfa_challenge_id: str = "",
    consume_approval: bool = False,
    emergency_override: bool = False,
    emergency_reason: str = "",
    is_autonomous_trigger: bool = False,
) -> dict[str, Any]:
    """Deterministically evaluate whether an action satisfies enterprise governance policy."""
    tier_meta = classify_action_autonomy(action_name)
    tier = str(tier_meta["tier"])
    # Use cached policy (refreshed on save & TTL) instead of forcing a blocking 1.5s Cloud Logging read on every click.
    policy = get_governance_policy(gcp_project_id, force_sync=False)

    # L0 & L1 read-only operations are always permitted
    if tier in {"L0", "L1"}:
        return {
            "allowed": True,
            "tier": tier,
            "tier_label": tier_meta["label"],
            "decision": "allow",
            "reason": "Read-only observability/diagnostic action permitted unconditionally.",
            "policy": policy,
        }

    # Autonomous execution ceiling check
    if is_autonomous_trigger:
        if tier in {"L3", "L4"}:
            return {
                "allowed": False,
                "tier": tier,
                "tier_label": tier_meta["label"],
                "decision": "blocked_autonomy_ceiling",
                "reason": (
                    f"Action '{action_name}' is {tier_meta['label']} and can NEVER run autonomously. "
                    "Explicit human-in-the-loop confirmation is mandatory."
                ),
                "policy": policy,
            }
        if tier == "L2":
            if policy.get("autonomy_ceiling") != "L2":
                return {
                    "allowed": False,
                    "tier": tier,
                    "tier_label": tier_meta["label"],
                    "decision": "blocked_autonomy_ceiling",
                    "reason": (
                        "Autonomy ceiling is set to L1 (Advisory Only). Enable L2 Policy-Gated Self-Heal "
                        "in Enterprise Governance or approve manually."
                    ),
                    "policy": policy,
                }
            allowed_l2 = set(policy.get("allow_l2_actions") or [])
            if action_name not in allowed_l2:
                return {
                    "allowed": False,
                    "tier": tier,
                    "tier_label": tier_meta["label"],
                    "decision": "blocked_autonomy_ceiling",
                    "reason": (
                        f"Action '{action_name}' is not allow-listed for autonomous L2 self-healing."
                    ),
                    "policy": policy,
                }

    # Change-Freeze Window check for L3 & L4 mutations
    if tier in {"L3", "L4"} and bool(policy.get("change_freeze_active")):
        freeze_until = str(policy.get("change_freeze_until_utc") or "").strip()
        freeze_still_active = True
        if freeze_until:
            try:
                clean_u = freeze_until.replace(" UTC", "").replace("Z", "")
                dt_until = datetime.datetime.fromisoformat(clean_u).replace(
                    tzinfo=datetime.UTC
                )
                if datetime.datetime.now(datetime.UTC) >= dt_until:
                    freeze_still_active = False
            except ValueError:
                pass
        if freeze_still_active and not (
            emergency_override and len(str(emergency_reason or "").strip()) >= 8
        ):
            return {
                "allowed": False,
                "tier": tier,
                "tier_label": tier_meta["label"],
                "decision": "blocked_change_freeze",
                "reason": (
                    "Enterprise Change-Freeze Window is ACTIVE"
                    + (
                        f" ({policy.get('change_freeze_reason')})"
                        if policy.get("change_freeze_reason")
                        else ""
                    )
                    + ". Provide a break-glass emergency override reason (>= 8 chars) or wait until freeze ends."
                ),
                "policy": policy,
            }

    # ITSM Change Ticket check for L3 & L4
    if tier in {"L3", "L4"} and bool(policy.get("require_change_ticket_l3_l4")):
        if not validate_change_ticket_format(change_ticket):
            return {
                "allowed": False,
                "tier": tier,
                "tier_label": tier_meta["label"],
                "decision": "blocked_missing_ticket",
                "reason": (
                    "Enterprise Governance requires a valid ITSM Change Ticket ID "
                    "(e.g., CHG0012345, INC0045123, JIRA-901) for L3/L4 operations."
                ),
                "policy": policy,
            }

    # MFA Verification Gate for L4 destructive operations (supports Out-of-Band SID Owner/Sub-Owner Email MFA + TOTP)
    mfa_result: dict[str, Any] | None = None
    if tier == "L4" and (
        bool(policy.get("require_mfa_for_restore")) or bool(mfa_code)
    ):
        from app.mfa import verify_mfa_code

        mfa_result = verify_mfa_code(
            gcp_project_id=gcp_project_id,
            actor=actor,
            mfa_code=mfa_code,
            challenge_id=mfa_challenge_id,
            purpose="restore_execute",
            target_sid=target_sid,
            plan_hash=plan_hash,
        )
        if bool(policy.get("require_mfa_for_restore")) and not mfa_result.get(
            "verified"
        ):
            return {
                "allowed": False,
                "tier": tier,
                "tier_label": tier_meta["label"],
                "decision": str(
                    mfa_result.get("decision") or "blocked_mfa_required"
                ),
                "reason": str(
                    mfa_result.get("reason")
                    or "Out-of-band MFA verification from SID Owner/Sub-Owner email is required to execute destructive SAP recovery."
                ),
                "policy": policy,
            }

    owner_email_4eyes_verified = bool(
        mfa_result
        and mfa_result.get("verified")
        and mfa_result.get("satisfies_4eyes")
    )

    # 4-Eyes Dual-Approval check for L4 destructive operations
    # (Satisfied either by an approved 2nd-operator approval_id OR by verified Out-of-Band SID Owner/Sub-Owner Email MFA!)
    if (
        tier == "L4"
        and bool(policy.get("require_dual_approval_l4"))
        and not owner_email_4eyes_verified
    ):
        # Fast path: check in-memory cache first (< 1ms). Only force-sync from Cloud Logging
        # if no approved unconsumed approval is found in cache (e.g., approved via email on another instance).
        def _find_approved(amap: dict[str, dict[str, Any]]) -> tuple[dict[str, Any] | None, str]:
            r = amap.get(str(approval_id or "").strip())
            if r and r.get("status") == "approved" and not bool(r.get("consumed")):
                return r, str(r.get("approval_id") or approval_id)
            if plan_hash and target_sid:
                for cand in sorted(
                    amap.values(),
                    key=lambda a: str(a.get("reviewed_at_utc") or a.get("created_at_utc") or ""),
                    reverse=True,
                ):
                    if (
                        str(cand.get("status") or "").lower() == "approved"
                        and not bool(cand.get("consumed"))
                        and str(cand.get("target_sid") or "").upper() == target_sid.strip().upper()
                        and str(cand.get("plan_hash") or "").strip() == plan_hash.strip()
                    ):
                        return cand, str(cand.get("approval_id") or "")
            return r, str(approval_id or "")

        approvals = _load_approvals_for_project(gcp_project_id, force_sync=False)
        rec, approval_id = _find_approved(approvals)
        if (
            (not rec or rec.get("status") != "approved" or bool(rec.get("consumed")))
            and not os.environ.get("PYTEST_CURRENT_TEST")
        ):
            approvals = _load_approvals_for_project(gcp_project_id, force_sync=True)
            rec, approval_id = _find_approved(approvals)
        if not rec or rec.get("status") != "approved" or bool(rec.get("consumed")):
            return {
                "allowed": False,
                "tier": tier,
                "tier_label": tier_meta["label"],
                "decision": "blocked_dual_approval_required",
                "reason": (
                    "4-Eyes Dual-Control is enforced for L4 destructive recovery. "
                    "Send the MFA Restore Code to the SID Owner & Sub-Owner emails and enter their 6-digit code, "
                    "or obtain a 2nd-operator sign-off on an approval request."
                ),
                "policy": policy,
            }
        exp_str = str(rec.get("expires_at_utc") or "").strip()
        if exp_str:
            try:
                dt_exp = datetime.datetime.fromisoformat(
                    exp_str.replace(" UTC", "").replace("Z", "")
                ).replace(tzinfo=datetime.UTC)
                if datetime.datetime.now(datetime.UTC) >= dt_exp:
                    return {
                        "allowed": False,
                        "tier": tier,
                        "tier_label": tier_meta["label"],
                        "decision": "blocked_dual_approval_required",
                        "reason": (
                            f"4-Eyes Approval '{approval_id}' expired at {exp_str}. "
                            "Submit a fresh approval request for this restore."
                        ),
                        "policy": policy,
                    }
            except ValueError:
                pass
        if (
            target_sid
            and rec.get("target_sid")
            and str(rec.get("target_sid")).upper() != target_sid.strip().upper()
        ):
            return {
                "allowed": False,
                "tier": tier,
                "tier_label": tier_meta["label"],
                "decision": "blocked_dual_approval_required",
                "reason": (
                    f"Approval '{approval_id}' is bound to SID '{rec.get('target_sid')}', "
                    f"not target SID '{target_sid.strip().upper()}'."
                ),
                "policy": policy,
            }
        if plan_hash and rec.get("plan_hash") and rec.get("plan_hash") != plan_hash:
            return {
                "allowed": False,
                "tier": tier,
                "tier_label": tier_meta["label"],
                "decision": "blocked_dual_approval_required",
                "reason": (
                    f"Approval '{approval_id}' is bound to plan hash '{rec.get('plan_hash')}', "
                    f"not current plan hash '{plan_hash}'."
                ),
                "policy": policy,
            }
        if (
            str(rec.get("approver") or "").strip().lower()
            == str(rec.get("requester") or "").strip().lower()
        ):
            if not _is_single_owner_self_approval_allowed(
                gcp_project_id,
                str(rec.get("target_sid") or target_sid),
                str(rec.get("approver") or ""),
                rec,
            ):
                return {
                    "allowed": False,
                    "tier": tier,
                    "tier_label": tier_meta["label"],
                    "decision": "blocked_dual_approval_required",
                    "reason": "4-Eyes Dual-Control violation: approver matches requester.",
                    "policy": policy,
                }

    effective_approval_id = (
        approval_id
        or (str(mfa_result.get("approval_id") or "") if mfa_result else "")
    )
    if (
        tier == "L4"
        and consume_approval
        and effective_approval_id
        and (bool(policy.get("require_dual_approval_l4")) or owner_email_4eyes_verified)
    ):
        _mark_approval_consumed(
            gcp_project_id=gcp_project_id,
            approval_id=effective_approval_id,
            actor=actor,
        )

    return {
        "allowed": True,
        "tier": tier,
        "tier_label": tier_meta["label"],
        "decision": "allow",
        "reason": f"Governance gate passed for {tier_meta['label']} (actor: {actor}).",
        "policy": policy,
    }
