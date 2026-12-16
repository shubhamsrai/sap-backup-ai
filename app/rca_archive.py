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

"""Durable Cloud Logging archival & similarity memory for Failure RCA investigations.

Persists scrubbed structured RCA records (verified root cause, verification probe
outcomes, causal timeline, ranked hypotheses, resolution notes, and Zero-SSH actions
taken) to Cloud Logging (`sap_rca_archives`) with an in-memory fallback ring for
instant read-after-write visibility and offline testing.
"""

from __future__ import annotations

import datetime
import logging
import os
import re
import secrets
import threading
from collections import deque
from typing import Any

from app.audit_log import sanitize_audit_value
from app.models import PROJECT_ID_RE, SID_RE

RCA_ARCHIVE_SCHEMA_VERSION = "1.0-rca-archive"
DEFAULT_RCA_ARCHIVE_LOG = "sap_rca_archives"
_LOG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_TOKEN_RE = re.compile(r"[a-z0-9_]{3,32}")
_VALID_RESOLUTION_STATUSES = frozenset({"open", "mitigated", "resolved", "intentional"})
_STOP_WORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "was",
        "were",
        "are",
        "has",
        "have",
        "not",
        "but",
        "into",
        "over",
        "after",
        "before",
        "backup",
        "failed",
        "error",
        "sap",
        "utc",
    }
)

logger = logging.getLogger("sap_rca_archives")

_RCA_ARCHIVE_LOCK = threading.Lock()
_RECENT_RCA_ARCHIVES: deque[dict[str, Any]] = deque(maxlen=120)


def rca_archive_log_name() -> str:
    raw = os.environ.get("SAP_BACKUP_RCA_ARCHIVE_LOG_NAME", "").strip()
    if raw and _LOG_NAME_RE.match(raw):
        return raw
    return DEFAULT_RCA_ARCHIVE_LOG


def reset_in_memory_rca_archives() -> None:
    """Clear the in-memory ring (for isolated unit tests)."""
    with _RCA_ARCHIVE_LOCK:
        _RECENT_RCA_ARCHIVES.clear()


def _extract_keywords(*parts: str) -> list[str]:
    tokens: set[str] = set()
    for part in parts:
        for tok in _TOKEN_RE.findall((part or "").lower()):
            if tok not in _STOP_WORDS and not tok.isdigit():
                tokens.add(tok)
    return sorted(tokens)[:40]


def _scrub_list_of_dicts(
    items: list[Any] | None, *, max_items: int = 20
) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for raw in (items or [])[:max_items]:
        if isinstance(raw, dict):
            safe = sanitize_audit_value(raw)
            if isinstance(safe, dict):
                cleaned.append(safe)
    return cleaned


def _write_rca_archive_to_cloud_logging(
    *, gcp_project_id: str, record: dict[str, Any], timeout_s: int = 12
) -> bool:
    proj = gcp_project_id.strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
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
        sev_raw = str(record.get("severity") or "HIGH").upper()
        log_sev = (
            "ERROR"
            if sev_raw in {"CRITICAL", "HIGH"}
            else ("WARNING" if sev_raw == "MEDIUM" else "NOTICE")
        )
        entry = {
            "logName": f"projects/{proj}/logs/{rca_archive_log_name()}",
            "resource": resource,
            "severity": log_sev,
            "labels": {
                "sap_rca_archive_id": str(record.get("archive_id") or "")[:64],
                "sap_sid": str(record.get("sid") or "")[:16],
                "sap_engine": str(record.get("engine_id") or "hana")[:32],
                "sap_rca_category": str(record.get("root_cause_category") or "")[:64],
                "sap_rca_resolution": str(
                    record.get("resolution_status") or "resolved"
                )[:32],
                "sap_audit_actor": str(record.get("archived_by") or "anonymous")[:128],
                "sap_audit_id": str(record.get("audit_id") or "")[:64],
            },
            "jsonPayload": record,
        }
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:write",
            json={"entries": [entry]},
            timeout=timeout_s,
        )
        return resp.status_code == 200
    except Exception as exc:
        logger.warning(
            "Cloud Logging RCA archive write fallback (%s)", type(exc).__name__
        )
        return False


def save_rca_archive(
    *,
    gcp_project_id: str,
    sid: str,
    database: str = "",
    engine_id: str = "hana",
    database_type: str = "SAP HANA",
    backup_type: str = "backint_full",
    backup_id: str = "",
    primary_node: str = "",
    failed_at_utc: str = "",
    root_cause_category: str = "UNKNOWN_BACKUP_FAILURE",
    severity: str = "HIGH",
    confidence_pct: int = 80,
    retry_verdict: str = "FIX_PREREQ_FIRST",
    summary: str = "",
    resolution_status: str = "resolved",
    resolution_note: str = "",
    action_taken: str = "",
    archived_by: str = "",
    archived_by_role: str = "",
    audit_id: str = "",
    verification_probes: list[dict[str, Any]] | None = None,
    causal_timeline: list[dict[str, Any]] | None = None,
    hypotheses: list[dict[str, Any]] | None = None,
    recommended_actions: list[dict[str, Any]] | None = None,
    evidence_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Persist one scrubbed, structured Failure RCA record to Cloud Logging (`sap_rca_archives`)."""
    proj = gcp_project_id.strip()
    if proj and not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid gcp_project_id '{gcp_project_id}'.")
    sid_u = sid.strip().upper()
    if not sid_u or not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")

    res_status = resolution_status.strip().lower() or "resolved"
    if res_status not in _VALID_RESOLUTION_STATUSES:
        raise ValueError(
            f"Invalid resolution_status '{resolution_status}'; expected one of {sorted(_VALID_RESOLUTION_STATUSES)}."
        )

    db_u = (database or sid_u).strip().upper()[:64]
    cat_u = re.sub(r"[^A-Z0-9_]", "_", root_cause_category.strip().upper())[:64]
    if not cat_u:
        cat_u = "UNKNOWN_BACKUP_FAILURE"
    sev_u = severity.strip().upper()
    if sev_u not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        sev_u = "HIGH"
    conf = max(0, min(100, int(confidence_pct)))

    now_dt = datetime.datetime.now(datetime.UTC)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    archive_id = (
        f"rca-{sid_u.lower()}-{now_dt.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3)}"
    )

    clean_summary = str(sanitize_audit_value(summary.strip(), max_str_len=1200))
    clean_note = str(sanitize_audit_value(resolution_note.strip(), max_str_len=800))
    clean_action = str(sanitize_audit_value(action_taken.strip(), max_str_len=300))
    clean_ev = _scrub_list_of_dicts(evidence_items, max_items=15)
    ev_blob = " ".join(str(e.get("line") or "") for e in clean_ev)
    keywords = _extract_keywords(
        cat_u,
        engine_id,
        backup_type,
        clean_summary,
        clean_note,
        clean_action,
        ev_blob,
    )

    record: dict[str, Any] = {
        "schema_version": RCA_ARCHIVE_SCHEMA_VERSION,
        "archive_id": archive_id,
        "archived_at_utc": now_iso,
        "gcp_project_id": proj,
        "sid": sid_u,
        "database": db_u,
        "engine_id": (engine_id or "hana").strip().lower()[:32],
        "database_type": str(sanitize_audit_value(database_type or "SAP HANA"))[:64],
        "backup_type": (backup_type or "unknown").strip().lower()[:40],
        "backup_id": backup_id.strip()[:64],
        "primary_node": primary_node.strip().lower()[:64],
        "failed_at_utc": failed_at_utc.strip()[:64],
        "root_cause_category": cat_u,
        "severity": sev_u,
        "confidence_pct": conf,
        "retry_verdict": retry_verdict.strip().upper()[:40],
        "summary": clean_summary,
        "resolution_status": res_status,
        "resolution_note": clean_note,
        "action_taken": clean_action,
        "archived_by": (archived_by or "operator").strip().lower()[:128],
        "archived_by_role": (archived_by_role or "operator").strip().lower()[:32],
        "audit_id": audit_id.strip()[:64],
        "verification_probes": _scrub_list_of_dicts(verification_probes, max_items=10),
        "causal_timeline": _scrub_list_of_dicts(causal_timeline, max_items=10),
        "hypotheses": _scrub_list_of_dicts(hypotheses, max_items=6),
        "recommended_actions": _scrub_list_of_dicts(recommended_actions, max_items=8),
        "evidence_items": clean_ev,
        "keywords": keywords,
    }

    persisted = _write_rca_archive_to_cloud_logging(gcp_project_id=proj, record=record)
    with _RCA_ARCHIVE_LOCK:
        # Replace prior in-memory entry for identical (project, sid, database, backup_id) if backup_id is set
        if record["backup_id"]:
            for idx, existing in enumerate(_RECENT_RCA_ARCHIVES):
                if (
                    existing.get("gcp_project_id") == proj
                    and existing.get("sid") == sid_u
                    and existing.get("database") == db_u
                    and existing.get("backup_id") == record["backup_id"]
                ):
                    record["archive_id"] = str(existing.get("archive_id") or archive_id)
                    _RECENT_RCA_ARCHIVES[idx] = record
                    break
            else:
                _RECENT_RCA_ARCHIVES.appendleft(record)
        else:
            _RECENT_RCA_ARCHIVES.appendleft(record)

    return {
        "status": "archived",
        "persisted_to_cloud_logging": persisted,
        "log_name": f"projects/{proj}/logs/{rca_archive_log_name()}"
        if proj
        else rca_archive_log_name(),
        "archive": record,
    }


def fetch_rca_archives(
    *,
    gcp_project_id: str = "",
    sid: str = "",
    resolution_status: str = "",
    lookback_days: int = 90,
    limit: int = 40,
    timeout_s: int = 12,
) -> dict[str, Any]:
    """Fetch archived Failure RCA records from Cloud Logging merged with in-memory ring."""
    proj = gcp_project_id.strip()
    if proj and not PROJECT_ID_RE.match(proj):
        raise ValueError(f"Invalid gcp_project_id '{gcp_project_id}'.")
    sid_u = sid.strip().upper()
    if sid_u and not SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    res_f = resolution_status.strip().lower()
    if res_f and res_f not in _VALID_RESOLUTION_STATUSES:
        res_f = ""
    days = max(1, min(365, int(lookback_days)))
    lim = max(1, min(100, int(limit)))

    merged: dict[str, dict[str, Any]] = {}
    cloud_queried = False
    cloud_error = ""

    if proj and not os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            from app.telemetry_hub import _get_authorized_session

            cutoff = (
                datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=days)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            filters = [
                f'logName="projects/{proj}/logs/{rca_archive_log_name()}"',
                f'timestamp>="{cutoff}"',
            ]
            if sid_u:
                filters.append(f'labels.sap_sid="{sid_u}"')
            if res_f:
                filters.append(f'labels.sap_rca_resolution="{res_f}"')

            session = _get_authorized_session()
            resp = session.post(
                "https://logging.googleapis.com/v2/entries:list",
                json={
                    "resourceNames": [f"projects/{proj}"],
                    "filter": " AND ".join(filters),
                    "orderBy": "timestamp desc",
                    "pageSize": lim,
                },
                timeout=timeout_s,
            )
            cloud_queried = True
            if resp.status_code == 200:
                for entry in resp.json().get("entries") or []:
                    pl = entry.get("jsonPayload")
                    if not isinstance(pl, dict):
                        continue
                    aid = str(pl.get("archive_id") or "").strip()
                    if not aid:
                        continue
                    # Keep newest entry per archive_id
                    if aid not in merged:
                        merged[aid] = dict(pl)
            else:
                cloud_error = f"HTTP {resp.status_code}"
        except Exception as exc:
            cloud_error = type(exc).__name__

    with _RCA_ARCHIVE_LOCK:
        for rec in _RECENT_RCA_ARCHIVES:
            if proj and rec.get("gcp_project_id") not in {proj, ""}:
                continue
            if sid_u and rec.get("sid") != sid_u:
                continue
            if res_f and rec.get("resolution_status") != res_f:
                continue
            aid = str(rec.get("archive_id") or "")
            if aid:
                merged[aid] = dict(rec)

    items = sorted(
        merged.values(),
        key=lambda r: str(r.get("archived_at_utc") or ""),
        reverse=True,
    )[:lim]
    log_id = rca_archive_log_name()
    return {
        "status": "success",
        "gcp_project_id": proj,
        "log_name": f"projects/{proj}/logs/{log_id}" if proj else log_id,
        "cloud_logging_queried": cloud_queried,
        "cloud_logging_warning": cloud_error,
        "count": len(items),
        "archives": items,
    }


def find_similar_rca_archives(
    *,
    failed_backup: dict[str, Any],
    gcp_project_id: str,
    limit: int = 3,
) -> list[dict[str, Any]]:
    """Score and return top matching past RCA archives for institutional memory."""
    res = fetch_rca_archives(
        gcp_project_id=gcp_project_id,
        lookback_days=180,
        limit=50,
    )
    archives = res.get("archives") or []
    if not archives:
        return []

    rca = failed_backup.get("rca") or {}
    cur_cat = str(rca.get("root_cause_category") or "").strip().upper()
    cur_eng = str(failed_backup.get("engine_id") or "hana").strip().lower()
    cur_btype = str(failed_backup.get("backup_type") or "").strip().lower()
    cur_bid = str(failed_backup.get("backup_id") or "").strip()
    cur_sid = str(failed_backup.get("sid") or "").strip().upper()
    cur_db = str(failed_backup.get("database") or "").strip().upper()
    cur_tokens = set(
        _extract_keywords(
            cur_cat,
            cur_eng,
            cur_btype,
            str(failed_backup.get("catalog_message") or ""),
            " ".join(
                str(x) for x in (failed_backup.get("hana_backup_log_excerpt") or [])[:5]
            ),
            " ".join(
                str(x)
                for x in (failed_backup.get("hana_backint_log_excerpt") or [])[:5]
            ),
            " ".join(
                str(x) for x in (failed_backup.get("agent_log_excerpt") or [])[:5]
            ),
        )
    )

    scored: list[tuple[int, dict[str, Any]]] = []
    for arch in archives:
        # Skip the exact same backup_id on the exact same DB
        if (
            cur_bid
            and arch.get("backup_id") == cur_bid
            and arch.get("sid") == cur_sid
            and arch.get("database") == cur_db
        ):
            continue
        score = 0
        arch_cat = str(arch.get("root_cause_category") or "").upper()
        arch_eng = str(arch.get("engine_id") or "hana").lower()
        arch_btype = str(arch.get("backup_type") or "").lower()
        if cur_cat and arch_cat == cur_cat and cur_cat != "UNKNOWN_BACKUP_FAILURE":
            score += 48
        if cur_eng and arch_eng == cur_eng:
            score += 14
        if cur_btype and arch_btype == cur_btype:
            score += 10
        if arch.get("sid") == cur_sid:
            score += 6

        arch_tokens = set(arch.get("keywords") or [])
        if cur_tokens and arch_tokens:
            inter = len(cur_tokens & arch_tokens)
            union = max(1, len(cur_tokens | arch_tokens))
            score += round((inter / union) * 28)

        similarity_pct = max(0, min(99, score))
        if similarity_pct >= 35:
            scored.append(
                (
                    similarity_pct,
                    {
                        "archive_id": arch.get("archive_id", ""),
                        "similarity_pct": similarity_pct,
                        "sid": arch.get("sid", ""),
                        "database": arch.get("database", ""),
                        "database_type": arch.get("database_type", "SAP HANA"),
                        "root_cause_category": arch_cat,
                        "archived_at_utc": arch.get("archived_at_utc", ""),
                        "resolution_status": arch.get("resolution_status", "resolved"),
                        "resolution_note": arch.get("resolution_note", ""),
                        "action_taken": arch.get("action_taken", ""),
                        "summary": arch.get("summary", ""),
                        "archived_by": arch.get("archived_by", ""),
                    },
                )
            )

    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [item for _, item in scored[: max(1, min(5, limit))]]


def build_incident_brief_markdown(
    *,
    failed_backup: dict[str, Any],
    investigation: dict[str, Any],
    verification_probes: list[dict[str, Any]] | None = None,
    evidence_items: list[dict[str, Any]] | None = None,
    similar_past_rcas: list[dict[str, Any]] | None = None,
) -> str:
    """Build a secret-scrubbed Markdown incident brief for ticket / CAB / postmortem export."""
    sid = str(failed_backup.get("sid") or "UNKNOWN").upper()
    db = str(failed_backup.get("database") or sid).upper()
    engine = str(failed_backup.get("database_type") or "SAP HANA")
    proj = str(failed_backup.get("gcp_project_id") or "")
    primary = str(failed_backup.get("primary_node") or "—")
    failed_at = str(failed_backup.get("start_time_utc") or "—")
    btype = str(failed_backup.get("backup_type") or "unknown")
    cat = str(investigation.get("root_cause_category") or "UNKNOWN_BACKUP_FAILURE")
    sev = str(investigation.get("severity") or "HIGH")
    conf = investigation.get("confidence_pct", 0)
    verdict = str(
        investigation.get("retry_verdict_label")
        or investigation.get("retry_verdict")
        or ""
    )
    summary = str(investigation.get("executive_summary") or "")
    rpo = str(investigation.get("rpo_pitr_impact") or "")

    is_restore = (
        str(failed_backup.get("incident_type") or "").strip().lower() == "restore"
        or bool(failed_backup.get("restore_job_id"))
        or btype.startswith("restore_")
    )
    title_kind = "Restore Failure" if is_restore else "Backup Failure"
    id_label = "Restore Job ID" if is_restore else "Backup Type / ID"
    id_val = (
        f"`{failed_backup.get('restore_job_id') or failed_backup.get('backup_id') or '—'}` (`{btype}`)"
        if is_restore
        else f"`{btype}` / `#{failed_backup.get('backup_id') or '—'}`"
    )

    lines = [
        f"# {title_kind} Incident Brief — {sid} / {db} ({engine})",
        "",
        f"- **GCP Project**: `{proj}`",
        f"- **Active Primary Node**: `{primary}`",
        *(
            [f"- **Secondary Node**: `{failed_backup.get('secondary_node')}`"]
            if is_restore and failed_backup.get("secondary_node")
            else []
        ),
        *(
            [f"- **Failed Stage**: `{failed_backup.get('failed_stage_title')}`"]
            if is_restore and failed_backup.get("failed_stage_title")
            else []
        ),
        f"- **{id_label}**: {id_val}",
        f"- **Failed At (UTC)**: `{failed_at}`",
        f"- **Root Cause Category**: `{cat}` (Severity: **{sev}**, AI Confidence: **{conf}%**)",
        f"- **Retry Verdict**: **{verdict}**",
        "",
        "## Executive Summary",
        summary or "No summary generated.",
        "",
    ]
    if rpo:
        lines.extend(
            [
                "## Recovery & HA Impact" if is_restore else "## RPO & PITR Impact",
                rpo,
                "",
            ]
        )

    probes = verification_probes or []
    if probes:
        lines.append("## Autonomous Read-Only Verification Checks")
        for p in probes:
            lines.append(
                f"- **[{str(p.get('status', 'ok')).upper()}] `{p.get('tool_name', '')}`**: {p.get('summary', '')}"
            )
        lines.append("")

    timeline = investigation.get("causal_timeline") or []
    if timeline:
        lines.append("## Causal Timeline")
        for step in timeline:
            ref = f" [{step['evidence_ref']}]" if step.get("evidence_ref") else ""
            lines.append(
                f"- `{step.get('timestamp_utc', '—')}` ({step.get('source', '')}): {step.get('event', '')}{ref}"
            )
        lines.append("")

    hyps = investigation.get("hypotheses") or []
    if hyps:
        lines.append("## Ranked Hypotheses")
        for h in hyps:
            lines.append(
                f"{h.get('rank', 1)}. **{h.get('title', '')}** — `{h.get('status', '')}` ({h.get('confidence_pct', 0)}%): {h.get('reasoning', '')}"
            )
        lines.append("")

    actions = investigation.get("recommended_actions") or []
    if actions:
        lines.append("## Recommended Remediation Actions (Zero-SSH Guardrailed)")
        for idx, act in enumerate(actions, start=1):
            lines.append(
                f"{idx}. **[{act.get('tier', '')}] {act.get('title', '')}** — {act.get('description', '')}"
            )
            cmd = str(act.get("safe_command_preview") or "").strip()
            if cmd:
                lines.append(f"   - Command: `{cmd}`")
        lines.append("")

    if similar_past_rcas:
        lines.append("## Similar Past Archived Incidents")
        for m in similar_past_rcas:
            lines.append(
                f"- `{m.get('archive_id', '')}` ({m.get('similarity_pct', 0)}% match, {m.get('sid', '')}/{m.get('database', '')}): "
                f"{m.get('resolution_note') or m.get('summary') or ''}"
            )
        lines.append("")

    if evidence_items:
        lines.append("## Correlated Evidence Excerpts (Secret-Redacted)")
        for ev in evidence_items[:8]:
            lines.append(
                f"- **[{ev.get('id', 'E')}]** `{ev.get('source', '')}` ({ev.get('timestamp_utc', '—')}): `{str(ev.get('line', ''))[:260]}`"
            )
        lines.append("")

    raw_md = "\n".join(lines).strip() + "\n"
    return str(sanitize_audit_value(raw_md, max_str_len=16000))
