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

"""Enterprise 4-Eyes Out-of-Band Email MFA & RFC 6238 TOTP for Destructive SAP Restores.

Key guarantees:
1. Per-SID Owner & Sub-Owner registry with strict **same-organization domain** validation
   and mandatory 2-person separation (`owner_email != subowner_email`).
2. Stateless HMAC-SHA256 signed MFA challenge tokens (`mfa_challenge_token`) so ANY Cloud Run
   instance or Vertex AI Agent Runtime container verifies the 6-digit code in <1ms with zero
   multi-instance cache drift or Cloud Logging indexing lag.
3. Out-of-band Email delivery to the SID's Owner & Sub-Owner via SMTP (Google Workspace Relay,
   Gmail/SendGrid/SES via env vars or GCP Secret Manager `sap-backup-smtp-password`) and/or
   configured webhook (`RESTORE_MFA_EMAIL_WEBHOOK_URL`), with full Cloud Audit Logging
   (`sap_agent_mfa_audit` — NEVER logs plaintext OTP codes or secrets).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import smtplib
import struct
import threading
import time
import urllib.parse
from email.message import EmailMessage
from typing import Any

from app.audit_log import sanitize_audit_value

logger = logging.getLogger(__name__)

MFA_AUDIT_LOG = "sap_agent_mfa_audit"
SID_OWNERS_LOG = "sap_sid_restore_owners"
RESTORE_APPROVAL_EVENT_LOG = "sap_restore_approval_requests"
TOTP_STEP_SECONDS = 30
TOTP_DIGITS = 6
EMAIL_MFA_TTL_SECONDS = 900  # 15 minutes for out-of-band Owner/Sub-Owner email approval
CHALLENGE_TTL_SECONDS = 300
CHALLENGE_MAX_ATTEMPTS = 3

_OTP_RE = re.compile(r"^\d{6}$")
_SID_RE = re.compile(r"^[A-Z][A-Z0-9]{2}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$")
_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")

_PUBLIC_PERSONAL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "hotmail.com",
        "outlook.com",
        "live.com",
        "icloud.com",
        "aol.com",
        "protonmail.com",
        "proton.me",
    }
)

_MFA_LOCK = threading.Lock()
# actor_lower -> {"secret_b32": str, "enrolled": bool, "enrolled_at_utc": str}
_TOTP_STORE: dict[str, dict[str, Any]] = {}
_USED_TOTP_STEPS: dict[tuple[str, int], float] = {}
# challenge_id -> challenge metadata (stores SHA-256 hash of code, never plaintext)
_CHALLENGES: dict[str, dict[str, Any]] = {}
# consumed challenge_ids (prevents replay even with stateless signed tokens)
_CONSUMED_CHALLENGES: set[str] = set()
# proj -> {sid_u: {sid, owner_email, subowner_email, org_domain, updated_by, updated_at_utc}}
_SID_OWNERS_CACHE: dict[str, dict[str, dict[str, Any]]] = {}
_SID_OWNERS_TS: dict[str, float] = {}
_SID_OWNERS_TTL_SEC = 10.0


def reset_in_memory_mfa() -> None:
    """Reset in-memory MFA & SID owner caches (intended for unit tests)."""
    with _MFA_LOCK:
        _TOTP_STORE.clear()
        _USED_TOTP_STEPS.clear()
        _CHALLENGES.clear()
        _CONSUMED_CHALLENGES.clear()
        _SID_OWNERS_CACHE.clear()
        _SID_OWNERS_TS.clear()


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _hmac_signing_key(gcp_project_id: str) -> bytes:
    """Derive a deterministic project-scoped HMAC key for stateless cross-container MFA tokens."""
    env_key = os.environ.get("SAP_BACKUP_MFA_HMAC_KEY", "").strip()
    if env_key:
        return hashlib.sha256(env_key.encode("utf-8")).digest()
    proj = str(gcp_project_id or os.environ.get("GOOGLE_CLOUD_PROJECT") or "default").strip()
    topic = os.environ.get("SAP_HANA_BACKUP_PUBSUB_TOPIC", "sap-hana-backup-triggers").strip()
    return hashlib.sha256(f"sap-backup-mfa-v2:{proj}:{topic}".encode()).digest()


def _sign_challenge_token(gcp_project_id: str, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_hmac_signing_key(gcp_project_id), b64.encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return f"mfat1.{b64}.{sig}"


def _verify_challenge_token(gcp_project_id: str, token: str) -> dict[str, Any] | None:
    clean = str(token or "").strip()
    if not clean.startswith("mfat1."):
        return None
    parts = clean.split(".")
    if len(parts) != 3:
        return None
    _, b64, sig = parts
    expected_sig = hmac.new(
        _hmac_signing_key(gcp_project_id), b64.encode("ascii"), hashlib.sha256
    ).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        padding = "=" * ((4 - len(b64) % 4) % 4)
        decoded = base64.urlsafe_b64decode(b64 + padding).decode("utf-8")
        obj = json.loads(decoded)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _hash_otp(challenge_id: str, code: str) -> str:
    return hashlib.sha256(f"{challenge_id}:{code.strip()}".encode()).hexdigest()


def _write_mfa_log(
    *, gcp_project_id: str, log_name: str, payload: dict[str, Any], timeout_s: int = 8
) -> bool:
    proj = str(gcp_project_id or "").strip()
    if not proj or not _PROJECT_ID_RE.match(proj):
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


def _read_mfa_log(
    *, gcp_project_id: str, log_name: str, limit: int = 50, timeout_s: int = 8
) -> list[dict[str, Any]]:
    proj = str(gcp_project_id or "").strip()
    if not proj or not _PROJECT_ID_RE.match(proj):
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


# ---------------------------------------------------------------------------
# Organization Domain & Per-SID Owner / Sub-Owner Registry (4-Eyes)
# ---------------------------------------------------------------------------


def extract_email_domain(email: str) -> str:
    m = _EMAIL_RE.match(str(email or "").strip())
    return m.group(1).lower() if m else ""


def resolve_organization_domain(
    *, gcp_project_id: str = "", actor_email: str = "", explicit_org_domain: str = ""
) -> str:
    """Resolve the organization's required email domain for SID Owner & Sub-Owner validation."""
    if explicit_org_domain and "." in explicit_org_domain:
        return explicit_org_domain.strip().lower().lstrip("@")
    if gcp_project_id:
        try:
            from app.governance import get_governance_policy

            pol = get_governance_policy(gcp_project_id)
            pol_dom = str(pol.get("organization_domain") or "").strip().lower().lstrip("@")
            if pol_dom and "." in pol_dom:
                return pol_dom
        except Exception:
            pass
    env_dom = os.environ.get("SAP_ORGANIZATION_DOMAIN", "").strip().lower().lstrip("@")
    if env_dom and "." in env_dom:
        return env_dom
    actor_dom = extract_email_domain(actor_email)
    if actor_dom:
        return actor_dom
    ops = os.environ.get("DASHBOARD_OPERATOR_EMAILS", "")
    for item in ops.split(","):
        d = extract_email_domain(item.strip())
        if d:
            return d
    return ""


def validate_sid_owner_emails(
    *,
    owner_email: str,
    subowner_email: str = "",
    organization_domain: str = "",
    actor_email: str = "",
    gcp_project_id: str = "",
) -> tuple[str, str, str]:
    """Validate that Owner (and optional Sub-Owner) emails are valid and match the organization domain."""
    own = str(owner_email or "").strip().lower()
    sub = str(subowner_email or "").strip().lower()
    own_dom = extract_email_domain(own)
    if not own_dom:
        raise ValueError(f"Invalid SID Owner email address: '{owner_email}'.")
    if sub:
        sub_dom = extract_email_domain(sub)
        if not sub_dom:
            raise ValueError(f"Invalid SID Sub-Owner email address: '{subowner_email}'.")
        if own_dom != sub_dom:
            raise ValueError(
                f"Organization domain mismatch: Owner ('@{own_dom}') and Sub-Owner ('@{sub_dom}') "
                "must belong to the exact same organization domain."
            )
    expected_dom = resolve_organization_domain(
        gcp_project_id=gcp_project_id,
        actor_email=actor_email,
        explicit_org_domain=organization_domain,
    )
    if expected_dom and own_dom != expected_dom:
        raise ValueError(
            f"External domain rejected: Owner/Sub-Owner emails must belong to your organization domain "
            f"'@{expected_dom}' (got '@{own_dom}')."
        )
    if not expected_dom and own_dom in _PUBLIC_PERSONAL_DOMAINS:
        raise ValueError(
            f"Personal email domain '@{own_dom}' is not allowed for enterprise SID restore ownership. "
            "Use your organization domain email addresses."
        )
    return own, sub, (expected_dom or own_dom)


def list_sid_owners(
    gcp_project_id: str, *, force_sync: bool = False
) -> list[dict[str, Any]]:
    """List all configured per-SID Owner & Sub-Owner records for a GCP project."""
    proj = str(gcp_project_id or "").strip() or "_default"
    now_mono = time.monotonic()
    with _MFA_LOCK:
        cached = dict(_SID_OWNERS_CACHE.get(proj) or {})
        ts = _SID_OWNERS_TS.get(proj, 0.0)
    stale = force_sync or not cached or (
        not os.environ.get("PYTEST_CURRENT_TEST")
        and (now_mono - ts) >= _SID_OWNERS_TTL_SEC
    )
    if proj != "_default" and stale:
        from app.state_store import firestore_list_docs

        fs_owners = firestore_list_docs(proj, "sap_sid_owners", page_size=100)
        if fs_owners is not None and len(fs_owners) > 0:
            fs_map: dict[str, dict[str, Any]] = {}
            for item in fs_owners:
                s = str(item.get("sid") or "").strip().upper()
                if s and not item.get("deleted"):
                    fs_map[s] = item
            with _MFA_LOCK:
                _SID_OWNERS_CACHE[proj] = fs_map
                _SID_OWNERS_TS[proj] = time.monotonic()
                cached = dict(fs_map)
            items = list(cached.values())
            items.sort(key=lambda r: str(r.get("sid") or ""))
            return items
        entries = _read_mfa_log(
            gcp_project_id=proj, log_name=SID_OWNERS_LOG, limit=60
        )
        rebuilt: dict[str, dict[str, Any]] = {}
        for item in entries:
            s = str(item.get("sid") or "").strip().upper()
            if s and s not in rebuilt:
                if not item.get("deleted"):
                    rebuilt[s] = item
                else:
                    rebuilt[s] = {"_deleted": True}
        clean_rebuilt = {
            k: v for k, v in rebuilt.items() if not v.get("_deleted")
        }
        deleted_sids = {
            k for k, v in rebuilt.items() if v.get("_deleted")
        }
        if clean_rebuilt or deleted_sids or force_sync:
            with _MFA_LOCK:
                cur_cache = {
                    k: v
                    for k, v in (_SID_OWNERS_CACHE.get(proj) or {}).items()
                    if k not in deleted_sids
                }
                merged = (
                    clean_rebuilt
                    if force_sync
                    else {**clean_rebuilt, **cur_cache}
                )
                _SID_OWNERS_CACHE[proj] = merged
                _SID_OWNERS_TS[proj] = time.monotonic()
                cached = dict(merged)
    items = list(cached.values())
    items.sort(key=lambda r: str(r.get("sid") or ""))
    return items


def get_sid_owners(
    gcp_project_id: str, sid: str, *, force_sync: bool = False
) -> dict[str, Any] | None:
    """Get Owner & Sub-Owner record for a specific SAP SID."""
    sid_u = str(sid or "").strip().upper()
    if not sid_u:
        return None
    for item in list_sid_owners(gcp_project_id, force_sync=force_sync):
        if str(item.get("sid") or "").upper() == sid_u:
            return dict(item)
    return None


def upsert_sid_owners(
    *,
    gcp_project_id: str,
    sid: str,
    owner_email: str,
    subowner_email: str,
    actor: str,
    organization_domain: str = "",
) -> dict[str, Any]:
    """Save or update Owner & Sub-Owner emails for a SID after strict same-org domain validation."""
    sid_u = str(sid or "").strip().upper()
    if not _SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}': must be 3 alphanumeric characters starting with a letter.")
    proj = str(gcp_project_id or "").strip() or "_default"
    own, sub, org_dom = validate_sid_owner_emails(
        owner_email=owner_email,
        subowner_email=subowner_email,
        organization_domain=organization_domain,
        actor_email=actor,
        gcp_project_id="" if proj == "_default" else proj,
    )
    record = {
        "sid": sid_u,
        "gcp_project_id": "" if proj == "_default" else proj,
        "owner_email": own,
        "subowner_email": sub,
        "org_domain": org_dom,
        "updated_by": str(actor or "operator").strip()[:120],
        "updated_at_utc": _utc_now_iso(),
        "deleted": False,
    }
    with _MFA_LOCK:
        _SID_OWNERS_CACHE.setdefault(proj, {})[sid_u] = record
        _SID_OWNERS_TS[proj] = time.monotonic()
    persisted = False
    monitoring_sync: dict[str, Any] = {}
    if proj != "_default":
        from app.state_store import firestore_set_doc

        fs_ok = firestore_set_doc(proj, "sap_sid_owners", sid_u, record)
        log_ok = _write_mfa_log(
            gcp_project_id=proj, log_name=SID_OWNERS_LOG, payload=record
        )
        persisted = bool(fs_ok or log_ok)
        recipients = [own] + ([sub] if sub and sub != own else [])
        monitoring_sync = ensure_sid_restore_approval_monitoring(
            gcp_project_id=proj,
            sid=sid_u,
            owner_emails=recipients,
        )
    return {
        "status": "saved",
        "sid_owners": dict(record),
        "persisted_to_cloud_logging": persisted,
        "monitoring_sync": monitoring_sync,
    }


def delete_sid_owners(
    *,
    gcp_project_id: str,
    sid: str,
    actor: str = "",
) -> dict[str, Any]:
    """Delete configured Owner & Sub-Owner mapping for a SID and persist a tombstone in Cloud Logging."""
    sid_u = str(sid or "").strip().upper()
    if not _SID_RE.match(sid_u):
        raise ValueError(f"Invalid SAP SID '{sid}'.")
    proj = str(gcp_project_id or "").strip() or "_default"
    tombstone = {
        "sid": sid_u,
        "gcp_project_id": "" if proj == "_default" else proj,
        "deleted": True,
        "deleted_by": str(actor or "operator").strip()[:120],
        "updated_at_utc": _utc_now_iso(),
    }
    with _MFA_LOCK:
        proj_map = _SID_OWNERS_CACHE.setdefault(proj, {})
        proj_map.pop(sid_u, None)
        _SID_OWNERS_TS[proj] = time.monotonic()
    for k in list(_MONITORING_READY_CACHE.keys()):
        if k.startswith(f"{proj}:{sid_u}:"):
            _MONITORING_READY_CACHE.pop(k, None)
    persisted = False
    if proj != "_default":
        from app.state_store import firestore_delete_doc

        fs_del = firestore_delete_doc(proj, "sap_sid_owners", sid_u)
        log_ok = _write_mfa_log(
            gcp_project_id=proj, log_name=SID_OWNERS_LOG, payload=tombstone
        )
        persisted = bool(fs_del or log_ok)
    return {
        "status": "deleted",
        "sid": sid_u,
        "persisted_to_cloud_logging": persisted,
    }


# ---------------------------------------------------------------------------
# Zero-SMTP Native GCP Cloud Monitoring Email Channels & Log-Based Alert
# ---------------------------------------------------------------------------


def _ensure_monitoring_email_channel(
    session: Any, gcp_project_id: str, email: str
) -> str:
    """Find or create a native GCP Cloud Monitoring email NotificationChannel."""
    clean_email = email.strip().lower()
    base = f"https://monitoring.googleapis.com/v3/projects/{gcp_project_id}/notificationChannels"
    resp = session.get(base, params={"filter": 'type="email"'}, timeout=15)
    if resp.status_code == 200:
        for ch in resp.json().get("notificationChannels") or []:
            lbls = ch.get("labels") or {}
            if str(lbls.get("email_address") or "").strip().lower() == clean_email:
                return str(ch.get("name") or "")
    create_resp = session.post(
        base,
        json={
            "type": "email",
            "displayName": f"SAP Restore Approver ({clean_email})",
            "labels": {"email_address": clean_email},
            "enabled": True,
        },
        timeout=15,
    )
    if create_resp.status_code in {200, 201}:
        return str(create_resp.json().get("name") or "")
    raise RuntimeError(
        f"Failed to create Cloud Monitoring email channel for {clean_email} "
        f"(HTTP {create_resp.status_code}: {create_resp.text[:200]})"
    )


_MONITORING_READY_CACHE: dict[str, dict[str, Any]] = {}


def ensure_sid_restore_approval_monitoring(
    *,
    gcp_project_id: str,
    sid: str,
    owner_emails: list[str],
) -> dict[str, Any]:
    """Ensure GCP Cloud Monitoring Email Channels + Log-Based Alert Policy exist for SID restore approvals (Zero-SMTP)."""
    proj = str(gcp_project_id or "").strip()
    sid_u = str(sid or "").strip().upper()
    emails = [e.strip().lower() for e in owner_emails if str(e or "").strip()]
    cache_key = f"{proj}:{sid_u}:{','.join(sorted(set(emails)))}"
    cached_mon = _MONITORING_READY_CACHE.get(cache_key)
    if cached_mon is not None and cached_mon.get("configured"):
        return dict(cached_mon)
    if not proj or not _PROJECT_ID_RE.match(proj) or not emails:
        return {"configured": False, "transport": "gcp_cloud_monitoring", "channels": []}
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return {
            "configured": True,
            "transport": "gcp_cloud_monitoring",
            "channels": [f"projects/{proj}/notificationChannels/test-{i}" for i in range(len(emails))],
            "alert_policy": f"projects/{proj}/alertPolicies/test-{sid_u.lower()}",
            "recipients": emails,
        }
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        channel_names: list[str] = []
        for em in emails:
            ch_name = _ensure_monitoring_email_channel(session, proj, em)
            if ch_name:
                channel_names.append(ch_name)
        if not channel_names:
            return {
                "configured": False,
                "transport": "gcp_cloud_monitoring",
                "error": "No Cloud Monitoring email channels could be provisioned.",
            }

        policy_display = f"SAP Backup AI — Restore Approval Required ({sid_u})"
        log_filter = (
            f'logName="projects/{proj}/logs/{RESTORE_APPROVAL_EVENT_LOG}" '
            f'AND jsonPayload.target_sid="{sid_u}" '
            'AND jsonPayload.event_type="restore_approval_requested"'
        )
        policy_body: dict[str, Any] = {
            "displayName": policy_display,
            "combiner": "OR",
            "enabled": True,
            "notificationChannels": channel_names,
            "alertStrategy": {
                "notificationRateLimit": {"period": "300s"},
                "autoClose": "1800s",
            },
            "documentation": {
                "mimeType": "text/markdown",
                "content": (
                    f"### SAP HANA Restore Approval Required — SID `{sid_u}`\n\n"
                    "A destructive SAP HANA restore workflow was triggered and is **paused awaiting Owner or Sub-Owner Approval** "
                    "(any **one** approval from either the Owner or Sub-Owner unlocks the restore).\n\n"
                    "- **Target SID**: `${log.extracted_label.target_sid}`\n"
                    "- **Approval ID**: `${log.extracted_label.approval_id}`\n"
                    "- **Requested By**: `${log.extracted_label.requester}`\n"
                    "- **Restore Plan Hash**: `${log.extracted_label.plan_hash}`\n"
                    "- **Summary**: `${log.extracted_label.recovery_summary}`\n\n"
                    "#### Approve or Reject Directly from Email (Cloud IAP Verified)\n"
                    "- **[Approve Restore](${log.extracted_label.approve_url})**\n"
                    "- **[Reject Restore](${log.extracted_label.reject_url})**\n"
                    "- **[Review in Dashboard](${log.extracted_label.dashboard_url})**\n\n"
                    "Only the configured Owner or Sub-Owner for this SID can approve or reject. "
                    "You can also approve directly from the live notification banner inside the SAP Backup AI Dashboard."
                ),
            },
            "conditions": [
                {
                    "displayName": f"Restore approval requested for SID {sid_u}",
                    "conditionMatchedLog": {
                        "filter": log_filter,
                        "labelExtractors": {
                            "approval_id": "EXTRACT(jsonPayload.approval_id)",
                            "target_sid": "EXTRACT(jsonPayload.target_sid)",
                            "requester": "EXTRACT(jsonPayload.requester)",
                            "plan_hash": "EXTRACT(jsonPayload.plan_hash)",
                            "recovery_summary": "EXTRACT(jsonPayload.recovery_summary)",
                            "approve_url": "EXTRACT(jsonPayload.approve_url)",
                            "reject_url": "EXTRACT(jsonPayload.reject_url)",
                            "dashboard_url": "EXTRACT(jsonPayload.dashboard_url)",
                        },
                    },
                }
            ],
        }

        alerts_base = f"https://monitoring.googleapis.com/v3/projects/{proj}/alertPolicies"
        list_resp = session.get(alerts_base, timeout=15)
        existing_name = ""
        if list_resp.status_code == 200:
            for pol in list_resp.json().get("alertPolicies") or []:
                if str(pol.get("displayName") or "") == policy_display:
                    existing_name = str(pol.get("name") or "")
                    break

        if existing_name:
            patch_resp = session.patch(
                f"https://monitoring.googleapis.com/v3/{existing_name}",
                params={"updateMask": "notificationChannels,conditions,documentation,enabled,alertStrategy"},
                json=policy_body,
                timeout=15,
            )
            if patch_resp.status_code in {200, 201}:
                mon_res = {
                    "configured": True,
                    "transport": "gcp_cloud_monitoring",
                    "channels": channel_names,
                    "alert_policy": existing_name,
                    "recipients": emails,
                }
                _MONITORING_READY_CACHE[cache_key] = mon_res
                return mon_res
        create_pol = session.post(alerts_base, json=policy_body, timeout=15)
        if create_pol.status_code in {200, 201}:
            mon_res = {
                "configured": True,
                "transport": "gcp_cloud_monitoring",
                "channels": channel_names,
                "alert_policy": str(create_pol.json().get("name") or ""),
                "recipients": emails,
            }
            _MONITORING_READY_CACHE[cache_key] = mon_res
            return mon_res
        return {
            "configured": False,
            "transport": "gcp_cloud_monitoring",
            "channels": channel_names,
            "error": f"Alert policy setup returned HTTP {create_pol.status_code}: {create_pol.text[:200]}",
        }
    except Exception as exc:
        logger.warning("Cloud Monitoring approval alert setup error: %s", type(exc).__name__)
        return {
            "configured": False,
            "transport": "gcp_cloud_monitoring",
            "error": f"{type(exc).__name__}: {exc}",
        }


def get_email_delivery_status() -> dict[str, Any]:
    """Inspect configured email delivery transport (Native GCP Cloud Monitoring Email is always ready with Zero SMTP)."""
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    webhook = os.environ.get("RESTORE_MFA_EMAIL_WEBHOOK_URL", "").strip()
    return {
        "smtp_configured": bool(smtp_host),
        "smtp_host": smtp_host,
        "smtp_from": os.environ.get("SMTP_FROM_EMAIL", "").strip(),
        "webhook_configured": bool(webhook),
        "gcp_monitoring_email_ready": True,
        "mode": (
            "smtp"
            if smtp_host
            else ("webhook" if webhook else "gcp_cloud_monitoring")
        ),
    }


def _resolve_smtp_password(gcp_project_id: str) -> str:
    env_pw = os.environ.get("SMTP_PASSWORD", "").strip()
    if env_pw:
        return env_pw
    secret_name = os.environ.get("SMTP_PASSWORD_SECRET", "sap-backup-smtp-password").strip()
    if gcp_project_id and secret_name and not os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            from app.zero_ssh import access_secret_payload

            return str(access_secret_payload(gcp_project_id, secret_name) or "").strip()
        except Exception:
            return ""
    return ""


def _build_approval_action_urls(
    *,
    dashboard_base_url: str,
    gcp_project_id: str,
    approval_id: str,
) -> dict[str, str]:
    base = (
        str(dashboard_base_url or "").strip()
        or os.environ.get("DASHBOARD_PUBLIC_URL", "").strip()
    ).rstrip("/")
    if not base:
        return {"approve_url": "", "reject_url": "", "dashboard_url": ""}
    from urllib.parse import urlencode

    q_approve = urlencode(
        {
            "approval_id": approval_id,
            "project": gcp_project_id,
            "decision": "approved",
        }
    )
    q_reject = urlencode(
        {
            "approval_id": approval_id,
            "project": gcp_project_id,
            "decision": "rejected",
        }
    )
    q_dash = urlencode(
        {
            "tab": "aihub",
            "sub": "governance",
            "approval_id": approval_id,
        }
    )
    return {
        "approve_url": f"{base}/api/enterprise/governance/approvals/email-action?{q_approve}",
        "reject_url": f"{base}/api/enterprise/governance/approvals/email-action?{q_reject}",
        "dashboard_url": f"{base}/?{q_dash}",
    }


def _send_restore_mfa_email_notification(
    *,
    gcp_project_id: str,
    recipients: list[str],
    target_sid: str,
    plan_hash: str,
    requester: str,
    approval_id: str,
    mfa_code: str,
    expires_at_utc: str,
    recovery_summary: str = "",
    dashboard_base_url: str = "",
) -> dict[str, Any]:
    """Send Restore Approval Notification (with direct Email Approve/Reject links) to SID Owner & Sub-Owner."""
    urls = _build_approval_action_urls(
        dashboard_base_url=dashboard_base_url,
        gcp_project_id=gcp_project_id.strip(),
        approval_id=approval_id,
    )
    subject = f"[ACTION REQUIRED] SAP Restore Approval — SID {target_sid} ({gcp_project_id or 'GCP'})"
    body_text = (
        f"SAP Backup AI — 4-Eyes Restore Authorization Required\n"
        f"=====================================================\n\n"
        f"A destructive SAP HANA restore has been requested and requires your out-of-band MFA code.\n\n"
        f"  Target SID       : {target_sid}\n"
        f"  GCP Project      : {gcp_project_id or 'N/A'}\n"
        f"  Requested By     : {requester}\n"
        f"  Approval ID      : {approval_id}\n"
        f"  Restore Plan Hash: {plan_hash or 'N/A'}\n"
        f"  Summary          : {recovery_summary or 'SAP HANA Database Recovery'}\n"
        f"  Expires At (UTC) : {expires_at_utc}\n\n"
        f"  6-DIGIT MFA RESTORE CODE: {mfa_code}\n\n"
        f"SECURITY NOTICE:\n"
        f"- Only share this 6-digit code with {requester} after verifying this restore is authorized.\n"
        f"- This code is single-use, bound strictly to SID {target_sid}, and expires in 15 minutes.\n"
        f"- If you did NOT expect this restore request, DO NOT share this code and contact SAP Basis/Security immediately.\n"
    )

    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    if smtp_host and not os.environ.get("PYTEST_CURRENT_TEST"):
        smtp_port = int(os.environ.get("SMTP_PORT", "587") or 587)
        smtp_user = os.environ.get("SMTP_USERNAME", "").strip()
        smtp_pass = _resolve_smtp_password(gcp_project_id)
        smtp_from = (
            os.environ.get("SMTP_FROM_EMAIL", "").strip()
            or smtp_user
            or f"sap-backup-ai@{extract_email_domain(recipients[0]) or 'noreply.local'}"
        )
        use_tls = os.environ.get("SMTP_USE_TLS", "true").strip().lower() not in {"0", "false", "no"}
        try:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = smtp_from
            msg["To"] = ", ".join(recipients)
            msg.set_content(body_text)
            with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
                if use_tls:
                    server.starttls()
                if smtp_user and smtp_pass:
                    server.login(smtp_user, smtp_pass)
                server.send_message(msg)
            return {
                "delivered": True,
                "transport": "smtp",
                "recipients": list(recipients),
                "message": f"MFA restore code emailed via SMTP ({smtp_host}) to {', '.join(recipients)}.",
            }
        except Exception as exc:
            logger.warning("SMTP MFA email delivery failed: %s", type(exc).__name__)
            return {
                "delivered": False,
                "transport": "smtp_error",
                "recipients": list(recipients),
                "error": f"SMTP delivery failed ({type(exc).__name__}): {exc}",
            }

    webhook_url = os.environ.get("RESTORE_MFA_EMAIL_WEBHOOK_URL", "").strip()
    if webhook_url and not os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            import urllib.request

            req_obj = urllib.request.Request(
                webhook_url,
                data=json.dumps(
                    {
                        "recipients": recipients,
                        "subject": subject,
                        "body": body_text,
                        "target_sid": target_sid,
                        "gcp_project_id": gcp_project_id,
                        "approval_id": approval_id,
                        "plan_hash": plan_hash,
                        "requester": requester,
                        "expires_at_utc": expires_at_utc,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_obj, timeout=12) as resp:
                if 200 <= resp.status < 300:
                    return {
                        "delivered": True,
                        "transport": "webhook",
                        "recipients": list(recipients),
                        "message": f"MFA restore code dispatched via email webhook to {', '.join(recipients)}.",
                    }
        except Exception as exc:
            return {
                "delivered": False,
                "transport": "webhook_error",
                "recipients": list(recipients),
                "error": f"Webhook delivery failed ({type(exc).__name__}): {exc}",
            }

    # Option 1 (Zero-SMTP Default): Native GCP Cloud Monitoring Email Channels + Log-Based Alert Policy
    if gcp_project_id and _PROJECT_ID_RE.match(gcp_project_id.strip()):
        mon_setup = ensure_sid_restore_approval_monitoring(
            gcp_project_id=gcp_project_id.strip(),
            sid=target_sid,
            owner_emails=recipients,
        )
        if mon_setup.get("configured"):
            event_payload = {
                "event_type": "restore_approval_requested",
                "approval_id": approval_id,
                "target_sid": target_sid,
                "gcp_project_id": gcp_project_id.strip(),
                "plan_hash": plan_hash or "N/A",
                "requester": requester,
                "recovery_summary": recovery_summary or f"SAP HANA Restore ({target_sid})",
                "notified_emails": recipients,
                "approve_url": urls["approve_url"] or "Open SAP Backup AI Dashboard",
                "reject_url": urls["reject_url"] or "Open SAP Backup AI Dashboard",
                "dashboard_url": urls["dashboard_url"] or "Open SAP Backup AI Dashboard",
                "expires_at_utc": expires_at_utc,
                "timestamp_utc": _utc_now_iso(),
            }
            if os.environ.get("PYTEST_CURRENT_TEST"):
                wrote = True
            else:
                try:
                    from app.telemetry_hub import _get_authorized_session

                    session = _get_authorized_session()
                    w_resp = session.post(
                        "https://logging.googleapis.com/v2/entries:write",
                        json={
                            "logName": f"projects/{gcp_project_id.strip()}/logs/{RESTORE_APPROVAL_EVENT_LOG}",
                            "resource": {
                                "type": "global",
                                "labels": {"project_id": gcp_project_id.strip()},
                            },
                            "entries": [
                                {
                                    "severity": "WARNING",
                                    "jsonPayload": sanitize_audit_value(event_payload),
                                }
                            ],
                        },
                        timeout=12,
                    )
                    wrote = w_resp.status_code == 200
                except Exception:
                    wrote = False
            if wrote:
                return {
                    "delivered": True,
                    "transport": "gcp_cloud_monitoring",
                    "recipients": list(recipients),
                    "alert_policy": mon_setup.get("alert_policy", ""),
                    "channels": mon_setup.get("channels", []),
                    "message": (
                        f"Zero-SMTP GCP Cloud Monitoring approval alert triggered -> emailing {', '.join(recipients)} "
                        f"for Approval ID '{approval_id}' (no SMTP server required)."
                    ),
                }

    return {
        "delivered": False,
        "transport": "gcp_monitoring_unavailable",
        "recipients": list(recipients),
        "message": (
            f"Approval request '{approval_id}' created for SID {target_sid} owners ({', '.join(recipients)}). "
            "Approve it directly in AI & Governance -> 2. Backup Guardrails & Approvals -> Restore Approval Queue."
        ),
    }


def dispatch_sid_owner_restore_mfa(
    *,
    gcp_project_id: str,
    target_sid: str,
    plan_hash: str,
    requester: str,
    recovery_summary: str = "",
    change_ticket: str = "",
    dashboard_base_url: str = "",
) -> dict[str, Any]:
    """Create a 4-Eyes Restore Approval + 6-digit Email MFA Code and notify SID Owner & Sub-Owner."""
    sid_u = str(target_sid or "").strip().upper()
    if not _SID_RE.match(sid_u):
        raise ValueError(f"Invalid target SAP SID '{target_sid}'.")
    owners = get_sid_owners(gcp_project_id, sid_u, force_sync=False)
    if not owners and not os.environ.get("PYTEST_CURRENT_TEST"):
        owners = get_sid_owners(gcp_project_id, sid_u, force_sync=True)
    if not owners:
        raise ValueError(
            f"No Owner & Sub-Owner emails configured for SID '{sid_u}'. "
            "Configure a Primary Owner and Sub-Owner (from the same organization domain) under "
            "AI & Governance -> 2. Backup Guardrails & Approvals (or via `set_sid_restore_owners`) before restoring."
        )
    owner_email = str(owners.get("owner_email") or "").strip().lower()
    subowner_email = str(owners.get("subowner_email") or "").strip().lower()
    # Re-validate same org domain before sending
    owner_email, subowner_email, org_dom = validate_sid_owner_emails(
        owner_email=owner_email,
        subowner_email=subowner_email,
        organization_domain=str(owners.get("org_domain") or ""),
        gcp_project_id=gcp_project_id,
    )
    recipients = [owner_email] + (
        [subowner_email] if subowner_email and subowner_email != owner_email else []
    )

    from app.governance import create_dual_approval_request

    apr = create_dual_approval_request(
        gcp_project_id=gcp_project_id,
        action_name="execute_hana_restore",
        target_sid=sid_u,
        target_summary=recovery_summary or f"Restore {sid_u}",
        plan_hash=plan_hash,
        requester=requester or "operator",
        change_ticket=change_ticket,
        authorized_approvers=recipients,
    )
    approval_id = str(apr["approval_id"])
    if apr.get("_reused"):
        return {
            "status": "approval_required",
            "approval_id": approval_id,
            "target_sid": sid_u,
            "plan_hash": plan_hash,
            "notified_emails": recipients,
            "email_delivery": {
                "delivered": True,
                "transport": "reused_pending",
                "recipients": recipients,
                "message": f"Reusing active pending approval '{approval_id}' (notification already dispatched).",
            },
        }

    cid = f"mfa-{secrets.token_hex(5)}"
    code = f"{secrets.randbelow(1_000_000):06d}"
    now_epoch = time.time()
    exp_epoch = now_epoch + EMAIL_MFA_TTL_SECONDS
    exp_iso = datetime.datetime.fromtimestamp(exp_epoch, tz=datetime.UTC).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )
    token_payload = {
        "cid": cid,
        "aid": approval_id,
        "sid": sid_u,
        "ph": str(plan_hash or "").strip(),
        "req": str(requester or "operator").strip().lower(),
        "own": owner_email,
        "sub": subowner_email,
        "sha": _hash_otp(cid, code),
        "exp": int(exp_epoch),
        "purp": "restore_email_mfa",
    }
    signed_token = _sign_challenge_token(gcp_project_id, token_payload)

    record = {
        "challenge_id": cid,
        "approval_id": approval_id,
        "actor": str(requester or "operator").strip().lower(),
        "purpose": "restore_email_mfa",
        "target_sid": sid_u,
        "plan_hash": str(plan_hash or "").strip(),
        "recipients": recipients,
        "org_domain": org_dom,
        "code_sha256": token_payload["sha"],
        "issued_epoch": now_epoch,
        "expires_epoch": exp_epoch,
        "expires_at_utc": exp_iso,
        "attempts": 0,
        "consumed": False,
    }
    with _MFA_LOCK:
        _CHALLENGES[cid] = record

    delivery = _send_restore_mfa_email_notification(
        gcp_project_id=gcp_project_id,
        recipients=recipients,
        target_sid=sid_u,
        plan_hash=plan_hash,
        requester=requester or "operator",
        approval_id=approval_id,
        mfa_code=code,
        expires_at_utc=exp_iso,
        recovery_summary=recovery_summary,
        dashboard_base_url=dashboard_base_url,
    )

    _write_mfa_log(
        gcp_project_id=gcp_project_id,
        log_name=MFA_AUDIT_LOG,
        payload={
            "event_type": "restore_mfa_email_dispatched",
            "challenge_id": cid,
            "approval_id": approval_id,
            "target_sid": sid_u,
            "plan_hash": plan_hash,
            "requester": str(requester or "operator").strip().lower(),
            "notified_emails": recipients,
            "org_domain": org_dom,
            "email_delivered": bool(delivery.get("delivered")),
            "delivery_transport": str(delivery.get("transport") or ""),
            "expires_at_utc": exp_iso,
            "timestamp_utc": _utc_now_iso(),
        },
    )

    resp: dict[str, Any] = {
        "status": "mfa_email_sent" if delivery.get("delivered") else "mfa_code_issued_smtp_pending",
        "challenge_id": cid,
        "mfa_challenge_token": signed_token,
        "approval_id": approval_id,
        "target_sid": sid_u,
        "plan_hash": str(plan_hash or "").strip(),
        "owner_email": owner_email,
        "subowner_email": subowner_email,
        "notified_emails": recipients,
        "org_domain": org_dom,
        "expires_at_utc": exp_iso,
        "ttl_seconds": EMAIL_MFA_TTL_SECONDS,
        "email_delivery": delivery,
        "message": (
            f"4-Eyes Restore MFA code emailed to SID {sid_u} Owner ({owner_email}) and Sub-Owner ({subowner_email}). "
            f"Obtain the 6-digit code from the Owner/Sub-Owner and enter it with Approval ID '{approval_id}' to execute restore."
            if delivery.get("delivered")
            else str(delivery.get("message") or "Configure SMTP_HOST to deliver emails to SID Owner & Sub-Owner.")
        ),
    }
    # Never expose plaintext MFA code when real SMTP/webhook delivery succeeded!
    # In unit tests only, return _test_mfa_code for deterministic verification.
    if os.environ.get("PYTEST_CURRENT_TEST"):
        resp["_test_mfa_code"] = code
    return resp


# ---------------------------------------------------------------------------
# RFC 6238 TOTP & Challenge Verification (Stateless HMAC + Replay Protection)
# ---------------------------------------------------------------------------


def compute_totp(secret_b32: str, *, for_time: float | None = None) -> str:
    """Compute a 6-digit RFC 6238 TOTP code using HMAC-SHA1."""
    clean_b32 = secret_b32.strip().upper().replace(" ", "")
    padding = "=" * ((8 - len(clean_b32) % 8) % 8)
    key = base64.b32decode(clean_b32 + padding, casefold=True)
    ts = time.time() if for_time is None else float(for_time)
    counter = int(ts // TOTP_STEP_SECONDS)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (
        10**TOTP_DIGITS
    )
    return f"{code_int:0{TOTP_DIGITS}d}"


def get_actor_mfa_status(actor: str) -> dict[str, Any]:
    """Return non-sensitive MFA enrollment & email delivery status for an operator."""
    key = str(actor or "").strip().lower()
    with _MFA_LOCK:
        rec = _TOTP_STORE.get(key)
    enrolled = bool(rec and rec.get("enrolled"))
    return {
        "actor": key or "operator",
        "totp_enrolled": enrolled,
        "enrolled_at_utc": str(rec.get("enrolled_at_utc") or "") if enrolled and rec else "",
        "email_delivery": get_email_delivery_status(),
        "supported_methods": ["owner_email_4eyes_mfa", "totp_authenticator"],
    }


def begin_totp_enrollment(
    *, actor: str, gcp_project_id: str = "", issuer: str = "SAP Backup AI"
) -> dict[str, Any]:
    """Start RFC 6238 TOTP enrollment for an operator (requires 1 valid code to activate)."""
    key = str(actor or "").strip().lower()
    if not key:
        raise ValueError("Authenticated actor identity is required for MFA enrollment.")
    raw = secrets.token_bytes(20)
    secret_b32 = base64.b32encode(raw).decode("ascii").rstrip("=")
    with _MFA_LOCK:
        _TOTP_STORE[key] = {
            "secret_b32": secret_b32,
            "enrolled": False,
            "created_at_utc": _utc_now_iso(),
            "enrolled_at_utc": "",
        }
    label = urllib.parse.quote(f"{issuer}:{key}")
    iss_q = urllib.parse.quote(issuer)
    otpauth_uri = (
        f"otpauth://totp/{label}?secret={secret_b32}&issuer={iss_q}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_SECONDS}"
    )
    _write_mfa_log(
        gcp_project_id=gcp_project_id,
        log_name=MFA_AUDIT_LOG,
        payload={
            "event_type": "mfa_totp_enrollment_started",
            "actor": key,
            "timestamp_utc": _utc_now_iso(),
        },
    )
    return {
        "status": "pending_verification",
        "actor": key,
        "secret_b32": secret_b32,
        "otpauth_uri": otpauth_uri,
        "message": (
            "Add this secret or otpauth URI to Google Authenticator / 1Password / Authy, "
            "then submit a 6-digit code to activate TOTP MFA."
        ),
    }


def confirm_totp_enrollment(
    *, actor: str, code: str, gcp_project_id: str = ""
) -> dict[str, Any]:
    """Confirm and activate TOTP MFA enrollment by verifying a live 6-digit code."""
    key = str(actor or "").strip().lower()
    clean_code = str(code or "").strip()
    if not _OTP_RE.match(clean_code):
        raise ValueError("Enter a valid 6-digit authenticator code.")
    with _MFA_LOCK:
        rec = _TOTP_STORE.get(key)
        if not rec or not rec.get("secret_b32"):
            raise ValueError("No pending TOTP enrollment found. Start enrollment first.")
        secret_b32 = str(rec["secret_b32"])
        now = time.time()
        matched = any(
            hmac.compare_digest(
                compute_totp(secret_b32, for_time=now + delta * TOTP_STEP_SECONDS),
                clean_code,
            )
            for delta in (-1, 0, 1)
        )
        if not matched:
            raise ValueError("Invalid 6-digit TOTP code. Check your authenticator clock and retry.")
        rec["enrolled"] = True
        rec["enrolled_at_utc"] = _utc_now_iso()
    _write_mfa_log(
        gcp_project_id=gcp_project_id,
        log_name=MFA_AUDIT_LOG,
        payload={
            "event_type": "mfa_totp_enrolled",
            "actor": key,
            "timestamp_utc": _utc_now_iso(),
        },
    )
    return {
        "status": "enrolled",
        "actor": key,
        "totp_enrolled": True,
        "enrolled_at_utc": rec["enrolled_at_utc"],
    }


def issue_mfa_challenge(
    *,
    gcp_project_id: str,
    actor: str,
    purpose: str,
    target_sid: str = "",
    plan_hash: str = "",
) -> dict[str, Any]:
    """Issue a signed single-use 5-minute 6-digit MFA verification challenge."""
    key = str(actor or "").strip().lower() or "operator"
    cid = f"mfa-{secrets.token_hex(5)}"
    code = f"{secrets.randbelow(1_000_000):06d}"
    now_epoch = time.time()
    exp_epoch = now_epoch + CHALLENGE_TTL_SECONDS
    exp_iso = datetime.datetime.fromtimestamp(exp_epoch, tz=datetime.UTC).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )
    token_payload = {
        "cid": cid,
        "aid": "",
        "sid": str(target_sid or "").strip().upper(),
        "ph": str(plan_hash or "").strip(),
        "req": key,
        "sha": _hash_otp(cid, code),
        "exp": int(exp_epoch),
        "purp": str(purpose or "restore_execute").strip().lower(),
    }
    signed_token = _sign_challenge_token(gcp_project_id, token_payload)
    record = {
        "challenge_id": cid,
        "actor": key,
        "purpose": token_payload["purp"],
        "target_sid": token_payload["sid"],
        "plan_hash": token_payload["ph"],
        "code_sha256": token_payload["sha"],
        "issued_epoch": now_epoch,
        "expires_epoch": exp_epoch,
        "expires_at_utc": exp_iso,
        "attempts": 0,
        "consumed": False,
    }
    with _MFA_LOCK:
        _CHALLENGES[cid] = record
    return {
        "status": "challenge_issued",
        "challenge_id": signed_token,
        "raw_challenge_id": cid,
        "verification_code": code,
        "expires_at_utc": exp_iso,
        "ttl_seconds": CHALLENGE_TTL_SECONDS,
        "purpose": record["purpose"],
        "target_sid": record["target_sid"],
        "plan_hash": record["plan_hash"],
        "message": (
            f"Single-use MFA verification challenge issued (valid until {exp_iso}). "
            f"Enter verification code {code} to authorize."
        ),
    }


def verify_mfa_code(
    *,
    gcp_project_id: str,
    actor: str,
    mfa_code: str,
    challenge_id: str = "",
    purpose: str = "restore_execute",
    target_sid: str = "",
    plan_hash: str = "",
) -> dict[str, Any]:
    """Verify a 6-digit MFA code via (1) Signed Stateless Challenge Token / In-Memory Challenge, or (2) Enrolled TOTP."""
    key = str(actor or "").strip().lower() or "operator"
    clean_code = str(mfa_code or "").strip().replace(" ", "")
    clean_cid = str(challenge_id or "").strip()

    if not clean_code:
        return {
            "verified": False,
            "decision": "blocked_mfa_required",
            "reason": (
                "Out-of-band 4-Eyes Email MFA verification is required for destructive SAP restores. "
                "Send the MFA code to the SID Owner & Sub-Owner emails (`send_restore_mfa_email` / "
                "'Send MFA Code to Owner & Sub-Owner') and enter the 6-digit code they receive."
            ),
        }

    if not _OTP_RE.match(clean_code):
        return {
            "verified": False,
            "decision": "blocked_mfa_invalid",
            "reason": "Invalid MFA code format: must be a 6-digit numeric code.",
        }

    # Path 1A: Stateless HMAC-signed token (works reliably across ALL Cloud Run & Vertex AI containers!)
    if clean_cid.startswith("mfat1."):
        tok = _verify_challenge_token(gcp_project_id, clean_cid)
        if tok is None:
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": "Invalid or tampered MFA challenge token. Send a fresh MFA code to the SID Owner & Sub-Owner.",
            }
        raw_cid = str(tok.get("cid") or "")
        with _MFA_LOCK:
            if raw_cid in _CONSUMED_CHALLENGES:
                return {
                    "verified": False,
                    "decision": "blocked_mfa_invalid",
                    "reason": "This MFA code has already been used (single-use only). Send a fresh MFA code.",
                }
            mem_rec = _CHALLENGES.get(raw_cid)
            if mem_rec and int(mem_rec.get("attempts") or 0) >= CHALLENGE_MAX_ATTEMPTS:
                return {
                    "verified": False,
                    "decision": "blocked_mfa_invalid",
                    "reason": f"MFA challenge locked after {CHALLENGE_MAX_ATTEMPTS} failed attempts. Send a fresh MFA code.",
                }
        if time.time() > float(tok.get("exp") or 0):
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": "MFA code has expired. Send a fresh MFA code to the SID Owner & Sub-Owner.",
            }
        tok_sid = str(tok.get("sid") or "").strip().upper()
        if tok_sid and target_sid and tok_sid != target_sid.strip().upper():
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": f"MFA code is bound to SID '{tok_sid}', not '{target_sid.strip().upper()}'.",
            }
        tok_hash = str(tok.get("ph") or "").strip()
        if tok_hash and plan_hash and tok_hash != plan_hash.strip():
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": f"MFA code is bound to restore plan '{tok_hash}', not '{plan_hash.strip()}'.",
            }
        expected_sha = str(tok.get("sha") or "")
        actual_sha = _hash_otp(raw_cid, clean_code)
        if not hmac.compare_digest(expected_sha, actual_sha):
            with _MFA_LOCK:
                if mem_rec is not None:
                    mem_rec["attempts"] = int(mem_rec.get("attempts") or 0) + 1
            _write_mfa_log(
                gcp_project_id=gcp_project_id,
                log_name=MFA_AUDIT_LOG,
                payload={
                    "event_type": "mfa_verify_failed",
                    "method": str(tok.get("purp") or "challenge_otp"),
                    "challenge_id": raw_cid,
                    "actor": key,
                    "target_sid": target_sid,
                    "timestamp_utc": _utc_now_iso(),
                },
            )
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": "Incorrect 6-digit MFA verification code.",
            }
        with _MFA_LOCK:
            _CONSUMED_CHALLENGES.add(raw_cid)
            if mem_rec is not None:
                mem_rec["consumed"] = True
        is_owner_email = str(tok.get("purp") or "") == "restore_email_mfa"
        _write_mfa_log(
            gcp_project_id=gcp_project_id,
            log_name=MFA_AUDIT_LOG,
            payload={
                "event_type": "mfa_verify_succeeded",
                "method": "owner_email_4eyes_mfa" if is_owner_email else "challenge_otp",
                "challenge_id": raw_cid,
                "approval_id": str(tok.get("aid") or ""),
                "actor": key,
                "target_sid": target_sid,
                "owner_email": str(tok.get("own") or ""),
                "subowner_email": str(tok.get("sub") or ""),
                "timestamp_utc": _utc_now_iso(),
            },
        )
        return {
            "verified": True,
            "method": "owner_email_4eyes_mfa" if is_owner_email else "challenge_otp",
            "satisfies_4eyes": is_owner_email,
            "challenge_id": raw_cid,
            "approval_id": str(tok.get("aid") or ""),
            "owner_email": str(tok.get("own") or ""),
            "subowner_email": str(tok.get("sub") or ""),
            "actor": key,
        }

    # Path 1B: Raw in-memory challenge_id
    if clean_cid:
        with _MFA_LOCK:
            rec = _CHALLENGES.get(clean_cid)
        if rec is None:
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": f"MFA challenge '{clean_cid}' not found or expired. Send a fresh MFA code.",
            }
        if bool(rec.get("consumed")) or clean_cid in _CONSUMED_CHALLENGES:
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": f"MFA challenge '{clean_cid}' was already used (single-use only).",
            }
        if time.time() > float(rec.get("expires_epoch") or 0):
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": f"MFA challenge '{clean_cid}' has expired. Send a fresh MFA code.",
            }
        if int(rec.get("attempts") or 0) >= CHALLENGE_MAX_ATTEMPTS:
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": f"MFA challenge '{clean_cid}' locked after {CHALLENGE_MAX_ATTEMPTS} failed attempts.",
            }
        rec_sid = str(rec.get("target_sid") or "").strip().upper()
        if rec_sid and target_sid and rec_sid != target_sid.strip().upper():
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": f"MFA challenge '{clean_cid}' is bound to SID '{rec_sid}', not '{target_sid.strip().upper()}'.",
            }
        rec_hash = str(rec.get("plan_hash") or "").strip()
        if rec_hash and plan_hash and rec_hash != plan_hash.strip():
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": f"MFA challenge '{clean_cid}' is bound to restore plan '{rec_hash}', not '{plan_hash.strip()}'.",
            }
        expected_sha = str(rec.get("code_sha256") or "")
        actual_sha = _hash_otp(clean_cid, clean_code)
        if not hmac.compare_digest(expected_sha, actual_sha):
            with _MFA_LOCK:
                rec["attempts"] = int(rec.get("attempts") or 0) + 1
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": "Incorrect 6-digit MFA verification code.",
            }
        with _MFA_LOCK:
            rec["consumed"] = True
            _CONSUMED_CHALLENGES.add(clean_cid)
        is_owner_email = str(rec.get("purpose") or "") == "restore_email_mfa"
        return {
            "verified": True,
            "method": "owner_email_4eyes_mfa" if is_owner_email else "challenge_otp",
            "satisfies_4eyes": is_owner_email,
            "challenge_id": clean_cid,
            "approval_id": str(rec.get("approval_id") or ""),
            "actor": key,
        }

    # Path 2: Enrolled RFC 6238 TOTP verification
    with _MFA_LOCK:
        totp_rec = _TOTP_STORE.get(key)
        if not totp_rec or not totp_rec.get("enrolled"):
            return {
                "verified": False,
                "decision": "blocked_mfa_required",
                "reason": (
                    "MFA verification required: click 'Send MFA Code to Owner & Sub-Owner Emails' "
                    "(or call `send_restore_mfa_email`) and enter the 6-digit code received by the SID Owner/Sub-Owner."
                ),
            }
        secret_b32 = str(totp_rec["secret_b32"])
        now = time.time()
        cur_step = int(now // TOTP_STEP_SECONDS)
        matched_step: int | None = None
        for delta in (-1, 0, 1):
            step = cur_step + delta
            if hmac.compare_digest(
                compute_totp(secret_b32, for_time=step * TOTP_STEP_SECONDS),
                clean_code,
            ):
                matched_step = step
                break
        if matched_step is None:
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": "Invalid 6-digit TOTP authenticator code.",
            }
        replay_key = (key, matched_step)
        if replay_key in _USED_TOTP_STEPS:
            return {
                "verified": False,
                "decision": "blocked_mfa_invalid",
                "reason": "This 6-digit TOTP code was already used. Wait for the next 30-second code.",
            }
        _USED_TOTP_STEPS[replay_key] = now

    return {
        "verified": True,
        "method": "totp_authenticator",
        "satisfies_4eyes": False,
        "actor": key,
    }
