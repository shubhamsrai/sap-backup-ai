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

"""Governance, SID Restore Ownership, 4-Eyes Approval & Custom Hook Tools."""

from __future__ import annotations

from typing import Any

from google.adk.tools import ToolContext

from app.tool_contracts import ToolMetadata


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
    """Delete configured Primary Owner and Sub-Owner emails for a SAP SID (persists tombstone in Firestore/Cloud Logging)."""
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
    """Retrieve the configured Primary Owner & Sub-Owner emails for a SAP SID (or all SIDs in the project)."""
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
            f"(plan {rec['plan_hash']}). A second operator with Recovery Approver role must sign off "
            "via `review_restore_approval`, Email link, or the Dashboard AI & Governance -> Backup Guardrails & Approvals tab."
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
    """Approve or reject a pending 4-Eyes Restore Approval request (authorized Owner or Sub-Owner)."""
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


GOVERNANCE_TOOLS: list[Any] = [
    list_approved_custom_hooks,
    get_sid_restore_owners,
    set_sid_restore_owners,
    delete_sid_restore_owners,
    send_restore_mfa_email,
    list_pending_restore_approvals,
    request_restore_approval,
    review_restore_approval,
    request_restore_mfa_challenge,
]

GOVERNANCE_TOOL_METADATA: list[ToolMetadata] = [
    ToolMetadata(
        name="list_approved_custom_hooks",
        domain="governance",
        autonomy_tier="L0",
        required_permission="fleet.read",
        summary="List approved Zero-SSH Pre/Post hook scripts filtered by activity and SID.",
    ),
    ToolMetadata(
        name="get_sid_restore_owners",
        domain="governance",
        autonomy_tier="L0",
        required_permission="restore.validate",
        summary="Read configured Primary Owner and Sub-Owner emails for a SAP SID.",
    ),
    ToolMetadata(
        name="set_sid_restore_owners",
        domain="governance",
        autonomy_tier="L3",
        required_permission="governance.manage",
        mutating=True,
        summary="Configure or update same-org Primary Owner and Sub-Owner emails for a SAP SID.",
    ),
    ToolMetadata(
        name="delete_sid_restore_owners",
        domain="governance",
        autonomy_tier="L3",
        required_permission="governance.manage",
        mutating=True,
        summary="Remove configured restore owner emails for a SAP SID with audit tombstone.",
    ),
    ToolMetadata(
        name="list_pending_restore_approvals",
        domain="governance",
        autonomy_tier="L0",
        required_permission="restore.validate",
        summary="List active 2-hour pending and historical restore approval requests.",
    ),
    ToolMetadata(
        name="request_restore_approval",
        domain="governance",
        autonomy_tier="L2",
        required_permission="restore.validate",
        mutating=True,
        summary="Create an idempotent Owner/Sub-Owner restore approval bound to plan_hash.",
    ),
    ToolMetadata(
        name="review_restore_approval",
        domain="governance",
        autonomy_tier="L3",
        required_permission="governance.manage",
        mutating=True,
        summary="Approve or reject a pending restore approval request (any one owner unlocks).",
    ),
    ToolMetadata(
        name="send_restore_mfa_email",
        domain="governance",
        autonomy_tier="L2",
        required_permission="restore.execute",
        mutating=True,
        summary="Dispatch out-of-band restore authorization email to SID owners.",
    ),
    ToolMetadata(
        name="request_restore_mfa_challenge",
        domain="governance",
        autonomy_tier="L2",
        required_permission="restore.execute",
        mutating=True,
        summary="Issue a single-use 5-minute MFA verification challenge for restore execution.",
    ),
]

__all__ = [
    "GOVERNANCE_TOOLS",
    "GOVERNANCE_TOOL_METADATA",
    "delete_sid_restore_owners",
    "get_sid_restore_owners",
    "list_approved_custom_hooks",
    "list_pending_restore_approvals",
    "request_restore_approval",
    "request_restore_mfa_challenge",
    "review_restore_approval",
    "send_restore_mfa_email",
    "set_sid_restore_owners",
]
