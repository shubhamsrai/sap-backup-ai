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

"""Tests for Change-Freeze uncheck fix, RFC 6238 TOTP / Challenge MFA, and 4-Eyes Restore Guardrails."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.governance import (
    create_dual_approval_request,
    evaluate_governance_gate,
    reset_in_memory_governance,
    review_dual_approval_request,
    save_governance_policy,
)
from app.mfa import (
    begin_totp_enrollment,
    compute_totp,
    confirm_totp_enrollment,
    issue_mfa_challenge,
    reset_in_memory_mfa,
    verify_mfa_code,
)
from app.rbac import reset_in_memory_rbac
from dashboard.server import STATIC_DIR, create_dashboard_app


def _authed_client() -> tuple[TestClient, dict[str, str]]:
    app = create_dashboard_app(enable_disk_config_store=False)
    client = TestClient(app)
    sess = client.post("/api/auth/login", json={})
    assert sess.status_code == 200
    return client, {"X-CSRF-Token": sess.json()["csrf_token"]}


def test_change_freeze_uncheck_immediately_disables_freeze() -> None:
    """Verify enabling Change-Freeze blocks L3/L4 and unchecking immediately unblocks it."""
    reset_in_memory_governance()
    reset_in_memory_mfa()
    reset_in_memory_rbac()
    try:
        proj = "freeze-demo-proj"
        client, headers = _authed_client()

        # Enable Change-Freeze
        r_on = client.post(
            "/api/enterprise/governance",
            headers=headers,
            json={
                "gcp_project_id": proj,
                "autonomy_ceiling": "L1",
                "change_freeze_active": True,
                "change_freeze_reason": "Quarter close",
                "change_freeze_until_utc": "2099-12-31 23:59:59 UTC",
                "require_dual_approval_l4": False,
                "require_mfa_for_restore": False,
                "require_mfa_for_approval_signoff": False,
            },
        )
        assert r_on.status_code == 200
        assert r_on.json()["policy"]["change_freeze_active"] is True

        blocked = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="apply_backup_setup",
            actor="op@example.com",
        )
        assert blocked["allowed"] is False
        assert blocked["decision"] == "blocked_change_freeze"

        # Uncheck Change-Freeze -> must immediately reflect False and allow L3/L4
        r_off = client.post(
            "/api/enterprise/governance",
            headers=headers,
            json={
                "gcp_project_id": proj,
                "autonomy_ceiling": "L1",
                "change_freeze_active": False,
                "change_freeze_reason": "",
                "change_freeze_until_utc": "",
                "require_dual_approval_l4": False,
                "require_mfa_for_restore": False,
                "require_mfa_for_approval_signoff": False,
            },
        )
        assert r_off.status_code == 200
        assert r_off.json()["policy"]["change_freeze_active"] is False

        allowed = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="apply_backup_setup",
            actor="op@example.com",
        )
        assert allowed["allowed"] is True
        assert allowed["decision"] == "allow"
    finally:
        reset_in_memory_governance()
        reset_in_memory_mfa()
        reset_in_memory_rbac()


def test_totp_and_challenge_mfa_and_4eyes_single_use_restore_gate() -> None:
    """Verify TOTP replay protection, Challenge OTP binding, and full 4-Eyes + MFA restore approval flow."""
    reset_in_memory_governance()
    reset_in_memory_mfa()
    try:
        proj = "mfa-demo-proj"
        requester = "req@example.com"
        approver = "apr@example.com"
        plan_hash = "abcdef0123456789"

        # Enable full enterprise restore guardrails
        save_governance_policy(
            gcp_project_id=proj,
            updates={
                "require_dual_approval_l4": True,
                "require_mfa_for_restore": True,
                "require_mfa_for_approval_signoff": True,
                "restore_approval_ttl_minutes": 30,
                "require_change_ticket_l3_l4": True,
            },
            actor="secadmin@example.com",
        )

        # 1. Approver enrolls TOTP MFA
        enr = begin_totp_enrollment(actor=approver, gcp_project_id=proj)
        assert enr["status"] == "pending_verification"
        totp_code = compute_totp(enr["secret_b32"])
        conf = confirm_totp_enrollment(
            actor=approver, code=totp_code, gcp_project_id=proj
        )
        assert conf["totp_enrolled"] is True

        # 2. Requester submits 4-Eyes restore approval
        apr = create_dual_approval_request(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            target_sid="QAS",
            target_summary="Restore QAS tenant",
            plan_hash=plan_hash,
            requester=requester,
            change_ticket="CHG0098765",
        )
        aid = apr["approval_id"]

        # 3. Approver without MFA is blocked
        with pytest.raises(PermissionError, match="MFA"):
            review_dual_approval_request(
                gcp_project_id=proj,
                approval_id=aid,
                approver=approver,
                decision="approved",
                mfa_code="",
            )

        # 4. Approver with valid TOTP approves!
        approved = review_dual_approval_request(
            gcp_project_id=proj,
            approval_id=aid,
            approver=approver,
            decision="approved",
            mfa_code=totp_code,
        )
        assert approved["status"] == "approved"
        assert approved["mfa_verified"] is True

        # 5. Same TOTP code cannot be replayed in the same 30s window
        replay_totp = verify_mfa_code(
            gcp_project_id=proj,
            actor=approver,
            mfa_code=totp_code,
        )
        assert replay_totp["verified"] is False
        assert "already used" in replay_totp["reason"]

        # 6. Requester tries restore without MFA -> blocked_mfa_required
        g_no_mfa = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            actor=requester,
            plan_hash=plan_hash,
            target_sid="QAS",
            change_ticket="CHG0098765",
            approval_id=aid,
            consume_approval=True,
        )
        assert g_no_mfa["allowed"] is False
        assert g_no_mfa["decision"] == "blocked_mfa_required"

        # 7. Requester issues single-use Challenge OTP bound to QAS + plan_hash
        ch = issue_mfa_challenge(
            gcp_project_id=proj,
            actor=requester,
            purpose="restore_execute",
            target_sid="QAS",
            plan_hash=plan_hash,
        )
        # Wrong SID rejected
        bad_sid = verify_mfa_code(
            gcp_project_id=proj,
            actor=requester,
            mfa_code=ch["verification_code"],
            challenge_id=ch["challenge_id"],
            target_sid="PRD",
            plan_hash=plan_hash,
        )
        assert bad_sid["verified"] is False

        # Valid approval + ticket + MFA passes AND consumes the approval
        g_ok = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            actor=requester,
            plan_hash=plan_hash,
            target_sid="QAS",
            change_ticket="CHG0098765",
            approval_id=aid,
            mfa_code=ch["verification_code"],
            mfa_challenge_id=ch["challenge_id"],
            consume_approval=True,
        )
        assert g_ok["allowed"] is True

        # 8. Replaying the same consumed approval_id is blocked!
        ch2 = issue_mfa_challenge(
            gcp_project_id=proj,
            actor=requester,
            purpose="restore_execute",
            target_sid="QAS",
            plan_hash=plan_hash,
        )
        g_replay = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            actor=requester,
            plan_hash=plan_hash,
            target_sid="QAS",
            change_ticket="CHG0098765",
            approval_id=aid,
            mfa_code=ch2["verification_code"],
            mfa_challenge_id=ch2["challenge_id"],
            consume_approval=True,
        )
        assert g_replay["allowed"] is False
        assert g_replay["decision"] == "blocked_dual_approval_required"
    finally:
        reset_in_memory_governance()
        reset_in_memory_mfa()


def test_mfa_dashboard_endpoints_and_ui_elements() -> None:
    """Verify MFA REST endpoints and Dashboard UI guardrail elements."""
    reset_in_memory_mfa()
    reset_in_memory_rbac()
    try:
        client, headers = _authed_client()
        r_st = client.get("/api/enterprise/mfa/status")
        assert r_st.status_code == 200
        assert r_st.json()["mfa"]["totp_enrolled"] is False

        r_ch = client.post(
            "/api/enterprise/mfa/challenge",
            headers=headers,
            json={
                "gcp_project_id": "mfa-demo-proj",
                "purpose": "restore_execute",
                "target_sid": "QAS",
                "plan_hash": "abcdef0123456789",
            },
        )
        assert r_ch.status_code == 200
        assert len(r_ch.json()["verification_code"]) == 6

        html = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
        js = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
        for needle in (
            'id="gov-dual-l4"',
            'id="gov-freeze-active"',
            'id="gov-approval-ttl"',
            'id="gov-org-domain"',
            'id="form-sid-owners"',
            'id="sid-owners-tbody"',
        ):
            assert needle in html, f"Missing Owner Approval UI element: {needle}"
        for sym in (
            "function applyGovernancePolicyToUi(",
            "function buildRestoreGuardrailWidget(",
            "function loadSidOwners(",
            "function saveSidOwners(",
            "awaiting_owner_approval",
        ):
            assert sym in js, f"Missing Owner Approval JS helper: {sym}"
    finally:
        reset_in_memory_mfa()
        reset_in_memory_rbac()


def test_sid_owners_same_org_domain_and_email_mfa_4eyes_restore_flow() -> None:
    """Verify same-org domain enforcement for SID Owner/Sub-Owner and stateless HMAC Email MFA restore gate."""
    from app.mfa import dispatch_sid_owner_restore_mfa, upsert_sid_owners

    reset_in_memory_governance()
    reset_in_memory_mfa()
    reset_in_memory_rbac()
    try:
        proj = "org-mfa-proj"
        save_governance_policy(
            gcp_project_id=proj,
            updates={
                "organization_domain": "acme.corp",
                "require_dual_approval_l4": True,
                "require_mfa_for_restore": True,
            },
            actor="sec@acme.corp",
        )

        # Reject external/personal domain
        with pytest.raises(ValueError, match="External domain rejected"):
            upsert_sid_owners(
                gcp_project_id=proj,
                sid="HA7",
                owner_email="alice@gmail.com",
                subowner_email="bob@gmail.com",
                actor="sec@acme.corp",
            )

        # Reject mismatched domains
        with pytest.raises(ValueError, match="Organization domain mismatch"):
            upsert_sid_owners(
                gcp_project_id=proj,
                sid="HA7",
                owner_email="alice@acme.corp",
                subowner_email="bob@other.corp",
                actor="sec@acme.corp",
            )

        # Valid same-org Owner & Sub-Owner succeeds (and single-owner without sub-owner also succeeds)
        saved_single = upsert_sid_owners(
            gcp_project_id=proj,
            sid="DEV",
            owner_email="owner@acme.corp",
            subowner_email="",
            actor="sec@acme.corp",
        )
        assert saved_single["status"] == "saved"

        saved = upsert_sid_owners(
            gcp_project_id=proj,
            sid="HA7",
            owner_email="owner@acme.corp",
            subowner_email="subowner@acme.corp",
            actor="sec@acme.corp",
        )
        assert saved["status"] == "saved"
        assert saved["sid_owners"]["org_domain"] == "acme.corp"

        # Dispatch out-of-band Email MFA code to Owner & Sub-Owner
        plan_hash = "1234567890abcdef"
        sent = dispatch_sid_owner_restore_mfa(
            gcp_project_id=proj,
            target_sid="HA7",
            plan_hash=plan_hash,
            requester="ops@acme.corp",
            recovery_summary="PITR restore HA7",
        )
        assert sent["notified_emails"] == ["owner@acme.corp", "subowner@acme.corp"]
        assert sent["email_delivery"]["delivered"] is True
        assert sent["email_delivery"]["transport"] == "gcp_cloud_monitoring"
        assert sent["mfa_challenge_token"].startswith("mfat1.")
        test_code = sent["_test_mfa_code"]

        # Wrong 6-digit code blocked
        bad = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            actor="ops@acme.corp",
            plan_hash=plan_hash,
            target_sid="HA7",
            approval_id=sent["approval_id"],
            mfa_code="000000" if test_code != "000000" else "999999",
            mfa_challenge_id=sent["mfa_challenge_token"],
            consume_approval=True,
        )
        assert bad["allowed"] is False

        # Correct 6-digit Owner/Sub-Owner email MFA code satisfies BOTH MFA & 4-Eyes!
        ok = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            actor="ops@acme.corp",
            plan_hash=plan_hash,
            target_sid="HA7",
            approval_id=sent["approval_id"],
            mfa_code=test_code,
            mfa_challenge_id=sent["mfa_challenge_token"],
            consume_approval=True,
        )
        assert ok["allowed"] is True

        # Replay of same code blocked!
        replay = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            actor="ops@acme.corp",
            plan_hash=plan_hash,
            target_sid="HA7",
            approval_id=sent["approval_id"],
            mfa_code=test_code,
            mfa_challenge_id=sent["mfa_challenge_token"],
            consume_approval=True,
        )
        assert replay["allowed"] is False
    finally:
        reset_in_memory_governance()
        reset_in_memory_mfa()
        reset_in_memory_rbac()


def test_pending_approvals_older_than_2h_auto_reject_and_queue_shows_only_recent_pending() -> None:
    """Verify pending requests >2h auto-reject and only pending requests from last 2h appear in queue."""
    import datetime

    from app.governance import _APPROVALS_CACHE, list_dual_approval_requests

    reset_in_memory_governance()
    try:
        proj = "queue-2h-proj"
        fresh = create_dual_approval_request(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            target_sid="HA7",
            target_summary="Fresh restore request",
            plan_hash="aaaa1111bbbb2222",
            requester="req@acme.corp",
        )
        stale = create_dual_approval_request(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            target_sid="HA7",
            target_summary="Stale 3h restore request",
            plan_hash="cccc3333dddd4444",
            requester="req@acme.corp",
        )
        # Backdate stale request by 3 hours
        old_ts = (
            datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=3)
        ).strftime("%Y-%m-%d %H:%M:%S UTC")
        _APPROVALS_CACHE[proj][stale["approval_id"]]["created_at_utc"] = old_ts

        # Queue view (only_recent_pending=True) shows ONLY the fresh pending request
        queue = list_dual_approval_requests(proj, only_recent_pending=True)
        assert [q["approval_id"] for q in queue] == [fresh["approval_id"]]

        # Stale request was auto-rejected with system:auto-timeout-2h
        all_reqs = {
            r["approval_id"]: r for r in list_dual_approval_requests(proj)
        }
        assert all_reqs[stale["approval_id"]]["status"] == "rejected"
        assert all_reqs[stale["approval_id"]]["approver"] == "system:auto-timeout-2h"
        assert all_reqs[stale["approval_id"]].get("auto_rejected") is True
    finally:
        reset_in_memory_governance()
