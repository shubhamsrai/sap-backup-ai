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

"""Exhaustive Enterprise RBAC, Per-SID Scoping, JIT Expiry & ADK Callback Tests."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import dashboard.server as dash_mod
from app.governance import create_dual_approval_request, reset_in_memory_governance
from app.guardrails import backup_guardrail_callback
from app.rbac import (
    check_permission,
    reset_in_memory_rbac,
    resolve_actor_authorization,
    revoke_role_binding,
    upsert_role_binding,
)
from dashboard.server import STATIC_DIR, create_dashboard_app


@dataclass
class _FakeTool:
    name: str


@dataclass
class _FakeCtx:
    state: dict[str, Any] = field(default_factory=dict)


def _iap_client_for(
    app: Any, monkeypatch: pytest.MonkeyPatch, email: str, token: str
) -> tuple[TestClient, dict[str, str]]:
    client = TestClient(app, base_url="https://dash.internal")
    r_idx = client.get("/", headers={"x-goog-iap-jwt-assertion": token})
    assert r_idx.status_code == 200
    s_res = client.get(
        "/api/auth/session", headers={"x-goog-iap-jwt-assertion": token}
    )
    assert s_res.status_code == 200
    csrf = s_res.json()["csrf_token"]
    return client, {
        "X-CSRF-Token": csrf,
        "x-goog-iap-jwt-assertion": token,
    }


def test_functional_role_isolation_across_endpoints_and_sid_scoping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify each functional role can ONLY perform its own domain activities and obeys SID scope & JIT expiry."""
    reset_in_memory_rbac()
    reset_in_memory_governance()
    try:
        proj = "rbac-demo-proj"
        monkeypatch.setenv("DASHBOARD_AUTH_MODE", "cloud_iap")
        monkeypatch.setenv("IAP_EXPECTED_AUDIENCE", "/projects/1/locations/us/services/dash")
        monkeypatch.setenv("DASHBOARD_DEFAULT_PROJECT_ID", proj)
        monkeypatch.setenv("DASHBOARD_OPERATOR_EMAILS", "super@example.com")

        token_map = {
            "tok-recovery": {"email": "recovery@example.com", "sub": "sub-rec"},
            "tok-rec-nonprod": {"email": "rec-nonprod@example.com", "sub": "sub-rnp"},
            "tok-rec-expired": {"email": "rec-expired@example.com", "sub": "sub-rexp"},
            "tok-backup": {"email": "backup@example.com", "sub": "sub-bkp"},
            "tok-architect": {"email": "architect@example.com", "sub": "sub-arch"},
            "tok-approver": {"email": "approver@example.com", "sub": "sub-apr"},
            "tok-secadmin": {"email": "secadmin@example.com", "sub": "sub-sec"},
        }
        monkeypatch.setattr(
            dash_mod,
            "verify_cloud_iap_jwt",
            lambda tok, aud: token_map[tok],
        )

        # Grant orthogonal least-privilege functional roles
        upsert_role_binding(
            gcp_project_id=proj,
            subject="recovery@example.com",
            roles=["recovery_operator"],
            projects=[proj],
            sids=["*"],
            actor="secadmin@example.com",
        )
        upsert_role_binding(
            gcp_project_id=proj,
            subject="rec-nonprod@example.com",
            roles=["recovery_operator"],
            projects=[proj],
            sids=["DEV", "QAS"],
            actor="secadmin@example.com",
        )
        upsert_role_binding(
            gcp_project_id=proj,
            subject="rec-expired@example.com",
            roles=["recovery_operator"],
            projects=[proj],
            sids=["*"],
            expires_at_utc="2020-01-01 00:00:00 UTC",
            actor="secadmin@example.com",
        )
        upsert_role_binding(
            gcp_project_id=proj,
            subject="backup@example.com",
            roles=["backup_operator"],
            projects=[proj],
            sids=["*"],
            actor="secadmin@example.com",
        )
        upsert_role_binding(
            gcp_project_id=proj,
            subject="architect@example.com",
            roles=["backup_architect"],
            projects=[proj],
            sids=["*"],
            actor="secadmin@example.com",
        )
        upsert_role_binding(
            gcp_project_id=proj,
            subject="approver@example.com",
            roles=["recovery_approver"],
            projects=[proj],
            sids=["*"],
            actor="secadmin@example.com",
        )
        upsert_role_binding(
            gcp_project_id=proj,
            subject="secadmin@example.com",
            roles=["security_governance_admin"],
            projects=[proj],
            sids=["*"],
            actor="super@example.com",
        )

        monkeypatch.setattr(dash_mod, "RATE_LIMIT_WRITE_MAX", 200)
        monkeypatch.setattr(dash_mod, "RATE_LIMIT_READ_MAX", 200)
        app = create_dashboard_app()

        # 1. recovery_operator: CAN validate/execute recovery & request L4 approval; CANNOT trigger backups, save configs, approve L4, or edit governance
        rec_c, rec_h = _iap_client_for(app, monkeypatch, "recovery@example.com", "tok-recovery")
        val_ok = rec_c.post(
            "/api/restore/validate",
            headers=rec_h,
            json={
                "restore_scope": "db_only",
                "source_sid": "PRD",
                "source_vm_hostname": "hana-pri-01",
                "source_gcp_project": proj,
                "target_sid": "PRD",
                "target_vm_hostname": "hana-pri-01",
                "target_gcp_project": proj,
                "db_operation_mode": "recovery",
                "vm_operation_mode": "not_applicable",
                "recovery_timestamp_utc": "2026-12-09 05:00:00 UTC",
                "target_deployment_type": "standalone",
                "execution_mode": "automated",
            },
        )
        assert val_ok.status_code == 200
        assert val_ok.json()["status"] == "validated_slice1_handoff"

        # recovery_operator passes RBAC on /api/restore/execute (returns guardrail approval_required, NOT 403!)
        exec_res = rec_c.post(
            "/api/restore/execute",
            headers=rec_h,
            json={
                "restore_plan_hash": val_ok.json()["restore_plan_hash"],
                "execution_mode": "automated",
                "user_confirmed": False,
                "apps_stopped_confirmed": False,
                "confirm_target_sid": "PRD",
                "dry_run": False,
            },
        )
        assert exec_res.status_code == 200
        assert exec_res.json()["status"] == "approval_required"

        # recovery_operator DENIED (403) on backup trigger, config save, governance write, RBAC manage, and backup staging purge
        trigger_payload = {
            "gcp_project_id": proj,
            "sid": "PRD",
            "backup_type": "backint_full",
            "target_databases": "ALL",
            "user_confirmed": True,
            "dry_run": True,
        }
        assert (
            rec_c.post(
                "/api/backup/db/trigger",
                headers=rec_h,
                json=trigger_payload,
            ).status_code
            == 403
        )
        assert (
            rec_c.post(
                "/api/configs/save",
                headers=rec_h,
                json={"gcp_project_id": proj, "sid": "PRD"},
            ).status_code
            == 403
        )
        assert (
            rec_c.post(
                "/api/enterprise/governance",
                headers=rec_h,
                json={"gcp_project_id": proj, "autonomy_ceiling": "L2"},
            ).status_code
            == 403
        )
        assert (
            rec_c.post(
                "/api/rca/action",
                headers=rec_h,
                json={
                    "gcp_project_id": proj,
                    "sid": "PRD",
                    "action": "purge_verified_staging",
                    "dry_run": True,
                },
            ).status_code
            == 403
        )

        # 2. Per-SID Scoped recovery_operator (DEV, QAS only): ALLOWED on QAS, DENIED (403) on PRD!
        rnp_c, rnp_h = _iap_client_for(app, monkeypatch, "rec-nonprod@example.com", "tok-rec-nonprod")
        assert (
            rnp_c.post(
                "/api/restore/validate",
                headers=rnp_h,
                json={
                    "restore_scope": "db_only",
                    "source_sid": "QAS",
                    "source_vm_hostname": "hana-qas-01",
                    "source_gcp_project": proj,
                    "target_sid": "QAS",
                    "target_vm_hostname": "hana-qas-01",
                    "target_gcp_project": proj,
                    "db_operation_mode": "recovery",
                    "vm_operation_mode": "not_applicable",
                    "recovery_timestamp_utc": "2026-12-09 05:00:00 UTC",
                    "target_deployment_type": "standalone",
                    "execution_mode": "manual",
                },
            ).status_code
            == 200
        )
        assert (
            rnp_c.post(
                "/api/restore/validate",
                headers=rnp_h,
                json={
                    "restore_scope": "db_only",
                    "source_sid": "PRD",
                    "source_vm_hostname": "hana-pri-01",
                    "source_gcp_project": proj,
                    "target_sid": "PRD",
                    "target_vm_hostname": "hana-pri-01",
                    "target_gcp_project": proj,
                    "db_operation_mode": "recovery",
                    "vm_operation_mode": "not_applicable",
                    "recovery_timestamp_utc": "2026-12-09 05:00:00 UTC",
                    "target_deployment_type": "standalone",
                    "execution_mode": "manual",
                },
            ).status_code
            == 403
        )

        # 3. Expired JIT recovery_operator falls back to backup_viewer -> 403 on restore!
        exp_c, exp_h = _iap_client_for(app, monkeypatch, "rec-expired@example.com", "tok-rec-expired")
        assert (
            exp_c.post(
                "/api/restore/validate",
                headers=exp_h,
                json={
                    "restore_scope": "db_only",
                    "source_sid": "PRD",
                    "source_gcp_project": proj,
                    "target_sid": "PRD",
                    "target_gcp_project": proj,
                    "db_operation_mode": "recovery",
                    "vm_operation_mode": "not_applicable",
                    "recovery_timestamp_utc": "2026-12-09 05:00:00 UTC",
                },
            ).status_code
            == 403
        )

        # 4. backup_operator: CAN run backup RCA purge & trigger backups; DENIED (403) on recovery & config save!
        bkp_c, bkp_h = _iap_client_for(app, monkeypatch, "backup@example.com", "tok-backup")
        assert (
            bkp_c.post(
                "/api/rca/action",
                headers=bkp_h,
                json={
                    "gcp_project_id": proj,
                    "sid": "PRD",
                    "action": "purge_verified_staging",
                    "dry_run": True,
                },
            ).status_code
            == 200
        )
        assert (
            bkp_c.post(
                "/api/restore/validate",
                headers=bkp_h,
                json={
                    "restore_scope": "db_only",
                    "source_sid": "PRD",
                    "source_gcp_project": proj,
                    "target_sid": "PRD",
                    "target_gcp_project": proj,
                    "db_operation_mode": "recovery",
                    "vm_operation_mode": "not_applicable",
                    "recovery_timestamp_utc": "2026-12-09 05:00:00 UTC",
                },
            ).status_code
            == 403
        )
        assert (
            bkp_c.post(
                "/api/rca/action",
                headers=bkp_h,
                json={
                    "gcp_project_id": proj,
                    "sid": "PRD",
                    "action": "run_hsr_restore_disable_primary",
                    "dry_run": True,
                },
            ).status_code
            == 403
        )

        # 5. backup_architect: CAN save configs; DENIED (403) on backup trigger & recovery!
        arch_c, arch_h = _iap_client_for(app, monkeypatch, "architect@example.com", "tok-architect")
        assert (
            arch_c.post(
                "/api/configs/save",
                headers=arch_h,
                json={"gcp_project_id": proj, "sid": "PRD"},
            ).status_code
            == 200
        )
        assert (
            arch_c.post(
                "/api/backup/db/trigger",
                headers=arch_h,
                json=trigger_payload,
            ).status_code
            == 403
        )

        # 6. recovery_approver: CAN approve recovery@example.com's L4 request; DENIED on executing recovery!
        pending = create_dual_approval_request(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            target_sid="PRD",
            target_summary="Approved DR recovery",
            plan_hash="abcdef0123456789",
            requester="recovery@example.com",
        )
        apr_c, apr_h = _iap_client_for(app, monkeypatch, "approver@example.com", "tok-approver")
        apr_ok = apr_c.post(
            "/api/enterprise/approvals/review",
            headers=apr_h,
            json={
                "gcp_project_id": proj,
                "approval_id": pending["approval_id"],
                "decision": "approved",
            },
        )
        assert apr_ok.status_code == 200
        assert apr_ok.json()["status"] == "approved"
        assert (
            apr_c.post(
                "/api/restore/execute",
                headers=apr_h,
                json={
                    "restore_plan_hash": "abcdef0123456789",
                    "execution_mode": "automated",
                    "user_confirmed": True,
                    "apps_stopped_confirmed": True,
                    "confirm_target_sid": "PRD",
                    "dry_run": False,
                },
            ).status_code
            == 403
        )

        # 7. security_governance_admin: CAN edit governance & manage RBAC; DENIED on recovery & backup triggers!
        sec_c, sec_h = _iap_client_for(app, monkeypatch, "secadmin@example.com", "tok-secadmin")
        assert (
            sec_c.post(
                "/api/enterprise/governance",
                headers=sec_h,
                json={"gcp_project_id": proj, "autonomy_ceiling": "L2"},
            ).status_code
            == 200
        )
        new_b = sec_c.post(
            "/api/enterprise/rbac/bindings",
            headers=sec_h,
            json={
                "gcp_project_id": proj,
                "subject": "new-dr@example.com",
                "roles": ["recovery_operator"],
                "sids": ["PRD"],
            },
        )
        assert new_b.status_code == 200
        bid = new_b.json()["binding"]["binding_id"]
        chk = sec_c.post(
            "/api/enterprise/rbac/check",
            headers=sec_h,
            json={
                "gcp_project_id": proj,
                "subject_email": "new-dr@example.com",
                "permission": "restore.execute",
                "sid": "PRD",
            },
        )
        assert chk.status_code == 200
        assert chk.json()["decision"]["allowed"] is True
        chk_bkp = sec_c.post(
            "/api/enterprise/rbac/check",
            headers=sec_h,
            json={
                "gcp_project_id": proj,
                "subject_email": "new-dr@example.com",
                "permission": "backup.trigger",
                "sid": "PRD",
            },
        )
        assert chk_bkp.json()["decision"]["allowed"] is False

        # Revoke immediately removes permission
        assert (
            sec_c.post(
                "/api/enterprise/rbac/bindings/revoke",
                headers=sec_h,
                json={"gcp_project_id": proj, "binding_id": bid},
            ).status_code
            == 200
        )
        assert (
            sec_c.post(
                "/api/restore/execute",
                headers=sec_h,
                json={
                    "restore_plan_hash": "abcdef0123456789",
                    "execution_mode": "automated",
                    "user_confirmed": True,
                    "apps_stopped_confirmed": True,
                    "confirm_target_sid": "PRD",
                    "dry_run": False,
                },
            ).status_code
            == 403
        )
    finally:
        reset_in_memory_rbac()
        reset_in_memory_governance()


@pytest.mark.asyncio
async def test_adk_copilot_before_tool_callback_blocks_privilege_escalation() -> None:
    """Verify ADK Skill Copilot cannot escalate privileges via prompt injection — before_tool_callback enforces RBAC."""
    reset_in_memory_rbac()
    try:
        proj = "rbac-ai-proj"
        upsert_role_binding(
            gcp_project_id=proj,
            subject="backup-only@example.com",
            roles=["backup_operator"],
            projects=[proj],
            sids=["PRD"],
            actor="secadmin@example.com",
        )
        bkp_authz = resolve_actor_authorization(
            actor_email="backup-only@example.com", gcp_project_id=proj
        )
        ctx = _FakeCtx(state={"_actor_authz": bkp_authz})

        # Backup operator asking AI Copilot to validate/execute recovery MUST fail closed with forbidden_rbac!
        res_val = await backup_guardrail_callback(
            _FakeTool("validate_restore_request"),  # type: ignore[arg-type]
            {"target_gcp_project": proj, "target_sid": "PRD"},
            ctx,  # type: ignore[arg-type]
        )
        assert res_val is not None
        assert res_val["status"] == "forbidden_rbac"
        assert res_val["missing_permission"] == "restore.validate"

        res_exec = await backup_guardrail_callback(
            _FakeTool("execute_hana_restore"),  # type: ignore[arg-type]
            {"execution_mode": "automated", "confirm_target_sid": "PRD"},
            ctx,  # type: ignore[arg-type]
        )
        assert res_exec is not None
        assert res_exec["status"] == "forbidden_rbac"
        assert res_exec["missing_permission"] == "restore.execute"

        # Direct helper check + revocation
        assert check_permission(bkp_authz, "backup.trigger", gcp_project_id=proj, sid="PRD")["allowed"] is True
        assert check_permission(bkp_authz, "backup.trigger", gcp_project_id=proj, sid="QAS")["allowed"] is False

        # Verify revocation helper works cleanly
        bid = bkp_authz["bindings"][0]["binding_id"]
        revoke_role_binding(gcp_project_id=proj, binding_id=bid, actor="secadmin@example.com")
        after_rev = resolve_actor_authorization(
            actor_email="backup-only@example.com", gcp_project_id=proj
        )
        assert after_rev["roles"] == ["backup_viewer"]

        # Verify RBAC UI hooks present in static assets
        html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
        js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
        for tok in (
            'id="btn-aihub-tab-rbac"',
            'id="aihub-view-rbac"',
            'id="form-rbac-binding"',
            'id="form-rbac-check"',
            'id="rbac-bindings-tbody"',
            'id="rbac-roles-grid"',
            'id="header-role-pill"',
        ):
            assert tok in html_src, f"Missing RBAC UI hook: {tok}"
        for fn in (
            "function applyActorRbacFromSession(",
            "function applyRbacUiCapabilities(",
            "function loadEnterpriseRbac(",
            "function saveRbacBinding(",
            "function runRbacPolicyCheck(",
        ):
            assert fn in js_src, f"Missing RBAC JS controller: {fn}"
    finally:
        reset_in_memory_rbac()
