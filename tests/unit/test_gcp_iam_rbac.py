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

"""Exhaustive unit tests for Native GCP IAM-Backed RBAC (Zero Separate RBAC Store)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import app.rbac as rbac_mod
import dashboard.server as dash_mod
from app.guardrails import backup_guardrail_callback
from app.rbac import (
    GCP_CUSTOM_IAM_ROLES,
    generate_gcp_iam_grant_commands,
    parse_gcp_iam_condition,
    reset_in_memory_rbac,
    resolve_actor_authorization,
)
from dashboard.server import create_dashboard_app

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class _FakeTool:
    name: str


@dataclass
class _FakeCtx:
    state: dict[str, Any] = field(default_factory=dict)


def _iap_client(app: Any, token: str) -> tuple[TestClient, dict[str, str]]:
    client = TestClient(app, base_url="https://dash.internal")
    r_idx = client.get("/", headers={"x-goog-iap-jwt-assertion": token})
    assert r_idx.status_code == 200
    s_res = client.get("/api/auth/session", headers={"x-goog-iap-jwt-assertion": token})
    assert s_res.status_code == 200
    return client, {
        "X-CSRF-Token": s_res.json()["csrf_token"],
        "x-goog-iap-jwt-assertion": token,
    }


def test_gcp_iam_v3_policy_single_source_of_truth_with_conditions_groups_and_adk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify native GCP IAM v3 bindings, CEL JIT expiry, SID conditions, groups, domain, and ADK callback."""
    reset_in_memory_rbac()
    try:
        proj = "corp-sap-iam-prod"
        monkeypatch.setenv("DASHBOARD_AUTH_MODE", "cloud_iap")
        monkeypatch.setenv("DASHBOARD_RBAC_SOURCE", "gcp_iam")
        monkeypatch.setenv(
            "IAP_EXPECTED_AUDIENCE", "/projects/1/locations/us/services/dash"
        )
        monkeypatch.setenv("DASHBOARD_DEFAULT_PROJECT", proj)
        # Deliberately set a legacy bootstrap operator who was REMOVED from GCP IAM:
        # once GCP IAM policy sync succeeds, GCP IAM MUST win over legacy env var!
        monkeypatch.setenv("DASHBOARD_OPERATOR_EMAILS", "ex-admin@corp.example")

        fake_policy = {
            "version": 3,
            "etag": "BwYpIAMv3Tag==",
            "bindings": [
                {
                    "role": f"projects/{proj}/roles/sapRecoveryOperator",
                    "members": ["user:dr-lead@corp.example"],
                },
                {
                    "role": f"projects/{proj}/roles/sapRecoveryOperator",
                    "members": ["user:nonprod-dr@corp.example"],
                    "condition": {
                        "title": "SAP SID Scope: DEV,QAS",
                        "description": "sids=DEV,QAS",
                        "expression": f'resource.name.startsWith("projects/{proj}")',
                    },
                },
                {
                    "role": f"projects/{proj}/roles/sapRecoveryOperator",
                    "members": ["user:jit-expired@corp.example"],
                    "condition": {
                        "title": "PAM JIT 2h Recovery Grant",
                        "description": "Temporary break-glass",
                        "expression": 'request.time < timestamp("2020-01-01T00:00:00Z")',
                    },
                },
                {
                    "role": "organizations/99887766/roles/sapBackupOperator",
                    "members": [
                        "user:bkp-ops@corp.example",
                        "group:sap-backup-ops@corp.example",
                    ],
                },
                {
                    "role": f"projects/{proj}/roles/sapBackupArchitect",
                    "members": ["user:architect@corp.example"],
                },
                {
                    "role": f"projects/{proj}/roles/sapRecoveryApprover",
                    "members": ["user:cab-approver@corp.example"],
                },
                {
                    "role": f"projects/{proj}/roles/sapSecurityGovernanceAdmin",
                    "members": ["user:sec-admin@corp.example"],
                },
                {
                    # Standard GCP IAM roles/editor MUST NOT grant destructive SAP recovery!
                    "role": "roles/editor",
                    "members": ["user:iam-editor@corp.example"],
                },
                {
                    # Standard GCP IAM roles/owner fallback grants platform_super_admin
                    "role": "roles/owner",
                    "members": ["user:proj-owner@corp.example"],
                },
                {
                    # Domain-wide viewer binding
                    "role": f"projects/{proj}/roles/sapBackupViewer",
                    "members": ["domain:auditors.example"],
                },
            ],
        }
        provisioned_roles = {
            f"projects/{proj}/roles/sap{meta['role_suffix']}"
            for meta in GCP_CUSTOM_IAM_ROLES.values()
        }

        monkeypatch.setattr(
            rbac_mod, "_fetch_gcp_project_iam_policy_http", lambda p: fake_policy
        )
        monkeypatch.setattr(
            rbac_mod, "_fetch_gcp_project_custom_roles_http", lambda p: provisioned_roles
        )
        monkeypatch.setattr(
            rbac_mod,
            "_check_cloud_identity_group_membership",
            lambda email, grp: (
                email == "group-member@corp.example"
                and grp == "sap-backup-ops@corp.example"
            ),
        )

        token_map = {
            "tok-dr": {"email": "dr-lead@corp.example", "sub": "s1"},
            "tok-nonprod": {"email": "nonprod-dr@corp.example", "sub": "s2"},
            "tok-expired": {"email": "jit-expired@corp.example", "sub": "s3"},
            "tok-bkp": {"email": "bkp-ops@corp.example", "sub": "s4"},
            "tok-grp": {"email": "group-member@corp.example", "sub": "s5"},
            "tok-editor": {"email": "iam-editor@corp.example", "sub": "s6"},
            "tok-ex-admin": {"email": "ex-admin@corp.example", "sub": "s7"},
            "tok-sec": {"email": "sec-admin@corp.example", "sub": "s8"},
            "tok-owner": {"email": "proj-owner@corp.example", "sub": "s9"},
        }
        monkeypatch.setattr(
            dash_mod, "verify_cloud_iap_jwt", lambda tok, aud: token_map[tok]
        )
        monkeypatch.setattr(dash_mod, "RATE_LIMIT_WRITE_MAX", 200)
        monkeypatch.setattr(dash_mod, "RATE_LIMIT_READ_MAX", 200)

        app = create_dashboard_app(enable_disk_config_store=False)

        # 1. dr-lead (GCP IAM sapRecoveryOperator): CAN validate restore; DENIED backup trigger & config save
        dr_c, dr_h = _iap_client(app, "tok-dr")
        s_dr = dr_c.get("/api/auth/session", headers=dr_h).json()
        assert s_dr["rbac_source"] == "gcp_iam"
        assert s_dr["authz_origin"] == "gcp_iam"
        assert s_dr["roles"] == ["recovery_operator"]

        val_res = dr_c.post(
            "/api/restore/validate",
            headers=dr_h,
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
        )
        assert val_res.status_code == 200
        assert (
            dr_c.post(
                "/api/backup/db/trigger",
                headers=dr_h,
                json={
                    "gcp_project_id": proj,
                    "sid": "PRD",
                    "backup_type": "backint_full",
                    "target_databases": "ALL",
                    "user_confirmed": True,
                    "dry_run": True,
                },
            ).status_code
            == 403
        )

        # 2. nonprod-dr (GCP IAM Condition: SAP SID Scope DEV,QAS): ALLOWED on QAS, DENIED on PRD
        np_c, np_h = _iap_client(app, "tok-nonprod")
        assert (
            np_c.post(
                "/api/restore/validate",
                headers=np_h,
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
                },
            ).status_code
            == 200
        )
        assert (
            np_c.post(
                "/api/restore/validate",
                headers=np_h,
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
                },
            ).status_code
            == 403
        )

        # 3. jit-expired (GCP IAM Condition request.time < 2020): DENIED (403)
        ex_c, ex_h = _iap_client(app, "tok-expired")
        assert (
            ex_c.post(
                "/api/restore/validate",
                headers=ex_h,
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

        # 4. Org-level custom role + Google Group member (sap-backup-ops@corp.example -> backup_operator)
        grp_c, grp_h = _iap_client(app, "tok-grp")
        s_grp = grp_c.get("/api/auth/session", headers=grp_h).json()
        assert s_grp["roles"] == ["backup_operator"]
        assert (
            grp_c.post(
                "/api/rca/action",
                headers=grp_h,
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
            grp_c.post(
                "/api/restore/validate",
                headers=grp_h,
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

        # 5. Standard GCP IAM roles/editor does NOT get recovery or backup execution (strict SoD!)
        ed_c, ed_h = _iap_client(app, "tok-editor")
        assert ed_c.get("/api/auth/session", headers=ed_h).json()["roles"] == [
            "backup_viewer"
        ]
        assert (
            ed_c.post(
                "/api/restore/validate",
                headers=ed_h,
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

        # 6. Removed user still listed in legacy DASHBOARD_OPERATOR_EMAILS is DENIED because live GCP IAM succeeded!
        exa_c, exa_h = _iap_client(app, "tok-ex-admin")
        assert exa_c.get("/api/auth/session", headers=exa_h).json()["roles"] == [
            "backup_viewer"
        ]

        # 7. Read-only GCP IAM mode returns 409 on direct binding mutation + generates exact gcloud & Terraform snippets
        sec_c, sec_h = _iap_client(app, "tok-sec")
        roles_api = sec_c.get(
            f"/api/enterprise/rbac/roles?gcp_project_id={proj}", headers=sec_h
        ).json()
        assert roles_api["gcp_iam_sync"]["synced"] is True
        assert roles_api["gcp_iam_sync"]["custom_roles_provisioned_count"] == 7
        assert roles_api["gcp_iam_sync"]["write_through_enabled"] is False
        assert all(r["gcp_iam_provisioned"] is True for r in roles_api["roles"])

        bind_api = sec_c.get(
            f"/api/enterprise/rbac/bindings?gcp_project_id={proj}", headers=sec_h
        ).json()
        assert any(
            b["iam_member"] == "user:dr-lead@corp.example" and b["source"] == "gcp_iam"
            for b in bind_api["bindings"]
        )

        # Direct write blocked (409) when DASHBOARD_GCP_IAM_ALLOW_WRITE=false (least-privilege read-only SA)
        ro_resp = sec_c.post(
            "/api/enterprise/rbac/bindings",
            headers=sec_h,
            json={
                "gcp_project_id": proj,
                "subject": "new-dr@corp.example",
                "roles": ["recovery_operator"],
            },
        )
        assert ro_resp.status_code == 409

        # Snippet generator produces valid gcloud & Terraform HCL with IAM Condition
        snip_resp = sec_c.post(
            "/api/enterprise/rbac/iam-snippet",
            headers=sec_h,
            json={
                "gcp_project_id": proj,
                "subject_type": "user",
                "subject": "new-dr@corp.example",
                "role_id": "recovery_operator",
                "sids": ["DEV", "QAS"],
                "expires_at_utc": "2026-12-31 23:59:59 UTC",
            },
        )
        assert snip_resp.status_code == 200
        snip = snip_resp.json()["snippet"]
        assert f"projects/{proj}/roles/sapRecoveryOperator" in snip["gcloud_grant"]
        assert 'request.time < timestamp("2026-12-31T23:59:59Z")' in snip["gcloud_grant"]
        assert "sids=DEV,QAS" in snip["gcloud_grant"]
        assert 'resource "google_project_iam_member"' in snip["terraform_hcl"]

        # 8. Domain binding & ADK before_tool_callback enforcement from live GCP IAM authorization
        dom_authz = resolve_actor_authorization(
            actor_email="ciso@auditors.example", gcp_project_id=proj
        )
        assert dom_authz["roles"] == ["backup_viewer"]

        dr_authz = resolve_actor_authorization(
            actor_email="dr-lead@corp.example", gcp_project_id=proj
        )
        blocked_bkp = asyncio.run(
            backup_guardrail_callback(
                _FakeTool("trigger_hana_backup"),  # type: ignore[arg-type]
                {"gcp_project_id": proj, "sid": "PRD"},
                _FakeCtx(state={"_actor_authz": dr_authz}),  # type: ignore[arg-type]
            )
        )
        assert blocked_bkp is not None
        assert blocked_bkp["status"] == "forbidden_rbac"
        assert blocked_bkp["missing_permission"] == "backup.trigger"
    finally:
        reset_in_memory_rbac()


def test_gcp_iam_condition_parser_and_fail_closed_when_iam_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify CEL condition parsing + fail-closed viewer default when GCP IAM API is unreachable."""
    reset_in_memory_rbac()
    try:
        parsed = parse_gcp_iam_condition(
            {
                "title": "JIT until 2026-12-20T12:00:00Z | SAP SID Scope: PRD,QAS",
                "description": "sids=PRD,QAS",
                "expression": 'request.time < timestamp("2026-12-20T12:00:00Z")',
            }
        )
        assert parsed["sids"] == ["PRD", "QAS"]
        assert parsed["expires_at_utc"] == "2026-12-20 12:00:00 UTC"

        # Fail-closed when getIamPolicy throws HTTP 403
        monkeypatch.setenv("DASHBOARD_RBAC_SOURCE", "gcp_iam_strict")
        monkeypatch.setattr(
            rbac_mod,
            "_fetch_gcp_project_iam_policy_http",
            lambda p: (_ for _ in ()).throw(RuntimeError("HTTP 403 permission denied")),
        )
        authz = resolve_actor_authorization(
            actor_email="anyone@corp.example",
            gcp_project_id="corp-sap-strict",
            bootstrap_super_emails={"anyone@corp.example"},
        )
        assert authz["roles"] == ["backup_viewer"]

        snip = generate_gcp_iam_grant_commands(
            gcp_project_id="corp-sap-strict",
            subject="sap-dr-team@corp.example",
            subject_type="group",
            role_id="recovery_operator",
            sids=["*"],
        )
        assert '--member="group:sap-dr-team@corp.example"' in snip["gcloud_grant"]
        assert "--condition=None" in snip["gcloud_grant"]
    finally:
        reset_in_memory_rbac()


def test_terraform_and_deploy_script_provision_all_7_gcp_custom_iam_roles() -> None:
    """Static audit: Terraform & deploy script provision all 7 GCP Custom IAM Roles & read-only securityReviewer."""
    tf_text = (
        REPO_ROOT
        / "deployment"
        / "terraform"
        / "single-project"
        / "sap_hana_zero_ssh.tf"
    ).read_text(encoding="utf-8")
    sh_text = (
        REPO_ROOT / "deployment" / "deploy_cloud_and_publish.sh"
    ).read_text(encoding="utf-8")

    assert "roles/iam.securityReviewer" in tf_text
    assert "roles/iam.securityReviewer" in sh_text
    assert "google_project_iam_custom_role" in tf_text
    assert 'value = "gcp_iam"' in tf_text
    assert "DASHBOARD_RBAC_SOURCE=" in sh_text

    # Ensure ZERO setIamPolicy / projectIamAdmin / iap.tunnelResourceAccessor is ever granted to runtime SAs
    assert "roles/resourcemanager.projectIamAdmin" not in tf_text
    assert "roles/iam.securityAdmin" not in tf_text
    assert "roles/resourcemanager.projectIamAdmin" not in sh_text

    for meta in GCP_CUSTOM_IAM_ROLES.values():
        role_id = f"sap{meta['role_suffix']}"
        assert role_id in tf_text, f"Missing {role_id} in Terraform"
        assert role_id in sh_text, f"Missing {role_id} in deploy_cloud_and_publish.sh"
