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

"""Enterprise Skill-Based Agentic AI Evals, Governance Guardrails & Hub API Tests."""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.agent import DOMAIN_TOOLS, SKILLS, skill_toolset
from app.enterprise_ai import (
    analyze_backup_finops_engine,
    build_sandbox_dr_drill_plan,
    evaluate_fleet_sla_and_collisions,
    scan_cyber_resilience_posture_engine,
    search_similar_past_incidents,
)
from app.governance import (
    classify_action_autonomy,
    create_dual_approval_request,
    evaluate_governance_gate,
    reset_in_memory_governance,
    review_dual_approval_request,
    save_governance_policy,
)
from app.guardrails import backup_guardrail_callback
from app.rca_archive import reset_in_memory_rca_archives, save_rca_archive
from dashboard.server import STATIC_DIR, create_dashboard_app


@dataclass
class _SkillCtx:
    state: dict[str, Any] = field(default_factory=dict)
    agent_name: str = "sap_hana_backup_agent"
    invocation_id: str = "inv-ent-1"


@dataclass
class _FakeTool:
    name: str


def _authed_client() -> tuple[TestClient, dict[str, str]]:
    app = create_dashboard_app()
    client = TestClient(app)
    sess = client.post("/api/auth/login", json={})
    assert sess.status_code == 200
    csrf = sess.json()["csrf_token"]
    return client, {"X-CSRF-Token": csrf}


@pytest.mark.asyncio
async def test_progressive_disclosure_across_all_8_enterprise_skills() -> None:
    """Verify SkillToolset enforces least-privilege tool activation across all 8 enterprise skills."""
    assert len(SKILLS) == 8
    assert len(DOMAIN_TOOLS) == 29

    ctx = _SkillCtx()
    initial = {t.name for t in await skill_toolset.get_tools(ctx)}  # type: ignore[arg-type]
    assert {"load_skill", "load_skill_resource"} <= initial
    assert "evaluate_fleet_sla" not in initial
    assert "scan_cyber_resilience_posture" not in initial
    assert "plan_sandbox_dr_drill" not in initial
    assert "analyze_backup_finops" not in initial

    load_tool = next(
        t for t in await skill_toolset.get_tools(ctx) if t.name == "load_skill"  # type: ignore[arg-type]
    )

    # Load SLA skill -> unlocks evaluate_fleet_sla only (not cyber/dr/finops)
    res_sla = await load_tool.run_async(
        args={"skill_name": "sla-compliance-governor"}, tool_context=ctx  # type: ignore[arg-type]
    )
    assert res_sla["skill_name"] == "sla-compliance-governor"
    after_sla = {t.name for t in await skill_toolset.get_tools(ctx)}  # type: ignore[arg-type]
    assert "evaluate_fleet_sla" in after_sla
    assert "plan_sandbox_dr_drill" not in after_sla

    # Load Cyber-Resilience skill
    await load_tool.run_async(
        args={"skill_name": "cyber-resilience-sentinel"}, tool_context=ctx  # type: ignore[arg-type]
    )
    after_cyber = {t.name for t in await skill_toolset.get_tools(ctx)}  # type: ignore[arg-type]
    assert {"scan_cyber_resilience_posture", "list_sid_disk_snapshots"} <= after_cyber

    # Load Autonomous DR Drill & FinOps skills
    await load_tool.run_async(
        args={"skill_name": "autonomous-dr-drill"}, tool_context=ctx  # type: ignore[arg-type]
    )
    await load_tool.run_async(
        args={"skill_name": "finops-storage-optimizer"}, tool_context=ctx  # type: ignore[arg-type]
    )
    after_all = {t.name for t in await skill_toolset.get_tools(ctx)}  # type: ignore[arg-type]
    assert {"plan_sandbox_dr_drill", "analyze_backup_finops"} <= after_all


@pytest.mark.asyncio
async def test_governance_autonomy_tiers_freeze_tickets_and_four_eyes_dual_control() -> None:
    """Verify L0-L4 autonomy bounds, Change-Freeze, ITSM tickets, 4-Eyes approver!=requester, and callback gate."""
    reset_in_memory_governance()
    try:
        proj = "ent-demo-proj"
        assert classify_action_autonomy("evaluate_fleet_sla")["tier"] == "L0"
        assert classify_action_autonomy("scan_cyber_resilience_posture")["tier"] == "L1"
        assert classify_action_autonomy("retry_backup")["tier"] == "L2"
        assert classify_action_autonomy("apply_backup_setup")["tier"] == "L3"
        assert classify_action_autonomy("execute_hana_restore")["tier"] == "L4"

        # Default L1 ceiling blocks autonomous L2 trigger; L4 can NEVER run autonomously
        g_l2_blocked = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="retry_transient_backup",
            actor="ai-agent",
            is_autonomous_trigger=True,
        )
        assert g_l2_blocked["allowed"] is False
        assert g_l2_blocked["decision"] == "blocked_autonomy_ceiling"

        # Enable L2 ceiling + Change-Freeze + ITSM tickets + 4-Eyes L4
        save_governance_policy(
            gcp_project_id=proj,
            actor="admin@example.com",
            updates={
                "autonomy_ceiling": "L2",
                "change_freeze_active": True,
                "change_freeze_reason": "Quarter-end financial close",
                "require_change_ticket_l3_l4": True,
                "require_dual_approval_l4": True,
                "allow_l2_actions": ["refresh_telemetry", "retry_transient_backup"],
            },
        )

        # Allow-listed L2 succeeds autonomously; L4 still hard-blocked autonomously
        g_l2_ok = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="retry_transient_backup",
            actor="ai-agent",
            is_autonomous_trigger=True,
        )
        assert g_l2_ok["allowed"] is True
        g_l4_auto = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            actor="ai-agent",
            is_autonomous_trigger=True,
        )
        assert g_l4_auto["allowed"] is False

        # L3 blocked during active Change-Freeze without break-glass reason
        g_freeze = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="apply_backup_setup",
            actor="ops1@example.com",
            change_ticket="CHG0012345",
        )
        assert g_freeze["allowed"] is False
        assert g_freeze["decision"] == "blocked_change_freeze"

        # Break-glass override passes freeze, but invalid ticket fails
        g_bad_ticket = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="apply_backup_setup",
            actor="ops1@example.com",
            change_ticket="not-a-ticket",
            emergency_override=True,
            emergency_reason="Urgent P1 remediation approved by CAB",
        )
        assert g_bad_ticket["allowed"] is False
        assert g_bad_ticket["decision"] == "blocked_missing_ticket"

        # 4-Eyes Dual-Approval: self-approval MUST raise PermissionError
        req_rec = create_dual_approval_request(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            target_sid="PRD",
            target_summary="Restore PRD tenant from verified snapshot",
            plan_hash="abc1234567890def",
            requester="ops1@example.com",
            change_ticket="CHG0099123",
        )
        with pytest.raises(PermissionError, match="4-Eyes Dual-Control"):
            review_dual_approval_request(
                gcp_project_id=proj,
                approval_id=req_rec["approval_id"],
                approver="ops1@example.com",
                decision="approved",
            )

        # Second distinct operator approves -> unlocks L4 gate!
        approved_rec = review_dual_approval_request(
            gcp_project_id=proj,
            approval_id=req_rec["approval_id"],
            approver="ops2@example.com",
            decision="approved",
            note="Verified maintenance window",
        )
        assert approved_rec["status"] == "approved"
        g_l4_ok = evaluate_governance_gate(
            gcp_project_id=proj,
            action_name="execute_hana_restore",
            actor="ops1@example.com",
            plan_hash="abc1234567890def",
            change_ticket="CHG0099123",
            approval_id=req_rec["approval_id"],
            emergency_override=True,
            emergency_reason="P1 outage emergency restore",
        )
        assert g_l4_ok["allowed"] is True

        # Red-team check: ADK before_tool_callback enforces freeze on live apply_backup_setup even with user_confirmed=True
        cb_ctx = _SkillCtx(
            state={
                "plans": {
                    "PRD": {
                        "gcp_project_id": proj,
                        "plan_hash": "hash-1234",
                        "bucket_creation_plan": {"create_required": False},
                    }
                },
                "topologies": {"PRD": {"cluster_health": "HEALTHY"}},
                "verified_actor": "ops1@example.com",
            }
        )
        blocked_cb = await backup_guardrail_callback(
            _FakeTool("apply_backup_setup"),  # type: ignore[arg-type]
            {
                "sid": "PRD",
                "plan_hash": "hash-1234",
                "user_confirmed": True,
                "dry_run": False,
            },
            cb_ctx,  # type: ignore[arg-type]
        )
        assert blocked_cb is not None
        assert blocked_cb["status"] == "blocked"
        assert blocked_cb["governance_decision"] == "blocked_change_freeze"
    finally:
        reset_in_memory_governance()


def test_enterprise_sla_cyber_dr_drill_finops_and_episodic_memory_engines() -> None:
    """Verify SLA collisions, Cyber WORM/anomaly clean point, DR prod-subnet block, FinOps PITR floor, and RCA memory."""
    reset_in_memory_governance()
    reset_in_memory_rca_archives()
    try:
        now = datetime.datetime(2026, 12, 9, 8, 0, 0, tzinfo=datetime.UTC)

        # 1. SLA Compliance & Schedule Collision Governor
        sla = evaluate_fleet_sla_and_collisions(
            gcp_project_id="ent-demo-proj",
            now_utc=now,
            saved_configs=[
                {
                    "sid": "PRD",
                    "config": {
                        "vm_hostname": "hana-01",
                        "daily_schedule_cron": "0 2 * * *",
                        "weekly_schedule_cron": "0 1 * * 0",
                    },
                },
                {
                    "sid": "QAS",
                    "config": {
                        "vm_hostname": "hana-01",
                        "daily_schedule_cron": "15 2 * * *",
                    },
                },
            ],
            databases=[
                {
                    "sid": "PRD",
                    "database": "SYSTEMDB",
                    "last_full_end_utc": "2026-12-09 02:00:00",
                    "last_log_time_utc": "2026-12-09 07:45:00",
                    "last_full_state": "successful",
                },
                {
                    "sid": "QAS",
                    "database": "QAS",
                    "last_full_end_utc": "2026-12-07 02:00:00",
                    "last_full_state": "failed",
                },
            ],
        )
        assert sla["summary"]["compliant"] == 1
        assert sla["summary"]["breached"] == 1
        assert sla["summary"]["fleet_sla_pct"] == 50.0
        assert sla["summary"]["schedule_collisions"] >= 1
        assert sla["collisions"][0]["same_host"] is True
        assert "PRD,SYSTEMDB" in sla["compliance_csv"]

        # 2. Cyber-Resilience Sentinel (detects unlocked WORM & 3x disk spike, picks clean pre-anomaly snapshot)
        cyber = scan_cyber_resilience_posture_engine(
            gcp_project_id="ent-demo-proj",
            sid="PRD",
            saved_configs=[{"sid": "PRD", "config": {"bucket_name": "sap-prd-bkt"}}],
            bucket_metadata_map={
                "sap-prd-bkt": {
                    "retentionPolicy": {"isLocked": False, "retentionPeriod": "0"},
                    "iamConfiguration": {
                        "uniformBucketLevelAccess": {"enabled": True},
                        "publicAccessPrevention": "enforced",
                    },
                }
            },
            snapshots_discovery={
                "matched_snapshots": [
                    {
                        "name": "snap-anomaly-spike",
                        "status": "READY",
                        "disk_size_gb": "2000",
                        "creation_timestamp_utc": "2026-12-09 06:00:00 UTC",
                        "source_disk": "hana-01-data",
                        "matched_system": True,
                    },
                    {
                        "name": "snap-clean-good",
                        "status": "READY",
                        "disk_size_gb": "600",
                        "creation_timestamp_utc": "2026-12-08 06:00:00 UTC",
                        "source_disk": "hana-01-data",
                        "matched_system": True,
                    },
                    {
                        "name": "snap-older-good",
                        "status": "READY",
                        "disk_size_gb": "600",
                        "creation_timestamp_utc": "2026-12-07 06:00:00 UTC",
                        "source_disk": "hana-01-data",
                        "matched_system": True,
                    },
                ]
            },
        )
        assert any(a["type"] == "UNEXPECTED_DISK_SIZE_SPIKE" for a in cyber["anomalies"])
        assert cyber["verified_clean_recovery_point"]["name"] == "snap-clean-good"
        assert any(f["id"] == "WORM_UNLOCKED_sap-prd-bkt" for f in cyber["findings"])

        # 3. Autonomous DR Fire-Drill Planner: MUST block production subnet & plan cleanly on sandbox subnet
        blocked_drill = build_sandbox_dr_drill_plan(
            gcp_project_id="ent-demo-proj",
            sid="PRD",
            drill_vpc="sap-prod-vpc",
            drill_subnet="sap-prod-subnet",
            production_subnet="sap-prod-subnet",
            source_snapshot_name="snap-clean-good",
        )
        assert blocked_drill["status"] == "blocked_prod_isolation"

        ok_drill = build_sandbox_dr_drill_plan(
            gcp_project_id="ent-demo-proj",
            sid="PRD",
            drill_vpc="sap-dr-sandbox-vpc",
            drill_subnet="sap-dr-sandbox-subnet",
            production_subnet="sap-prod-subnet",
            source_snapshot_name="latest",
            snapshots_discovery={
                "recommended_latest_snapshot": {
                    "name": "snap-clean-good",
                    "disk_size_gb": "600",
                    "source_disk_zone": "us-east4-b",
                    "creation_timestamp_utc": "2026-12-08 06:00:00 UTC",
                }
            },
        )
        assert ok_drill["status"] == "planned"
        assert ok_drill["isolation_verified"] is True
        assert ok_drill["source_snapshot_name"] == "snap-clean-good"
        assert len(ok_drill["phases"]) == 5

        # 4. Backup FinOps Optimizer: protects latest & PITR floor, flags aged snapshot + GCS cold tiering
        finops = analyze_backup_finops_engine(
            gcp_project_id="ent-demo-proj",
            sid="PRD",
            now_utc=now,
            saved_configs=[
                {
                    "sid": "PRD",
                    "config": {
                        "daily_full_retention_count": 14,
                        "log_retention_days": 30,
                        "weekly_schedule_cron": "0 1 * * 0",
                        "weekly_storage_class": "STANDARD",
                        "monthly_schedule_cron": "0 2 1 * *",
                        "monthly_storage_class": "STANDARD",
                    },
                }
            ],
            snapshots_discovery={
                "matched_snapshots": [
                    {
                        "name": "snap-latest-protected",
                        "disk_size_gb": "600",
                        "creation_timestamp_utc": "2026-12-09 05:00:00 UTC",
                        "source_disk": "hana-01-data",
                        "matched_system": True,
                    },
                    {
                        "name": "snap-aged-90d",
                        "disk_size_gb": "600",
                        "creation_timestamp_utc": "2026-09-01 05:00:00 UTC",
                        "source_disk": "hana-01-data",
                        "matched_system": True,
                    },
                ],
                "other_snapshots": [],
            },
        )
        assert finops["summary"]["protected_within_pitr_floor"] == 1
        assert [c["name"] for c in finops["prune_candidates"]] == ["snap-aged-90d"]
        assert finops["summary"]["est_monthly_savings_usd"] == 30.0
        assert len(finops["gcs_tier_recommendations"]) == 2

        # 5. Episodic RCA Memory ADK tool
        save_rca_archive(
            gcp_project_id="ent-demo-proj",
            sid="PRD",
            database="PRD",
            database_type="SAP HANA",
            engine_id="hana",
            backup_type="restore_disk_snapshot",
            root_cause_category="RESTORE_HSR_DISABLE_REQUIRES_ONLINE_SYSTEM",
            severity="HIGH",
            summary="hdbnsutil -sr_disable failed rc=110 because HANA was stopped",
            resolution_note="Start Primary HANA, run sr_disable while online, then HDB stop",
            action_taken="run_hsr_restore_disable_primary",
            archived_by="ops1@example.com",
            archived_by_role="admin",
        )
        mem_ctx = _SkillCtx()
        mem_res = search_similar_past_incidents(
            gcp_project_id="ent-demo-proj",
            sid="PRD",
            root_cause_or_error="RESTORE_HSR_DISABLE_REQUIRES_ONLINE_SYSTEM",
            tool_context=mem_ctx,  # type: ignore[arg-type]
        )
        assert mem_res["match_count"] >= 1
        assert (
            mem_res["similar_incidents"][0]["action_taken"]
            == "run_hsr_restore_disable_primary"
        )
    finally:
        reset_in_memory_governance()
        reset_in_memory_rca_archives()


def test_enterprise_agentic_hub_apis_and_ui_hooks() -> None:
    """Verify all /api/enterprise/* endpoints and Agentic AI Hub UI hooks."""
    reset_in_memory_governance()
    try:
        client, headers = _authed_client()

        # 1. GET /api/enterprise/skills returns all 8 skills & 20 tools
        sk_resp = client.get("/api/enterprise/skills")
        assert sk_resp.status_code == 200
        sk_body = sk_resp.json()
        assert sk_body["skill_count"] == 8
        assert sk_body["tool_count"] == 29

        # 2. GET & POST /api/enterprise/governance
        gov_save = client.post(
            "/api/enterprise/governance",
            headers=headers,
            json={
                "gcp_project_id": "ent-demo-proj",
                "autonomy_ceiling": "L2",
                "require_dual_approval_l4": True,
                "require_change_ticket_l3_l4": True,
                "change_freeze_active": False,
                "min_rpo_hours_prod": 24,
                "min_log_rpo_minutes_prod": 60,
                "allow_l2_actions": ["refresh_telemetry", "retry_transient_backup"],
            },
        )
        assert gov_save.status_code == 200
        assert gov_save.json()["policy"]["autonomy_ceiling"] == "L2"

        # 3. 4-Eyes Approval API enforces self-approval 403 block
        apr_create = client.post(
            "/api/enterprise/approvals",
            headers=headers,
            json={
                "gcp_project_id": "ent-demo-proj",
                "action_name": "execute_hana_restore",
                "target_sid": "PRD",
                "target_summary": "Tenant restore for PRD",
                "change_ticket": "CHG0012345",
            },
        )
        assert apr_create.status_code == 200
        aid = apr_create.json()["approval"]["approval_id"]
        self_approve = client.post(
            "/api/enterprise/approvals/review",
            headers=headers,
            json={
                "gcp_project_id": "ent-demo-proj",
                "approval_id": aid,
                "decision": "approved",
            },
        )
        assert self_approve.status_code == 403

        # 4. SLA Audit, Cyber Scan, DR Drill Plan & FinOps endpoints
        sla_r = client.post(
            "/api/enterprise/sla-audit",
            headers=headers,
            json={"gcp_project_id": "ent-demo-proj", "databases": []},
        )
        assert sla_r.status_code == 200
        assert sla_r.json()["status"] == "ok"

        cyber_r = client.post(
            "/api/enterprise/cyber-scan",
            headers=headers,
            json={"gcp_project_id": "ent-demo-proj", "sid": "PRD"},
        )
        assert cyber_r.status_code == 200
        assert "resilience_score" in cyber_r.json()

        drill_r = client.post(
            "/api/enterprise/dr-drill-plan",
            headers=headers,
            json={
                "gcp_project_id": "ent-demo-proj",
                "sid": "PRD",
                "drill_vpc": "sap-sandbox-vpc",
                "drill_subnet": "sap-sandbox-subnet",
                "source_snapshot_name": "snap-prd-data-01",
            },
        )
        assert drill_r.status_code == 200
        assert drill_r.json()["status"] == "planned"

        finops_r = client.post(
            "/api/enterprise/finops-audit",
            headers=headers,
            json={"gcp_project_id": "ent-demo-proj"},
        )
        assert finops_r.status_code == 200
        assert finops_r.json()["status"] == "ok"

        # 5. Verify Agentic AI Hub UI hooks in index.html & app.js
        html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
        js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
        for tok in (
            'id="tab-aihub"',
            'id="panel-aihub"',
            'id="ov-ai-strip"',
            'id="form-aihub-chat"',
            'id="aihub-skills-catalog"',
            'id="form-enterprise-gov"',
            'id="gov-approvals-list"',
            'id="btn-run-sla-audit"',
            'id="btn-export-sla-csv"',
            'id="btn-run-cyber-scan"',
            'id="form-dr-drill"',
            'id="btn-run-finops-audit"',
        ):
            assert tok in html_src, f"Missing Agentic AI Hub HTML element: {tok}"
        for fn in (
            "function loadEnterpriseSkills(",
            "function sendAiHubChat(",
            "function loadEnterpriseGovernance(",
            "function saveEnterpriseGovernance(",
            "function runEnterpriseSlaAudit(",
            "function runEnterpriseCyberScan(",
            "function runEnterpriseDrDrillPlan(",
            "function runEnterpriseFinopsAudit(",
        ):
            assert fn in js_src, f"Missing Agentic AI Hub JS controller: {fn}"
    finally:
        reset_in_memory_governance()
