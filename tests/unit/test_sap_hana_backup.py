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

"""Deterministic unit tests for models, IAP discovery, bucket creation, planning, RCA, and guardrails."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from app.agent import DOMAIN_TOOLS, SKILLS, app, root_agent, skill_toolset
from app.guardrails import backup_guardrail_callback, contains_secret_material
from app.models import (
    BackupStrategy,
    BucketCheckResult,
    RestoreRequest,
    SIDBackupConfig,
    TopologyResult,
    normalize_backup_strategy,
)
from app.planning import (
    build_pubsub_backup_listener_script,
    build_systemd_listener_unit,
    generate_backup_plan,
    merge_gcs_lifecycle_rules,
    stagger_cron,
)
from app.rca import MOCK_FAILURE_SCENARIOS, classify_backup_failure
from app.tools import (
    _build_backint_remote_script,
    _build_hana_global_ini_primary_script,
    _build_hana_global_ini_secondary_sync_script,
    _clean_ssh_stderr,
    _merge_hana_global_ini_backup_section,
    _parse_backint_status_output,
    _parse_live_discovery_output,
    _parse_pubsub_topic_target,
    _provision_pubsub_trigger_infra_live,
    apply_backup_setup,
    check_gcs_bucket,
    discover_hana_topology,
    plan_backup_setup,
    retry_backup,
    trigger_hana_backup,
    troubleshoot_backup_failure,
    validate_restore_request,
)


@dataclass
class _FakeTool:
    name: str


@dataclass
class _FakeToolContext:
    state: dict[str, Any] = field(default_factory=dict)
    tool_confirmation: Any = None

    def request_confirmation(self, **kwargs: Any) -> None:
        self.state["_last_confirmation_request"] = kwargs


def test_agent_wiring_preserved() -> None:
    assert app.name == "app"
    assert root_agent.name == "sap_hana_backup_agent"
    assert root_agent.tools == [skill_toolset]
    assert len(DOMAIN_TOOLS) == 29
    assert {s.name for s in SKILLS} == {
        "hana-fleet-discovery",
        "hana-backup-configure",
        "hana-backup-troubleshoot",
        "hana-restore-intake",
        "sla-compliance-governor",
        "cyber-resilience-sentinel",
        "autonomous-dr-drill",
        "finops-storage-optimizer",
    }
    assert root_agent.before_tool_callback is backup_guardrail_callback


@pytest.mark.asyncio
async def test_skill_toolset_progressive_disclosure_and_dynamic_tools() -> None:
    @dataclass
    class _SkillCtx:
        state: dict[str, Any] = field(default_factory=dict)
        agent_name: str = "sap_hana_backup_agent"
        invocation_id: str = "inv-1"

    ctx = _SkillCtx()
    before_names = {t.name for t in await skill_toolset.get_tools(ctx)}  # type: ignore[arg-type]
    assert {"load_skill", "load_skill_resource"} <= before_names
    assert "apply_backup_setup" not in before_names
    assert "retry_backup" not in before_names
    assert "validate_restore_request" not in before_names

    initial_tools = await skill_toolset.get_tools(ctx)  # type: ignore[arg-type]
    load_tool = next(t for t in initial_tools if t.name == "load_skill")
    res_cfg = await load_tool.run_async(
        args={"skill_name": "hana-backup-configure"},
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert res_cfg["skill_name"] == "hana-backup-configure"
    assert "backint-checklist.md" in str(res_cfg.get("resources", {}))

    after_cfg_names = {t.name for t in await skill_toolset.get_tools(ctx)}  # type: ignore[arg-type]
    assert {
        "discover_hana_topology",
        "check_gcs_bucket",
        "plan_backup_setup",
        "apply_backup_setup",
        "trigger_hana_backup",
    } <= after_cfg_names
    assert "retry_backup" not in after_cfg_names
    assert "validate_restore_request" not in after_cfg_names

    res_rca = await load_tool.run_async(
        args={"skill_name": "hana-backup-troubleshoot"},
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert res_rca["skill_name"] == "hana-backup-troubleshoot"
    after_rca_names = {t.name for t in await skill_toolset.get_tools(ctx)}  # type: ignore[arg-type]
    assert {"troubleshoot_backup_failure", "retry_backup"} <= after_rca_names

    res_restore = await load_tool.run_async(
        args={"skill_name": "hana-restore-intake"},
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert res_restore["skill_name"] == "hana-restore-intake"
    after_restore_names = {t.name for t in await skill_toolset.get_tools(ctx)}  # type: ignore[arg-type]
    assert {"validate_restore_request", "list_sid_disk_snapshots"} <= after_restore_names


def test_strategy_normalization() -> None:
    assert normalize_backup_strategy("option_a") == BackupStrategy.BACKINT_FULL_AND_LOG
    assert (
        normalize_backup_strategy("hybrid")
        == BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG
    )
    assert (
        normalize_backup_strategy("Option C")
        == BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG
    )


def test_parse_live_iap_discovery_multi_sid_and_tenants() -> None:
    sample_stdout = "\n".join(
        [
            "AGENT_VERSION=Google Cloud Agent for SAP v3.8.0",
            "DATA_DISKS=hana-prd-data,hana-biw-data",
            "HANA_INSTANCE|SID=PRD|INST=00|HSR_MODE=primary|TENANTS=SYSTEMDB,PRD,FIN,",
            "HANA_INSTANCE|SID=BIW|INST=10|HSR_MODE=sync|TENANTS=SYSTEMDB,BIW,",
        ]
    )
    ver, disks, instances = _parse_live_discovery_output(sample_stdout)
    assert "3.8.0" in ver
    assert disks == ["hana-prd-data", "hana-biw-data"]
    assert len(instances) == 2
    assert instances[0]["sid"] == "PRD"
    assert instances[0]["hsr_mode"] == "primary"
    assert instances[0]["tenants"] == ["SYSTEMDB", "PRD", "FIN"]
    assert instances[1]["sid"] == "BIW"
    assert instances[1]["hsr_mode"] == "sync"
    assert instances[1]["tenants"] == ["SYSTEMDB", "BIW"]


def test_pitr_retention_floor_rejected() -> None:
    with pytest.raises(ValueError, match="PITR safety error"):
        SIDBackupConfig(
            gcp_project_id="sap-prod-123",
            bucket_name="sap-hana-backups-prod",
            sid="PRD",
            vm_hostname="hana-prd-01",
            zone="us-central1-a",
            data_disk_names=["hana-prd-data"],
            backup_strategy=BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
            weekly_schedule_cron="0 1 * * 0",
            daily_schedule_cron="0 2 * * *",
            weekly_full_retention_count=2,
            daily_full_retention_count=15,
            log_retention_days=7,
        )


def test_invalid_sid_and_shell_injection_blocked() -> None:
    with pytest.raises(ValueError, match="Invalid SAP SID"):
        SIDBackupConfig(
            gcp_project_id="sap-prod-123",
            bucket_name="sap-hana-backups-prod",
            sid="PR;rm -rf /",
            vm_hostname="hana-prd-01",
            zone="us-central1-a",
            backup_strategy=BackupStrategy.BACKINT_FULL_AND_LOG,
            daily_schedule_cron="0 2 * * *",
            daily_full_retention_count=7,
            log_retention_days=14,
        )


def test_hybrid_option_b_plan_tenants_retention_and_bucket_create() -> None:
    cfg = SIDBackupConfig(
        gcp_project_id="sap-prod-123",
        bucket_name="sap-hana-new-bucket",
        sid="PRD",
        vm_hostname="hana-prd-02",
        zone="us-central1-b",
        secondary_vm_hostname="hana-prd-01",
        secondary_zone="us-central1-a",
        data_disk_names=["hana-prd-data"],
        backup_strategy=BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
        weekly_schedule_cron="0 1 * * 0",
        daily_schedule_cron="0 2 * * *",
        timezone="UTC",
        weekly_full_retention_count=2,
        daily_full_retention_count=15,
        log_retention_days=30,
        alert_notification_channel="projects/sap-prod-123/notificationChannels/12345",
        tenants=["SYSTEMDB", "PRD", "FIN"],
        create_bucket_if_missing=True,
        bucket_location="US",
        bucket_storage_class="STANDARD",
    )
    topo = TopologyResult(
        sid="PRD",
        gcp_project_id="sap-prod-123",
        instance_number="00",
        tenants=["SYSTEMDB", "PRD", "FIN"],
        deployment_type="HA",
        cluster_health="HEALTHY",
        hsr_mode="sync",
        hsr_status="ACTIVE",
        primary_node="hana-prd-02",
        primary_zone="us-central1-b",
        secondary_nodes=[{"hostname": "hana-prd-01", "zone": "us-central1-a"}],
        hana_data_disks=["hana-prd-data"],
    )
    missing_bucket = BucketCheckResult(
        gcp_project_id="sap-prod-123",
        bucket_name="sap-hana-new-bucket",
        exists=False,
    )

    plan = generate_backup_plan(cfg, topo, bucket_check=missing_bucket)
    assert len(plan["plan_hash"]) == 16
    assert plan["discovered_databases"]["tenants"] == ["SYSTEMDB", "PRD", "FIN"]
    assert "FIN" in plan["backint_config"]["tenant_backup_paths"]
    assert plan["bucket_creation_plan"]["create_required"] is True
    assert plan["bucket_creation_plan"]["uniform_bucket_level_access"] is True
    assert plan["retention_summary"]["weekly_full_days"] == 14
    assert plan["retention_summary"]["daily_full_days"] == 15
    assert plan["retention_summary"]["log_retention_days"] == 30
    assert plan["topology_summary"]["active_primary_node"] == "hana-prd-02"

    ages = {
        r["condition"]["matchesPrefix"][0].split("/")[-2]: r["condition"]["age"]
        for r in plan["gcs_lifecycle_rules"]
    }
    assert ages == {"weekly-full": 14, "log": 30, "catalog": 30}

    # Option B with 3 databases (SYSTEMDB, FIN, PRD):
    # 1 completion-gated sequential weekly Backint chain job (SYSTEMDB -> FIN -> PRD)
    # + 1 full-system daily disk snapshot job
    assert len(plan["cloud_scheduler_jobs"]) == 2
    backint_jobs = [
        j
        for j in plan["cloud_scheduler_jobs"]
        if j["payload"]["backup_kind"] == "backint_full_weekly"
    ]
    assert len(backint_jobs) == 1
    bjob = backint_jobs[0]
    assert bjob["schedule"] == "0 1 * * 0"
    assert bjob["payload"]["execution_mode"] == "sequential_wait_for_completion"
    assert bjob["payload"]["wait_for_previous_db_completion"] is True
    assert bjob["payload"]["stop_on_failure"] is True
    assert (
        "SYS_DATABASES.M_BACKUP_CATALOG" in bjob["payload"]["active_backup_check_sql"]
    )
    assert bjob["payload"]["runner_script"].endswith("run_sequential_backint.sh")
    seq = bjob["payload"]["database_sequence"]
    assert [(s["order"], s["database"], s["wait_for_database"]) for s in seq] == [
        (1, "SYSTEMDB", None),
        (2, "FIN", "SYSTEMDB"),
        (3, "PRD", "FIN"),
    ]
    assert all(
        f"BACKUP DATA FOR {s['database']} USING BACKINT" in s["backup_sql"] for s in seq
    )

    runner_content = plan["backint_config"]["sequential_runner_script_content"]
    assert "flock -n 9" in runner_content
    assert "SYS_DATABASES.M_BACKUP_CATALOG" in runner_content
    assert "wait_for_no_running_backup" in runner_content

    snap_jobs = [
        j
        for j in plan["cloud_scheduler_jobs"]
        if j["payload"]["backup_kind"] == "hana_disk_snapshot"
    ]
    assert len(snap_jobs) == 1
    assert snap_jobs[0]["payload"]["target_database"] == "FULL_SYSTEM"
    assert all(
        j["payload"]["tenants"] == ["SYSTEMDB", "FIN", "PRD"]
        for j in plan["cloud_scheduler_jobs"]
    )
    alert_names = [
        p["display_name"] for p in plan["cloud_monitoring_alerts"]["alert_policies"]
    ]
    assert any("Full Backup Failed" in n for n in alert_names)
    assert any("Log Backup Failed" in n for n in alert_names)


def test_gcs_lifecycle_non_destructive_merge() -> None:
    existing = [
        {
            "action": {"type": "Delete"},
            "condition": {"age": 90, "matchesPrefix": ["unrelated-app/"]},
        },
        {
            "action": {"type": "Delete"},
            "condition": {
                "age": 7,
                "matchesPrefix": ["sap-hana/sap-prod-123/PRD/log/"],
            },
        },
    ]
    new_rules = [
        {
            "action": {"type": "Delete"},
            "condition": {
                "age": 30,
                "matchesPrefix": ["sap-hana/sap-prod-123/PRD/log/"],
            },
        }
    ]
    merged = merge_gcs_lifecycle_rules(existing, new_rules, "sap-hana/sap-prod-123/PRD")
    assert len(merged) == 2
    assert merged[0]["condition"]["matchesPrefix"] == ["unrelated-app/"]
    assert merged[1]["condition"]["age"] == 30


def test_minimal_intake_multi_sid_auto_discovery_and_bucket_check() -> None:
    ctx = _FakeToolContext()

    # Auto-discover 2 SIDs + tenants on a single HA VM pair with ONLY Project + VM hostnames
    d1 = discover_hana_topology(
        gcp_project_id="sap-prod-123",
        vm_hostname="hana-prd-01",
        secondary_vm_hostname="hana-prd-02",
        dry_run=True,
        mock_cluster_state="multi_sid_host",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert d1["status"] == "success"
    assert d1["discovered_sid_count"] == 2
    assert set(ctx.state["topologies"].keys()) == {"PRD", "BIW"}
    assert ctx.state["topologies"]["PRD"]["tenants"] == ["SYSTEMDB", "PRD", "FIN"]
    assert ctx.state["topologies"]["BIW"]["tenants"] == ["SYSTEMDB", "BIW"]

    # Check missing bucket -> requires explicit confirmation
    b_missing = check_gcs_bucket(
        gcp_project_id="sap-prod-123",
        bucket_name="sap-hana-new-bucket",
        dry_run=True,
        mock_bucket_exists=False,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert b_missing["status"] == "bucket_not_found"

    # Attempting to plan without create_bucket_if_missing=True must ask for confirmation
    blocked_plan = plan_backup_setup(
        sid="PRD",
        bucket_name="sap-hana-new-bucket",
        backup_strategy="option_c",
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="",
        timezone="UTC",
        weekly_full_retention_count=0,
        daily_full_retention_count=15,
        log_retention_days=30,
        alert_notification_channel="",
        scheduler_target="",
        hdbuserstore_key="BACKUP_KEY",
        folder_prefix="",
        create_bucket_if_missing=False,
        bucket_location="US",
        bucket_storage_class="STANDARD",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert blocked_plan["status"] == "bucket_creation_confirmation_required"

    # Once user confirms creating the missing bucket -> plan succeeds for both SIDs
    p_prd = plan_backup_setup(
        sid="PRD",
        bucket_name="sap-hana-new-bucket",
        backup_strategy="option_c",
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="",
        timezone="UTC",
        weekly_full_retention_count=0,
        daily_full_retention_count=15,
        log_retention_days=30,
        alert_notification_channel="projects/sap-prod-123/notificationChannels/1",
        scheduler_target="",
        hdbuserstore_key="BACKUP_KEY",
        folder_prefix="",
        create_bucket_if_missing=True,
        bucket_location="US",
        bucket_storage_class="STANDARD",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    p_biw = plan_backup_setup(
        sid="BIW",
        bucket_name="sap-hana-new-bucket",
        backup_strategy="option_a",
        daily_schedule_cron="0 3 * * *",
        weekly_schedule_cron="",
        timezone="UTC",
        weekly_full_retention_count=0,
        daily_full_retention_count=7,
        log_retention_days=14,
        alert_notification_channel="",
        scheduler_target="",
        hdbuserstore_key="BACKUP_KEY",
        folder_prefix="",
        create_bucket_if_missing=True,
        bucket_location="US",
        bucket_storage_class="STANDARD",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert p_prd["status"] == "success"
    assert p_biw["status"] == "success"
    assert p_prd["plan"]["bucket_creation_plan"]["create_required"] is True
    assert set(ctx.state["plans"].keys()) == {"PRD", "BIW"}


def test_hsr_failover_and_split_brain_detection() -> None:
    ctx = _FakeToolContext()
    failover = discover_hana_topology(
        gcp_project_id="sap-prod-123",
        vm_hostname="hana-prd-01",
        secondary_vm_hostname="hana-prd-02",
        dry_run=True,
        mock_cluster_state="failover",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert failover["status"] == "success"
    assert failover["topology"]["primary_node"] == "hana-prd-02"
    assert failover["topology"]["hsr_status"] == "ACTIVE"

    split = discover_hana_topology(
        gcp_project_id="sap-prod-123",
        vm_hostname="hana-prd-01",
        secondary_vm_hostname="hana-prd-02",
        dry_run=True,
        mock_cluster_state="split_brain",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert split["status"] == "unsafe_cluster"
    check_gcs_bucket("sap-prod-123", "sap-hana-backups-prod", True, True, ctx)  # type: ignore[arg-type]
    res = plan_backup_setup(
        sid="PRD",
        bucket_name="sap-hana-backups-prod",
        backup_strategy="option_c",
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="",
        timezone="UTC",
        weekly_full_retention_count=0,
        daily_full_retention_count=15,
        log_retention_days=30,
        alert_notification_channel="",
        scheduler_target="",
        hdbuserstore_key="BACKUP_KEY",
        folder_prefix="",
        create_bucket_if_missing=False,
        bucket_location="US",
        bucket_storage_class="STANDARD",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert res["status"] == "error"
    assert "SPLIT_BRAIN" in res["error"]


@pytest.mark.parametrize(
    ("scenario", "expected_cat", "expected_safe"),
    [
        ("stale_snapshot", "STALE_PREPARED_HANA_SNAPSHOT", True),
        ("gcs_403_iam", "GCS_IAM_OR_KMS_FORBIDDEN", False),
        ("gcs_429_quota", "GCS_QUOTA_RATE_LIMIT_429", True),
        ("orphaned_ebid_log_full", "ORPHANED_EBID_OR_LOG_FULL", False),
        ("secondary_node_trigger", "HA_SECONDARY_NODE_TRIGGER", True),
        ("snapshot_rate_limit", "DISK_SNAPSHOT_RATE_LIMIT", True),
        ("hdbuserstore_auth", "HDBUSERSTORE_AUTH_FAILURE", False),
        ("backup_canceled_by_user", "BACKUP_CANCELED", True),
    ],
)
def test_rca_classifications(
    scenario: str, expected_cat: str, expected_safe: bool
) -> None:
    topo = TopologyResult(
        sid="PRD",
        gcp_project_id="sap-prod-123",
        deployment_type="HA",
        cluster_health="HEALTHY",
        primary_node="hana-prd-01",
        primary_zone="us-central1-a",
        secondary_nodes=[{"hostname": "hana-prd-02", "zone": "us-central1-b"}],
    )
    fx = MOCK_FAILURE_SCENARIOS[scenario]
    rca = classify_backup_failure(
        sid="PRD",
        gcp_project_id="sap-prod-123",
        backup_type=str(fx["backup_type"]),  # type: ignore[arg-type]
        log_lines=list(fx["logs"]),  # type: ignore[arg-type]
        topology=topo,
        hana_log_usage_pct=int(fx["hana_log_usage_pct"]),  # type: ignore[arg-type]
    )
    assert rca.root_cause_category == expected_cat
    assert rca.safe_to_retry is expected_safe
    if scenario == "stale_snapshot":
        assert "-abandon-prepared=TRUE" in rca.recommended_retry_flags


@pytest.mark.asyncio
async def test_guardrail_blocks_secrets_unconfirmed_bucket_create_and_secondary_retry() -> (
    None
):
    assert (
        contains_secret_material({"key": "-----BEGIN PRIVATE KEY-----\nabc"})
        is not None
    )

    ctx = _FakeToolContext()
    discover_hana_topology(
        gcp_project_id="sap-prod-123",
        vm_hostname="hana-prd-01",
        secondary_vm_hostname="hana-prd-02",
        dry_run=True,
        mock_cluster_state="healthy",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    check_gcs_bucket("sap-prod-123", "sap-hana-new-bucket", True, False, ctx)  # type: ignore[arg-type]
    plan_res = plan_backup_setup(
        sid="PRD",
        bucket_name="sap-hana-new-bucket",
        backup_strategy="option_c",
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="",
        timezone="UTC",
        weekly_full_retention_count=0,
        daily_full_retention_count=15,
        log_retention_days=30,
        alert_notification_channel="",
        scheduler_target="",
        hdbuserstore_key="BACKUP_KEY",
        folder_prefix="",
        create_bucket_if_missing=True,
        bucket_location="US",
        bucket_storage_class="STANDARD",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    phash = plan_res["plan_hash"]

    # Omitting dry_run defaults to live (dry_run=False) and strictly enforces approval gates
    default_live_blocked = await backup_guardrail_callback(
        _FakeTool("apply_backup_setup"),
        {
            "sid": "PRD",
            "plan_hash": phash,
            "user_confirmed": False,
            "bucket_creation_confirmed": False,
        },
        ctx,  # type: ignore[arg-type]
    )
    assert default_live_blocked is not None
    assert default_live_blocked["status"] == "approval_required"

    # Dry-run preview shows Step 0 bucket creation command
    allowed = await backup_guardrail_callback(
        _FakeTool("apply_backup_setup"),
        {
            "sid": "PRD",
            "plan_hash": phash,
            "dry_run": True,
            "user_confirmed": False,
            "bucket_creation_confirmed": False,
        },
        ctx,  # type: ignore[arg-type]
    )
    assert allowed is None
    preview = apply_backup_setup("PRD", phash, True, False, False, ctx)  # type: ignore[arg-type]
    assert preview["status"] == "dry_run_preview"
    assert "0_gcs_bucket_creation" in preview["steps"]

    # Live apply blocked if bucket_creation_confirmed=False even when user_confirmed=True
    blocked_bucket = await backup_guardrail_callback(
        _FakeTool("apply_backup_setup"),
        {
            "sid": "PRD",
            "plan_hash": phash,
            "dry_run": False,
            "user_confirmed": True,
            "bucket_creation_confirmed": False,
        },
        ctx,  # type: ignore[arg-type]
    )
    assert blocked_bucket is not None
    assert blocked_bucket["status"] == "approval_required"
    assert "does not exist" in blocked_bucket["error"]

    # Live apply allowed once both user_confirmed=True and bucket_creation_confirmed=True
    allowed_live = await backup_guardrail_callback(
        _FakeTool("apply_backup_setup"),
        {
            "sid": "PRD",
            "plan_hash": phash,
            "dry_run": False,
            "user_confirmed": True,
            "bucket_creation_confirmed": True,
        },
        ctx,  # type: ignore[arg-type]
    )
    assert allowed_live is None

    # Silent retry_backup blocked
    silent_retry = await backup_guardrail_callback(
        _FakeTool("retry_backup"),
        {
            "sid": "PRD",
            "target_vm_hostname": "hana-prd-01",
            "dry_run": True,
            "user_confirmed": False,
        },
        ctx,  # type: ignore[arg-type]
    )
    assert silent_retry is not None
    assert silent_retry["status"] == "approval_required"

    # Secondary node retry blocked
    sec_retry = await backup_guardrail_callback(
        _FakeTool("retry_backup"),
        {
            "sid": "PRD",
            "target_vm_hostname": "hana-prd-02",
            "dry_run": True,
            "user_confirmed": True,
        },
        ctx,  # type: ignore[arg-type]
    )
    assert sec_retry is not None
    assert sec_retry["status"] == "blocked"
    assert "PRIMARY" in sec_retry["error"]

    # Confirmed retry on primary allowed (auto-pulls zone & disk from discovered topology)
    retry_out = retry_backup(
        gcp_project_id="sap-prod-123",
        sid="PRD",
        target_vm_hostname="",
        zone="",
        backup_type="hana_disk_snapshot",
        instance_number="",
        hdbuserstore_key="BACKUP_KEY",
        data_disk_name="",
        abandon_prepared_snapshot=True,
        dry_run=True,
        user_confirmed=True,
        target_databases="ALL",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert retry_out["status"] == "dry_run_retry_preview"
    assert retry_out["target_primary_node"] == "hana-prd-01"
    assert "-abandon-prepared=TRUE" in " ".join(retry_out["iap_ssh_command"])


def test_troubleshoot_tool_and_restore_validation() -> None:
    ctx = _FakeToolContext()
    t_out = troubleshoot_backup_failure(
        gcp_project_id="sap-prod-123",
        sid="",
        vm_hostname="hana-prd-01",
        secondary_vm_hostname="hana-prd-02",
        backup_type="unknown",
        error_log_snippet="",
        hana_log_usage_pct=-1,
        dry_run=True,
        mock_failure_scenario="stale_snapshot",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert t_out["status"] == "success"
    assert t_out["rca"]["sid"] == "PRD"
    assert t_out["rca"]["root_cause_category"] == "STALE_PREPARED_HANA_SNAPSHOT"

    r1 = validate_restore_request(
        restore_scope="db_only",
        source_sid="PRD",
        source_vm_hostname="hana-prd-01",
        source_gcp_project="sap-prod-123",
        target_sid="QAS",
        target_vm_hostname="hana-qas-01",
        target_gcp_project="sap-nonprod-456",
        db_operation_mode="recovery",
        vm_operation_mode="not_applicable",
        recovery_timestamp_utc="2026-11-26 14:30:00 UTC",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert r1["status"] == "validated_slice1_handoff"

    r2 = validate_restore_request(
        restore_scope="vm_and_db",
        source_sid="PRD",
        source_vm_hostname="hana-prd-01",
        source_gcp_project="sap-prod-123",
        target_sid="PRD",
        target_vm_hostname="hana-prd-dr-01",
        target_gcp_project="sap-dr-789",
        db_operation_mode="recovery",
        vm_operation_mode="restore",
        recovery_timestamp_utc="2026-11-26 14:30:00 UTC",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert r2["planned_sequence"][0].startswith("Phase A (VM First)")

    with pytest.raises(ValueError, match="recovery_timestamp_utc"):
        RestoreRequest(
            restore_scope="db_only",
            source_sid="PRD",
            source_vm_hostname="hana-prd-01",
            source_gcp_project="sap-prod-123",
            target_sid="QAS",
            target_vm_hostname="hana-qas-01",
            target_gcp_project="sap-nonprod-456",
            db_operation_mode="recovery",
            recovery_timestamp_utc="",
        )


def test_configurebackint_flags_and_remote_staging_script() -> None:
    cfg = SIDBackupConfig(
        gcp_project_id="example-sap-project",
        bucket_name="sap-hana-ha7-bkp",
        sid="HA7",
        vm_hostname="hana-ha7-01",
        zone="us-east4-a",
        secondary_vm_hostname="hana-ha7-02",
        secondary_zone="us-east4-b",
        data_disk_names=["hana-ha7-01-data"],
        backup_strategy=BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
        weekly_schedule_cron="0 1 * * 0",
        daily_schedule_cron="0 2 * * *",
        timezone="UTC",
        weekly_full_retention_count=2,
        daily_full_retention_count=15,
        log_retention_days=30,
        tenants=["SYSTEMDB", "HA7"],
    )
    topo = TopologyResult(
        sid="HA7",
        gcp_project_id="example-sap-project",
        instance_number="00",
        tenants=["SYSTEMDB", "HA7"],
        deployment_type="HA",
        cluster_health="HEALTHY",
        hsr_mode="sync",
        hsr_status="ACTIVE",
        primary_node="hana-ha7-01",
        primary_zone="us-east4-a",
        secondary_nodes=[{"hostname": "hana-ha7-02", "zone": "us-east4-b"}],
        hana_data_disks=["hana-ha7-01-data"],
    )
    plan = generate_backup_plan(cfg, topo)
    backint_cfg = plan["backint_config"]

    valid_flags = {
        "-f",
        "-bucket",
        "-folder_prefix",
        "-log_to_cloud",
        "-compress",
        "-parallel_streams",
    }
    for cmd in backint_cfg["configurebackint_commands"]:
        assert cmd[:2] == ["/usr/bin/google_cloud_sap_agent", "configurebackint"]
        for arg in cmd[2:]:
            flag_name = arg.split("=", maxsplit=1)[0]
            assert flag_name != "-send_metrics_to_monitoring"
            assert flag_name in valid_flags

    assert backint_cfg["installbackint_command"] == [
        "/usr/bin/google_cloud_sap_agent",
        "installbackint",
        "-sid=HA7",
    ]
    assert len(backint_cfg["global_ini_sql"]) == 6
    assert (
        backint_cfg["global_ini_backup_section"][
            "parallel_data_backup_backint_channels"
        ]
        == "4"
    )
    assert any(
        "-f=/usr/sap/HA7/SYS/global/hdb/opt/backint/backint-gcs/parameters.json" in cmd
        for cmd in backint_cfg["configurebackint_commands"]
    )

    script = _build_backint_remote_script(
        sid="HA7",
        parameter_files=backint_cfg["parameter_files"],
        configure_commands=backint_cfg["configurebackint_commands"],
        primary_param_file=backint_cfg["primary_data_parameter_file"],
    )
    install_idx = script.index("installbackint -sid=HA7")
    stage_idx = script.index("base64 -d | sudo tee")
    chown_idx = script.index("sudo chown --reference=/usr/sap/HA7/SYS/global/hdb/opt")
    cfg_idx = script.index("configurebackint")
    status_idx = script.index("google_cloud_sap_agent status")
    assert install_idx < stage_idx < chown_idx < cfg_idx < status_idx
    assert "-send_metrics_to_monitoring" not in script


def test_backint_status_parser_and_global_ini_helpers() -> None:
    sample_status = """
---BACKINT_STATUS_START---
Agent Status:
    Cloud API Full Scopes:   True
--------------------------------------------------------------------------------
Backint: Enabled
    Status: Fully Functional
    IAM Permissions: All granted
---BACKINT_STATUS_END---
"""
    parsed = _parse_backint_status_output(sample_status)
    assert parsed["backint_enabled"] is True
    assert parsed["fully_functional"] is True
    assert parsed["iam_all_granted"] is True
    assert parsed["cloud_api_full_scopes"] is True

    missing_iam = _parse_backint_status_output(
        "Backint: Enabled\n    Status: Functional\n    IAM Permissions: Missing storage.objects.create\n"
    )
    assert missing_iam["backint_enabled"] is True
    assert missing_iam["iam_all_granted"] is False

    sample_ini = """# global.ini comment
[persistence]
basepath_logbackup = /hanabackup/log/HA7
basepath_catalogbackup = /hanabackup/log/HA7

[system_replication]
mode = syncmem
"""
    params = {
        "log_backup_using_backint": "true",
        "catalog_backup_using_backint": "true",
        "parallel_data_backup_backint_channels": "4",
        "data_backup_parameter_file": "/usr/sap/HA7/SYS/global/hdb/opt/backint/backint-gcs/parameters_data_weekly.json",
    }
    merged_once = _merge_hana_global_ini_backup_section(sample_ini, params)
    assert "# global.ini comment" in merged_once
    assert "basepath_logbackup = /hanabackup/log/HA7" in merged_once
    assert "[backup]" in merged_once
    assert "log_backup_using_backint = true" in merged_once
    assert "parallel_data_backup_backint_channels = 4" in merged_once

    # Running a second time with updated value is idempotent (no duplicate keys)
    merged_twice = _merge_hana_global_ini_backup_section(
        merged_once, {**params, "parallel_data_backup_backint_channels": "8"}
    )
    assert merged_twice.count("[backup]") == 1
    assert merged_twice.count("parallel_data_backup_backint_channels") == 1
    assert "parallel_data_backup_backint_channels = 8" in merged_twice

    primary_script = _build_hana_global_ini_primary_script("HA7", "BACKUP", params)
    assert "hdbsql -U BACKUP -x -a -I" in primary_script
    assert "hdbuserstore list" in primary_script

    secondary_script = _build_hana_global_ini_secondary_sync_script("HA7", params)
    assert "/usr/sap/HA7/SYS/global/hdb/custom/config/global.ini" in secondary_script
    assert "global.ini.pre_backint.bak" in secondary_script

    with pytest.raises(ValueError, match=r"Unsafe global\.ini"):
        _build_hana_global_ini_primary_script(
            "HA7", "BACKUP", {"log_backup_using_backint": "true'; DROP TABLE x; --"}
        )


def test_clean_ssh_stderr_strips_iap_banners_and_keeps_real_error() -> None:
    noisy = "\n".join(
        [
            "Using private SSH key [/home/u/.ssh/google_compute_engine] to log in.",
            "WARNING: ",
            "To increase the performance of the tunnel, consider installing NumPy. For instructions,",
            "please see https://cloud.google.com/iap/docs/using-tcp-forwarding",
            "** WARNING: connection is not using a post-quantum key exchange algorithm.",
            "** This session may be vulnerable to store now, decrypt later attacks.",
            "** The server may need to be upgraded. See https://openssh.com/pq.html",
            "flag provided but not defined: -send_metrics_to_monitoring",
            "Backint configuration: FAILED",
        ]
    )
    cleaned = _clean_ssh_stderr(noisy)
    assert "NumPy" not in cleaned
    assert "post-quantum" not in cleaned
    assert "flag provided but not defined" in cleaned
    assert "Backint configuration: FAILED" in cleaned


@pytest.mark.asyncio
async def test_staggered_per_database_scheduling_and_multi_tenant_backup_trigger() -> (
    None
):
    assert stagger_cron("0 2 * * *", 0) == "0 2 * * *"
    assert stagger_cron("0 2 * * *", 30) == "30 2 * * *"
    assert stagger_cron("0 2 * * *", 90) == "30 3 * * *"
    assert stagger_cron("30 23 * * 0", 60) == "30 0 * * 1"

    # Discovery parses discovered hdbuserstore keys cleanly
    _, _, parsed = _parse_live_discovery_output(
        "HANA_INSTANCE|SID=HA7|INST=00|HSR_MODE=primary|TENANTS=SYSTEMDB,HA7,FIN,|USERSTORE_KEYS=BACKUP,HA7SAPDBCTRL,"
    )
    assert parsed[0]["tenants"] == ["SYSTEMDB", "HA7", "FIN"]
    assert parsed[0]["userstore_keys"] == ["BACKUP", "HA7SAPDBCTRL"]

    ctx = _FakeToolContext()
    discover_hana_topology(
        gcp_project_id="sap-prod-123",
        vm_hostname="hana-prd-01",
        secondary_vm_hostname="hana-prd-02",
        dry_run=True,
        mock_cluster_state="healthy",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    ctx.state["discovered_userstore_keys"] = {"PRD": ["BACKUP", "PRDSAPDBCTRL"]}

    # Guardrail blocks unconfirmed trigger_hana_backup
    blocked = await backup_guardrail_callback(
        _FakeTool("trigger_hana_backup"),
        {
            "gcp_project_id": "sap-prod-123",
            "sid": "PRD",
            "target_databases": "ALL",
            "backup_type": "backint_full",
            "hdbuserstore_key": "",
            "dry_run": False,
            "user_confirmed": False,
        },
        ctx,  # type: ignore[arg-type]
    )
    assert blocked is not None
    assert blocked["status"] == "approval_required"

    # Triggering ALL generates sequential per-DB SQL (SYSTEMDB + FIN + PRD) using auto-discovered BACKUP key
    preview_all = trigger_hana_backup(
        gcp_project_id="sap-prod-123",
        sid="PRD",
        target_databases="ALL",
        backup_type="backint_full",
        hdbuserstore_key="",
        dry_run=True,
        user_confirmed=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert preview_all["status"] == "dry_run_backup_preview"
    assert preview_all["hdbuserstore_key"] == "BACKUP"
    assert preview_all["execution_mode"] == "sequential_wait_for_completion"
    assert preview_all["wait_for_previous_db_completion"] is True
    assert preview_all["target_databases"] == ["SYSTEMDB", "FIN", "PRD"]
    assert [
        (r["order"], r["database"], r["wait_for_database"])
        for r in preview_all["planned_database_commands"]
    ] == [
        (1, "SYSTEMDB", None),
        (2, "FIN", "SYSTEMDB"),
        (3, "PRD", "FIN"),
    ]
    assert all(
        "SYS_DATABASES.M_BACKUP_CATALOG" in r["iap_ssh_command"][-1]
        for r in preview_all["planned_database_commands"]
    )
    sqls = [r["sql"] for r in preview_all["planned_database_commands"]]
    assert sqls == [
        "BACKUP DATA FOR SYSTEMDB USING BACKINT ('COMPLETE_DATA_BACKUP_SYSTEMDB')",
        "BACKUP DATA FOR FIN USING BACKINT ('COMPLETE_DATA_BACKUP_FIN')",
        "BACKUP DATA FOR PRD USING BACKINT ('COMPLETE_DATA_BACKUP_PRD')",
    ]

    # Triggering a specific tenant targets ONLY that tenant DB
    preview_tenant = trigger_hana_backup(
        gcp_project_id="sap-prod-123",
        sid="PRD",
        target_databases="FIN",
        backup_type="backint_full",
        hdbuserstore_key="BACKUP",
        dry_run=True,
        user_confirmed=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert preview_tenant["target_databases"] == ["FIN"]
    assert preview_tenant["planned_database_commands"][0]["sql"] == (
        "BACKUP DATA FOR FIN USING BACKINT ('COMPLETE_DATA_BACKUP_FIN')"
    )

    # retry_backup with backint_full also covers SYSTEMDB + all tenants sequentially
    retry_all = retry_backup(
        gcp_project_id="sap-prod-123",
        sid="PRD",
        target_vm_hostname="",
        zone="",
        backup_type="backint_full",
        instance_number="",
        hdbuserstore_key="",
        data_disk_name="",
        abandon_prepared_snapshot=False,
        dry_run=True,
        user_confirmed=True,
        target_databases="ALL",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert retry_all["target_databases"] == ["SYSTEMDB", "FIN", "PRD"]
    assert [r["database"] for r in retry_all["planned_database_commands"]] == [
        "SYSTEMDB",
        "FIN",
        "PRD",
    ]


def test_second_tenant_skipped_when_first_tenant_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.tools as tools_mod
    from app.models import SIDResolutionResult, TopologyResult

    called_cmds: list[str] = []
    live_probe_calls: list[dict[str, Any]] = []

    def _fake_resolve_vms(
        *,
        gcp_project_id: str,
        sid: str,
        force_refresh: bool = False,
        dry_run: bool = False,
        registry: Any = None,
    ) -> tuple[SIDResolutionResult, dict[str, TopologyResult], dict[str, Any]]:
        live_probe_calls.append(
            {"project": gcp_project_id, "sid": sid, "force_refresh": force_refresh}
        )
        topo = TopologyResult(
            sid="PRD",
            gcp_project_id=gcp_project_id,
            instance_number="00",
            tenants=["SYSTEMDB", "FIN", "PRD"],
            deployment_type="HA",
            cluster_health="HEALTHY",
            hsr_mode="sync",
            hsr_status="ACTIVE",
            primary_node="hana-prd-01",
            primary_zone="us-central1-a",
            secondary_nodes=[{"hostname": "hana-prd-02", "zone": "us-central1-b"}],
            hana_data_disks=["hana-prd-01-data"],
            discovered_userstore_keys=["BACKUP"],
            source="live_ssh",
        )
        res = SIDResolutionResult(
            sid="PRD",
            gcp_project_id=gcp_project_id,
            found=True,
            resolution_tier="parallel_iap_probe",
            primary_node="hana-prd-01",
            primary_zone="us-central1-a",
            secondary_nodes=topo.secondary_nodes,
            matched_vms=["hana-prd-01", "hana-prd-02"],
            topology=topo,
        )
        return res, {"PRD": topo}, {}

    def _fake_run(args: list[str], timeout: int = 45) -> dict[str, Any]:
        cmd_str = args[-1]
        called_cmds.append(cmd_str)
        # SYSTEMDB succeeds, 1st tenant (FIN) fails -> 2nd tenant (PRD) MUST NOT run
        if "FOR FIN " in cmd_str:
            return {
                "returncode": 1,
                "stdout": "",
                "stderr": "Simulated tenant FIN backup failure",
                "command": args,
            }
        return {
            "returncode": 0,
            "stdout": "0 rows affected",
            "stderr": "",
            "command": args,
        }

    monkeypatch.setattr(tools_mod, "resolve_sid_to_vms", _fake_resolve_vms)
    monkeypatch.setattr(tools_mod, "_run_subprocess", _fake_run)

    ctx = _FakeToolContext()
    discover_hana_topology(
        gcp_project_id="sap-prod-123",
        vm_hostname="hana-prd-01",
        secondary_vm_hostname="hana-prd-02",
        dry_run=True,
        mock_cluster_state="healthy",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    res = trigger_hana_backup(
        gcp_project_id="sap-prod-123",
        sid="PRD",
        target_databases="ALL",
        backup_type="backint_full",
        hdbuserstore_key="BACKUP",
        dry_run=False,
        user_confirmed=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert res["status"] == "backup_failed"
    assert res["live_primary_verified"] is True
    assert live_probe_calls == [
        {"project": "sap-prod-123", "sid": "PRD", "force_refresh": True}
    ]
    assert len(called_cmds) == 2  # SYSTEMDB and FIN ran; PRD never triggered!
    assert all("hdbnsutil -sr_state" in c for c in called_cmds)
    assert [
        (r["database"], r["status"], r["wait_for_database"])
        for r in res["database_results"]
    ] == [
        ("SYSTEMDB", "succeeded", None),
        ("FIN", "failed", "SYSTEMDB"),
        ("PRD", "skipped_previous_db_failed", "FIN"),
    ]


def test_pubsub_listener_script_and_trigger_infra_provisioning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.tools as tools_mod

    listener_py = build_pubsub_backup_listener_script()
    compile(listener_py, "pubsub_backup_listener.py", "exec")
    assert "hdbnsutil" in listener_py
    assert "run_sequential_backint.sh" in listener_py
    assert "hanadiskbackup" in listener_py
    assert "logging.googleapis.com/v2/entries:write" in listener_py

    unit = build_systemd_listener_unit(
        "example-sap-project",
        "projects/example-sap-project/subscriptions/sap-hana-ha7-hana-ha7-01-sub",
        "HA7",
    )
    assert "--project=example-sap-project" in unit
    assert "--sid=HA7" in unit
    assert "Restart=always" in unit

    assert _parse_pubsub_topic_target(
        "projects/example-sap-project/topics/sap-hana-backup-triggers", "fallback-proj"
    ) == ("example-sap-project", "sap-hana-backup-triggers")
    assert _parse_pubsub_topic_target("custom-topic", "example-sap-project") == (
        "example-sap-project",
        "custom-topic",
    )

    recorded_cmds: list[list[str]] = []

    def _fake_run(args: list[str], timeout: int = 45) -> dict[str, Any]:
        recorded_cmds.append(args)
        if args[:4] == ["gcloud", "compute", "instances", "describe"]:
            return {
                "returncode": 0,
                "stdout": "123456789012-compute@developer.gserviceaccount.com",
                "stderr": "",
                "command": args,
            }
        if args[:4] == ["gcloud", "pubsub", "topics", "create"]:
            return {
                "returncode": 1,
                "stdout": "",
                "stderr": "ERROR: Resource already exists in the project",
                "command": args,
            }
        return {"returncode": 0, "stdout": "active", "stderr": "", "command": args}

    monkeypatch.setattr(tools_mod, "_run_subprocess", _fake_run)

    infra = _provision_pubsub_trigger_infra_live(
        project_id="example-sap-project",
        sid_u="HA7",
        scheduler_jobs=[
            {
                "job_name": "sap-hana-ha7-daily-backint-full",
                "target_type": "pubsub",
                "target": "projects/example-sap-project/topics/sap-hana-backup-triggers",
            }
        ],
        staging_nodes=[
            {"hostname": "hana-ha7-01", "zone": "us-east4-a", "role": "PRIMARY"},
            {"hostname": "hana-ha7-02", "zone": "us-east4-b", "role": "SECONDARY"},
        ],
    )
    assert infra["status"] == "applied"
    assert infra["topics"][0]["status"] == "already_exists"
    assert [s["subscription"] for s in infra["subscriptions"]] == [
        "projects/example-sap-project/subscriptions/sap-hana-ha7-hana-ha7-01-sub",
        "projects/example-sap-project/subscriptions/sap-hana-ha7-hana-ha7-02-sub",
    ]
    assert all(s["pubsub_subscriber_iam"] == "granted" for s in infra["subscriptions"])
    assert [ln["status"] for ln in infra["listeners"]] == ["active", "active"]
    assert any(
        c[:4] == ["gcloud", "pubsub", "subscriptions", "add-iam-policy-binding"]
        for c in recorded_cmds
    )


def test_score_hana_vm_candidate_prioritizes_sid_labels_and_filters_gke() -> None:
    from app.fleet import score_hana_vm_candidate

    labeled_vm = score_hana_vm_candidate(
        {
            "name": "hana-ha7-01",
            "zone": "projects/p/zones/us-east4-a",
            "status": "RUNNING",
            "labels": {"sap-sid": "ha7", "sap-role": "hana"},
            "tags": {"items": ["sap-hana"]},
            "disks": [{"source": "disks/hana-ha7-01-hana-data", "boot": False}],
        },
        target_sid="HA7",
    )
    gke_vm = score_hana_vm_candidate(
        {
            "name": "gke-prod-pool-1234",
            "zone": "projects/p/zones/us-east4-a",
            "status": "RUNNING",
            "labels": {"goog-gke-node": "true"},
            "tags": {"items": ["gke-node"]},
            "disks": [{"source": "disks/gke-boot", "boot": True}],
        },
        target_sid="HA7",
    )
    assert "HA7" in labeled_vm.explicit_sids
    assert labeled_vm.hana_candidate_score >= 150
    assert gke_vm.hana_candidate_score < 0


def test_resolve_sid_to_vms_4tier_waterfall_and_cache_hit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.fleet as fleet_mod
    from app.fleet import FleetRegistry, resolve_sid_to_vms

    registry = FleetRegistry(ttl_seconds=300, enable_disk_cache=False)
    probed_hosts: list[str] = []

    fake_vms = [
        {
            "name": "gke-worker-01",
            "zone": "projects/p/zones/us-east4-a",
            "status": "RUNNING",
            "labels": {},
            "tags": {"items": []},
            "disks": [{"source": "disks/gke-worker-01", "boot": True}],
        },
        {
            "name": "hana-ha7-01",
            "zone": "projects/p/zones/us-east4-a",
            "status": "RUNNING",
            "labels": {"sap-role": "hana"},
            "tags": {"items": ["sap-hana"]},
            "disks": [{"source": "disks/hana-ha7-01-hana-data", "boot": False}],
        },
        {
            "name": "hana-ha7-02",
            "zone": "projects/p/zones/us-east4-b",
            "status": "RUNNING",
            "labels": {"sap-role": "hana"},
            "tags": {"items": ["sap-hana"]},
            "disks": [{"source": "disks/hana-ha7-02-hana-data", "boot": False}],
        },
    ]

    monkeypatch.setattr(
        fleet_mod, "list_project_vms_live", lambda _proj: (fake_vms, None)
    )

    def _fake_probe(_proj: str, vm: Any, timeout: int = 50) -> dict[str, Any]:
        probed_hosts.append(vm.hostname)
        hsr = "primary" if vm.hostname == "hana-ha7-01" else "sync"
        return {
            "hostname": vm.hostname,
            "zone": vm.zone,
            "ok": True,
            "error": "",
            "agent_version": "3.8.0",
            "data_disks": [f"{vm.hostname}-hana-data"],
            "instances": [
                {
                    "sid": "HA7",
                    "instance_number": "00",
                    "hsr_mode": hsr,
                    "tenants": ["SYSTEMDB", "HA7", "FIN"],
                    "userstore_keys": ["BACKUP"],
                }
            ],
        }

    monkeypatch.setattr(fleet_mod, "probe_single_vm_live", _fake_probe)

    # First resolution probes ONLY HANA candidates (skips gke-worker-01!)
    res1, _topos, _vms = resolve_sid_to_vms(
        gcp_project_id="example-sap-project",
        sid="HA7",
        force_refresh=False,
        dry_run=False,
        registry=registry,
    )
    assert res1.found is True
    assert res1.primary_node == "hana-ha7-01"
    assert res1.primary_zone == "us-east4-a"
    assert res1.secondary_nodes == [{"hostname": "hana-ha7-02", "zone": "us-east4-b"}]
    assert "gke-worker-01" not in probed_hosts
    assert sorted(probed_hosts) == ["hana-ha7-01", "hana-ha7-02"]
    # Recommends GCE labels since VMs lacked explicit sap-sid label
    assert len(res1.recommended_label_commands) == 2

    # Second resolution hits Tier-1 warm cache with 0 VMs scanned!
    probed_hosts.clear()
    res2, _, _ = resolve_sid_to_vms(
        gcp_project_id="example-sap-project",
        sid="HA7",
        force_refresh=False,
        dry_run=False,
        registry=registry,
    )
    assert res2.found is True
    assert res2.resolution_tier == "cache"
    assert res2.candidates_scanned == 0
    assert probed_hosts == []


def test_plan_fleet_backup_setup_staggers_crons_and_sid_auto_resolution() -> None:
    from app.tools import plan_fleet_backup_setup, resolve_vms_by_sid

    ctx = _FakeToolContext()

    # 1. Resolve VMs using ONLY Project ID + SID (dry-run)
    resolved = resolve_vms_by_sid(
        gcp_project_id="example-sap-project",
        sid="HA7",
        force_refresh=False,
        dry_run=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert resolved["status"] == "success"
    assert resolved["primary_node"] == "hana-ha7-01"
    assert resolved["secondary_nodes"][0]["hostname"] == "hana-ha7-02"

    # 2. Batch plan ALL discovered SIDs with reusable prod_gold profile & cron staggering
    fleet_plan = plan_fleet_backup_setup(
        gcp_project_id="example-sap-project",
        sids_csv="ALL",
        bucket_name="ssr-hana-backup",
        profile_name="prod_gold",
        timezone="UTC",
        alert_notification_channel="ops@example.com",
        hdbuserstore_key="",
        create_bucket_if_missing=False,
        bucket_location="us-east4",
        stagger_minutes_between_sids=30,
        dry_run=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert fleet_plan["status"] == "success"
    assert fleet_plan["planned_count"] >= 3
    crons = [p["daily_schedule_cron"] for p in fleet_plan["planned_sids"]]
    # Every SID gets a distinct staggered start time
    assert len(set(crons)) == len(crons)
    assert crons[0] == "0 2 * * *"
    assert crons[1] == "30 2 * * *"
    assert crons[2] == "0 3 * * *"

    # 3. Troubleshooting works with SID alone (vm_hostname='') via auto-resolution
    rca = troubleshoot_backup_failure(
        gcp_project_id="example-sap-project",
        sid="PRD",
        vm_hostname="",
        secondary_vm_hostname="",
        backup_type="hana_disk_snapshot",
        error_log_snippet="",
        hana_log_usage_pct=-1,
        dry_run=True,
        mock_failure_scenario="stale_snapshot",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert rca["status"] == "success"
    assert rca["rca"]["active_primary_node"] == "hana-prd-01"

    # 4. Restore validation auto-resolves source/target VM hostnames from SIDs in session state
    rest = validate_restore_request(
        restore_scope="vm_and_db",
        source_sid="PRD",
        source_vm_hostname="",
        source_gcp_project="example-sap-project",
        target_sid="DEV",
        target_vm_hostname="",
        target_gcp_project="example-sap-project",
        db_operation_mode="recovery",
        vm_operation_mode="restore",
        recovery_timestamp_utc="2026-12-01 02:30:00 UTC",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert rest["status"] == "validated_slice1_handoff"
    assert rest["restore_request"]["source_vm_hostname"] == "hana-prd-01"
    assert rest["restore_request"]["target_vm_hostname"] == "hana-dev-01"


def test_flexible_daily_weekly_monthly_tiers_same_and_different_buckets() -> None:
    ctx = _FakeToolContext()
    discover_hana_topology(
        gcp_project_id="example-sap-project",
        vm_hostname="hana-ha7-01",
        secondary_vm_hostname="hana-ha7-02",
        dry_run=True,
        mock_cluster_state="healthy",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    sid = next(iter(ctx.state["topologies"]))
    for bkt in ("hana-daily-bkt", "hana-weekly-bkt", "hana-monthly-archive"):
        check_gcs_bucket(
            gcp_project_id="example-sap-project",
            bucket_name=bkt,
            dry_run=True,
            mock_bucket_exists=True,
            tool_context=ctx,  # type: ignore[arg-type]
        )

    # Case 1: Daily + Weekly + Monthly across 3 DIFFERENT buckets
    diff_plan_res = plan_backup_setup(
        sid=sid,
        bucket_name="hana-daily-bkt",
        backup_strategy="backint_full_and_log",
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="0 1 * * 0",
        timezone="UTC",
        weekly_full_retention_count=4,
        daily_full_retention_count=14,
        log_retention_days=30,
        alert_notification_channel="ops@example.com",
        scheduler_target="pubsub",
        hdbuserstore_key="BACKUP",
        folder_prefix="",
        create_bucket_if_missing=False,
        bucket_location="us-east4",
        bucket_storage_class="STANDARD",
        tool_context=ctx,  # type: ignore[arg-type]
        monthly_schedule_cron="0 1 1 * *",
        monthly_full_retention_count=12,
        weekly_bucket_name="hana-weekly-bkt",
        monthly_bucket_name="hana-monthly-archive",
        weekly_storage_class="NEARLINE",
        monthly_storage_class="COLDLINE",
    )
    assert diff_plan_res["status"] == "success"
    plan = diff_plan_res["plan"]
    assert plan["all_target_buckets"] == [
        "hana-daily-bkt",
        "hana-weekly-bkt",
        "hana-monthly-archive",
    ]
    rules_by_bkt = plan["gcs_lifecycle_rules_by_bucket"]
    assert set(rules_by_bkt.keys()) == {
        "hana-daily-bkt",
        "hana-weekly-bkt",
        "hana-monthly-archive",
    }
    assert rules_by_bkt["hana-weekly-bkt"][0]["condition"]["age"] == 28
    assert rules_by_bkt["hana-monthly-archive"][0]["condition"]["age"] == 360

    # Verify Backint JSON parameter files and configurebackint commands route each tier to its bucket
    pfiles = plan["backint_config"]["parameter_files"]
    w_key = next(k for k in pfiles if k.endswith("parameters_data_weekly.json"))
    m_key = next(k for k in pfiles if k.endswith("parameters_data_monthly.json"))
    assert pfiles[w_key]["bucket"] == "hana-weekly-bkt"
    assert pfiles[w_key]["storage_class"] == "NEARLINE"
    assert pfiles[m_key]["bucket"] == "hana-monthly-archive"
    assert pfiles[m_key]["storage_class"] == "COLDLINE"
    assert any(
        "-bucket=hana-monthly-archive" in cmd
        for cmd in plan["backint_config"]["configurebackint_commands"]
    )
    assert (
        "BACKINT_PARAM_FILE"
        in plan["backint_config"]["sequential_runner_script_content"]
    )

    # Verify 3 Cloud Scheduler jobs (daily, weekly, monthly) carry their exact bucket & param file
    jobs_by_kind = {
        j["payload"]["backup_kind"]: j for j in plan["cloud_scheduler_jobs"]
    }
    assert set(jobs_by_kind.keys()) == {
        "backint_full_daily",
        "backint_full_weekly",
        "backint_full_monthly",
    }
    assert (
        jobs_by_kind["backint_full_weekly"]["payload"]["bucket_name"]
        == "hana-weekly-bkt"
    )
    assert (
        jobs_by_kind["backint_full_monthly"]["payload"]["bucket_name"]
        == "hana-monthly-archive"
    )
    assert "backint_full_monthly" in build_pubsub_backup_listener_script()

    # Case 2: Customer policy with ONLY Weekly + Monthly in the SAME bucket (no daily tier!)
    same_plan_res = plan_backup_setup(
        sid=sid,
        bucket_name="hana-daily-bkt",
        backup_strategy="backint_full_and_log",
        daily_schedule_cron="",
        weekly_schedule_cron="0 1 * * 0",
        timezone="UTC",
        weekly_full_retention_count=4,
        daily_full_retention_count=0,
        log_retention_days=30,
        alert_notification_channel="",
        scheduler_target="pubsub",
        hdbuserstore_key="BACKUP",
        folder_prefix="",
        create_bucket_if_missing=False,
        bucket_location="us-east4",
        bucket_storage_class="STANDARD",
        tool_context=ctx,  # type: ignore[arg-type]
        monthly_schedule_cron="0 2 1 * *",
        monthly_full_retention_count=6,
        weekly_bucket_name="",
        monthly_bucket_name="",
    )
    assert same_plan_res["status"] == "success"
    same_plan = same_plan_res["plan"]
    assert same_plan["all_target_buckets"] == ["hana-daily-bkt"]
    assert same_plan["tier_bucket_routing"]["daily"]["enabled"] is False
    assert (
        same_plan["tier_bucket_routing"]["weekly"]["bucket_mode"] == "same_as_primary"
    )
    assert (
        same_plan["tier_bucket_routing"]["monthly"]["bucket_mode"] == "same_as_primary"
    )
    assert {j["payload"]["backup_kind"] for j in same_plan["cloud_scheduler_jobs"]} == {
        "backint_full_weekly",
        "backint_full_monthly",
    }

    # Case 3: Validation rejects monthly cron with 0 retention count
    bad_monthly = plan_backup_setup(
        sid=sid,
        bucket_name="hana-daily-bkt",
        backup_strategy="backint_full_and_log",
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="",
        timezone="UTC",
        weekly_full_retention_count=0,
        daily_full_retention_count=7,
        log_retention_days=14,
        alert_notification_channel="",
        scheduler_target="pubsub",
        hdbuserstore_key="BACKUP",
        folder_prefix="",
        create_bucket_if_missing=False,
        bucket_location="us-east4",
        bucket_storage_class="STANDARD",
        tool_context=ctx,  # type: ignore[arg-type]
        monthly_schedule_cron="0 1 1 * *",
        monthly_full_retention_count=0,
    )
    assert bad_monthly["status"] == "validation_error"


def test_scheduler_payloads_have_zero_hardcoded_nodes_or_disks() -> None:
    """Cloud Scheduler payloads must be node-agnostic and disk-agnostic so failover needs zero reconfiguration."""
    ctx = _FakeToolContext()
    disc = discover_hana_topology(
        gcp_project_id="example-sap-project",
        vm_hostname="hana-ha7-01",
        secondary_vm_hostname="hana-ha7-02",
        dry_run=True,
        mock_cluster_state="healthy",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    sid = disc["discovered_sids"][0]["sid"]
    check_gcs_bucket(
        gcp_project_id="example-sap-project",
        bucket_name="ssr-hana-backup",
        dry_run=True,
        mock_bucket_exists=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    plan_res = plan_backup_setup(
        sid=sid,
        bucket_name="ssr-hana-backup",
        backup_strategy="hybrid_weekly_backint_daily_snapshot_log",
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="0 1 * * 0",
        timezone="UTC",
        weekly_full_retention_count=4,
        daily_full_retention_count=7,
        log_retention_days=30,
        alert_notification_channel="",
        scheduler_target="pubsub",
        hdbuserstore_key="BACKUP",
        folder_prefix="",
        create_bucket_if_missing=False,
        bucket_location="us-east4",
        bucket_storage_class="STANDARD",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert plan_res["status"] == "success"
    jobs = plan_res["plan"]["cloud_scheduler_jobs"]
    assert len(jobs) == 2
    for job in jobs:
        payload = job["payload"]
        assert "last_known_primary" not in payload
        assert "candidate_nodes" not in payload
        assert "source_disks" not in payload
        assert payload["require_primary_check"] is True
        assert payload["primary_resolution_mode"] == "dynamic_runtime_hsr_check"
        assert payload["dynamic_tenant_discovery"] is True
        # No primary or secondary VM hostnames hardcoded anywhere in the serialized payload
        serialized = str(payload).lower()
        assert "hana-ha7-01" not in serialized
        assert "hana-ha7-02" not in serialized


def test_pubsub_listener_runtime_primary_and_fenced_node_gate() -> None:
    """Verify the deployed Pub/Sub listener strictly gates on live primary + online status."""
    import subprocess
    from types import SimpleNamespace

    listener_src = build_pubsub_backup_listener_script()
    ns: dict[str, Any] = {}
    exec(compile(listener_src, "pubsub_backup_listener.py", "exec"), ns)
    check_fn = ns["_check_live_primary_status"]

    cases = [
        ("HA", 0, "online: true\nmode: primary\n", True),
        ("HA", 0, "online: true\nmode: sync\n", False),
        ("HA", 0, "online: false\nmode: primary\n", False),  # Fenced former primary
        ("HA", 1, "", False),  # hdbnsutil failed -> never fall back to 'none'
        ("HA", 0, "online: true\nmode: none\n", False),  # HA must be explicit primary
        ("STANDALONE", 0, "online: true\nmode: none\n", True),
        ("STANDALONE", 0, "online: false\nmode: none\n", False),
    ]
    orig_run = subprocess.run
    try:
        for dep_type, rc, stdout, expected_ok in cases:
            ns["subprocess"] = SimpleNamespace(
                run=lambda *a, _rc=rc, _out=stdout, **kw: SimpleNamespace(
                    returncode=_rc, stdout=_out, stderr=""
                )
            )
            ok, _reason = check_fn("HA7", dep_type)
            assert ok is expected_ok, (
                f"Failed case dep={dep_type}, rc={rc}, stdout={stdout!r}: got {ok}"
            )
    finally:
        ns["subprocess"] = SimpleNamespace(run=orig_run)


def test_fleet_correlator_handles_offline_fenced_former_primary_vs_true_split_brain() -> (
    None
):
    """A stopped/fenced former primary (mode=primary, online=false) must NOT cause false SPLIT_BRAIN."""
    from app.fleet import correlate_node_probes_to_topologies

    # Post-failover before re-registration: hana-ha7-01 is stopped (online=false), hana-ha7-02 took over (online=true)
    post_failover_probes = [
        {
            "hostname": "hana-ha7-01",
            "zone": "us-east4-a",
            "ok": True,
            "agent_version": "3.10",
            "data_disks": ["hana-ha7-01-data"],
            "instances": [
                {
                    "sid": "HA7",
                    "instance_number": "00",
                    "hsr_mode": "primary",
                    "hsr_online": "false",
                    "tenants": ["SYSTEMDB", "HA7"],
                    "userstore_keys": ["BACKUP"],
                }
            ],
        },
        {
            "hostname": "hana-ha7-02",
            "zone": "us-east4-b",
            "ok": True,
            "agent_version": "3.10",
            "data_disks": ["hana-ha7-02-data"],
            "instances": [
                {
                    "sid": "HA7",
                    "instance_number": "00",
                    "hsr_mode": "primary",
                    "hsr_online": "true",
                    "tenants": ["SYSTEMDB", "HA7"],
                    "userstore_keys": ["BACKUP"],
                }
            ],
        },
    ]
    topos, _ = correlate_node_probes_to_topologies("example-sap-project", post_failover_probes)
    ha7 = topos["HA7"]
    assert ha7.cluster_health == "HEALTHY"
    assert ha7.hsr_status == "DEGRADED_POST_FAILOVER"
    assert ha7.primary_node == "hana-ha7-02"
    assert ha7.primary_zone == "us-east4-b"
    assert ha7.hana_data_disks == ["hana-ha7-02-data"]

    # True split-brain: BOTH nodes report mode=primary AND online=true
    split_probes = [
        {
            **post_failover_probes[0],
            "instances": [
                {**post_failover_probes[0]["instances"][0], "hsr_online": "true"}
            ],
        },
        post_failover_probes[1],
    ]
    split_topos, _ = correlate_node_probes_to_topologies("example-sap-project", split_probes)
    assert split_topos["HA7"].cluster_health == "SPLIT_BRAIN"
    assert split_topos["HA7"].primary_node == ""


def test_live_trigger_and_retry_always_verify_active_primary_and_follow_failover(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When primary fails over from hana-ha7-01 -> hana-ha7-02, live trigger and retry automatically detect and target hana-ha7-02."""
    import app.tools as tools_mod
    from app.models import SIDResolutionResult, TopologyResult

    ssh_calls: list[list[str]] = []

    def _fake_run(args: list[str], timeout: int = 45) -> dict[str, Any]:
        ssh_calls.append(args)
        return {"returncode": 0, "stdout": "OK", "stderr": "", "command": args}

    # Live probe reports failover: hana-ha7-02 is now active PRIMARY (us-east4-b), hana-ha7-01 is SECONDARY
    live_topo_after_failover = TopologyResult(
        sid="HA7",
        gcp_project_id="example-sap-project",
        instance_number="00",
        tenants=["SYSTEMDB", "HA7"],
        deployment_type="HA",
        cluster_health="HEALTHY",
        hsr_mode="sync",
        hsr_status="ACTIVE",
        primary_node="hana-ha7-02",
        primary_zone="us-east4-b",
        secondary_nodes=[{"hostname": "hana-ha7-01", "zone": "us-east4-a"}],
        hana_data_disks=["hana-ha7-02-hana-data"],
        source="live_ssh",
    )

    def _fake_resolve_after_failover(
        *,
        gcp_project_id: str,
        sid: str,
        force_refresh: bool = False,
        dry_run: bool = False,
        registry: Any = None,
    ) -> tuple[SIDResolutionResult, dict[str, TopologyResult], dict[str, Any]]:
        assert force_refresh is True
        return (
            SIDResolutionResult(
                sid="HA7",
                gcp_project_id=gcp_project_id,
                found=True,
                resolution_tier="parallel_iap_probe",
                primary_node="hana-ha7-02",
                primary_zone="us-east4-b",
                secondary_nodes=live_topo_after_failover.secondary_nodes,
                matched_vms=["hana-ha7-02", "hana-ha7-01"],
                topology=live_topo_after_failover,
            ),
            {"HA7": live_topo_after_failover},
            {},
        )

    monkeypatch.setattr(tools_mod, "_run_subprocess", _fake_run)
    monkeypatch.setattr(tools_mod, "resolve_sid_to_vms", _fake_resolve_after_failover)

    # Seed session state with STALE pre-failover topology (primary was hana-ha7-01!)
    ctx = _FakeToolContext(
        {
            "topologies": {
                "HA7": {
                    "sid": "HA7",
                    "gcp_project_id": "example-sap-project",
                    "instance_number": "00",
                    "tenants": ["SYSTEMDB", "HA7"],
                    "deployment_type": "HA",
                    "cluster_health": "HEALTHY",
                    "hsr_mode": "sync",
                    "hsr_status": "ACTIVE",
                    "primary_node": "hana-ha7-01",
                    "primary_zone": "us-east4-a",
                    "secondary_nodes": [{"hostname": "hana-ha7-02", "zone": "us-east4-b"}],
                    "hana_data_disks": ["hana-ha7-01-hana-data"],
                }
            }
        }
    )

    trig = trigger_hana_backup(
        gcp_project_id="example-sap-project",
        sid="HA7",
        target_databases="ALL",
        backup_type="backint_full",
        hdbuserstore_key="BACKUP",
        dry_run=False,
        user_confirmed=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert trig["status"] == "backup_succeeded"
    assert trig["live_primary_verified"] is True
    assert trig["failover_detected"] is True
    assert trig["previous_primary_node"] == "hana-ha7-01"
    assert trig["target_primary_node"] == "hana-ha7-02"
    assert trig["zone"] == "us-east4-b"
    assert len(ssh_calls) == 2
    # Both SYSTEMDB and HA7 SSH calls targeted newly promoted hana-ha7-02 in us-east4-b with inline HSR gate
    assert all("hana-ha7-02" in call and "--zone=us-east4-b" in call for call in ssh_calls)
    assert all("hdbnsutil -sr_state" in call[-1] for call in ssh_calls)
    # Session state was refreshed to hana-ha7-02
    assert ctx.state["topologies"]["HA7"]["primary_node"] == "hana-ha7-02"

    # Now verify snapshot retry with empty target_vm_hostname & data_disk_name dynamically uses hana-ha7-02 + hana-ha7-02-hana-data
    ssh_calls.clear()
    ret = retry_backup(
        gcp_project_id="example-sap-project",
        sid="HA7",
        target_vm_hostname="",
        zone="",
        backup_type="hana_disk_snapshot",
        instance_number="",
        hdbuserstore_key="BACKUP",
        data_disk_name="",
        abandon_prepared_snapshot=True,
        dry_run=False,
        user_confirmed=True,
        target_databases="ALL",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert ret["status"] == "retry_succeeded"
    assert ret["target_primary_node"] == "hana-ha7-02"
    assert len(ssh_calls) == 1
    assert "hana-ha7-02" in ssh_calls[0]
    assert "-source-disk=hana-ha7-02-hana-data" in ssh_calls[0][-1]
    assert "hdbnsutil -sr_state" in ssh_calls[0][-1]

    # Finally verify live SPLIT_BRAIN blocks trigger with ZERO SSH backup executions
    ssh_calls.clear()
    split_topo = live_topo_after_failover.model_copy(
        update={
            "cluster_health": "SPLIT_BRAIN",
            "hsr_status": "SPLIT_BRAIN",
            "primary_node": "",
            "primary_zone": "",
        }
    )
    monkeypatch.setattr(
        tools_mod,
        "resolve_sid_to_vms",
        lambda *a, **kw: (
            SIDResolutionResult(
                sid="HA7",
                gcp_project_id="example-sap-project",
                found=True,
                resolution_tier="parallel_iap_probe",
                topology=split_topo,
            ),
            {"HA7": split_topo},
            {},
        ),
    )
    blocked = trigger_hana_backup(
        gcp_project_id="example-sap-project",
        sid="HA7",
        target_databases="ALL",
        backup_type="backint_full",
        hdbuserstore_key="BACKUP",
        dry_run=False,
        user_confirmed=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert blocked["status"] == "blocked"
    assert "SPLIT_BRAIN" in blocked["error"]
    assert ssh_calls == []
