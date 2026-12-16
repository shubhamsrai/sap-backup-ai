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

"""Unit tests for the simplified Unified Zero-Inbound-Port SAP Backup Hub (HANA + Non-HANA)."""

from __future__ import annotations

import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

import app.telemetry_hub as hub_mod
import app.tools as tools_mod
import dashboard.server as dash_mod
import vm_agent.sap_backup_agent as vm_agent_mod

REPO_ROOT = Path(__file__).resolve().parents[2]


class _FakeToolContext:
    def __init__(self, initial: dict[str, Any] | None = None) -> None:
        self.state: dict[str, Any] = dict(initial or {})


def test_unified_telemetry_hub_serves_hana_maxdb_and_ase_with_zero_inbound_ports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify HANA + MaxDB + SAP ASE SIDs are unified in discovery, Tab 2 status, and Tab 4 RCA with ZERO inbound ports."""
    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")
    monkeypatch.setenv("SAP_HANA_ENABLE_DIRECT_TLS_FALLBACK", "false")

    now_ts = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S")
    mock_tel = {
        "status": "success",
        "gcp_project_id": "acme-sap-landscape",
        "telemetry_log": "projects/acme-sap-landscape/logs/sap_backup_telemetry",
        "sid_count": 3,
        "records_by_sid": {
            "PRD": {
                "schema_version": hub_mod.TELEMETRY_SCHEMA_VERSION,
                "sid": "PRD",
                "engine_id": "hana",
                "db_engine": "SAP HANA",
                "backup_mechanism": "backint_and_snapshot",
                "instance_number": "00",
                "vm_hostname": "hana-prd-01",
                "zone": "europe-west3-a",
                "deployment_type": "HA",
                "node_role": "PRIMARY",
                "cluster_health": "HEALTHY",
                "secondary_nodes": [
                    {"hostname": "hana-prd-02", "zone": "europe-west3-b"}
                ],
                "backup_disk_usage_pct": 14,
                "collected_at_utc": f"{now_ts} UTC",
                "databases": [
                    {
                        "database": "SYSTEMDB",
                        "role": "SYSTEMDB",
                        "database_type": "SAP HANA",
                        "last_full_type": "complete data backup",
                        "last_full_state": "successful",
                        "last_full_start_utc": now_ts,
                        "last_log_state": "successful",
                        "last_log_time_utc": now_ts,
                        "destination": "BACKINT",
                    },
                    {
                        "database": "PRD",
                        "role": "TENANT",
                        "database_type": "SAP HANA",
                        "last_full_type": "complete data backup",
                        "last_full_state": "successful",
                        "last_full_start_utc": now_ts,
                        "last_log_state": "successful",
                        "last_log_time_utc": now_ts,
                        "destination": "BACKINT",
                    },
                ],
                "latest_failed_backup_30d": None,
            },
            "MDB": {
                "schema_version": hub_mod.TELEMETRY_SCHEMA_VERSION,
                "sid": "MDB",
                "engine_id": "maxdb",
                "db_engine": "SAP MaxDB",
                "backup_mechanism": "native_stage_gcs_purge",
                "instance_number": "01",
                "vm_hostname": "maxdb-01",
                "zone": "europe-west3-a",
                "deployment_type": "STANDALONE",
                "node_role": "PRIMARY",
                "cluster_health": "HEALTHY",
                "secondary_nodes": [],
                "backup_disk_usage_pct": 88,
                "collected_at_utc": f"{now_ts} UTC",
                "databases": [
                    {
                        "database": "MDB",
                        "role": "DATABASE",
                        "database_type": "SAP MaxDB",
                        "last_full_type": "native complete data backup",
                        "last_full_state": "successful",
                        "last_full_start_utc": "2026-12-01 02:00:00",
                        "last_full_failed_utc": now_ts,
                        "last_full_failed_type": "native complete data backup",
                        "last_full_failed_state": "failed",
                        "destination": "GCS_STAGED_PURGED",
                        "staging_purged": False,
                    }
                ],
                "latest_failed_backup_30d": {
                    "database": "MDB",
                    "backup_id": "1796280000111",
                    "entry_type": "native complete data backup",
                    "state": "failed",
                    "start_time_utc": now_ts,
                    "end_time_utc": now_ts,
                    "message": "googleapi: Error 403: storage.objects.create denied on bucket acme-sap-backups",
                    "later_success_utc": "",
                    "is_latest_failed": True,
                    "backup_log_excerpt": [
                        "ERROR maxdb: GCS upload failed (403 Forbidden storage.objects.create); staging file preserved."
                    ],
                    "backint_log_excerpt": [],
                    "agent_log_excerpt": [],
                    "log_files_checked": [
                        "/var/lib/sap-backup-agent/history_maxdb_mdb.json"
                    ],
                },
            },
            "ASE": {
                "schema_version": hub_mod.TELEMETRY_SCHEMA_VERSION,
                "sid": "ASE",
                "engine_id": "ase",
                "db_engine": "SAP ASE",
                "backup_mechanism": "native_stage_gcs_purge",
                "instance_number": "02",
                "vm_hostname": "ase-erp-01",
                "zone": "europe-west3-c",
                "deployment_type": "STANDALONE",
                "node_role": "PRIMARY",
                "cluster_health": "HEALTHY",
                "secondary_nodes": [],
                "backup_disk_usage_pct": 11,
                "collected_at_utc": f"{now_ts} UTC",
                "databases": [
                    {
                        "database": "ASE",
                        "role": "DATABASE",
                        "database_type": "SAP ASE",
                        "last_full_type": "native complete data backup",
                        "last_full_state": "successful",
                        "last_full_start_utc": now_ts,
                        "destination": "GCS_STAGED_PURGED",
                        "staging_purged": True,
                    }
                ],
                "latest_failed_backup_30d": None,
            },
        },
    }

    monkeypatch.setattr(
        tools_mod,
        "fetch_fleet_telemetry_from_cloud_logging",
        lambda **kw: mock_tel,
    )
    ctx = _FakeToolContext()

    # 1. Unified multi-engine fleet discovery
    disc = tools_mod.discover_sap_hana_fleet(
        gcp_project_id="acme-sap-landscape",
        sid_filter="",
        force_refresh=True,
        dry_run=False,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert disc["status"] == "success"
    assert disc["transport"] == "outbound_telemetry_hub_zero_inbound"
    assert disc["inbound_db_ports_used"] is False
    assert disc["iap_ssh_used"] is False
    assert disc["hdbuserstore_used"] is False
    assert disc["engine_summary"] == {"SAP HANA": 1, "SAP MaxDB": 1, "SAP ASE": 1}

    # 2. Unified Tab 2 Backup Status (4 databases across 3 distinct engines!)
    status_res = tools_mod.get_all_databases_backup_status(
        gcp_project_id="acme-sap-landscape",
        vm_hostname="",
        secondary_vm_hostname="",
        hdbuserstore_key="",
        dry_run=False,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert status_res["status"] == "success"
    assert status_res["inbound_db_ports_used"] is False
    db_map = {(r["sid"], r["database"]): r for r in status_res["databases"]}
    assert db_map[("PRD", "SYSTEMDB")]["database_type"] == "SAP HANA"
    assert db_map[("PRD", "PRD")]["database_type"] == "SAP HANA"
    assert db_map[("MDB", "MDB")]["database_type"] == "SAP MaxDB"
    assert db_map[("MDB", "MDB")]["full_backup_actively_failing"] is True
    assert db_map[("ASE", "ASE")]["database_type"] == "SAP ASE"
    assert db_map[("ASE", "ASE")]["staging_purged"] is True

    # 3. Unified Tab 4 Automated Failure RCA (catches MaxDB 403 GCS error automatically!)
    rca_res = tools_mod.scan_failed_backups_with_rca(
        gcp_project_id="acme-sap-landscape",
        sid_filter="",
        vm_hostname="",
        hdbuserstore_key="",
        dry_run=False,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert rca_res["status"] == "success"
    assert rca_res["failed_backup_count"] == 1
    assert rca_res["failed_backups"][0]["sid"] == "MDB"
    assert rca_res["failed_backups"][0]["database_type"] == "SAP MaxDB"
    assert (
        rca_res["failed_backups"][0]["rca"]["root_cause_category"]
        == "GCS_IAM_OR_KMS_FORBIDDEN"
    )


def test_non_hana_native_stage_gcs_copy_and_safe_purge_pipeline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify MaxDB & SAP ASE native backup -> staging -> verified GCS copy -> safe purge (and preserve on failure!)."""
    staging_dir = tmp_path / "backup_disk"
    state_dir = tmp_path / "state"
    vm_ctx = {
        "gcp_project_id": "acme-sap-landscape",
        "zone": "europe-west3-a",
        "vm_hostname": "maxdb-node-01",
        "instance_id": "12345",
        "sids": ["MDB"],
        "engine_id": "maxdb",
        "instance_number": "01",
        "backup_bucket": "acme-sap-backups",
        "staging_dir": str(staging_dir),
        "staging_retention_hours": 0,
    }
    adapter = vm_agent_mod.MaxDbBackupAdapter(vm_ctx, state_dir=str(state_dir))

    # Fake native dbmcli runner that writes a backup artifact to the requested stage_file
    def _fake_native_runner(cmd: list[str], **kw: Any) -> SimpleNamespace:
        stage_file = Path(cmd[-1])
        stage_file.write_bytes(b"MAXDB_NATIVE_BACKUP_PAYLOAD_BYTES" * 100)
        return SimpleNamespace(
            returncode=0, stdout="OK dbmcli backup complete\n", stderr=""
        )

    uploaded_objects: list[str] = []

    def _fake_verified_upload(
        *, local_file: Path, bucket: str, object_name: str
    ) -> dict[str, Any]:
        uploaded_objects.append(f"gs://{bucket}/{object_name}")
        return {
            "gcs_uri": f"gs://{bucket}/{object_name}",
            "size_bytes": local_file.stat().st_size,
            "md5_base64": "verified",
            "sha256": vm_agent_mod.sha256_file(local_file),
            "verified": True,
        }

    monkeypatch.setattr(adapter, "_probe_gcs_bucket", lambda b: {"name": b})
    monkeypatch.setattr(adapter, "_upload_and_verify_gcs", _fake_verified_upload)

    # 1. Happy path: native backup -> verified GCS copy -> immediate staging purge!
    ok_res = adapter.run_native_stage_copy_purge(
        sid="MDB",
        backup_kind="full",
        params={"bucket_name": "acme-sap-backups", "staging_retention_hours": 0},
        command_runner=_fake_native_runner,
    )
    assert ok_res.state == "successful"
    assert ok_res.staging_purged is True
    assert len(uploaded_objects) == 1
    assert uploaded_objects[0].startswith(
        "gs://acme-sap-backups/sap-backups/acme-sap-landscape/maxdb/MDB/full/"
    )
    # Confirm staging file was actually deleted from local backup disk!
    assert list(staging_dir.rglob("*.bak")) == []

    # 2. Failure safety invariant: if GCS verification fails, staging file MUST NOT be purged!
    def _failing_upload(**kw: Any) -> dict[str, Any]:
        raise RuntimeError("GCS upload verification mismatch; preserving staging file")

    monkeypatch.setattr(adapter, "_upload_and_verify_gcs", _failing_upload)
    fail_res = adapter.run_native_stage_copy_purge(
        sid="MDB",
        backup_kind="full",
        params={"bucket_name": "acme-sap-backups", "staging_retention_hours": 0},
        command_runner=_fake_native_runner,
    )
    assert fail_res.state == "failed"
    assert fail_res.staging_purged is False
    # Staging artifact MUST still exist on disk so backup is never lost!
    preserved = list(staging_dir.rglob("*.bak"))
    assert len(preserved) == 1

    # 3. Canonical telemetry emitted reflects both the prior success and the latest failure
    tel = adapter.collect_telemetry("MDB")
    assert tel["schema_version"] == vm_agent_mod.SCHEMA_VERSION
    assert tel["db_engine"] == "SAP MaxDB"
    assert tel["databases"][0]["last_full_state"] == "successful"
    assert tel["latest_failed_backup_30d"] is not None
    assert tel["latest_failed_backup_30d"]["is_latest_failed"] is True


def test_unified_cloud_run_a2a_mode_exposes_gemini_agent_card_and_hides_ui(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify SERVE_MODE=a2a serves Gemini Enterprise A2A Agent Card while rejecting browser UI routes."""
    monkeypatch.setenv("SERVE_MODE", "a2a")
    monkeypatch.setenv("APP_URL", "https://sap-backup-hub-a2a-123.us-central1.run.app")
    app = dash_mod.create_dashboard_app(enable_disk_config_store=False)

    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        # Browser UI is blocked on the A2A-only endpoint (clean attack surface separation)
        assert client.get("/").status_code == 404
        # A2A Agent Card for Gemini Enterprise is served cleanly with v0.3 compat fields
        card_resp = client.get("/a2a/app/.well-known/agent-card.json")
        assert card_resp.status_code == 200
        card = card_resp.json()
        assert card["name"] == "sap_hana_backup_agent"
        assert "https://sap-backup-hub-a2a-123.us-central1.run.app/a2a/app" in str(card)


def test_simplified_unified_hub_terraform_has_zero_vpc_plumbing_and_zero_inbound_db_ports() -> (
    None
):
    """Audit unified-hub Terraform for zero PSC-I, zero inbound DB ports, and zero Cloud Run DB credentials."""
    tf_text = (
        REPO_ROOT / "deployment" / "terraform" / "unified-hub" / "main.tf"
    ).read_text(encoding="utf-8")
    assert "google_compute_network_attachment" not in tf_text
    assert "vpc_access" not in tf_text
    assert "30013" not in tf_text
    assert "roles/secretmanager.secretAccessor" not in tf_text
    assert "roles/iap.tunnelResourceAccessor" not in tf_text
    assert 'ports    = ["22"]' in tf_text
    assert "35.235.240.0/20" in tf_text


def test_option_d_models_validation_all_db_engines_and_unsafe_staging_dir() -> None:
    """Verify Option D accepts all 6 DB engines, rejects non-HANA with Options A-C, and blocks OS root staging dirs."""
    from pydantic import ValidationError

    from app.models import (
        BackupStrategy,
        SIDBackupConfig,
        normalize_backup_strategy,
    )

    assert normalize_backup_strategy("option_d") == BackupStrategy.NATIVE_DISK_GCS_PURGE
    assert normalize_backup_strategy("4") == BackupStrategy.NATIVE_DISK_GCS_PURGE
    assert (
        normalize_backup_strategy("native_disk_gcs_purge")
        == BackupStrategy.NATIVE_DISK_GCS_PURGE
    )

    # All 6 DB engines valid with Option D
    for engine in ("hana", "maxdb", "ase", "oracle", "db2", "mssql"):
        cfg = SIDBackupConfig(
            gcp_project_id="acme-sap-landscape",
            bucket_name="acme-sap-backups",
            sid="PRD",
            vm_hostname="db-node-01",
            zone="us-east4-a",
            db_engine=engine,  # type: ignore[arg-type]
            backup_strategy=BackupStrategy.NATIVE_DISK_GCS_PURGE,
            staging_dir="/backup/sap",
            disk_retention_count=2,
            max_disk_usage_pct=85,
            daily_schedule_cron="0 2 * * *",
            daily_full_retention_count=14,
            log_retention_days=30,
        )
        assert cfg.db_engine == engine
        assert cfg.backup_strategy == BackupStrategy.NATIVE_DISK_GCS_PURGE

    # Non-HANA engine rejected for HANA-only Backint strategy
    with pytest.raises(ValidationError, match="Option D"):
        SIDBackupConfig(
            gcp_project_id="acme-sap-landscape",
            bucket_name="acme-sap-backups",
            sid="ORA",
            vm_hostname="ora-node-01",
            zone="us-east4-a",
            db_engine="oracle",
            backup_strategy=BackupStrategy.BACKINT_FULL_AND_LOG,
            daily_schedule_cron="0 2 * * *",
            daily_full_retention_count=14,
            log_retention_days=30,
        )

    # Unsafe OS staging root rejected
    with pytest.raises(ValidationError, match="Invalid staging_dir"):
        SIDBackupConfig(
            gcp_project_id="acme-sap-landscape",
            bucket_name="acme-sap-backups",
            sid="PRD",
            vm_hostname="db-node-01",
            zone="us-east4-a",
            db_engine="hana",
            backup_strategy=BackupStrategy.NATIVE_DISK_GCS_PURGE,
            staging_dir="/etc",
            daily_schedule_cron="0 2 * * *",
            daily_full_retention_count=14,
            log_retention_days=30,
        )


def test_option_d_plan_apply_and_zero_ssh_trigger_via_dashboard_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Tab 1 Option D plan/apply (including non-HANA Oracle) and Tab 2 Option D Zero-SSH trigger."""
    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")
    monkeypatch.delenv("DASHBOARD_AUTH_MODE", raising=False)
    monkeypatch.delenv("K_SERVICE", raising=False)

    published: list[dict[str, Any]] = []

    def _fake_publish(
        *,
        gcp_project_id: str,
        sid: str,
        action: str,
        payload: dict[str, Any],
        initiated_by: str = "",
        audit_id: str = "",
    ) -> dict[str, Any]:
        published.append(
            {
                "gcp_project_id": gcp_project_id,
                "sid": sid,
                "action": action,
                "payload": payload,
                "initiated_by": initiated_by,
                "audit_id": audit_id,
            }
        )
        return {
            "status": "dispatched_zero_ssh_pubsub",
            "topic": f"projects/{gcp_project_id}/topics/sap-hana-backup-triggers",
            "message_id": "msg-optd-999",
            "sid": sid,
            "action": action,
        }

    monkeypatch.setattr(tools_mod, "publish_backup_action_pubsub", _fake_publish)

    app = dash_mod.create_dashboard_app(enable_disk_config_store=False)
    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        sess = client.get("/api/auth/session").json()
        headers = {"X-CSRF-Token": sess["csrf_token"]}

        # 1. Configure & plan Option D for Oracle DB via Tab 1 endpoint
        plan_resp = client.post(
            "/api/backup/db/configure-plan",
            headers=headers,
            json={
                "gcp_project_id": "acme-sap-landscape",
                "sid": "ORA",
                "vm_hostname": "ora-prod-01",
                "db_engine": "oracle",
                "backup_strategy": "native_disk_gcs_purge",
                "staging_dir": "/backup/ora",
                "disk_retention_count": 2,
                "max_disk_usage_pct": 80,
                "bucket_name": "acme-sap-backups",
                "daily_schedule_cron": "0 2 * * *",
                "daily_full_retention_count": 14,
                "log_retention_days": 30,
                "dry_run": True,
            },
        )
        assert plan_resp.status_code == 200
        plan_data = plan_resp.json()
        assert plan_data["status"] == "success"
        plan = plan_data["plan"]
        assert plan["backup_strategy"] == "native_disk_gcs_purge"
        assert plan["db_engine"] == "oracle"
        assert plan["backint_config"]["not_applicable"] is True
        assert plan["disk_snapshot_retention"] is None
        assert plan["native_disk_gcs_plan"]["enabled"] is True
        assert (
            "RMAN>"
            in plan["native_disk_gcs_plan"]["step_2_native_sql_backup"]["commands"][0]
        )
        assert (
            plan["cloud_scheduler_jobs"][0]["payload"]["action"]
            == "run_native_full_stage_gcs_purge"
        )
        assert plan["cloud_scheduler_jobs"][0]["payload"]["disk_retention_count"] == 2

        # 2. Dry-run apply succeeds cleanly with Backint skipped as not_applicable
        apply_resp = client.post(
            "/api/backup/db/apply",
            headers=headers,
            json={
                "sid": "ORA",
                "plan_hash": plan_data["plan_hash"],
                "dry_run": True,
                "user_confirmed": True,
            },
        )
        assert apply_resp.status_code == 200
        apply_data = apply_resp.json()
        assert apply_data["status"] == "dry_run_preview"
        assert (
            apply_data["steps"]["2_backint_vm_configuration"]["status"]
            == "not_applicable"
        )

        # 3. Trigger Option D on-demand from Tab 2 -> dispatches run_native_full_stage_gcs_purge via Pub/Sub!
        trig_resp = client.post(
            "/api/backup/db/trigger",
            headers=headers,
            json={
                "gcp_project_id": "acme-sap-landscape",
                "sid": "ORA",
                "target_databases": "ORA",
                "backup_type": "native_disk_gcs_purge",
                "db_engine": "oracle",
                "staging_dir": "/backup/ora",
                "disk_retention_count": 2,
                "max_disk_usage_pct": 80,
                "dry_run": False,
                "user_confirmed": True,
            },
        )
        assert trig_resp.status_code == 200
        trig_data = trig_resp.json()
        assert trig_data["status"] == "dispatched_zero_ssh_pubsub"
        assert len(published) == 1
        assert published[0]["action"] == "run_native_full_stage_gcs_purge"
        assert published[0]["payload"]["bucket_name"] == "acme-sap-backups"
        assert published[0]["payload"]["staging_dir"] == "/backup/ora"
        assert published[0]["payload"]["disk_retention_count"] == 2
        assert published[0]["payload"]["max_disk_usage_pct"] == 80
        assert published[0]["payload"]["db_engine"] == "oracle"


def test_hana_option_d_precheck_proactive_purge_native_sql_gcs_copy_and_disk_full_abort(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify SAP HANA Option D runs (1) pre-checks & proactive purge of excess old disk backups, (2) native SQL FILE backup, (3) verified GCS copy & disk retention enforcement, and aborts cleanly on disk full."""
    staging_dir = tmp_path / "hana_stage"
    state_dir = tmp_path / "state"
    vm_ctx = {
        "gcp_project_id": "acme-sap-landscape",
        "zone": "us-east4-a",
        "vm_hostname": "hana-ha7-02",
        "instance_id": "99999",
        "sids": ["HA7"],
        "engine_id": "hana",
        "instance_number": "00",
        "backup_bucket": "acme-sap-backups",
        "staging_dir": str(staging_dir),
    }
    adapter = vm_agent_mod.HanaBackupAdapter(vm_ctx, state_dir=str(state_dir))
    monkeypatch.setattr(
        adapter,
        "_detect_hsr_role",
        lambda sid: ("PRIMARY", "HEALTHY", "sync", "ACTIVE"),
    )
    monkeypatch.setattr(adapter, "_probe_gcs_bucket", lambda b: {"name": b})

    # Seed 2 old GCS-verified backup runs on local disk before running with disk_retention_count=1
    sid_root = staging_dir / "hana" / "HA7"
    old_run_1 = sid_root / "1700000000001"
    old_run_2 = sid_root / "1700000000002"
    for rdir in (old_run_1, old_run_2):
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / "HA7_databackup_0_1").write_bytes(b"OLD_HANA_BACKUP" * 50)
        (rdir / ".gcs_verified").write_text('{"verified": true}', encoding="utf-8")

    executed_sql: list[str] = []

    def _fake_hdbsql(
        sid: str,
        sql: str,
        *,
        role: str = "monitor",
        database_name: str | None = None,
        timeout: int = 30,
    ) -> list[list[str]]:
        del sid, role, database_name, timeout
        executed_sql.append(sql)
        if "COUNT(*)" in sql:
            return [["0"]]
        if "M_VOLUME_FILES" in sql:
            return [["1048576"]]  # 1 MiB
        if "BACKUP DATA" in sql and "USING FILE" in sql:
            # Extract quoted prefix path and write simulated HANA multi-part backup files
            import re as _re

            m = _re.search(r"USING FILE \('([^']+)'\)", sql)
            assert m is not None
            pfx = Path(m.group(1))
            pfx.parent.mkdir(parents=True, exist_ok=True)
            Path(f"{pfx}_databackup_0_1").write_bytes(b"HANA_PART0" * 64)
            Path(f"{pfx}_databackup_1_1").write_bytes(b"HANA_PART1" * 64)
            return []
        return []

    monkeypatch.setattr(adapter, "_run_local_hdbsql", _fake_hdbsql)

    uploaded: list[str] = []

    def _fake_upload(
        *, local_file: Path, bucket: str, object_name: str
    ) -> dict[str, Any]:
        uploaded.append(f"gs://{bucket}/{object_name}")
        return {
            "gcs_uri": f"gs://{bucket}/{object_name}",
            "size_bytes": local_file.stat().st_size,
            "md5_base64": "md5ok==",
            "sha256": vm_agent_mod.sha256_file(local_file),
            "verified": True,
        }

    monkeypatch.setattr(adapter, "_upload_and_verify_gcs", _fake_upload)

    # 1. Execute Option D with disk_retention_count=1:
    #    - Pre-check MUST proactively purge both old runs (keep_before_new = 0) BEFORE starting SQL backup
    #    - Native SQL writes SYSTEMDB + HA7 part files (4 files total)
    #    - All 4 files upload & verify to GCS, new run stays on disk (keep=1) with .gcs_verified manifest!
    res = adapter.execute_action(
        "HA7",
        "run_native_full_stage_gcs_purge",
        {
            "target_databases": ["SYSTEMDB", "HA7"],
            "bucket_name": "acme-sap-backups",
            "staging_dir": str(staging_dir),
            "disk_retention_count": 1,
            "max_disk_usage_pct": 95,
        },
    )
    assert res.state == "successful"
    assert res.destination == "GCS_STAGED_PURGED"
    assert res.staging_purged is True
    assert not old_run_1.exists()
    assert not old_run_2.exists()
    assert len(uploaded) == 4
    assert any("BACKUP DATA USING FILE" in s for s in executed_sql)
    assert any("BACKUP DATA FOR HA7 USING FILE" in s for s in executed_sql)
    remaining_runs = [p for p in sid_root.iterdir() if p.is_dir()]
    assert len(remaining_runs) == 1
    assert (remaining_runs[0] / ".gcs_verified").is_file()

    # 2. Disk-space pre-check abort: if disk utilization >= max_disk_usage_pct, abort cleanly BEFORE DB backup!
    executed_sql.clear()
    monkeypatch.setattr(
        vm_agent_mod,
        "disk_space_stats",
        lambda path: {
            "mount_probe_path": str(path),
            "total_bytes": 100 * 1024**3,
            "used_bytes": 93 * 1024**3,
            "free_bytes": 7 * 1024**3,
            "used_pct": 93,
        },
    )
    fail_res = adapter.execute_action(
        "HA7",
        "run_native_full_stage_gcs_purge",
        {
            "target_databases": ["HA7"],
            "bucket_name": "acme-sap-backups",
            "staging_dir": str(staging_dir),
            "disk_retention_count": 1,
            "max_disk_usage_pct": 85,
        },
    )
    assert fail_res.state == "failed"
    assert "Pre-check ABORTED" in fail_res.message
    assert not any("BACKUP DATA" in s for s in executed_sql)


def test_sql_server_adapter_option_d_and_ui_controls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify SQL Server adapter (6th engine) executes Option D cleanly and UI exposes Option D + DB engine controls."""
    assert "mssql" in vm_agent_mod.ADAPTER_REGISTRY
    staging_dir = tmp_path / "mssql_stage"
    vm_ctx = {
        "gcp_project_id": "acme-sap-landscape",
        "zone": "us-east4-a",
        "vm_hostname": "mssql-01",
        "instance_id": "777",
        "sids": ["SQ1"],
        "engine_id": "mssql",
        "instance_number": "00",
        "backup_bucket": "acme-sap-backups",
        "staging_dir": str(staging_dir),
    }
    adapter = vm_agent_mod.get_adapter(vm_ctx, state_dir=str(tmp_path / "state"))
    assert isinstance(adapter, vm_agent_mod.SqlServerBackupAdapter)
    monkeypatch.setattr(adapter, "_probe_gcs_bucket", lambda b: {"name": b})

    def _fake_sqlcmd(cmd: list[str]) -> SimpleNamespace:
        assert cmd[0] == "sqlcmd"
        assert "BACKUP DATABASE [SQ1]" in cmd[-1]
        import re as _re

        m = _re.search(r"DISK = N'([^']+)'", cmd[-1])
        assert m is not None
        Path(m.group(1)).write_bytes(b"MSSQL_BACKUP_DATA" * 80)
        return SimpleNamespace(
            returncode=0, stdout="100 percent processed.\n", stderr=""
        )

    monkeypatch.setattr(
        adapter,
        "_upload_and_verify_gcs",
        lambda *, local_file, bucket, object_name: {
            "gcs_uri": f"gs://{bucket}/{object_name}",
            "size_bytes": local_file.stat().st_size,
            "md5_base64": "mssqlmd5==",
            "sha256": vm_agent_mod.sha256_file(local_file),
            "verified": True,
        },
    )
    res = adapter.run_native_stage_copy_purge(
        sid="SQ1",
        backup_kind="full",
        params={"bucket_name": "acme-sap-backups", "disk_retention_count": 0},
        command_runner=_fake_sqlcmd,
    )
    assert res.state == "successful"
    assert res.staging_purged is True
    assert res.gcs_objects[0].startswith("gs://acme-sap-backups/")

    # Verify Console UI exposes Option D and all-DB controls
    html = (REPO_ROOT / "dashboard" / "static" / "index.html").read_text(
        encoding="utf-8"
    )
    js = (REPO_ROOT / "dashboard" / "static" / "app.js").read_text(encoding="utf-8")
    assert 'value="native_disk_gcs_purge"' in html
    assert 'id="cfg-db-engine"' in html
    assert 'id="cfg-staging-dir"' in html
    assert 'id="cfg-disk-retention-count"' in html
    assert 'id="cfg-max-disk-usage-pct"' in html
    assert 'value="all_db_native_disk_gcs"' in html
    assert "native_disk_gcs_purge" in js
    assert "modal-trigger-backup-type" in js


def test_resolve_vms_by_sid_and_discover_hana_topology_use_telemetry_hub_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In Zero-SSH Cloud mode, Tab 1 resolve_vms_by_sid & discover_hana_topology MUST use Outbound Telemetry Hub first (never returning UNKNOWN due to blocked inbound TLS SQL port 30013)."""
    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")
    monkeypatch.setenv("SAP_HANA_ENABLE_DIRECT_TLS_FALLBACK", "false")

    # Fail immediately if legacy direct-TLS fleet discovery is ever attempted
    monkeypatch.setattr(
        tools_mod,
        "discover_sap_hana_fleet_zero_ssh",
        lambda **kw: (_ for _ in ()).throw(
            AssertionError(
                "Direct inbound TLS discovery must not run when Telemetry Hub has healthy HA7 telemetry"
            )
        ),
    )

    now_ts = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S")
    mock_tel = {
        "status": "success",
        "gcp_project_id": "example-sap-project",
        "telemetry_log": "projects/example-sap-project/logs/sap_backup_telemetry",
        "sid_count": 1,
        "records_by_sid": {
            "HA7": {
                "schema_version": hub_mod.TELEMETRY_SCHEMA_VERSION,
                "sid": "HA7",
                "engine_id": "hana",
                "db_engine": "SAP HANA",
                "backup_mechanism": "backint_and_snapshot",
                "instance_number": "00",
                "vm_hostname": "hana-ha7-02",
                "zone": "us-east4-b",
                "deployment_type": "HA",
                "node_role": "PRIMARY",
                "cluster_health": "HEALTHY",
                "hsr_mode": "sync",
                "hsr_status": "ACTIVE",
                "secondary_nodes": [{"hostname": "hana-ha7-01", "zone": "us-east4-a"}],
                "backup_disk_usage_pct": 8,
                "collected_at_utc": f"{now_ts} UTC",
                "databases": [
                    {"database": "SYSTEMDB", "role": "SYSTEMDB"},
                    {"database": "HA7", "role": "TENANT"},
                ],
            }
        },
    }
    monkeypatch.setattr(
        tools_mod, "fetch_fleet_telemetry_from_cloud_logging", lambda **kw: mock_tel
    )

    ctx = _FakeToolContext()
    # 1. resolve_vms_by_sid resolves HA7 as HEALTHY via Outbound Telemetry Hub
    r_sid = tools_mod.resolve_vms_by_sid(
        gcp_project_id="example-sap-project",
        sid="HA7",
        force_refresh=False,
        dry_run=False,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert r_sid["status"] == "success"
    assert r_sid["primary_node"] == "hana-ha7-02"
    assert r_sid["topology"]["cluster_health"] == "HEALTHY"
    assert r_sid["resolution_tier"] == "outbound_telemetry_hub_zero_inbound"

    # 2. discover_hana_topology matches BOTH primary (hana-ha7-02) and secondary (hana-ha7-01) from Telemetry Hub
    for host in ("hana-ha7-02", "hana-ha7-01"):
        ctx2 = _FakeToolContext()
        d_res = tools_mod.discover_hana_topology(
            gcp_project_id="example-sap-project",
            vm_hostname=host,
            secondary_vm_hostname="",
            dry_run=False,
            mock_cluster_state="healthy",
            tool_context=ctx2,  # type: ignore[arg-type]
        )
        assert d_res["status"] == "success"
        assert d_res["discovered_sids"][0]["cluster_health"] == "HEALTHY"
        assert d_res["discovered_sids"][0]["primary_node"] == "hana-ha7-02"


def test_vm_agent_apply_backint_config_and_legacy_scheduler_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VM agent must accept host-targeted apply_backint_config on SECONDARY/PRIMARY and map legacy backup_kind payloads."""
    assert "apply_backint_config" in vm_agent_mod.ALLOWED_ACTIONS
    assert "apply_backint_config" in vm_agent_mod.CONFIG_ACTIONS

    # Verify global.ini merge preserves other sections and idempotently updates [backup]
    orig_ini = (
        "[persistence]\nbasepath_datavolumes = /hana/data/HA7\n\n"
        "[backup]\nlog_backup_using_backint = false\n"
    )
    merged = vm_agent_mod.HanaBackupAdapter._merge_global_ini_backup_section(
        orig_ini,
        {
            "log_backup_using_backint": "true",
            "data_backup_parameter_file": "/usr/sap/HA7/SYS/global/hdb/opt/backint/backint-gcs/parameters_data_weekly.json",
        },
    )
    assert "[persistence]\nbasepath_datavolumes = /hana/data/HA7" in merged
    assert "log_backup_using_backint = true" in merged
    assert "data_backup_parameter_file = /usr/sap/HA7/SYS/global/hdb/opt/backint/backint-gcs/parameters_data_weekly.json" in merged

    # Verify poll_pubsub_once maps legacy backup_kind='hana_disk_snapshot' (missing action) and routes apply_backint_config to secondary host
    import base64 as _b64
    import json as _json

    adapter = vm_agent_mod.HanaBackupAdapter(
        {
            "gcp_project_id": "demo-proj",
            "zone": "us-east4-a",
            "vm_hostname": "hana-ha7-01",
            "sids": ["HA7"],
            "instance_number": "00",
        }
    )
    monkeypatch.setattr(adapter, "detect_local_sids", lambda: ["HA7"])
    monkeypatch.setattr(adapter, "is_active_primary_for_sid", lambda sid: False)
    executed: list[tuple[str, str]] = []
    monkeypatch.setattr(
        adapter,
        "execute_action",
        lambda sid, action, params: (
            executed.append((sid, action))
            or vm_agent_mod.BackupJobResult(
                sid=sid,
                engine_id="hana",
                database=sid,
                backup_id="1",
                entry_type="backint configuration",
                state="successful",
                start_time_utc="2026-12-07 12:00:00",
                end_time_utc="2026-12-07 12:00:01",
                destination="BACKINT",
                staging_purged=False,
                gcs_objects=[],
                message="ok",
                log_excerpt=[],
            )
        ),
    )
    monkeypatch.setattr(
        vm_agent_mod, "emit_telemetry_to_cloud_logging", lambda *a, **kw: None
    )
    monkeypatch.setattr(
        vm_agent_mod, "collect_and_emit_all", lambda *a, **kw: []
    )

    msg_cfg = {
        "sid": "HA7",
        "action": "apply_backint_config",
        "target_vm_hostname": "hana-ha7-01",
        "params": {"parameter_files": {}},
    }
    msg_legacy_snap = {
        "sid": "HA7",
        "backup_kind": "hana_disk_snapshot",
    }
    nacked: list[str] = []
    acked: list[str] = []

    def _fake_rest(method: str, url: str, body: Any = None, **kw: Any) -> Any:
        if url.endswith(":pull"):
            return {
                "receivedMessages": [
                    {
                        "ackId": "ack-cfg",
                        "message": {
                            "messageId": "m1",
                            "data": _b64.b64encode(
                                _json.dumps(msg_cfg).encode()
                            ).decode(),
                        },
                    },
                    {
                        "ackId": "ack-snap",
                        "message": {
                            "messageId": "m2",
                            "data": _b64.b64encode(
                                _json.dumps(msg_legacy_snap).encode()
                            ).decode(),
                        },
                    },
                ]
            }
        if url.endswith(":modifyAckDeadline"):
            nacked.extend((body or {}).get("ackIds") or [])
        if url.endswith(":acknowledge"):
            acked.extend((body or {}).get("ackIds") or [])
        return {}

    monkeypatch.setattr(vm_agent_mod, "gcp_rest_json", _fake_rest)
    handled = vm_agent_mod.poll_pubsub_once(adapter, "sap-hana-backup-triggers-vm-pull")
    assert handled == 1
    assert executed == [("HA7", "apply_backint_config")]
    assert "ack-cfg" in acked
    # Legacy snapshot message was NOT executed on secondary (nacked for primary to pick up!)
    assert "ack-snap" in nacked
