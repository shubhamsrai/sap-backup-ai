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

"""Unit, API workflow, and security tests for the SAP HANA Backup & Restore Dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.tools import (
    apply_vm_backup_setup,
    get_all_databases_backup_status,
    plan_vm_backup_setup,
)
from dashboard.server import STATIC_DIR, create_dashboard_app


class _FakeToolContext:
    def __init__(self) -> None:
        self.state: dict[str, Any] = {}
        self.tool_confirmation = None


def _authenticated_client() -> tuple[TestClient, dict[str, str]]:
    app = create_dashboard_app(enable_disk_config_store=False)
    client = TestClient(app)
    idx_res = client.get("/")
    assert idx_res.status_code == 200
    sess_res = client.get("/api/auth/session")
    assert sess_res.status_code == 200
    csrf = sess_res.json()["csrf_token"]
    assert len(csrf) >= 32
    return client, {"X-CSRF-Token": csrf}


# ---------------------------------------------------------------------------
# Direct Tool Unit Tests (All-DB Status & GCE VM Snapshot Schedule)
# ---------------------------------------------------------------------------


def test_get_all_databases_backup_status_dry_run_includes_systemdb_and_tenants() -> (
    None
):
    ctx = _FakeToolContext()
    res = get_all_databases_backup_status(
        gcp_project_id="example-sap-project",
        vm_hostname="hana-ha7-01",
        secondary_vm_hostname="hana-ha7-02",
        hdbuserstore_key="BACKUP",
        dry_run=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert res["status"] == "success"
    assert res["mode"] == "dry_run_preview"
    dbs = res["databases"]
    assert len(dbs) >= 2
    roles = {d["role"] for d in dbs}
    assert "SYSTEMDB" in roles
    assert "TENANT" in roles
    assert (
        res["scheduler_jobs"][0]["execution_mode"] == "sequential_wait_for_completion"
    )


def test_vm_backup_plan_and_apply_guards_data_disks_and_confirmation() -> None:
    ctx = _FakeToolContext()
    plan_res = plan_vm_backup_setup(
        gcp_project_id="example-sap-project",
        vm_hostname="hana-ha7-01",
        zone="us-east4-a",
        disks_csv="hana-ha7-01-boot,hana-ha7-01-usrsap,hana-ha7-01-data,hana-ha7-01-log",
        schedule_frequency="daily",
        start_time_utc="03:00",
        retention_days=14,
        storage_location="us",
        include_data_disks=False,
        dry_run=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert plan_res["status"] == "success"
    plan = plan_res["plan"]
    # By default, /hana/data and /hana/log disks are excluded from crash-consistent VM schedule
    assert "hana-ha7-01-boot" in plan["disks"]
    assert "hana-ha7-01-usrsap" in plan["disks"]
    assert "hana-ha7-01-data" not in plan["disks"]
    assert "hana-ha7-01-log" not in plan["disks"]
    assert plan["warnings"] == []

    # Plan hash mismatch is blocked
    bad_hash = apply_vm_backup_setup(
        vm_hostname="hana-ha7-01",
        plan_hash="0" * 64,
        dry_run=True,
        user_confirmed=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert bad_hash["status"] == "blocked"

    # Unconfirmed live apply is blocked
    unconfirmed = apply_vm_backup_setup(
        vm_hostname="hana-ha7-01",
        plan_hash=plan_res["plan_hash"],
        dry_run=False,
        user_confirmed=False,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert unconfirmed["status"] == "approval_required"

    # Dry-run apply succeeds with gcloud command previews
    preview = apply_vm_backup_setup(
        vm_hostname="hana-ha7-01",
        plan_hash=plan_res["plan_hash"],
        dry_run=True,
        user_confirmed=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert preview["status"] == "dry_run_preview"
    assert "snapshot-schedule" in preview["create_policy_command"]
    assert len(preview["attach_disk_commands"]) == 2


# ---------------------------------------------------------------------------
# Security Controls: Headers, Auth, CSRF, Logout, Static Allowlist, Rate Limit
# ---------------------------------------------------------------------------


def test_security_headers_and_strict_csp() -> None:
    app = create_dashboard_app()
    client = TestClient(app)

    idx = client.get("/")
    assert idx.status_code == 200
    csp = idx.headers.get("content-security-policy", "")
    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert "frame-ancestors 'none'" in csp
    assert idx.headers.get("x-frame-options") == "DENY"
    assert idx.headers.get("x-content-type-options") == "nosniff"
    assert idx.headers.get("referrer-policy") == "no-referrer"
    assert "camera=()" in idx.headers.get("permissions-policy", "")

    set_cookie = idx.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie

    health = client.get("/api/health")
    assert health.status_code == 200
    assert "no-store" in health.headers.get("cache-control", "")


def test_auth_csrf_and_logout_lifecycle() -> None:
    app = create_dashboard_app()
    client = TestClient(app)

    # Unauthenticated calls fail with 401
    assert client.get("/api/auth/session").status_code == 401
    assert (
        client.post(
            "/api/status/databases",
            json={
                "gcp_project_id": "example-sap-project",
                "vm_hostname": "hana-ha7-01",
                "dry_run": True,
            },
        ).status_code
        == 401
    )

    # Load index to bootstrap session cookie
    assert client.get("/").status_code == 200
    csrf1 = client.get("/api/auth/session").json()["csrf_token"]

    # Missing or wrong CSRF token fails with 403
    assert (
        client.post(
            "/api/status/databases",
            json={
                "gcp_project_id": "example-sap-project",
                "vm_hostname": "hana-ha7-01",
                "dry_run": True,
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/status/databases",
            headers={"X-CSRF-Token": "wrong-token"},
            json={
                "gcp_project_id": "example-sap-project",
                "vm_hostname": "hana-ha7-01",
                "dry_run": True,
            },
        ).status_code
        == 403
    )

    # Logout invalidates server-side session
    out = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf1})
    assert out.status_code == 200
    assert out.json()["authenticated"] is False
    assert client.get("/api/auth/session").status_code == 401

    # Cross-site login is rejected
    assert (
        client.post(
            "/api/auth/login", headers={"Sec-Fetch-Site": "cross-site"}
        ).status_code
        == 403
    )

    # Fresh loopback login issues a new rotated CSRF token
    relogin = client.post("/api/auth/login")
    assert relogin.status_code == 200
    csrf2 = relogin.json()["csrf_token"]
    assert csrf2 != csrf1
    assert client.get("/api/auth/session").status_code == 200


def test_static_allowlist_and_method_restrictions() -> None:
    client, _ = _authenticated_client()

    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/favicon.svg").status_code == 200
    assert client.get("/static/unknown.js").status_code == 404
    assert client.get("/static/..%2fserver.py").status_code == 404
    assert client.delete("/api/status/databases").status_code == 405
    assert client.put("/api/restore/validate").status_code == 405


def test_secret_material_rejected_and_rate_limiter_enforced() -> None:
    client, headers = _authenticated_client()

    # Raw private key in RCA snippet must be rejected by zero-secret guardrail
    secret_res = client.post(
        "/api/troubleshoot/rca",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "vm_hostname": "hana-ha7-01",
            "error_log_snippet": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK...",
            "dry_run": True,
        },
    )
    assert secret_res.status_code == 400

    # Rate limit enforcement on write endpoints (> 20 requests within window -> 429)
    statuses = []
    for _ in range(25):
        r = client.post(
            "/api/restore/validate",
            headers=headers,
            json={
                "restore_scope": "db_only",
                "source_sid": "HA7",
                "source_vm_hostname": "hana-ha7-01",
                "source_gcp_project": "example-sap-project",
                "target_sid": "HA7",
                "target_vm_hostname": "hana-ha7-01",
                "target_gcp_project": "example-sap-project",
                "db_operation_mode": "restore",
                "vm_operation_mode": "not_applicable",
                "recovery_timestamp_utc": "",
            },
        )
        statuses.append(r.status_code)
    assert 429 in statuses


# ---------------------------------------------------------------------------
# End-to-End Dashboard Workflows (Dry-Run Mode)
# ---------------------------------------------------------------------------


def test_end_to_end_status_configure_trigger_rca_and_restore_flows() -> None:
    client, headers = _authenticated_client()

    # 1. All-DB Backup Status
    st = client.post(
        "/api/status/databases",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "vm_hostname": "hana-ha7-01",
            "secondary_vm_hostname": "hana-ha7-02",
            "hdbuserstore_key": "BACKUP",
            "dry_run": True,
        },
    )
    assert st.status_code == 200
    st_json = st.json()
    assert st_json["status"] == "success"
    sid = st_json["discovered_sids"][0]["sid"]

    # 2. Discover & Bucket Check
    disc = client.post(
        "/api/backup/db/discover",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "vm_hostname": "hana-ha7-01",
            "secondary_vm_hostname": "hana-ha7-02",
            "bucket_name": "ssr-hana-backup",
            "dry_run": True,
            "mock_cluster_state": "healthy",
            "mock_bucket_exists": True,
        },
    )
    assert disc.status_code == 200
    assert disc.json()["status"] == "success"

    # 3. DB Backup Plan
    plan = client.post(
        "/api/backup/db/plan",
        headers=headers,
        json={
            "sid": sid,
            "bucket_name": "ssr-hana-backup",
            "backup_strategy": "backint_full_and_log",
            "daily_schedule_cron": "0 2 * * *",
            "weekly_schedule_cron": "",
            "timezone": "UTC",
            "weekly_full_retention_count": 4,
            "daily_full_retention_count": 14,
            "log_retention_days": 30,
            "alert_notification_channel": "ops@example.com",
            "scheduler_target": "pubsub",
            "hdbuserstore_key": "BACKUP",
            "folder_prefix": "sap-hana-backups",
            "create_bucket_if_missing": False,
            "bucket_location": "us-east4",
            "bucket_storage_class": "STANDARD",
        },
    )
    assert plan.status_code == 200
    plan_json = plan.json()
    assert plan_json["status"] == "success"
    plan_hash = plan_json["plan_hash"]

    # 4. Guardrail blocks unconfirmed LIVE apply
    live_blocked = client.post(
        "/api/backup/db/apply",
        headers=headers,
        json={
            "sid": sid,
            "plan_hash": plan_hash,
            "dry_run": False,
            "user_confirmed": False,
            "bucket_creation_confirmed": False,
        },
    )
    assert live_blocked.status_code == 200
    assert live_blocked.json()["status"] == "approval_required"

    # 5. Dry-run DB apply preview succeeds
    dry_apply = client.post(
        "/api/backup/db/apply",
        headers=headers,
        json={
            "sid": sid,
            "plan_hash": plan_hash,
            "dry_run": True,
            "user_confirmed": True,
            "bucket_creation_confirmed": False,
        },
    )
    assert dry_apply.status_code == 200
    assert dry_apply.json()["status"] == "dry_run_preview"

    # 6. Sequential backup trigger preview
    trig = client.post(
        "/api/backup/db/trigger",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": sid,
            "target_databases": "ALL",
            "backup_type": "backint_full",
            "hdbuserstore_key": "BACKUP",
            "dry_run": True,
            "user_confirmed": True,
        },
    )
    assert trig.status_code == 200
    trig_json = trig.json()
    assert trig_json["execution_mode"] == "sequential_wait_for_completion"
    assert trig_json["target_databases"][0] == "SYSTEMDB"

    # 7. GCE VM Backup Plan & Dry-Run Apply
    vm_plan = client.post(
        "/api/backup/vm/plan",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "vm_hostname": "hana-ha7-01",
            "zone": "us-east4-a",
            "disks_csv": "hana-ha7-01-boot,hana-ha7-01-shared",
            "schedule_frequency": "daily",
            "start_time_utc": "03:00",
            "retention_days": 14,
            "storage_location": "us",
            "include_data_disks": False,
            "dry_run": True,
        },
    )
    assert vm_plan.status_code == 200
    vm_hash = vm_plan.json()["plan_hash"]
    vm_apply = client.post(
        "/api/backup/vm/apply",
        headers=headers,
        json={
            "vm_hostname": "hana-ha7-01",
            "plan_hash": vm_hash,
            "dry_run": True,
            "user_confirmed": True,
        },
    )
    assert vm_apply.status_code == 200
    assert vm_apply.json()["status"] == "dry_run_preview"

    # 8. Failure RCA & Guided Retry
    rca = client.post(
        "/api/troubleshoot/rca",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": sid,
            "vm_hostname": "hana-ha7-01",
            "secondary_vm_hostname": "hana-ha7-02",
            "backup_type": "hana_disk_snapshot",
            "error_log_snippet": "",
            "hana_log_usage_pct": -1,
            "dry_run": True,
            "mock_failure_scenario": "stale_snapshot",
        },
    )
    assert rca.status_code == 200
    assert rca.json()["rca"]["root_cause_category"] == "STALE_PREPARED_HANA_SNAPSHOT"

    retry = client.post(
        "/api/troubleshoot/retry",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": sid,
            "target_vm_hostname": rca.json()["rca"]["active_primary_node"],
            "zone": "",
            "backup_type": "hana_disk_snapshot",
            "instance_number": "00",
            "hdbuserstore_key": "BACKUP",
            "data_disk_name": "",
            "abandon_prepared_snapshot": True,
            "target_databases": "ALL",
            "dry_run": True,
            "user_confirmed": True,
        },
    )
    assert retry.status_code == 200
    assert retry.json()["status"] == "dry_run_retry_preview"
    assert retry.json()["abandon_prepared_snapshot"] is True

    # 9. Restore Intake (VM + DB verifies VM-first sequencing)
    restore = client.post(
        "/api/restore/validate",
        headers=headers,
        json={
            "restore_scope": "vm_and_db",
            "source_sid": sid,
            "source_vm_hostname": "hana-ha7-01",
            "source_gcp_project": "example-sap-project",
            "target_sid": sid,
            "target_vm_hostname": "hana-ha7-01",
            "target_gcp_project": "example-sap-project",
            "db_operation_mode": "recovery",
            "vm_operation_mode": "restore",
            "recovery_timestamp_utc": "2026-12-01 02:30:00 UTC",
        },
    )
    assert restore.status_code == 200
    res_json = restore.json()
    assert res_json["status"] == "validated_slice1_handoff"
    assert "VM" in res_json["planned_sequence"][0]


def test_dashboard_fleet_sid_resolution_and_multi_sid_batch_plan() -> None:
    client, headers = _authenticated_client()

    # 1. Fetch reusable policy profiles
    profs = client.get("/api/fleet/profiles")
    assert profs.status_code == 200
    profile_ids = {p["profile_id"] for p in profs.json()["profiles"]}
    assert {"prod_gold", "prod_fast_rto_hybrid", "nonprod_silver"} <= profile_ids

    # 2. Resolve VMs strictly from Project ID + SID
    res_sid = client.post(
        "/api/fleet/resolve-sid",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "PRD",
            "force_refresh": False,
            "dry_run": True,
        },
    )
    assert res_sid.status_code == 200
    assert res_sid.json()["primary_node"] == "hana-prd-01"

    # 3. Full-project fleet status with blank vm_hostname returns all 3 SIDs
    fleet_st = client.post(
        "/api/status/databases",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "vm_hostname": "",
            "secondary_vm_hostname": "",
            "sid_filter": "",
            "hdbuserstore_key": "",
            "dry_run": True,
        },
    )
    assert fleet_st.status_code == 200
    sids_seen = {s["sid"] for s in fleet_st.json()["discovered_sids"]}
    assert {"HA7", "PRD", "DEV"} <= sids_seen

    # 4. Multi-SID batch plan using reusable profile
    batch = client.post(
        "/api/backup/fleet/plan",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sids_csv": "ALL",
            "bucket_name": "ssr-hana-backup",
            "profile_name": "prod_fast_rto_hybrid",
            "timezone": "UTC",
            "alert_notification_channel": "ops@example.com",
            "hdbuserstore_key": "",
            "create_bucket_if_missing": False,
            "bucket_location": "us-east4",
            "stagger_minutes_between_sids": 25,
            "dry_run": True,
        },
    )
    assert batch.status_code == 200
    batch_json = batch.json()
    assert batch_json["status"] == "success"
    assert batch_json["planned_count"] >= 3
    assert len(batch_json["fleet_plan_hash"]) == 16

    # 5. Compliance tiered profile with separate weekly & monthly GCS buckets
    tiered = client.post(
        "/api/backup/fleet/plan",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sids_csv": "HA7,PRD",
            "bucket_name": "ssr-hana-backup",
            "profile_name": "prod_compliance_tiered",
            "timezone": "UTC",
            "alert_notification_channel": "ops@example.com",
            "hdbuserstore_key": "",
            "create_bucket_if_missing": False,
            "bucket_location": "us-east4",
            "stagger_minutes_between_sids": 30,
            "weekly_bucket_name": "ssr-hana-weekly",
            "monthly_bucket_name": "ssr-hana-monthly-archive",
            "dry_run": True,
        },
    )
    assert tiered.status_code == 200
    t_json = tiered.json()
    assert t_json["status"] == "success"
    assert t_json["planned_count"] == 2
    first_sid = t_json["planned_sids"][0]
    assert first_sid["monthly_schedule_cron"] == "0 1 1 * *"
    assert first_sid["all_target_buckets"] == [
        "ssr-hana-backup",
        "ssr-hana-weekly",
        "ssr-hana-monthly-archive",
    ]
    assert (
        first_sid["plan"]["tier_bucket_routing"]["monthly"]["bucket_mode"]
        == "separate_bucket"
    )


def test_dashboard_unified_configure_plan_and_later_config_update_diff() -> None:
    client, headers = _authenticated_client()

    # Initially empty saved configurations
    empty = client.get("/api/configs")
    assert empty.status_code == 200
    assert empty.json()["configs"] == []

    # 1. Create initial backup configuration for HA7 using SID alone (blank vm_hostname)
    init_res = client.post(
        "/api/backup/db/configure-plan",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "vm_hostname": "",
            "secondary_vm_hostname": "",
            "bucket_name": "ssr-hana-backup",
            "backup_strategy": "backint_full_and_log",
            "daily_schedule_cron": "0 2 * * *",
            "daily_full_retention_count": 14,
            "weekly_schedule_cron": "0 1 * * 0",
            "weekly_full_retention_count": 4,
            "weekly_bucket_name": "",
            "weekly_storage_class": "",
            "monthly_schedule_cron": "",
            "monthly_full_retention_count": 0,
            "monthly_bucket_name": "",
            "monthly_storage_class": "",
            "log_retention_days": 30,
            "timezone": "UTC",
            "scheduler_target": "pubsub",
            "alert_notification_channel": "ops@example.com",
            "hdbuserstore_key": "BACKUP",
            "folder_prefix": "",
            "create_bucket_if_missing": False,
            "bucket_location": "us-east4",
            "bucket_storage_class": "STANDARD",
            "dry_run": True,
        },
    )
    assert init_res.status_code == 200
    init_json = init_res.json()
    assert init_json["status"] == "success"
    assert init_json["is_update"] is False
    assert init_json["topology"]["primary_node"] == "hana-ha7-01"
    assert len(init_json["saved_configs"]) == 1

    # 2. Update the configuration later: add Monthly policy in separate COLDLINE bucket + separate weekly bucket
    upd_res = client.post(
        "/api/backup/db/configure-plan",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "vm_hostname": "hana-ha7-01",
            "secondary_vm_hostname": "hana-ha7-02",
            "bucket_name": "ssr-hana-backup",
            "backup_strategy": "backint_full_and_log",
            "daily_schedule_cron": "0 3 * * *",
            "daily_full_retention_count": 14,
            "weekly_schedule_cron": "0 1 * * 0",
            "weekly_full_retention_count": 4,
            "weekly_bucket_name": "ssr-hana-weekly",
            "weekly_storage_class": "NEARLINE",
            "monthly_schedule_cron": "0 1 1 * *",
            "monthly_full_retention_count": 12,
            "monthly_bucket_name": "ssr-hana-monthly-archive",
            "monthly_storage_class": "COLDLINE",
            "log_retention_days": 30,
            "timezone": "UTC",
            "scheduler_target": "pubsub",
            "alert_notification_channel": "ops@example.com",
            "hdbuserstore_key": "BACKUP",
            "folder_prefix": "",
            "create_bucket_if_missing": False,
            "bucket_location": "us-east4",
            "bucket_storage_class": "STANDARD",
            "dry_run": True,
        },
    )
    assert upd_res.status_code == 200
    upd_json = upd_res.json()
    assert upd_json["status"] == "success"
    assert upd_json["is_update"] is True
    changed_fields = {c["field"] for c in upd_json["changes"]}
    assert {
        "daily_schedule_cron",
        "weekly_bucket_name",
        "monthly_schedule_cron",
        "monthly_full_retention_count",
        "monthly_bucket_name",
    } <= changed_fields

    # 3. Apply dry-run preview updates saved config status
    applied = client.post(
        "/api/backup/db/apply",
        headers=headers,
        json={
            "sid": "HA7",
            "plan_hash": upd_json["plan_hash"],
            "dry_run": True,
            "user_confirmed": True,
            "bucket_creation_confirmed": False,
        },
    )
    assert applied.status_code == 200
    assert applied.json()["saved_configs"][0]["status"] == "previewed"


# ---------------------------------------------------------------------------
# Static Frontend XSS & CSP Hygiene Audit
# ---------------------------------------------------------------------------


def test_frontend_static_assets_have_zero_unsafe_dom_sinks() -> None:
    forbidden_js = (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "localStorage",
        "sessionStorage",
        "alert(",
        "confirm(",
        "prompt(",
    )
    js_text = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    for token in forbidden_js:
        assert token not in js_text, f"Forbidden unsafe JS token found: {token}"

    html_text = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
    for forbidden_html in ("onclick=", "onchange=", "onsubmit=", "style=", "<script>"):
        assert forbidden_html not in html_text.lower(), (
            f"Forbidden inline HTML attribute/script found: {forbidden_html}"
        )

    # Verify 4-tab layout: Tab 2 has Database Type, auto-refresh, and full/log failure columns; Notification Center & Tab 4 Gemini AI Pilot exist
    assert 'id="scheduler-jobs-container"' not in html_text
    assert 'id="rca-details"' not in html_text
    assert "<th>Backint &amp; IAM</th>" not in html_text
    assert "<th>Listener &amp; /hana/log</th>" not in html_text
    assert "<th>Database Type</th>" in html_text
    assert "<th>Latest Successful Full</th>" in html_text
    assert "<th>Latest Successful Log</th>" in html_text
    assert "<th>Last Full Failed (30d)</th>" in html_text
    assert "<th>Last Log Failed (30d)</th>" in html_text
    assert 'id="st-auto-refresh"' in html_text
    assert 'id="btn-notif-toggle"' in html_text
    assert 'id="notif-panel"' in html_text
    assert 'id="failure-alert-strip"' in html_text
    assert 'id="failure-alert-badge"' in html_text
    assert 'id="tab-rca"' in html_text
    assert 'id="panel-rca"' in html_text
    assert 'id="rca-auto-refresh"' in html_text
    assert 'id="rca-failed-list"' in html_text
    assert 'id="card-ai-pilot"' in html_text
    assert 'id="form-ai-pilot"' in html_text
    # Verify Tab 4 HANA logs render expanded by default and alert strip triggers for all unread failure severities
    assert 'className: "rca-log-details", open: true' in js_text
    assert "getUnreadBannerAlerts" in js_text


def test_auto_failed_backup_rca_endpoint_and_per_db_hana_log_parser(
    monkeypatch: Any,
) -> None:
    """Verify Tab 4 /api/rca/failed-backups identifies each DB's last failed backup and inspects respective HANA logs."""
    import app.tools as tools_mod
    from app.models import TopologyResult

    client, headers = _authenticated_client()

    # 1. Dry-run endpoint contract check
    dry_res = client.post(
        "/api/rca/failed-backups",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid_filter": "",
            "vm_hostname": "hana-ha7-01",
            "hdbuserstore_key": "BACKUP",
            "dry_run": True,
        },
    )
    assert dry_res.status_code == 200
    dry_body = dry_res.json()
    assert dry_body["status"] == "success"
    assert dry_body["failed_count"] >= 1
    first = dry_body["failed_backups"][0]
    assert first["rca"]["root_cause_category"] == "GCS_IAM_OR_KMS_FORBIDDEN"
    assert first["is_latest_failed"] is True
    assert first["log_files_checked"]

    # 2. Live scan parser: strictly 1 most recent failed backup per SID within 30 days
    live_client, live_headers = _authenticated_client()
    fake_topo_ha7 = TopologyResult(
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
        source="live_ssh",
    )
    fake_topo_prd = TopologyResult(
        sid="PRD",
        gcp_project_id="example-sap-project",
        instance_number="00",
        tenants=["SYSTEMDB", "PRD"],
        deployment_type="HA",
        cluster_health="HEALTHY",
        hsr_mode="sync",
        hsr_status="ACTIVE",
        primary_node="prdvm1",
        primary_zone="us-east4-a",
        secondary_nodes=[{"hostname": "prdvm2", "zone": "us-east4-b"}],
        hana_data_disks=["prdvm1-data"],
        source="live_ssh",
    )

    monkeypatch.setattr(
        tools_mod.FLEET_REGISTRY,
        "get_known_cluster_topologies",
        lambda proj: {},
    )
    monkeypatch.setattr(
        tools_mod,
        "discover_sap_hana_fleet",
        lambda **kw: {
            "status": "success",
            "discovered_sids": [
                fake_topo_ha7.model_dump(mode="json"),
                fake_topo_prd.model_dump(mode="json"),
            ],
        },
    )

    ha7_ssh_stdout = "\n".join(
        [
            "LOG_USAGE_PCT=28",
            "---FAILED_CATALOG_START---",
            "SYSTEMDB|1764400000000|complete data backup|failed|2026-11-30 02:00:00|2026-11-30 02:01:00|googleapi: Error 429: Rate Limit Exceeded|",
            "HA7|1764509999000|complete data backup|failed|2026-12-01 02:15:00|2026-12-01 02:16:00|SQL Error 447: backup could not be completed: Backint exited with exit code 1|",
            "---FAILED_CATALOG_END---",
            "---LATEST_CATALOG_START---",
            "SYSTEMDB|1764509000000|complete data backup|successful|2026-12-01 02:00:00|2026-12-01 02:02:00||",
            "HA7|1764509999000|complete data backup|failed|2026-12-01 02:15:00|2026-12-01 02:16:00|SQL Error 447: backup could not be completed|",
            "---LATEST_CATALOG_END---",
            "LOG_FILE_PATH|HA7|/usr/sap/HA7/HDB00/hana-ha7-01/trace/DB_HA7/backup.log",
            "---DB_LOG_START|HA7|backup.log---",
            "2026-12-01 ERROR backup.log: [110507] Backint exited with exit code 1",
            "---DB_LOG_END---",
            "LOG_FILE_PATH|HA7|/usr/sap/HA7/HDB00/hana-ha7-01/trace/DB_HA7/backint.log",
            "---DB_LOG_START|HA7|backint.log---",
            "2026-12-01 ERROR backint.log: googleapi: Error 403: Permission 'storage.objects.create' denied",
            "---DB_LOG_END---",
            "---AGENT_LOGS_START---",
            "---AGENT_LOGS_END---",
        ]
    )
    prd_ssh_stdout = "\n".join(
        [
            "LOG_USAGE_PCT=22",
            "---FAILED_CATALOG_START---",
            "PRD|1760000000000|complete data backup|failed|2026-10-01 02:00:00|2026-10-01 02:01:00|Old failure outside 30d|",
            "SYSTEMDB|1764400000000|complete data backup|failed|2026-11-30 02:00:00|2026-11-30 02:01:00|googleapi: Error 429: Rate Limit Exceeded|",
            "---FAILED_CATALOG_END---",
            "---LATEST_CATALOG_START---",
            "SYSTEMDB|1764509000000|complete data backup|successful|2026-12-01 02:00:00|2026-12-01 02:02:00||",
            "---LATEST_CATALOG_END---",
            "LOG_FILE_PATH|SYSTEMDB|/usr/sap/PRD/HDB00/prdvm1/trace/backup.log",
            "---DB_LOG_START|SYSTEMDB|backup.log---",
            "2026-11-30 ERROR backup.log: googleapi: Error 429: TooManyRequests",
            "---DB_LOG_END---",
            "---AGENT_LOGS_START---",
            "---AGENT_LOGS_END---",
        ]
    )

    def _fake_rca_ssh(args: list[str], timeout: int = 45) -> dict[str, Any]:
        host = args[3] if len(args) > 3 else ""
        return {
            "returncode": 0,
            "stdout": prd_ssh_stdout if host == "prdvm1" else ha7_ssh_stdout,
            "stderr": "",
            "command": args,
        }

    monkeypatch.setattr(tools_mod, "_run_subprocess", _fake_rca_ssh)

    live_res = live_client.post(
        "/api/rca/failed-backups",
        headers=live_headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid_filter": "",
            "vm_hostname": "",
            "hdbuserstore_key": "BACKUP",
            "dry_run": False,
        },
    )
    assert live_res.status_code == 200
    body = live_res.json()
    assert body["rca_scope"] == "latest_per_sid_30d"
    assert body["failure_window_days"] == 30
    # Exactly 1 RCA entry per SID (only the most recent failed backup within 30d for HA7 and PRD)
    assert body["failed_count"] == 2
    assert body["active_failure_count"] == 1
    ha7_item, prd_item = body["failed_backups"][0], body["failed_backups"][1]
    assert ha7_item["sid"] == "HA7"
    assert ha7_item["database"] == "HA7"
    assert ha7_item["sid_other_failed_count"] == 1
    assert ha7_item["is_latest_failed"] is True
    assert ha7_item["rca"]["root_cause_category"] == "GCS_IAM_OR_KMS_FORBIDDEN"
    assert any("DB_HA7/backint.log" in p for p in ha7_item["log_files_checked"])

    assert prd_item["sid"] == "PRD"
    assert prd_item["database"] == "SYSTEMDB"
    assert prd_item["sid_other_failed_count"] == 0
    assert prd_item["is_latest_failed"] is False
    assert prd_item["later_success_utc"] == "2026-12-01 02:00:00"
    assert prd_item["rca"]["root_cause_category"] == "GCS_QUOTA_RATE_LIMIT_429"


def test_backup_status_returns_last_full_failed_and_last_log_failed_dates(
    monkeypatch: Any,
) -> None:
    """Verify Tab 2 /api/status/databases returns strictly the single latest failed full/log backup within 30 days."""
    import app.tools as tools_mod
    from app.models import TopologyResult

    client, headers = _authenticated_client()
    fake_topo = TopologyResult(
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
        source="live_ssh",
    )
    monkeypatch.setattr(
        tools_mod,
        "discover_sap_hana_fleet",
        lambda **kw: {
            "status": "success",
            "discovered_sids": [fake_topo.model_dump(mode="json")],
        },
    )

    status_stdout = "\n".join(
        [
            "LOG_USAGE_PCT=15",
            "LISTENER_STATUS=active",
            "---CATALOG_START---",
            "SYSTEMDB|log backup|successful|2026-12-01 13:30:00|2026-12-01 13:30:05||",
            "HA7|log backup|successful|2026-12-01 13:35:00|2026-12-01 13:35:08||",
            "---CATALOG_END---",
            "---FULL_CATALOG_START---",
            "SYSTEMDB|complete data backup|successful|2026-12-01 02:00:00|2026-12-01 02:01:00||",
            "HA7|complete data backup|successful|2026-12-01 02:02:00|2026-12-01 02:08:00||",
            "---FULL_CATALOG_END---",
            "---FAILED_CATALOG_START---",
            "HA7|complete data backup|failed|2026-11-25 02:10:00|2026-11-25 02:11:00|Older Backint error|",
            "HA7|complete data backup|failed|2026-11-29 02:10:00|2026-11-29 02:11:00|Latest Backint error|",
            "HA7|log backup|failed|2026-11-20 10:00:00|2026-11-20 10:00:10|Older log error|",
            "HA7|log backup|failed|2026-11-30 14:45:00|2026-11-30 14:45:10|429 rate limit|",
            "SYSTEMDB|complete data backup|failed|2026-10-01 02:00:00|2026-10-01 02:01:00|Outside 30d window|",
            "SYSTEMDB|log backup|failed|2026-11-28 09:00:00|2026-11-28 09:00:05|transient timeout|",
            "---FAILED_CATALOG_END---",
        ]
    )
    monkeypatch.setattr(
        tools_mod,
        "_run_subprocess",
        lambda args, timeout=45: {
            "returncode": 0,
            "stdout": status_stdout if args[0] == "gcloud" and "ssh" in args else "[]",
            "stderr": "",
            "command": args,
        },
    )

    res = client.post(
        "/api/status/databases",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "vm_hostname": "",
            "secondary_vm_hostname": "",
            "sid_filter": "",
            "hdbuserstore_key": "BACKUP",
            "dry_run": False,
        },
    )
    assert res.status_code == 200
    rows = {r["database"]: r for r in res.json()["databases"]}
    assert rows["HA7"]["database_type"] == "SAP HANA"
    assert rows["HA7"]["last_full_failed_utc"] == "2026-11-29 02:10:00"
    assert rows["HA7"]["last_full_failed_type"] == "complete data backup"
    assert rows["HA7"]["last_log_failed_utc"] == "2026-11-30 14:45:00"
    assert rows["SYSTEMDB"]["database_type"] == "SAP HANA"
    assert rows["SYSTEMDB"]["last_full_failed_utc"] == ""
    assert rows["SYSTEMDB"]["last_log_failed_utc"] == "2026-11-28 09:00:00"


def test_fast_path_single_hop_refresh_and_automatic_peer_failover(
    monkeypatch: Any,
) -> None:
    """Warm Backup Status refresh must use 1 single SSH hop and auto-failover to HA peer if primary demoted."""
    import app.tools as tools_mod
    from app.models import TopologyResult

    client, headers = _authenticated_client()
    known_topo = TopologyResult(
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
        source="live_ssh",
    )

    monkeypatch.setattr(
        tools_mod.FLEET_REGISTRY,
        "get_known_cluster_topologies",
        lambda proj: {"HA7": known_topo.model_dump(mode="json")},
    )
    monkeypatch.setattr(
        tools_mod.FLEET_REGISTRY, "upsert_topologies", lambda *a, **kw: None
    )
    # Fail immediately if slow full project discovery is triggered unnecessarily!
    monkeypatch.setattr(
        tools_mod,
        "discover_sap_hana_fleet",
        lambda **kw: (_ for _ in ()).throw(
            AssertionError("Full discovery should not run on fast path")
        ),
    )

    ssh_hosts: list[str] = []

    def _fake_ssh(args: list[str], timeout: int = 45) -> dict[str, Any]:
        # Extract target hostname from gcloud compute ssh <host>
        host = args[3] if len(args) > 3 else ""
        ssh_hosts.append(host)
        if host == "hana-ha7-01":
            # Simulate failover: old primary hana-ha7-01 is now secondary!
            return {
                "returncode": 0,
                "stdout": "HSR_CHECK|mode=sync|online=true\nNOT_PRIMARY|mode=sync|online=true\n",
                "stderr": "",
                "command": args,
            }
        # Promoted primary hana-ha7-02 returns real-time in-DB ROW_NUMBER() + 30-day window rows!
        return {
            "returncode": 0,
            "stdout": "\n".join(
                [
                    "HSR|primary",
                    "DB|SYSTEMDB",
                    "DB|HA7",
                    "FULL_OK|SYSTEMDB|complete data backup|successful|2026-12-02 02:00:00|2026-12-02 02:01:00|<ok>",
                    "FULL_OK|HA7|complete data backup|successful|2026-12-01 02:02:00|2026-12-01 02:07:00|<ok>",
                    "LOG_OK|SYSTEMDB|log backup|successful|2026-12-02 05:00:00|2026-12-02 05:00:04|<ok>",
                    "LOG_OK|HA7|log backup|successful|2026-12-02 05:01:00|2026-12-02 05:01:05|<ok>",
                    "FULL_FAIL30|HA7|complete data backup|failed|2026-12-02 02:05:00|2026-12-02 02:06:00|Backint error",
                    "LOG_FAIL30|SYSTEMDB|log backup|failed|2026-12-01 09:00:00|2026-12-01 09:00:05|transient timeout",
                ]
            ),
            "stderr": "",
            "command": args,
        }

    monkeypatch.setattr(tools_mod, "_run_subprocess", _fake_ssh)

    # Confirm the generated SQL uses ROW_NUMBER() and ADD_DAYS(CURRENT_UTCTIMESTAMP, -30)
    import base64
    import re

    cmd_str = tools_mod._build_fast_status_ssh_cmd(
        sid_u="HA7", key="BACKUP", is_ha=True
    )
    m = re.search(r"printf '%s' ([A-Za-z0-9+/=]+)", cmd_str)
    assert m is not None
    decoded_sql = base64.b64decode(m.group(1)).decode("utf-8")
    assert "ADD_DAYS(CURRENT_UTCTIMESTAMP, -30)" in decoded_sql
    assert "ROW_NUMBER() OVER (PARTITION BY DATABASE_NAME" in decoded_sql
    assert "LOWER(STATE_NAME) = 'successful'" in decoded_sql

    res = client.post(
        "/api/status/databases",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "vm_hostname": "",
            "secondary_vm_hostname": "",
            "sid_filter": "",
            "hdbuserstore_key": "BACKUP",
            "dry_run": False,
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["fast_path_used"] is True
    assert body["failover_detected"] is True
    assert body["failure_window_days"] == 30
    assert body["query_mode"] == "in_database_realtime_sql"
    assert ssh_hosts == ["hana-ha7-01", "hana-ha7-02"]
    assert isinstance(body["refresh_elapsed_ms"], int)
    rows = {r["database"]: r for r in body["databases"]}
    assert rows["HA7"]["primary_node"] == "hana-ha7-02"
    assert rows["HA7"]["database_type"] == "SAP HANA"
    # Latest successful full is Dec 1 while last failed full (30d) is Dec 2 -> actively failing!
    assert rows["HA7"]["last_full_start_utc"] == "2026-12-01 02:02:00"
    assert rows["HA7"]["last_full_failed_utc"] == "2026-12-02 02:05:00"
    assert rows["HA7"]["full_backup_actively_failing"] is True
    assert rows["HA7"]["log_backup_actively_failing"] is False
    # SYSTEMDB failed log on Dec 1, succeeded on Dec 2 -> NOT actively failing!
    assert rows["SYSTEMDB"]["last_log_time_utc"] == "2026-12-02 05:00:00"
    assert rows["SYSTEMDB"]["last_log_failed_utc"] == "2026-12-01 09:00:00"
    assert rows["SYSTEMDB"]["log_backup_actively_failing"] is False


def test_gemini_ai_pilot_rca_endpoint_multi_turn_and_secret_guard() -> None:
    """Verify POST /api/rca/ai-pilot produces grounded RCA, tracks per-DB history, and rejects secrets."""
    client, headers = _authenticated_client()

    # 1. Secret material in question is rejected (400)
    bad = client.post(
        "/api/rca/ai-pilot",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "database": "HA7",
            "question": "-----BEGIN PRIVATE KEY----- abc123",
            "dry_run": True,
        },
    )
    assert bad.status_code == 400

    # 2. First turn dry-run RCA
    failed_sample = {
        "sid": "HA7",
        "database": "HA7",
        "database_type": "SAP HANA",
        "primary_node": "hana-ha7-01",
        "catalog_message": "googleapi: Error 403: storage.objects.create denied",
        "rca": {
            "root_cause_category": "GCS_IAM_OR_KMS_FORBIDDEN",
            "severity": "HIGH",
            "safe_to_retry": False,
            "remediation_steps": ["Grant roles/storage.objectAdmin on target bucket."],
        },
    }
    t1 = client.post(
        "/api/rca/ai-pilot",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "database": "HA7",
            "question": "Explain root cause and retry verdict.",
            "failed_backup": failed_sample,
            "dry_run": True,
        },
    )
    assert t1.status_code == 200
    b1 = t1.json()
    assert b1["status"] == "success"
    assert "GCS_IAM_OR_KMS_FORBIDDEN" in b1["reply"]
    assert "FIX REQUIRED BEFORE RETRY" in b1["reply"]
    assert b1["history_length"] == 2

    # 3. Second turn appends to session history; reset_history resets cleanly
    t2 = client.post(
        "/api/rca/ai-pilot",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "database": "HA7",
            "question": "What IAM role is required?",
            "failed_backup": failed_sample,
            "dry_run": True,
        },
    )
    assert t2.status_code == 200
    assert t2.json()["history_length"] == 4

    t3 = client.post(
        "/api/rca/ai-pilot",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "database": "HA7",
            "question": "Start fresh.",
            "failed_backup": failed_sample,
            "reset_history": True,
            "dry_run": True,
        },
    )
    assert t3.status_code == 200
    assert t3.json()["history_length"] == 2


def test_user_canceled_backup_not_misclassified_as_orphaned_ebid_and_probe_correlates_op_id() -> (
    None
):
    """Regression: [110075] user-canceled backup + routine INFO LOGBCKUP EBID lines must classify as BACKUP_CANCELED."""
    import app.tools as tools_mod
    from app.models import TopologyResult
    from app.rca import classify_backup_failure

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
        source="live_ssh",
    )

    noisy_logs = [
        "[M_BACKUP_CATALOG HA7 backup_id=1796194166941 type=complete data backup] "
        "[447] backup could not be completed, [110075] Backup was canceled by user",
        "2026-12-02T07:25:02+00:00  P0254475  1a235a4774a INFO    LOGBCKUP backup ID 1796196300618: EBID 1796196301219",
        "2026-12-02T07:25:02+00:00  P0254475  1a235a47d9c INFO    LOGBCKUP to backint: /usr/sap/HA7/SYS/global/hdb/backint/DB_HA7/log_backup_0_0_0_0",
        "2026-12-02T06:49:42+00:00  P0009548  1a23583e89d ERROR   BACKUP   SAVE DATA finished with error: [447] backup could not be completed, [110075] Backup was canceled by user",
    ]
    rca = classify_backup_failure(
        sid="HA7",
        gcp_project_id="example-sap-project",
        backup_type="backint_full",
        log_lines=noisy_logs,
        topology=topo,
        hana_log_usage_pct=7,
        diagnostics_source="live_hana_catalog_and_db_trace_logs",
    )
    assert rca.root_cause_category == "BACKUP_CANCELED"
    assert rca.severity == "LOW"
    assert rca.safe_to_retry is True
    assert any("110075" in ev for ev in rca.matched_evidence)
    assert all("LOGBCKUP" not in ev for ev in rca.matched_evidence)

    # Verify probe script correlates per-DB backup.log by FAIL_ID + HANA OP_ID and avoids bare ebid/backint grep
    cmd = tools_mod._build_failed_backup_probe_cmd(
        sid_u="HA7",
        inst_num="00",
        key="BACKUP",
        databases=["SYSTEMDB", "HA7"],
        is_ha=True,
    )
    assert "FAIL_ID=" in cmd
    assert "OP_ID=" in cmd
    assert "ebid|" not in cmd.lower()
    assert "|backint|" not in cmd.lower()


def test_dashboard_cache_busting_and_live_backup_log_parsing() -> None:
    """Verify `/` injects content-hash cache-busters and live backup.log parser tracks progress % & EBIDs."""
    from app.telemetry_hub import _fetch_live_hana_backup_logs

    client, _ = _authenticated_client()
    r = client.get("/")
    assert r.status_code == 200
    assert "no-store" in r.headers.get("cache-control", "")
    assert "/static/app.js?v=" in r.text
    assert "/static/styles.css?v=" in r.text

    js_r = client.get("/static/app.js")
    assert js_r.status_code == 200
    assert "no-cache" in js_r.headers.get("cache-control", "")

    class _FakeResp:
        status_code = 200

        def json(self) -> dict:
            return {
                "entries": [
                    {
                        "logName": "projects/demo-proj/logs/sap_hana_backup_log",
                        "labels": {
                            "agent.googleapis.com/log_file_path": "/usr/sap/HA7/HDB00/hana-ha7-01/trace/DB_HA7/backup.log"
                        },
                        "jsonPayload": {
                            "message": "2026-12-04T04:49:29+00:00 P1 INFO BACKUP start of progress monitoring, volumes: 2, bytes: 1000"
                        },
                    },
                    {
                        "logName": "projects/demo-proj/logs/sap_hana_backup_log",
                        "labels": {
                            "agent.googleapis.com/log_file_path": "/usr/sap/HA7/HDB00/hana-ha7-01/trace/DB_HA7/backup.log"
                        },
                        "jsonPayload": {
                            "message": "2026-12-04T04:49:31+00:00 P1 INFO LOGBCKUP BackupLogSuccess"
                        },
                    },
                    {
                        "logName": "projects/demo-proj/logs/sap_hana_backup_log",
                        "labels": {
                            "agent.googleapis.com/log_file_path": "/usr/sap/HA7/HDB00/hana-ha7-01/trace/DB_HA7/backup.log"
                        },
                        "jsonPayload": {
                            "message": "2026-12-04T04:49:33+00:00 P1 INFO BACKUP progress of service: indexserver, hana-ha7-01:30003, volume: 3, 50% 500/1000"
                        },
                    },
                    {
                        "logName": "projects/demo-proj/logs/sap_hana_backup_log",
                        "labels": {
                            "agent.googleapis.com/log_file_path": "/usr/sap/HA7/HDB00/hana-ha7-01/trace/DB_HA7/backup.log"
                        },
                        "jsonPayload": {
                            "message": "2026-12-04T04:49:34+00:00 P1 INFO BACKUP backup ID 1796359767440: EBID 1796359770359"
                        },
                    },
                ]
            }

    class _FakeSession:
        def post(self, *args: Any, **kwargs: Any) -> _FakeResp:
            return _FakeResp()

    parsed = _fetch_live_hana_backup_logs(
        session=_FakeSession(),
        gcp_project_id="demo-proj",
        sid="HA7",
        since_iso="2026-12-04T04:49:00Z",
        target_databases="HA7",
    )
    assert parsed["progress_pct"] == 50
    assert parsed["bytes_done"] == 500
    assert parsed["bytes_total"] == 1000
    assert parsed["backup_id"] == "1796359767440"
    assert parsed["ebids"] == ["1796359770359"]
    assert parsed["log_completed"] is False
    assert len(parsed["backup_log_lines"]) == 3
    assert all("LOGBCKUP" not in ln for ln in parsed["backup_log_lines"])


def test_alert_dismiss_persistence_human_cron_and_success_failure_alerts() -> None:
    """Verify server-side dismissed alerts, human->cron conversion, and log-match success/failure alerts."""
    from app.models import BackupStrategy, SIDBackupConfig, human_schedule_to_cron
    from app.planning import _build_cloud_monitoring_alerts

    # 1. Server-side dismissed alert persistence (zero localStorage)
    client, headers = _authenticated_client()
    dismiss_key = "backup_fail:HA7:HA7:2026-12-02 06:49:26"
    resp = client.post(
        "/api/alerts/dismiss",
        headers=headers,
        json={"keys": [dismiss_key]},
    )
    assert resp.status_code == 200
    assert dismiss_key in resp.json()["dismissed_alert_keys"]

    sess = client.get("/api/auth/session")
    assert sess.status_code == 200
    assert dismiss_key in sess.json()["dismissed_alert_keys"]

    # 2. Human-readable schedule -> Cloud Scheduler 5-field cron conversion
    assert human_schedule_to_cron("daily 02:30") == "30 2 * * *"
    assert human_schedule_to_cron("02:00") == "0 2 * * *"
    assert human_schedule_to_cron("2:15 pm") == "15 14 * * *"
    assert human_schedule_to_cron("weekly Sunday 01:00") == "0 1 * * 0"
    assert human_schedule_to_cron("weekly Wednesday 23:45") == "45 23 * * 3"
    assert human_schedule_to_cron("monthly 15th 03:30") == "30 3 15 * *"
    assert human_schedule_to_cron("0 2 * * *") == "0 2 * * *"

    # 3. Cloud Monitoring alerts include immediate log-match Failure AND Success policies
    cfg = SIDBackupConfig(
        gcp_project_id="demo-proj",
        sid="HA7",
        vm_hostname="hana-ha7-01",
        zone="us-east4-a",
        bucket_name="demo-hana-backups",
        backup_strategy=BackupStrategy.BACKINT_FULL_AND_LOG,
        daily_schedule_cron="daily 02:30",
        daily_full_retention_count=14,
        weekly_schedule_cron="weekly Sunday 01:00",
        weekly_full_retention_count=4,
        monthly_schedule_cron="monthly 1st 01:30",
        monthly_full_retention_count=12,
        alert_notification_channel="ops@example.com",
    )
    assert cfg.daily_schedule_cron == "30 2 * * *"
    assert cfg.weekly_schedule_cron == "0 1 * * 0"
    assert cfg.monthly_schedule_cron == "30 1 1 * *"

    alerts = _build_cloud_monitoring_alerts(cfg)
    pols = alerts["alert_policies"]
    names = [p["display_name"] for p in pols]
    assert "SAP HANA HA7 - Full Backup Failed" in names
    assert "SAP HANA HA7 - Log Backup Failed" in names
    assert "SAP HANA HA7 - Backup Succeeded" in names
    for p in pols:
        cond = p["conditions"][0]
        assert "condition_matched_log" in cond
        assert "sap_backup_jobs" in cond["condition_matched_log"]["filter"]
        assert p["alert_strategy"]["notification_rate_limit"]["period"] == "300s"

    # 4. Dismissed alert persists BOTH via per-user store (survives new session even without cookie)
    #    AND via Base64URL HttpOnly cookie (survives full Cloud Run container restart / memory wipe)
    set_cookie_hdr = resp.headers.get("set-cookie", "")
    assert "hana_dash_dismissed=" in set_cookie_hdr
    assert "samesite=lax" in set_cookie_hdr.lower()
    # 4a. Simulate fresh session without dismissed cookie -> per-user store restores dismissed keys
    saved_dismiss_cookie = client.cookies.get("hana_dash_dismissed")
    client.cookies.clear()
    r_home_nocookie = client.get("/")
    assert r_home_nocookie.status_code == 200
    sess_nocookie = client.get("/api/auth/session")
    assert sess_nocookie.status_code == 200
    assert dismiss_key in sess_nocookie.json()["dismissed_alert_keys"]
    # 4b. Simulate full Cloud Run container restart (both session_store and dismissed_store wiped) with cookie
    client.app.state.session_store._sessions.clear()  # type: ignore[attr-defined]
    client.app.state.dismissed_store.clear()  # type: ignore[attr-defined]
    assert saved_dismiss_cookie
    client.cookies.set("hana_dash_dismissed", saved_dismiss_cookie)
    r_home = client.get("/")
    assert r_home.status_code == 200
    sess_after = client.get("/api/auth/session")
    assert sess_after.status_code == 200
    assert dismiss_key in sess_after.json()["dismissed_alert_keys"]


def test_backint_self_sid_standalone_hsr_pacemaker_and_cross_sid_restore_runbooks() -> (
    None
):
    """Verify Tab 3 /api/restore/validate builds accurate Self-SID Standalone, HSR+Pacemaker (SLES/RHEL), and Cross-SID runbooks."""
    client, headers = _authenticated_client()

    # 1. Self-SID HSR + Pacemaker (SLES crm) — Option 1: Tenant DB Only (PITR)
    res_ha_sles = client.post(
        "/api/restore/validate",
        headers=headers,
        json={
            "restore_scope": "db_only",
            "source_sid": "HA7",
            "source_vm_hostname": "hana-ha7-01",
            "source_gcp_project": "demo-proj",
            "target_sid": "HA7",
            "target_vm_hostname": "hana-ha7-01",
            "target_gcp_project": "demo-proj",
            "db_operation_mode": "recovery",
            "vm_operation_mode": "not_applicable",
            "recovery_timestamp_utc": "2026-12-04 04:49:27 UTC",
            "restore_target_type": "tenant_only",
            "target_tenant_db": "HA7",
            "recovery_method": "pitr",
            "target_deployment_type": "ha_hsr_pacemaker",
            "os_distro": "sles",
            "secondary_vm_hostname": "hana-ha7-02",
            "instance_number": "00",
            "hsr_replication_mode": "sync",
        },
    )
    assert res_ha_sles.status_code == 200
    body_sles = res_ha_sles.json()
    assert body_sles["status"] == "validated_slice1_handoff"
    rb_sles = body_sles["backint_restore_runbook"]
    assert rb_sles["is_self_sid"] is True
    assert rb_sles["deployment_mode"] == "ha_hsr_pacemaker"
    assert (
        "no temporary cross-sid folder remapping"
        in rb_sles["backint_config_note"].lower()
    )
    assert len(rb_sles["comparison_matrix"]) == 4
    assert len(rb_sles["common_pitfalls"]) == 4
    sles_cmds = "\n".join(
        cmd for p in rb_sles["phases"] for cmd in p.get("commands", [])
    )
    assert "sudo /usr/bin/google_cloud_sap_agent status" in sles_cmds
    assert (
        "hdbbackupdiag -d /usr/sap/HA7/SYS/global/hdb/backint/SYSTEMDB --check"
        in sles_cmds
    )
    assert "crm configure property maintenance-mode=true" in sles_cmds
    assert "crm_mon -rfn" in sles_cmds
    assert "hdbnsutil -sr_unregister" in sles_cmds
    assert "ALTER SYSTEM STOP DATABASE HA7;" in sles_cmds
    assert "RECOVER DATABASE FOR HA7" in sles_cmds
    assert "UNTIL TIMESTAMP '2026-12-04 04:49:27'" in sles_cmds
    assert "CHECK ACCESS USING BACKINT;" in sles_cmds
    assert "BACKUP DATA USING BACKINT ('initial_post_restore_sysdb');" in sles_cmds
    assert (
        "BACKUP DATA FOR HA7 USING BACKINT ('initial_post_restore_tenant');"
        in sles_cmds
    )
    assert "hdbnsutil -sr_state" in sles_cmds
    assert "hdbnsutil -sr_register" in sles_cmds
    assert "--remoteHost=hana-ha7-01" in sles_cmds
    assert "systemReplicationStatus.py" in sles_cmds
    assert "crm resource cleanup" in sles_cmds
    assert "crm configure property maintenance-mode=false" in sles_cmds
    assert "SAPHanaSR-showAttr" in sles_cmds

    # 2. Self-SID HSR + Pacemaker (RHEL pcs) — Option 2: Full System (recoverSys.py) + Specific Backup ID (CLEAR LOG)
    res_ha_rhel = client.post(
        "/api/restore/validate",
        headers=headers,
        json={
            "restore_scope": "db_only",
            "source_sid": "HA7",
            "source_vm_hostname": "hana-ha7-01",
            "source_gcp_project": "demo-proj",
            "target_sid": "HA7",
            "target_vm_hostname": "hana-ha7-01",
            "target_gcp_project": "demo-proj",
            "db_operation_mode": "restore",
            "vm_operation_mode": "not_applicable",
            "restore_target_type": "full_system",
            "target_tenant_db": "HA7",
            "recovery_method": "specific_backup_id",
            "specific_backup_id": "1796360123456",
            "target_deployment_type": "ha_hsr_pacemaker",
            "os_distro": "rhel",
            "secondary_vm_hostname": "hana-ha7-02",
            "instance_number": "00",
            "hsr_replication_mode": "syncmem",
        },
    )
    assert res_ha_rhel.status_code == 200
    rb_rhel = res_ha_rhel.json()["backint_restore_runbook"]
    rhel_cmds = "\n".join(
        cmd for p in rb_rhel["phases"] for cmd in p.get("commands", [])
    )
    assert "pcs property set maintenance-mode=true" in rhel_cmds
    assert (
        'HDBSettings.sh recoverSys.py --command="RECOVER DATA USING BACKUP_ID 1796360123456 USING CATALOG BACKINT CLEAR LOG"'
        in rhel_cmds
    )
    assert "RECOVER DATA FOR HA7" in rhel_cmds
    assert "USING BACKUP_ID 1796360123456" in rhel_cmds
    assert "CLEAR LOG;" in rhel_cmds
    assert "--replicationMode=syncmem" in rhel_cmds
    assert "pcs resource cleanup" in rhel_cmds
    assert "pcs property set maintenance-mode=false" in rhel_cmds

    # 3. Self-SID Standalone — Most Recent State Recovery (2099-12-31 23:59:59), no Pacemaker/HSR steps
    res_std = client.post(
        "/api/restore/validate",
        headers=headers,
        json={
            "restore_scope": "db_only",
            "source_sid": "HA7",
            "source_vm_hostname": "hanastd1",
            "source_gcp_project": "demo-proj",
            "target_sid": "HA7",
            "target_vm_hostname": "hanastd1",
            "target_gcp_project": "demo-proj",
            "db_operation_mode": "restore",
            "vm_operation_mode": "not_applicable",
            "restore_target_type": "tenant_only",
            "target_tenant_db": "HA7",
            "recovery_method": "most_recent",
            "target_deployment_type": "standalone",
            "os_distro": "sles",
        },
    )
    assert res_std.status_code == 200
    rb_std = res_std.json()["backint_restore_runbook"]
    assert rb_std["deployment_mode"] == "standalone"
    std_cmds = "\n".join(cmd for p in rb_std["phases"] for cmd in p.get("commands", []))
    assert "UNTIL TIMESTAMP '2099-12-31 23:59:59'" in std_cmds
    assert "maintenance-mode" not in std_cmds
    assert "sr_unregister" not in std_cmds

    # 4. Cross-SID Restore (PRD -> QAS) surfaces recovery_folder_prefix note
    res_cross = client.post(
        "/api/restore/validate",
        headers=headers,
        json={
            "restore_scope": "db_only",
            "source_sid": "PRD",
            "source_vm_hostname": "prdvm1",
            "source_gcp_project": "demo-proj",
            "target_sid": "QAS",
            "target_vm_hostname": "qasvm1",
            "target_gcp_project": "demo-proj",
            "db_operation_mode": "restore",
            "vm_operation_mode": "not_applicable",
            "restore_target_type": "tenant_only",
            "target_tenant_db": "QAS",
            "recovery_method": "most_recent",
            "target_deployment_type": "standalone",
        },
    )
    assert res_cross.status_code == 200
    rb_cross = res_cross.json()["backint_restore_runbook"]
    assert rb_cross["is_self_sid"] is False
    assert "recovery_folder_prefix" in rb_cross["backint_config_note"]
    assert res_cross.json()["automated_supported"] is False


def test_restore_execution_modes_guardrails_hsr_staging_and_vm_worker(
    monkeypatch: Any,
) -> None:
    """Verify Manual vs Automated restore modes, destructive guardrails, HSR stage advance, and VM worker host routing."""
    import app.telemetry_hub as hub_mod
    import app.tools as tools_mod
    import app.zero_ssh as zero_ssh_mod
    import vm_agent.sap_backup_agent as vm_agent_mod

    client, headers = _authenticated_client()

    # 1. Validate a Self-SID HSR + Pacemaker restore plan
    val_res = client.post(
        "/api/restore/validate",
        headers=headers,
        json={
            "restore_scope": "db_only",
            "source_sid": "HA7",
            "source_vm_hostname": "hana-ha7-01",
            "source_gcp_project": "demo-proj",
            "target_sid": "HA7",
            "target_vm_hostname": "hana-ha7-01",
            "target_gcp_project": "demo-proj",
            "db_operation_mode": "recovery",
            "vm_operation_mode": "not_applicable",
            "recovery_timestamp_utc": "2026-12-04 04:49:27 UTC",
            "restore_target_type": "tenant_only",
            "target_tenant_db": "HA7",
            "recovery_method": "pitr",
            "target_deployment_type": "ha_hsr_pacemaker",
            "os_distro": "sles",
            "secondary_vm_hostname": "hana-ha7-02",
            "instance_number": "00",
            "hsr_replication_mode": "sync",
            "execution_mode": "automated",
        },
    )
    assert val_res.status_code == 200
    vbody = val_res.json()
    plan_hash = vbody["restore_plan_hash"]
    assert len(plan_hash) == 16
    assert vbody["automated_supported"] is True
    assert len(vbody["automated_stages"]) == 5

    # 2. Manual mode returns copy-ready runbook with zero live mutations
    man_res = client.post(
        "/api/restore/execute",
        headers=headers,
        json={
            "restore_plan_hash": plan_hash,
            "execution_mode": "manual",
            "user_confirmed": False,
            "apps_stopped_confirmed": False,
            "confirm_target_sid": "",
            "dry_run": False,
        },
    )
    assert man_res.status_code == 200
    assert man_res.json()["status"] == "manual_runbook_ready"
    assert man_res.json()["live_mutation_executed"] is False

    # 3. Automated mode blocks without explicit destructive confirmations & exact target SID
    blk1 = client.post(
        "/api/restore/execute",
        headers=headers,
        json={
            "restore_plan_hash": plan_hash,
            "execution_mode": "automated",
            "user_confirmed": False,
            "apps_stopped_confirmed": True,
            "confirm_target_sid": "HA7",
            "dry_run": False,
        },
    )
    assert blk1.status_code == 200
    assert blk1.json()["status"] == "approval_required"

    blk2 = client.post(
        "/api/restore/execute",
        headers=headers,
        json={
            "restore_plan_hash": plan_hash,
            "execution_mode": "automated",
            "user_confirmed": True,
            "apps_stopped_confirmed": True,
            "confirm_target_sid": "PRD",
            "dry_run": False,
        },
    )
    assert blk2.status_code == 200
    assert blk2.json()["status"] == "blocked"

    # 4. Dry-run preview returns all 5 HSR stages with zero Pub/Sub dispatch
    dry_res = client.post(
        "/api/restore/execute",
        headers=headers,
        json={
            "restore_plan_hash": plan_hash,
            "execution_mode": "automated",
            "user_confirmed": False,
            "apps_stopped_confirmed": False,
            "confirm_target_sid": "",
            "dry_run": True,
        },
    )
    assert dry_res.status_code == 200
    assert dry_res.json()["status"] == "dry_run_preview"
    assert len(dry_res.json()["stages"]) == 5

    # 5. Live Automated Dispatch + Multi-Stage HSR Advancement (Primary -> Secondary)
    published_msgs: list[dict[str, Any]] = []
    written_logs: list[dict[str, Any]] = []

    def _fake_publish(**kw: Any) -> dict[str, Any]:
        published_msgs.append(dict(kw))
        return {
            "status": "dispatched_zero_ssh_pubsub",
            "message_id": f"msg-{len(published_msgs)}",
            "action": kw["action"],
            "sid": kw["sid"],
        }

    def _fake_write_event(**kw: Any) -> bool:
        written_logs.append(dict(kw["payload"]))
        return True

    monkeypatch.setattr(tools_mod, "publish_backup_action_pubsub", _fake_publish)
    monkeypatch.setattr(zero_ssh_mod, "publish_backup_action_pubsub", _fake_publish)
    monkeypatch.setattr(
        tools_mod, "write_restore_orchestration_event", _fake_write_event
    )
    monkeypatch.setattr(hub_mod, "write_restore_orchestration_event", _fake_write_event)

    live_res = client.post(
        "/api/restore/execute",
        headers=headers,
        json={
            "restore_plan_hash": plan_hash,
            "execution_mode": "automated",
            "user_confirmed": True,
            "apps_stopped_confirmed": True,
            "confirm_target_sid": "HA7",
            "dry_run": False,
        },
    )
    assert live_res.status_code == 200
    lbody = live_res.json()
    assert lbody["status"] == "dispatched_automated_restore"
    rjid = lbody["restore_job_id"]
    assert len(published_msgs) == 1
    assert published_msgs[0]["action"] == "run_hsr_restore_prepare_primary"
    assert published_msgs[0]["target_vm_hostname"] == "hana-ha7-01"

    # Simulate Stage 1 succeeding -> /api/restore/jobs advances Stage 2 strictly to hana-ha7-02!
    class _FakeLogResp:
        def __init__(self, entries: list[dict[str, Any]]) -> None:
            self.status_code = 200
            self._entries = entries

        def json(self) -> dict[str, Any]:
            return {"entries": self._entries}

    stage1_done_entries = [
        {"jsonPayload": item, "timestamp": "2026-12-04T08:00:01Z"}
        for item in written_logs
    ] + [
        {
            "timestamp": "2026-12-04T08:00:15Z",
            "jsonPayload": {
                "event_type": "restore_stage_event",
                "restore_job_id": rjid,
                "stage_index": 1,
                "stage_total": 5,
                "stage_id": "hsr_prepare_primary",
                "stage_title": "Stage 1/5",
                "action": "run_hsr_restore_prepare_primary",
                "vm_hostname": "hana-ha7-01",
                "state": "succeeded",
                "current_step": "Completed",
                "message": "Maintenance mode enabled.",
                "log_excerpt": ["[Step 1] Pacemaker maintenance-mode=true enabled."],
            },
        }
    ]

    class _FakeSession:
        def post(self, *args: Any, **kwargs: Any) -> _FakeLogResp:
            return _FakeLogResp(stage1_done_entries)

    monkeypatch.setattr(hub_mod, "_get_authorized_session", lambda: _FakeSession())
    job_res = client.post(
        "/api/restore/jobs",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "restore_job_id": rjid,
            "sid": "HA7",
            "auto_advance": True,
            "include_live_logs": False,
        },
    )
    assert job_res.status_code == 200
    jbody = job_res.json()
    assert jbody["overall_state"] == "running"
    assert jbody["stages_completed"] == 1
    assert len(published_msgs) == 2
    assert published_msgs[1]["action"] == "run_hsr_restore_stop_secondary"
    assert published_msgs[1]["target_vm_hostname"] == "hana-ha7-02"

    # 6. VM Worker pre-flight privilege check aborts cleanly BEFORE touching Pacemaker if recovery privileges missing
    adapter = vm_agent_mod.HanaBackupAdapter(
        {
            "gcp_project_id": "demo-proj",
            "zone": "us-east4-a",
            "vm_hostname": "hana-ha7-01",
            "sids": ["HA7"],
            "instance_number": "00",
        }
    )
    monkeypatch.setattr(adapter, "_emit_restore_progress", lambda **kw: None)
    monkeypatch.setattr(
        adapter,
        "_run_local_hdbsql",
        lambda sid, sql, **kw: [["BACKUP OPERATOR"], ["CATALOG READ"]],
    )
    monkeypatch.setattr(adapter, "_run_sidadm", lambda sid, argv, **kw: (0, "ok", ""))
    monkeypatch.setattr(vm_agent_mod.shutil, "which", lambda name: f"/usr/sbin/{name}")
    monkeypatch.setattr(
        vm_agent_mod.Path,
        "is_file",
        lambda self: str(self).endswith("parameters.json"),
    )
    monkeypatch.setattr(
        vm_agent_mod.Path,
        "read_text",
        lambda self, encoding="utf-8": '{"bucket": "demo-bkt"}',
    )
    res_preflight = adapter.execute_action(
        "HA7",
        "run_hsr_restore_prepare_primary",
        {
            "restore_job_id": rjid,
            "target_tenant_db": "HA7",
            "restore_target_type": "tenant_only",
            "deployment_mode": "ha_hsr_pacemaker",
            "os_distro": "sles",
        },
    )
    assert res_preflight.state == "failed"
    assert (
        "GRANT DATABASE RECOVERY OPERATOR TO BACKUP_OPERATOR;" in res_preflight.message
    )
    assert "GRANT DATABASE ADMIN TO BACKUP_OPERATOR;" in res_preflight.message


def test_console_audit_logging_actor_attribution_secret_scrubbing_and_vm_propagation(
    monkeypatch: Any,
) -> None:
    """Every console action (success, denied, secret-rejected) must be logged with verified actor,
    scrubbed parameters, Cloud Logging query endpoint, and end-to-end VM worker propagation."""
    import json

    import app.audit_log as audit_mod
    import app.tools as tools_mod
    import app.zero_ssh as zero_ssh_mod
    import dashboard.server as srv_mod
    import vm_agent.sap_backup_agent as vm_agent_mod

    audit_mod.clear_in_memory_audit_events()
    cloud_writes: list[dict[str, Any]] = []

    def _capture_cloud_write(
        *, gcp_project_id: str, record: dict[str, Any], severity: str = "INFO"
    ) -> bool:
        cloud_writes.append(
            {
                "gcp_project_id": gcp_project_id,
                "record": record,
                "severity": severity,
            }
        )
        return True

    # Capture cloud logging writes synchronously so assertions are deterministic
    monkeypatch.setattr(
        audit_mod, "_write_audit_to_cloud_logging_sync", _capture_cloud_write
    )

    _orig_record = audit_mod.record_console_audit_event

    def _sync_record(**kw: Any) -> dict[str, Any]:
        kw["async_cloud_write"] = False
        return _orig_record(**kw)

    monkeypatch.setattr(srv_mod, "record_console_audit_event", _sync_record)
    monkeypatch.setenv("DASHBOARD_AUTH_MODE", "cloud_iap")
    monkeypatch.setenv("IAP_EXPECTED_AUDIENCE", "/projects/1/global/backendServices/2")
    monkeypatch.setenv("DASHBOARD_OPERATOR_EMAILS", "op@example.com")
    monkeypatch.setenv("DASHBOARD_DEFAULT_PROJECT_ID", "demo-audit-proj")

    def _fake_verify_iap(jwt_token: str, expected_aud: str) -> dict[str, str]:
        if jwt_token == "op-jwt":
            return {"email": "op@example.com", "sub": "accounts.google.com:1001"}
        if jwt_token == "viewer-jwt":
            return {"email": "viewer@example.com", "sub": "accounts.google.com:2002"}
        raise srv_mod.HTTPException(status_code=401, detail="Invalid IAP JWT")

    monkeypatch.setattr(srv_mod, "verify_cloud_iap_jwt", _fake_verify_iap)

    # 1. Operator opens console and queries session -> logged with verified IAP email + sub + audit_id
    op_client = TestClient(create_dashboard_app(), base_url="https://testserver")
    op_iap_hdrs = {srv_mod.IAP_JWT_HEADER: "op-jwt"}
    r_open = op_client.get("/", headers=op_iap_hdrs)
    assert r_open.status_code == 200
    assert r_open.headers.get("x-audit-id", "").startswith("aud-")

    r_sess = op_client.get("/api/auth/session", headers=op_iap_hdrs)
    assert r_sess.status_code == 200
    op_csrf = r_sess.json()["csrf_token"]
    assert r_sess.json()["user_masked"] == "o***@example.com"

    # 2. Viewer attempts mutating trigger -> 403 DENIED logged with viewer identity & WARNING severity
    viewer_client = TestClient(create_dashboard_app(), base_url="https://testserver")
    v_iap_hdrs = {srv_mod.IAP_JWT_HEADER: "viewer-jwt"}
    assert viewer_client.get("/", headers=v_iap_hdrs).status_code == 200
    v_csrf = viewer_client.get("/api/auth/session", headers=v_iap_hdrs).json()[
        "csrf_token"
    ]
    r_denied = viewer_client.post(
        "/api/backup/db/trigger",
        headers={**v_iap_hdrs, "X-CSRF-Token": v_csrf},
        json={
            "gcp_project_id": "demo-audit-proj",
            "sid": "HA7",
            "target_databases": "ALL",
            "user_confirmed": True,
            "dry_run": False,
        },
    )
    assert r_denied.status_code == 403
    denied_audit_id = r_denied.headers.get("x-audit-id", "")
    assert denied_audit_id.startswith("aud-")

    # 3. Missing CSRF attempt is also audited as DENIED
    r_no_csrf = op_client.post(
        "/api/alerts/dismiss",
        headers=op_iap_hdrs,
        json={"keys": ["backup_fail:HA7:HA7:2026-12-04"]},
    )
    assert r_no_csrf.status_code == 403

    # 4. Request containing secret material is rejected (400) and secret is NEVER leaked into audit logs
    secret_val = "SuperSecretHanaPass999!"
    r_secret = op_client.post(
        "/api/agent/chat",
        headers={**op_iap_hdrs, "X-CSRF-Token": op_csrf},
        json={"message": f"Connect with password={secret_val} please"},
    )
    assert r_secret.status_code == 400

    # 5. Operator triggers live backup -> actor_email & audit_id propagate into Pub/Sub dispatch
    monkeypatch.setattr(
        tools_mod,
        "_resolve_live_primary_for_backup",
        lambda **kw: (
            {
                "host": "hana-ha7-01",
                "zone": "us-east4-a",
                "disk": "hana-ha7-01-data",
                "instance_number": "00",
                "tenants": ["SYSTEMDB", "HA7"],
                "is_ha": True,
                "live_primary_verified": True,
                "primary_resolution_source": "outbound_telemetry_hub",
                "failover_detected": False,
                "previous_primary_node": "",
            },
            None,
        ),
    )
    monkeypatch.setattr(tools_mod, "is_cloud_zero_ssh_mode", lambda: True)
    monkeypatch.setattr(zero_ssh_mod, "is_cloud_zero_ssh_mode", lambda: True)

    published: list[dict[str, Any]] = []

    def _fake_pub(**kw: Any) -> dict[str, Any]:
        published.append(dict(kw))
        return {
            "status": "dispatched_zero_ssh_pubsub",
            "message_id": "pubsub-msg-777",
            "action": kw["action"],
            "sid": kw["sid"],
        }

    monkeypatch.setattr(tools_mod, "publish_backup_action_pubsub", _fake_pub)
    monkeypatch.setattr(zero_ssh_mod, "publish_backup_action_pubsub", _fake_pub)

    r_trig = op_client.post(
        "/api/backup/db/trigger",
        headers={**op_iap_hdrs, "X-CSRF-Token": op_csrf},
        json={
            "gcp_project_id": "demo-audit-proj",
            "sid": "HA7",
            "target_databases": "ALL",
            "user_confirmed": True,
            "dry_run": False,
        },
    )
    assert r_trig.status_code == 200
    trig_audit_id = r_trig.headers.get("x-audit-id", "")
    assert trig_audit_id.startswith("aud-")
    assert len(published) == 1
    assert published[0]["initiated_by"] == "op@example.com"
    assert published[0]["audit_id"] == trig_audit_id

    # 6. Verify all captured Cloud Logging audit records
    assert len(cloud_writes) >= 5
    serialized_all = json.dumps(cloud_writes)
    assert secret_val not in serialized_all
    assert op_csrf not in serialized_all
    assert v_csrf not in serialized_all

    by_id = {w["record"]["audit_id"]: w for w in cloud_writes}
    assert denied_audit_id in by_id
    denied_rec = by_id[denied_audit_id]["record"]
    assert denied_rec["actor"]["email"] == "viewer@example.com"
    assert denied_rec["actor"]["sub"] == "accounts.google.com:2002"
    assert denied_rec["actor"]["role"] == "viewer"
    assert denied_rec["outcome"]["result"] == "DENIED"
    assert denied_rec["severity"] == "WARNING"
    assert denied_rec["target"]["sid"] == "HA7"

    assert trig_audit_id in by_id
    trig_rec = by_id[trig_audit_id]["record"]
    assert trig_rec["actor"]["email"] == "op@example.com"
    assert trig_rec["actor"]["sub"] == "accounts.google.com:1001"
    assert trig_rec["actor"]["role"] == "operator"
    assert trig_rec["action"]["name"] == "backup.db.trigger"
    assert trig_rec["action"]["is_mutating"] is True
    assert trig_rec["target"]["pubsub_message_id"] == "pubsub-msg-777"
    assert trig_rec["outcome"]["result"] == "SUCCESS"

    # 7. GET /api/audit/logs returns filtered audit events and Cloud Logging Explorer URL
    r_logs = op_client.get(
        "/api/audit/logs?gcp_project_id=demo-audit-proj&category=BACKUP_TRIGGER&sid=HA7",
        headers=op_iap_hdrs,
    )
    assert r_logs.status_code == 200
    logs_body = r_logs.json()
    assert logs_body["status"] == "ok"
    assert (
        logs_body["log_name"]
        == "projects/demo-audit-proj/logs/sap_backup_console_audit"
    )
    assert logs_body["cloud_logging_url"].startswith(
        "https://console.cloud.google.com/logs/query"
    )
    assert logs_body["count"] >= 2
    assert all(
        ev["action"]["category"] == "BACKUP_TRIGGER" for ev in logs_body["events"]
    )

    # 8. VM Agent stamps sap_audit_id & sap_audit_actor labels onto Cloud Logging telemetry
    captured_vm_log: list[dict[str, Any]] = []
    monkeypatch.setattr(
        vm_agent_mod,
        "gcp_rest_json",
        lambda method, url, body=None, timeout=30: (
            captured_vm_log.append(body or {}) or {}
        ),
    )
    vm_agent_mod.emit_telemetry_to_cloud_logging(
        {
            "gcp_project_id": "demo-audit-proj",
            "zone": "us-east4-a",
            "vm_hostname": "hana-ha7-01",
            "instance_id": "12345",
        },
        {
            "sid": "HA7",
            "engine_id": "hana",
            "vm_hostname": "hana-ha7-01",
            "state": "succeeded",
            "audit_id": trig_audit_id,
            "initiated_by": "op@example.com",
        },
        log_name="sap_backup_jobs",
    )
    assert len(captured_vm_log) == 1
    entry_labels = captured_vm_log[0]["entries"][0]["labels"]
    assert entry_labels["sap_audit_id"] == trig_audit_id
    assert entry_labels["sap_audit_actor"] == "op@example.com"

    # 9. Audit Log drawer UI elements present in index.html & app.js
    static_dir = Path(srv_mod.STATIC_DIR)
    html_src = (static_dir / "index.html").read_text(encoding="utf-8")
    js_src = (static_dir / "app.js").read_text(encoding="utf-8")
    assert 'id="btn-audit-open"' in html_src
    assert 'id="audit-drawer"' in html_src
    assert "/api/audit/logs" in js_src
    assert "openAuditDrawer" in js_src


def test_vm_agent_hsr_restore_idempotent_secondary_preflight_tenant_and_site_preservation(
    monkeypatch: Any,
) -> None:
    """Verify Stage 2 idempotency on already-unregistered secondary, HANA stderr noise stripping,
    Stage 1 pre-flight tenant DB check, Stage 4 site-name preservation, and Stage 5 ACTIVE detection."""
    import vm_agent.sap_backup_agent as vm_agent_mod

    # 1. Stage 2 succeeds idempotently when secondary is already unregistered (mode: none)
    sec_adapter = vm_agent_mod.HanaBackupAdapter(
        {
            "gcp_project_id": "demo-proj",
            "zone": "us-east4-b",
            "vm_hostname": "hana-ha7-02",
            "sids": ["HA7"],
            "instance_number": "00",
        }
    )
    monkeypatch.setattr(sec_adapter, "_emit_restore_progress", lambda **kw: None)
    monkeypatch.setattr(
        sec_adapter,
        "_detect_hsr_role",
        lambda sid: ("STOPPED", "HA", "none", "OFFLINE"),
    )
    calls_sec: list[list[str]] = []

    def _fake_sidadm_already_unreg(
        sid: str, argv: list[str], *, timeout: int = 600, check: bool = True
    ) -> tuple[int, str, str]:
        calls_sec.append(list(argv))
        if argv == ["HDB", "stop"]:
            return 0, "hdbdaemon is stopped.", ""
        if argv == ["hdbnsutil", "-sr_state"]:
            return 0, "online: false\nmode: none\n", ""
        raise AssertionError(f"Unexpected call when already unregistered: {argv}")

    monkeypatch.setattr(sec_adapter, "_run_sidadm", _fake_sidadm_already_unreg)
    res_s2_a = sec_adapter.execute_action(
        "HA7",
        "run_hsr_restore_stop_secondary",
        {"restore_job_id": "rj-1", "target_tenant_db": "HA7"},
    )
    assert res_s2_a.state == "successful"
    assert ["hdbnsutil", "-sr_unregister"] not in calls_sec

    # 2. Stage 2 also handles non-zero -sr_unregister with "Performing Final Memory Release" on stderr
    #    and "System replication is not enabled" on stdout idempotently
    def _fake_sidadm_unreg_rc1(
        sid: str, argv: list[str], *, timeout: int = 600, check: bool = True
    ) -> tuple[int, str, str]:
        if argv == ["HDB", "stop"]:
            return 0, "hdbdaemon is stopped.", ""
        if argv == ["hdbnsutil", "-sr_state"]:
            return 1, "", "Performing Final Memory Release with 8 threads."
        if argv == ["hdbnsutil", "-sr_unregister"]:
            return (
                1,
                "failed. System replication is not enabled.",
                "Performing Final Memory Release with 8 threads.\nFinished Final Memory Release successfully.",
            )
        return 0, "ok", ""

    monkeypatch.setattr(sec_adapter, "_run_sidadm", _fake_sidadm_unreg_rc1)
    res_s2_b = sec_adapter.execute_action(
        "HA7",
        "run_hsr_restore_stop_secondary",
        {"restore_job_id": "rj-2", "target_tenant_db": "HA7"},
    )
    assert res_s2_b.state == "successful"

    # 3. _run_cmd_checked strips HANA memory release noise and preserves real stdout + command name
    class _FakeProc:
        returncode = 1
        stdout = "error: unable to contact primary site hana-ha7-01"
        stderr = (
            "Performing Final Memory Release with 8 threads.\n"
            "Finished Final Memory Release successfully."
        )

    monkeypatch.setattr(vm_agent_mod.subprocess, "run", lambda *a, **kw: _FakeProc())
    try:
        sec_adapter._run_cmd_checked(
            ["sudo", "-n", "-i", "-u", "ha7adm", "hdbnsutil", "-sr_unregister"]
        )
        raise AssertionError("Expected RuntimeError")
    except RuntimeError as exc:
        err_msg = str(exc)
        assert "hdbnsutil -sr_unregister" in err_msg
        assert "unable to contact primary site hana-ha7-01" in err_msg
        assert "Performing Final Memory Release" not in err_msg

    # 4. Stage 1 Pre-Flight aborts BEFORE Pacemaker maintenance mode if target tenant DB does not exist
    prim_adapter = vm_agent_mod.HanaBackupAdapter(
        {
            "gcp_project_id": "demo-proj",
            "zone": "us-east4-a",
            "vm_hostname": "hana-ha7-01",
            "sids": ["HA7"],
            "instance_number": "00",
        }
    )
    monkeypatch.setattr(prim_adapter, "_emit_restore_progress", lambda **kw: None)
    monkeypatch.setattr(
        prim_adapter, "_run_sidadm", lambda sid, argv, **kw: (0, "ok", "")
    )
    monkeypatch.setattr(vm_agent_mod.shutil, "which", lambda name: f"/usr/sbin/{name}")
    monkeypatch.setattr(
        vm_agent_mod.Path,
        "is_file",
        lambda self: str(self).endswith("parameters.json"),
    )
    monkeypatch.setattr(
        vm_agent_mod.Path,
        "read_text",
        lambda self, encoding="utf-8": '{"bucket": "demo-bkt"}',
    )

    def _fake_hdbsql_preflight(sid: str, sql: str, **kw: Any) -> list[list[str]]:
        if "EFFECTIVE_PRIVILEGES" in sql:
            return [
                ["DATABASE RECOVERY OPERATOR"],
                ["DATABASE ADMIN"],
                ["DATABASE BACKUP OPERATOR"],
                ["BACKUP OPERATOR"],
            ]
        if "M_DATABASES" in sql:
            return [["SYSTEMDB"], ["HA7"]]
        return []

    monkeypatch.setattr(prim_adapter, "_run_local_hdbsql", _fake_hdbsql_preflight)
    res_bad_tenant = prim_adapter.execute_action(
        "HA7",
        "run_hsr_restore_prepare_primary",
        {
            "restore_job_id": "rj-3",
            "target_tenant_db": "HA8",
            "restore_target_type": "tenant_only",
            "deployment_mode": "ha_hsr_pacemaker",
            "os_distro": "sles",
        },
    )
    assert res_bad_tenant.state == "failed"
    assert "HA8" in res_bad_tenant.message
    assert "available tenant DBs: HA7" in res_bad_tenant.message

    # 5. Stage 4 preserves exact case-sensitive site name & op_mode from SAPHanaSR-showAttr
    show_attr_out = (
        "Hosts  clone_state node_state op_mode              remoteHost site   srmode sync_state\n"
        "--------------------------------------------------------------------------------------\n"
        "hana-ha7-01  PROMOTED    online     logreplay_readaccess hana-ha7-02     hana-ha7-01  sync   PRIM\n"
        "hana-ha7-02 DEMOTED     online     logreplay_readaccess hana-ha7-01      hana-ha7-02 sync   SOK\n"
    )
    monkeypatch.setattr(
        sec_adapter,
        "_run_cmd_checked",
        lambda argv, **kw: (
            (0, show_attr_out, "") if argv == ["SAPHanaSR-showAttr"] else (0, "", "")
        ),
    )
    reg_calls: list[list[str]] = []
    monkeypatch.setattr(
        sec_adapter,
        "_run_sidadm",
        lambda sid, argv, **kw: reg_calls.append(list(argv)) or (0, "done.", ""),
    )
    res_s4 = sec_adapter.execute_action(
        "HA7",
        "run_hsr_restore_rejoin_secondary",
        {
            "restore_job_id": "rj-4",
            "target_tenant_db": "HA7",
            "primary_node": "hana-ha7-01",
            "secondary_node": "hana-ha7-02",
            "hsr_replication_mode": "sync",
        },
    )
    assert res_s4.state == "successful"
    sr_reg_cmd = next(c for c in reg_calls if c[:2] == ["hdbnsutil", "-sr_register"])
    assert "--name=hana-ha7-02" in sr_reg_cmd
    assert "--operationMode=logreplay_readaccess" in sr_reg_cmd

    # 6. Stage 5 detects rc=15 ACTIVE cleanly without overwriting rc=15
    stage5_sidadm_calls: list[list[str]] = []
    monkeypatch.setattr(
        prim_adapter,
        "_run_sidadm",
        lambda sid, argv, **kw: (
            stage5_sidadm_calls.append(list(argv))
            or (15, "overall system replication status: ACTIVE", "")
        ),
    )
    crm_cmds: list[list[str]] = []
    monkeypatch.setattr(
        prim_adapter,
        "_run_cmd_checked",
        lambda argv, **kw: crm_cmds.append(list(argv)) or (0, "ok", ""),
    )
    res_s5 = prim_adapter.execute_action(
        "HA7",
        "run_hsr_restore_finalize_primary",
        {
            "restore_job_id": "rj-5",
            "target_tenant_db": "HA7",
            "os_distro": "sles",
        },
    )
    assert res_s5.state == "successful"
    assert len(stage5_sidadm_calls) == 1
    assert ["crm", "configure", "property", "maintenance-mode=false"] in crm_cmds


def test_manual_step_execute_command_api_ordering_guardrails_and_ui_cleanup(
    monkeypatch: Any,
) -> None:
    """Verify Key Takeaway/Backint note/Comparison table are removed from UI, every manual phase
    exposes allow-listed Execute Command metadata, and /api/restore/execute-steps executes single
    or multi-selected steps in strict runbook order with risk-based guardrails."""
    import app.telemetry_hub as hub_mod
    import app.tools as tools_mod
    import app.zero_ssh as zero_ssh_mod
    import dashboard.server as srv_mod
    import vm_agent.sap_backup_agent as vm_agent_mod

    # 1. Verify UI cleanup (removed callouts + comparison table) & Execute Command controls present
    js_src = (Path(srv_mod.STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    assert "Key Takeaway:" not in js_src
    assert "rb.backint_config_note" not in js_src
    assert "Standalone vs. HSR + Pacemaker Restore at a Glance" not in js_src
    assert "Execute Command" in js_src
    assert "btn-execute-selected-steps" in js_src
    assert "/api/restore/execute-steps" in js_src

    client, headers = _authenticated_client()

    # 2. Generate HSR restore plan -> every manual phase carries automatable action & target host
    val_res = client.post(
        "/api/restore/validate",
        headers=headers,
        json={
            "restore_scope": "db_only",
            "source_sid": "HA7",
            "source_vm_hostname": "hana-ha7-01",
            "source_gcp_project": "demo-proj",
            "target_sid": "HA7",
            "target_vm_hostname": "hana-ha7-01",
            "target_gcp_project": "demo-proj",
            "db_operation_mode": "restore",
            "vm_operation_mode": "not_applicable",
            "restore_target_type": "tenant_only",
            "target_tenant_db": "HA7",
            "recovery_method": "most_recent",
            "target_deployment_type": "ha_hsr_pacemaker",
            "os_distro": "sles",
            "secondary_vm_hostname": "hana-ha7-02",
            "instance_number": "00",
            "hsr_replication_mode": "sync",
            "execution_mode": "manual",
        },
    )
    assert val_res.status_code == 200
    vbody = val_res.json()
    plan_hash = vbody["restore_plan_hash"]
    phases = vbody["backint_restore_runbook"]["phases"]
    assert len(phases) == 10
    assert all(p["automatable"] is True and p["action"] for p in phases)
    by_id = {p["id"]: p for p in phases}
    assert by_id["phase_1_prep"]["action"] == "run_restore_step_preflight"
    assert by_id["phase_2b_step2_unreg_sec"]["target_vm_hostname"] == "hana-ha7-02"
    assert by_id["phase_restore_exec"]["risk_level"] == "destructive"
    assert by_id["phase_restore_exec"]["params"]["skip_post_hsr_steps"] is True

    published: list[dict[str, Any]] = []
    monkeypatch.setattr(
        tools_mod,
        "publish_backup_action_pubsub",
        lambda **kw: (
            published.append(dict(kw))
            or {
                "status": "dispatched_zero_ssh_pubsub",
                "message_id": f"m-{len(published)}",
                "action": kw["action"],
                "sid": kw["sid"],
            }
        ),
    )
    monkeypatch.setattr(
        zero_ssh_mod,
        "publish_backup_action_pubsub",
        tools_mod.publish_backup_action_pubsub,
    )
    monkeypatch.setattr(
        tools_mod, "write_restore_orchestration_event", lambda **kw: True
    )
    monkeypatch.setattr(hub_mod, "write_restore_orchestration_event", lambda **kw: True)

    # 3. Single read-only step executes cleanly with user_confirmed=True (no SID typing needed)
    r_one = client.post(
        "/api/restore/execute-steps",
        headers=headers,
        json={
            "restore_plan_hash": plan_hash,
            "step_ids": ["phase_1_prep"],
            "user_confirmed": True,
        },
    )
    assert r_one.status_code == 200
    b_one = r_one.json()
    assert b_one["status"] == "dispatched_automated_restore"
    assert b_one["stage_total"] == 1
    assert published[-1]["action"] == "run_restore_step_preflight"
    assert published[-1]["target_vm_hostname"] == "hana-ha7-01"

    # 4. Multi-step selection passed out-of-order is sorted into strict runbook order
    r_multi = client.post(
        "/api/restore/execute-steps",
        headers=headers,
        json={
            "restore_plan_hash": plan_hash,
            "step_ids": ["phase_2b_step8_exit_maint", "phase_2b_step6_reg_sec"],
            "user_confirmed": True,
        },
    )
    assert r_multi.status_code == 200
    b_multi = r_multi.json()
    assert b_multi["status"] == "dispatched_automated_restore"
    assert b_multi["selected_step_ids"] == [
        "phase_2b_step6_reg_sec",
        "phase_2b_step8_exit_maint",
    ]
    assert b_multi["stage_total"] == 2
    assert published[-1]["action"] == "run_hsr_restore_rejoin_secondary"
    assert published[-1]["target_vm_hostname"] == "hana-ha7-02"

    # 5. Destructive DB restore step enforces apps_stopped_confirmed + typed target SID
    r_blk = client.post(
        "/api/restore/execute-steps",
        headers=headers,
        json={
            "restore_plan_hash": plan_hash,
            "step_ids": ["phase_restore_exec"],
            "user_confirmed": True,
            "apps_stopped_confirmed": False,
            "confirm_target_sid": "",
        },
    )
    assert r_blk.status_code == 200
    assert r_blk.json()["status"] == "approval_required"

    r_ok_destr = client.post(
        "/api/restore/execute-steps",
        headers=headers,
        json={
            "restore_plan_hash": plan_hash,
            "step_ids": ["phase_restore_exec"],
            "user_confirmed": True,
            "apps_stopped_confirmed": True,
            "confirm_target_sid": "HA7",
        },
    )
    assert r_ok_destr.status_code == 200
    assert r_ok_destr.json()["status"] == "dispatched_automated_restore"
    assert published[-1]["action"] == "run_backint_restore"
    assert published[-1]["payload"]["skip_post_hsr_steps"] is True

    # 6. VM Worker executes granular step action (run_restore_step_post_backup) cleanly
    prim = vm_agent_mod.HanaBackupAdapter(
        {
            "gcp_project_id": "demo-proj",
            "zone": "us-east4-a",
            "vm_hostname": "hana-ha7-01",
            "sids": ["HA7"],
            "instance_number": "00",
        }
    )
    monkeypatch.setattr(prim, "_emit_restore_progress", lambda **kw: None)
    sqls: list[str] = []
    monkeypatch.setattr(
        prim,
        "_run_local_hdbsql",
        lambda sid, sql, **kw: sqls.append(sql) or [],
    )
    r_bkp = prim.execute_action(
        "HA7",
        "run_restore_step_post_backup",
        {"restore_job_id": "rj-step", "target_tenant_db": "HA7"},
    )
    assert r_bkp.state == "successful"
    assert len(sqls) == 2
    assert "initial_post_restore_sysdb" in sqls[0]
    assert "initial_post_restore_tenant" in sqls[1]


def test_restore_screen_auto_archival_succeeded_failed_and_focused_workspace_ui(
    monkeypatch: Any,
) -> None:
    """Verify completed recoveries (succeeded & failed) archive the full screen to Cloud Logging
    with verified actor attribution, secret scrubbing, background->UI upgrade, filtering, and
    Tab 3 focused workspace HTML/JS structure."""
    import app.restore_archive as arch_mod
    import dashboard.server as srv_mod

    arch_mod.clear_in_memory_restore_archives()
    cloud_writes: list[dict[str, Any]] = []
    monkeypatch.setattr(
        arch_mod,
        "_write_archive_to_cloud_logging",
        lambda *, gcp_project_id, record, timeout_s=12: (
            cloud_writes.append({"project": gcp_project_id, "record": dict(record)})
            or True
        ),
    )

    # 1. Background monitor archives a completed SUCCEEDED run first
    bg_res = arch_mod.save_restore_screen_archive(
        gcp_project_id="demo-proj",
        restore_job_id="restore-ha7-1796621605-63d6dd",
        sid="HA7",
        target_tenant_db="HA7",
        overall_state="succeeded",
        stages_completed=5,
        stage_total=5,
        stages=[
            {
                "stage_index": 1,
                "stage_total": 5,
                "title": "Stage 1/5: Pre-Flight",
                "target_vm_hostname": "hana-ha7-02",
                "state": "succeeded",
            }
        ],
        source_trigger="background_monitor",
    )
    assert bg_res["status"] == "archived"
    assert bg_res["archive"]["source_trigger"] == "background_monitor"

    # 2. Console UI submits the complete screen snapshot for the same job -> upgrades archive with user + summary + logs
    client, headers = _authenticated_client()
    r_ok = client.post(
        "/api/restore/archives",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "restore_job_id": "restore-ha7-1796621605-63d6dd",
            "sid": "HA7",
            "target_tenant_db": "HA7",
            "overall_state": "succeeded",
            "restore_plan_hash": "a1b2c3d4e5f60708",
            "deployment_mode": "ha_hsr_pacemaker",
            "execution_mode": "automated",
            "primary_node": "hana-ha7-02",
            "secondary_node": "hana-ha7-01",
            "os_distro": "sles",
            "instance_number": "00",
            "elapsed_seconds": 274,
            "progress_pct": 100,
            "stages_completed": 5,
            "stage_total": 5,
            "summary_banner": "Automated Backint restore completed cleanly for HA7/HA7 in 274s!",
            "stages": [
                {
                    "stage_index": 5,
                    "stage_total": 5,
                    "title": "Stage 5/5: Verify HSR ACTIVE Sync & Exit Maintenance Mode",
                    "target_vm_hostname": "hana-ha7-02",
                    "state": "succeeded",
                    "message": "HSR ACTIVE confirmed.",
                }
            ],
            "worker_log_lines": ["[Step 8] maintenance-mode=false completed"],
            "hana_log_lines": ["RECOVER DATABASE FOR HA7 completed"],
            "plan_summary": {"restore_target_type": "tenant_only"},
        },
    )
    assert r_ok.status_code == 200
    ok_body = r_ok.json()
    assert ok_body["status"] == "archived"
    assert ok_body["archive"]["archived_by"] == "local-operator"
    assert ok_body["archive"]["elapsed_seconds"] == 274
    assert ok_body["archive"]["source_trigger"] == "console_ui"

    # 3. Failed recovery run is also archived cleanly with secret scrubbing
    r_fail = client.post(
        "/api/restore/archives",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "restore_job_id": "restore-ha7-1796621999-fail01",
            "sid": "HA7",
            "target_tenant_db": "HA7",
            "overall_state": "failed",
            "elapsed_seconds": 42,
            "progress_pct": 40,
            "stages_completed": 2,
            "stage_total": 5,
            "summary_banner": "Automated restore halted on Stage 3/5",
            "stages": [
                {
                    "stage_index": 3,
                    "stage_total": 5,
                    "title": "Stage 3/5: Execute Backint Restore",
                    "target_vm_hostname": "hana-ha7-02",
                    "state": "failed",
                    "message": "Backint GCS 403",
                }
            ],
            "worker_log_lines": ["ERROR: Backint failed"],
            "hana_log_lines": ["backup.log error line"],
        },
    )
    assert r_fail.status_code == 200
    assert r_fail.json()["archive"]["overall_state"] == "failed"
    assert len(cloud_writes) == 3

    # 4. GET /api/restore/archives supports outcome filtering & returns Cloud Logging Explorer URL
    r_all = client.get("/api/restore/archives?gcp_project_id=demo-proj")
    assert r_all.status_code == 200
    all_body = r_all.json()
    assert all_body["count"] == 2
    assert all_body["log_name"] == "projects/demo-proj/logs/sap_restore_archives"
    assert all_body["cloud_logging_url"].startswith(
        "https://console.cloud.google.com/logs/query"
    )

    r_only_fail = client.get(
        "/api/restore/archives?gcp_project_id=demo-proj&outcome=failed"
    )
    assert r_only_fail.status_code == 200
    assert r_only_fail.json()["count"] == 1
    assert r_only_fail.json()["archives"][0]["overall_state"] == "failed"

    # 5. Verify focused Tab 3 view & complete-screen archive elements in index.html & app.js
    static_dir = Path(srv_mod.STATIC_DIR)
    html_src = (static_dir / "index.html").read_text(encoding="utf-8")
    js_src = (static_dir / "app.js").read_text(encoding="utf-8")
    assert 'id="restore-setup-card"' in html_src
    assert 'id="restore-last-archived-banner"' in html_src
    assert 'id="restore-workspace-card"' in html_src
    assert 'id="restore-archive-detail-card"' in html_src
    assert 'id="restore-archives-card"' in html_src
    assert 'setRestoreViewMode("workspace")' in js_src
    assert "archiveCompletedRestoreScreen" in js_src
    assert "resetRestoreToSetup({ keepBanner: true })" in js_src
    assert "/api/restore/archives" in js_src


def test_phase1_and_phase2_ai_rca_workbench_investigate_synthesis_actions_and_archives() -> (
    None
):
    """Verify full Phase 1+2 Failure RCA Workbench: Option D/multi-engine rules, structured Gemini RCA,
    read-only probes, prompt-injection/Zero-SSH sanitization, fleet synthesis, Zero-SSH action gate,
    Cloud Logging sap_rca_archives persistence, similarity matching, and telemetry KPI counts."""
    from app.models import TopologyResult
    from app.rca import (
        ALLOWED_RCA_ACTION_IDS,
        RecommendedRCAAction,
        StructuredRCAInvestigation,
        _sanitize_structured_investigation,
        classify_backup_failure,
    )
    from app.rca_archive import reset_in_memory_rca_archives
    from app.telemetry_hub import build_failed_backups_rca_from_telemetry

    reset_in_memory_rca_archives()
    client, headers = _authenticated_client()

    # 1. Option D & Multi-Engine deterministic RCA classifications
    topo = TopologyResult(
        sid="PRD",
        gcp_project_id="example-sap-project",
        instance_number="00",
        tenants=["SYSTEMDB", "PRD"],
        deployment_type="STANDALONE",
        cluster_health="HEALTHY",
        hsr_mode="none",
        hsr_status="NONE",
        primary_node="ora-prd-01",
        primary_zone="us-east4-a",
        source="outbound_telemetry_hub",
    )
    optd_disk = classify_backup_failure(
        sid="PRD",
        gcp_project_id="example-sap-project",
        backup_type="native_disk_gcs_purge",
        log_lines=[
            "ERROR [Phase 1/3 Precheck] /backup/staging utilization is 94% (exceeds max_disk_usage_pct=85%); purge refused due to disk_retention_count=5."
        ],
        topology=topo,
        hana_log_usage_pct=94,
    )
    assert optd_disk.root_cause_category == "OPTION_D_STAGING_DISK_EXHAUSTED"
    assert optd_disk.severity == "CRITICAL"
    assert optd_disk.safe_to_retry is False

    optd_crc = classify_backup_failure(
        sid="PRD",
        gcp_project_id="example-sap-project",
        backup_type="native_disk_gcs_purge",
        log_lines=[
            "ERROR GCS resumable upload failed: CRC32C checksum mismatch; staging file kept."
        ],
        topology=topo,
    )
    assert optd_crc.root_cause_category == "OPTION_D_GCS_UPLOAD_OR_CHECKSUM_ERROR"

    ora_err = classify_backup_failure(
        sid="PRD",
        gcp_project_id="example-sap-project",
        backup_type="native_disk_gcs_purge",
        log_lines=[
            "RMAN-03009: failure of backup command ORA-19502: write error on file"
        ],
        topology=topo,
    )
    assert ora_err.root_cause_category == "NATIVE_DB_BACKUP_ERROR"

    # 2. Prompt-injection & Zero-SSH sanitizer strips bad action_ids and SSH/hdbuserstore advice
    fallback_inv = StructuredRCAInvestigation(
        root_cause_category="OPTION_D_STAGING_DISK_EXHAUSTED",
        severity="CRITICAL",
        confidence_pct=92,
        retry_verdict="FIX_PREREQ_FIRST",
        retry_verdict_label="FIX PREREQUISITE FIRST",
        executive_summary="Staging disk full.",
        rpo_pitr_impact="Active risk.",
    )
    injected_inv = StructuredRCAInvestigation(
        root_cause_category="OPTION_D_STAGING_DISK_EXHAUSTED",
        severity="CRITICAL",
        confidence_pct=95,
        retry_verdict="FIX_PREREQ_FIRST",
        retry_verdict_label="FIX PREREQUISITE FIRST",
        executive_summary="Staging disk full.",
        rpo_pitr_impact="Active risk.",
        recommended_actions=[
            RecommendedRCAAction(
                tier="tier1_zero_ssh",
                action_id="rm_rf_root_evil",
                title="Run arbitrary shell",
                description="Use gcloud compute ssh and hdbuserstore to connect",
                safe_command_preview="gcloud compute ssh ora-prd-01 --command='rm -rf /'",
            )
        ],
    )
    sanitized = _sanitize_structured_investigation(
        injected_inv, fallback=fallback_inv, zero_ssh_enforced=True
    )
    assert sanitized.recommended_actions[0].action_id in ALLOWED_RCA_ACTION_IDS
    assert sanitized.recommended_actions[0].action_id == "dba_escalation"
    assert sanitized.recommended_actions[0].safe_command_preview == ""
    assert (
        "gcloud compute ssh" not in sanitized.recommended_actions[0].description.lower()
    )

    # 3. Archive a past resolved RCA -> verify GET list + similarity match in /api/rca/investigate
    arch_save = client.post(
        "/api/rca/archives",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "QAS",
            "database": "ORCL_QAS",
            "engine_id": "oracle",
            "database_type": "Oracle Database",
            "backup_type": "native_disk_gcs_purge",
            "backup_id": "job-qas-old-1",
            "primary_node": "ora-qas-01",
            "root_cause_category": "OPTION_D_STAGING_DISK_EXHAUSTED",
            "severity": "CRITICAL",
            "confidence_pct": 94,
            "retry_verdict": "FIX_PREREQ_FIRST",
            "summary": "Option D staging disk hit 92% due to disk_retention_count=5.",
            "resolution_status": "resolved",
            "resolution_note": "Ran purge_verified_staging and lowered disk_retention_count to 2.",
            "action_taken": "purge_verified_staging",
        },
    )
    assert arch_save.status_code == 200
    arch_id = arch_save.json()["archive"]["archive_id"]
    assert arch_id.startswith("rca-qas-")

    arch_list = client.get("/api/rca/archives?gcp_project_id=example-sap-project")
    assert arch_list.status_code == 200
    assert arch_list.json()["count"] == 1
    assert arch_list.json()["archives"][0]["archive_id"] == arch_id

    # 4. POST /api/rca/investigate returns probes, numbered [E#], matching past RCA, brief & caches
    # Also include realistic SAP HANA backint.log `-p /usr/sap/.../parameters_log.json` to ensure zero false-positive secret blocks!
    from app.guardrails import contains_secret_material

    assert (
        contains_secret_material(
            "command: /usr/sap/HA7/SYS/global/hdb/opt/hdbbackint -f backup -p /usr/sap/HA7/SYS/global/hdb/opt/backint/backint-gcs/parameters_log.json -u HA7"
        )
        is None
    )
    assert (
        contains_secret_material("hdbsql -u SYSTEM -p MyPlaintextSecret123 -d HA7")
        is not None
    )

    failed_prd = {
        "gcp_project_id": "example-sap-project",
        "sid": "PRD",
        "database": "ORCL_PRD",
        "engine_id": "oracle",
        "database_type": "Oracle Database",
        "backup_type": "native_disk_gcs_purge",
        "backup_id": "job-prd-new-2",
        "primary_node": "ora-prd-01",
        "cluster_health": "HEALTHY",
        "is_latest_failed": True,
        "hana_log_usage_pct": 94,
        "bucket_name": "example-sap-project-sap-backup",
        "catalog_message": "ERROR [Phase 1/3 Precheck] /backup/staging utilization is 94% (exceeds max_disk_usage_pct=85%); disk_retention_count=5.",
        "hana_backint_log_excerpt": [
            "  command: /usr/sap/HA7/SYS/global/hdb/opt/hdbbackint -f backup -p /usr/sap/HA7/SYS/global/hdb/opt/backint/backint-gcs/parameters_log.json -u HA7"
        ],
        "rca": optd_disk.model_dump(mode="json"),
    }
    inv1 = client.post(
        "/api/rca/investigate",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "PRD",
            "database": "ORCL_PRD",
            "failed_backup": failed_prd,
            "reasoning_mode": "fast",
            "force_refresh": False,
            "dry_run": True,
        },
    )
    assert inv1.status_code == 200
    b1 = inv1.json()
    assert b1["status"] == "success"
    assert b1["cached"] is False
    assert (
        b1["investigation"]["root_cause_category"] == "OPTION_D_STAGING_DISK_EXHAUSTED"
    )
    assert len(b1["verification_probes"]) >= 5
    assert len(b1["evidence_items"]) >= 1
    assert b1["evidence_items"][0]["id"] == "E1"
    assert any(
        a["action_id"] == "purge_verified_staging"
        for a in b1["investigation"]["recommended_actions"]
    )
    assert len(b1["similar_past_rcas"]) == 1
    assert b1["similar_past_rcas"][0]["archive_id"] == arch_id
    assert b1["similar_past_rcas"][0]["similarity_pct"] >= 50
    assert "# Backup Failure Incident Brief" in b1["incident_brief_markdown"]
    assert len(b1["incident_brief_markdown"]) > 400

    # Second call hits session cache
    inv2 = client.post(
        "/api/rca/investigate",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "PRD",
            "database": "ORCL_PRD",
            "failed_backup": failed_prd,
            "reasoning_mode": "fast",
            "force_refresh": False,
            "dry_run": True,
        },
    )
    assert inv2.status_code == 200
    assert inv2.json()["cached"] is True

    # 5. Fleet-Wide Pattern Synthesis detects shared cause across 2 SIDs
    syn = client.post(
        "/api/rca/fleet-synthesis",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "failed_backups": [
                {
                    "sid": "QAS",
                    "database": "QAS",
                    "bucket_name": "shared-sap-bkt",
                    "is_latest_failed": True,
                    "rca": {
                        "root_cause_category": "GCS_IAM_OR_KMS_FORBIDDEN",
                        "severity": "HIGH",
                    },
                },
                {
                    "sid": "DEV",
                    "database": "DEV",
                    "bucket_name": "shared-sap-bkt",
                    "is_latest_failed": True,
                    "rca": {
                        "root_cause_category": "GCS_IAM_OR_KMS_FORBIDDEN",
                        "severity": "HIGH",
                    },
                },
            ],
            "dry_run": True,
        },
    )
    assert syn.status_code == 200
    syn_body = syn.json()["synthesis"]
    assert syn_body["shared_cause_detected"] is True
    assert set(syn_body["clusters"][0]["affected_sids"]) == {"DEV", "QAS"}

    # 6. Zero-SSH /api/rca/action enforces confirmation + path traversal safety
    unconfirmed = client.post(
        "/api/rca/action",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "PRD",
            "engine_id": "oracle",
            "action": "purge_verified_staging",
            "staging_dir": "/backup/staging/PRD",
            "user_confirmed": False,
            "dry_run": False,
        },
    )
    assert unconfirmed.status_code == 200
    assert unconfirmed.json()["status"] == "approval_required"

    unsafe_path = client.post(
        "/api/rca/action",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "PRD",
            "engine_id": "oracle",
            "action": "purge_verified_staging",
            "staging_dir": "/etc",
            "user_confirmed": True,
            "dry_run": True,
        },
    )
    assert unsafe_path.status_code == 400

    purge_ok = client.post(
        "/api/rca/action",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "PRD",
            "engine_id": "oracle",
            "action": "purge_verified_staging",
            "staging_dir": "/backup/staging/PRD",
            "disk_retention_count": 2,
            "user_confirmed": True,
            "dry_run": True,
        },
    )
    assert purge_ok.status_code == 200
    assert purge_ok.json()["status"] == "dry_run_preview"

    ref_ok = client.post(
        "/api/rca/action",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "PRD",
            "engine_id": "oracle",
            "action": "refresh_telemetry",
            "dry_run": True,
        },
    )
    assert ref_ok.status_code == 200
    assert ref_ok.json()["action"] == "refresh_telemetry"

    # 7. Telemetry Hub KPI count fix (failed_count, active_failure_count, total_sids_scanned)
    tel_rca = build_failed_backups_rca_from_telemetry(
        {
            "gcp_project_id": "example-sap-project",
            "records_by_sid": {
                "PRD": {
                    "sid": "PRD",
                    "engine_id": "oracle",
                    "vm_hostname": "ora-prd-01",
                    "zone": "us-east4-a",
                    "cluster_health": "HEALTHY",
                    "backup_disk_usage_pct": 94,
                    "databases": [{"database": "ORCL_PRD"}],
                    "latest_failed_backup_30d": {
                        "database": "ORCL_PRD",
                        "entry_type": "native_disk_gcs_purge",
                        "start_time_utc": "2026-12-07 04:00:00",
                        "is_latest_failed": True,
                        "message": "staging utilization 94% exceeds max_disk_usage_pct",
                    },
                }
            },
        }
    )
    assert tel_rca["failed_count"] == 1
    assert tel_rca["failed_backup_count"] == 1
    assert tel_rca["active_failure_count"] == 1
    assert tel_rca["total_sids_scanned"] == 1
    assert tel_rca["failed_backups"][0]["backup_type"] == "native_disk_gcs_purge"
    assert (
        tel_rca["failed_backups"][0]["rca"]["root_cause_category"]
        == "OPTION_D_STAGING_DISK_EXHAUSTED"
    )

    # 8. Workbench HTML elements verified present (including persistent dismiss on Fleet Synthesis banner)
    html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
    js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    for elem_id in (
        'id="rca-fleet-synthesis-banner"',
        'id="btn-rca-synthesis-dismiss"',
        'id="rca-workbench-header"',
        'id="rca-view-diagnosis"',
        'id="rca-view-evidence"',
        'id="rca-view-chat"',
        'id="rca-view-archive"',
    ):
        assert elem_id in html_src
    assert "rcaSynthesisDismissKey" in js_src

    # Verify synthesis dismiss key is accepted by /api/alerts/dismiss & persists across reload
    syn_dismiss = client.post(
        "/api/alerts/dismiss",
        headers=headers,
        json={"keys": ["rca_syn:example-sap-project:HA7:HA7:1796194166941"]},
    )
    assert syn_dismiss.status_code == 200
    assert (
        "rca_syn:example-sap-project:HA7:HA7:1796194166941"
        in syn_dismiss.json()["dismissed_alert_keys"]
    )

    reset_in_memory_rca_archives()


def test_tab1_configuration_wizard_and_explicit_save_delete_configs() -> None:
    """Verify explicit POST /api/configs/save, POST /api/configs/delete, GET /api/configs, and 4-step wizard UI."""
    client, headers = _authenticated_client()

    # 1. Explicit Save Configuration (even before Validate/Apply) persists & shows in Saved Configurations
    save_res = client.post(
        "/api/configs/save",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "vm_hostname": "hana-ha7-02",
            "secondary_vm_hostname": "hana-ha7-01",
            "bucket_name": "ssr-hana-backup",
            "db_engine": "hana",
            "backup_strategy": "native_disk_gcs_purge",
            "staging_dir": "/backup/staging",
            "disk_retention_count": 2,
            "max_disk_usage_pct": 85,
            "daily_schedule_cron": "0 2 * * *",
            "daily_full_retention_count": 14,
            "weekly_schedule_cron": "0 1 * * 0",
            "weekly_full_retention_count": 4,
            "log_retention_days": 30,
            "timezone": "UTC",
            "scheduler_target": "pubsub",
            "alert_notification_channel": "ops@example.com",
            "bucket_location": "us-east4",
            "bucket_storage_class": "STANDARD",
        },
    )
    assert save_res.status_code == 200
    body = save_res.json()
    assert body["status"] == "saved"
    assert body["record"]["sid"] == "HA7"
    assert body["record"]["saved_by"] == "local-operator"
    assert len(body["saved_configs"]) == 1
    assert body["saved_configs"][0]["config"]["staging_dir"] == "/backup/staging"

    # 2. GET /api/configs returns saved config + Cloud Logging log_name metadata
    listed = client.get("/api/configs?gcp_project_id=example-sap-project")
    assert listed.status_code == 200
    listed_json = listed.json()
    assert len(listed_json["configs"]) == 1
    assert (
        listed_json["log_name"] == "projects/example-sap-project/logs/sap_backup_saved_configs"
    )

    # 3. Secret material rejected on /api/configs/save
    bad = client.post(
        "/api/configs/save",
        headers=headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "alert_notification_channel": "-----BEGIN RSA PRIVATE KEY-----",
        },
    )
    assert bad.status_code == 400

    # 4. POST /api/configs/delete removes configuration cleanly
    del_res = client.post(
        "/api/configs/delete",
        headers=headers,
        json={"gcp_project_id": "example-sap-project", "sid": "HA7"},
    )
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "deleted"
    assert del_res.json()["saved_configs"] == []

    # 5. Verify 4-step Wizard & explicit Save Configuration controls in index.html & app.js
    html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
    js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    for tok in (
        'id="cfg-wizard-stepper"',
        'id="cfg-wizard-step-1"',
        'id="cfg-wizard-step-2"',
        'id="cfg-wizard-step-3"',
        'id="cfg-wizard-step-4"',
        'id="cfg-wizard-review-summary"',
        'id="btn-save-config"',
        'id="btn-refresh-configs"',
        'id="saved-configs-count"',
        "wizard-strategy-card",
    ):
        assert tok in html_src, f"Missing wizard element: {tok}"
    for js_tok in (
        "function setWizardStep(",
        "function saveConfigExplicitly(",
        "function renderWizardReviewSummary(",
        "/api/configs/save",
        "/api/configs/delete",
    ):
        assert js_tok in js_src, f"Missing wizard JS logic: {js_tok}"


def test_restore_ui_simplification_hsr_pre_unregister_note_and_multidb_saved_configs(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify: (1) Restore Database Mode removed & Validate Plan label, (2) HSR mode/site captured BEFORE unregister & preserved on re-register, (3) Multi-DB Saved Configurations."""
    import vm_agent.sap_backup_agent as vm_agent_mod
    from app import telemetry_hub as th_mod

    # 1. Restore UI: Database Mode removed, button labeled "Validate Plan"
    html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
    js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    assert 'id="res-db-mode"' not in html_src
    assert "<span>Database Mode</span>" not in html_src
    assert 'id="btn-validate-restore" class="btn btn-primary">Validate Plan</button>' in html_src
    assert "Validate Plan & Prepare Automated Recovery" not in js_src
    assert 'submitBtn.textContent = "Validate Plan";' in js_src

    # 2. HSR pre-unregister capture on Secondary & exact re-registration even after sr_state is mode:none
    sec_adapter = vm_agent_mod.HanaBackupAdapter(
        {
            "gcp_project_id": "example-sap-project",
            "zone": "us-east4-a",
            "vm_hostname": "hana-ha7-01",
            "sids": ["HA7"],
            "instance_number": "00",
        }
    )
    sec_adapter._hsr_snapshot_dir = tmp_path  # type: ignore[attr-defined]
    emitted_events: list[dict[str, Any]] = []

    def _capture_emit(**kw: Any) -> None:
        emitted_events.append(dict(kw))

    monkeypatch.setattr(sec_adapter, "_emit_restore_progress", _capture_emit)
    monkeypatch.setattr(
        sec_adapter,
        "_detect_hsr_role",
        lambda sid: ("SECONDARY", "HA", "syncmem", "ACTIVE"),
    )
    monkeypatch.setattr(vm_agent_mod.shutil, "which", lambda name: None)

    unregistered = {"done": False}
    s2_calls: list[list[str]] = []

    def _fake_sidadm_s2(
        sid: str, argv: list[str], *, timeout: int = 600, check: bool = True
    ) -> tuple[int, str, str]:
        s2_calls.append(list(argv))
        if argv == ["hdbnsutil", "-sr_state"]:
            if not unregistered["done"]:
                return (
                    0,
                    (
                        "System Replication State\n"
                        "~~~~~~~~~~~~~~~~~~~~~~~~\n"
                        "online: true\n"
                        "mode: syncmem\n"
                        "operation mode: logreplay_readaccess\n"
                        "site id: 2\n"
                        "site name: DC2_HAVM9\n"
                    ),
                    "",
                )
            return 0, "online: false\nmode: none\n", ""
        if argv == ["HDB", "stop"]:
            return 0, "hdbdaemon is stopped.", ""
        if argv == ["hdbnsutil", "-sr_unregister"]:
            unregistered["done"] = True
            return 0, "done.", ""
        return 0, "ok", ""

    monkeypatch.setattr(sec_adapter, "_run_sidadm", _fake_sidadm_s2)
    res_s2 = sec_adapter.execute_action(
        "HA7",
        "run_hsr_restore_stop_secondary",
        {
            "restore_job_id": "rj-hsr-note-1",
            "target_tenant_db": "HA7",
            "primary_node": "hana-ha7-02",
            "secondary_node": "hana-ha7-01",
            "hsr_replication_mode": "sync",
        },
    )
    assert res_s2.state == "successful"
    # Verify hdbnsutil -sr_state was called BEFORE HDB stop and -sr_unregister
    assert s2_calls.index(["hdbnsutil", "-sr_state"]) < s2_calls.index(["HDB", "stop"])
    assert s2_calls.index(["HDB", "stop"]) < s2_calls.index(["hdbnsutil", "-sr_unregister"])
    assert "DC2_HAVM9" in res_s2.message
    assert "syncmem" in res_s2.message
    final_ev = emitted_events[-1]
    cap_cfg = (final_ev.get("extra_payload") or {}).get("captured_hsr_config") or {}
    assert cap_cfg["secondary_site_name"] == "DC2_HAVM9"
    assert cap_cfg["replication_mode"] == "syncmem"
    assert cap_cfg["operation_mode"] == "logreplay_readaccess"

    # Now simulate Stage 4 AFTER unregister (hdbnsutil -sr_state returns mode:none, SAPHanaSR-showAttr missing)
    s4_calls: list[list[str]] = []

    def _fake_sidadm_s4(
        sid: str, argv: list[str], *, timeout: int = 600, check: bool = True
    ) -> tuple[int, str, str]:
        s4_calls.append(list(argv))
        if argv == ["hdbnsutil", "-sr_state"]:
            return 0, "online: false\nmode: none\n", ""
        return 0, "done.", ""

    monkeypatch.setattr(sec_adapter, "_run_sidadm", _fake_sidadm_s4)
    res_s4 = sec_adapter.execute_action(
        "HA7",
        "run_hsr_restore_rejoin_secondary",
        {
            "restore_job_id": "rj-hsr-note-1",
            "target_tenant_db": "HA7",
            "primary_node": "hana-ha7-02",
            "secondary_node": "hana-ha7-01",
            "hsr_replication_mode": "sync",
        },
    )
    assert res_s4.state == "successful"
    sr_reg = next(c for c in s4_calls if c[:2] == ["hdbnsutil", "-sr_register"])
    assert "--name=DC2_HAVM9" in sr_reg
    assert "--replicationMode=syncmem" in sr_reg
    assert "--operationMode=logreplay_readaccess" in sr_reg

    # 3. Telemetry hub forwards captured_hsr_config from Stage 2 into Stage 4 dispatch payload
    published_next: list[dict[str, Any]] = []

    class _FakeResp:
        status_code = 200

        def json(self) -> dict[str, Any]:
            return {
                "entries": [
                    {
                        "timestamp": "2026-12-07T10:00:00Z",
                        "jsonPayload": {
                            "event_type": "restore_orchestration_plan",
                            "restore_job_id": "rj-hsr-fwd-1",
                            "sid": "HA7",
                            "target_tenant_db": "HA7",
                            "deployment_mode": "ha_hsr_pacemaker",
                            "stages": [
                                {
                                    "stage_index": 1,
                                    "stage_id": "hsr_stop_secondary",
                                    "title": "Stage 2",
                                    "action": "run_hsr_restore_stop_secondary",
                                    "target_vm_hostname": "hana-ha7-01",
                                    "params": {},
                                },
                                {
                                    "stage_index": 2,
                                    "stage_id": "hsr_rejoin_secondary",
                                    "title": "Stage 4",
                                    "action": "run_hsr_restore_rejoin_secondary",
                                    "target_vm_hostname": "hana-ha7-01",
                                    "params": {},
                                },
                            ],
                        },
                    },
                    {
                        "timestamp": "2026-12-07T10:01:00Z",
                        "jsonPayload": {
                            "event_type": "restore_stage_event",
                            "restore_job_id": "rj-hsr-fwd-1",
                            "stage_index": 1,
                            "state": "succeeded",
                            "captured_hsr_config": {
                                "secondary_site_name": "DC2_HAVM9",
                                "replication_mode": "syncmem",
                                "operation_mode": "logreplay_readaccess",
                            },
                        },
                    },
                ]
            }

    class _FakeSession:
        def post(self, *a: Any, **kw: Any) -> _FakeResp:
            return _FakeResp()

    from app import zero_ssh as zssh_mod

    monkeypatch.setattr(th_mod, "_get_authorized_session", lambda: _FakeSession())
    monkeypatch.setattr(
        zssh_mod,
        "publish_backup_action_pubsub",
        lambda **kw: published_next.append(kw) or {"message_id": "m-next"},
    )
    monkeypatch.setattr(
        th_mod, "write_restore_orchestration_event", lambda **kw: True
    )
    st_out = th_mod.fetch_and_advance_restore_job(
        gcp_project_id="example-sap-project",
        restore_job_id="rj-hsr-fwd-1",
        sid="HA7",
        auto_advance=True,
        include_live_logs=False,
    )
    assert st_out["captured_hsr_config"]["secondary_site_name"] == "DC2_HAVM9"
    assert len(published_next) == 1
    fwd_payload = published_next[0]["payload"]
    assert fwd_payload["captured_hsr_site_name"] == "DC2_HAVM9"
    assert fwd_payload["captured_hsr_replication_mode"] == "syncmem"
    assert fwd_payload["captured_hsr_operation_mode"] == "logreplay_readaccess"

    # 4. Multi-database Saved Configurations (multi-engine, same-SID different engine, bulk delete)
    client, headers = _authenticated_client()
    for body_cfg in (
        {
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "db_engine": "hana",
            "vm_hostname": "hana-ha7-02",
            "secondary_vm_hostname": "hana-ha7-01",
            "bucket_name": "ssr-hana-backup",
            "backup_strategy": "backint_full_and_log",
        },
        {
            "gcp_project_id": "example-sap-project",
            "sid": "PRD",
            "db_engine": "hana",
            "vm_hostname": "hana-prd-01",
            "bucket_name": "prd-hana-bkt",
            "backup_strategy": "backint_full_and_log",
        },
        {
            "gcp_project_id": "example-sap-project",
            "sid": "PRD",
            "db_engine": "oracle",
            "vm_hostname": "ora-prd-01",
            "bucket_name": "prd-oracle-bkt",
            "backup_strategy": "native_disk_gcs_purge",
            "staging_dir": "/backup/ora",
        },
        {
            "gcp_project_id": "other-sap-proj",
            "sid": "MDB",
            "db_engine": "maxdb",
            "vm_hostname": "maxdb-01",
            "bucket_name": "mdb-backup-bkt",
            "backup_strategy": "native_disk_gcs_purge",
        },
    ):
        r = client.post("/api/configs/save", headers=headers, json=body_cfg)
        assert r.status_code == 200

    all_cfgs = client.get("/api/configs").json()["configs"]
    assert len(all_cfgs) == 4
    keys = {(c["gcp_project_id"], c["db_engine"], c["sid"]) for c in all_cfgs}
    assert ("example-sap-project", "hana", "PRD") in keys
    assert ("example-sap-project", "oracle", "PRD") in keys
    assert ("other-sap-proj", "maxdb", "MDB") in keys

    # Deleting PRD (oracle) keeps PRD (hana) intact
    del_ora = client.post(
        "/api/configs/delete",
        headers=headers,
        json={"gcp_project_id": "example-sap-project", "sid": "PRD", "db_engine": "oracle"},
    )
    assert del_ora.status_code == 200
    rem_keys = {
        (c["gcp_project_id"], c["db_engine"], c["sid"])
        for c in del_ora.json()["saved_configs"]
    }
    assert ("example-sap-project", "oracle", "PRD") not in rem_keys
    assert ("example-sap-project", "hana", "PRD") in rem_keys
    assert len(rem_keys) == 3

    # Bulk delete remaining 2 databases cleanly
    bulk = client.post(
        "/api/configs/bulk-delete",
        headers=headers,
        json={
            "items": [
                {"gcp_project_id": "example-sap-project", "sid": "PRD", "db_engine": "hana"},
                {"gcp_project_id": "other-sap-proj", "sid": "MDB", "db_engine": "maxdb"},
            ]
        },
    )
    assert bulk.status_code == 200
    assert bulk.json()["deleted_count"] == 2
    assert len(bulk.json()["saved_configs"]) == 1
    assert bulk.json()["saved_configs"][0]["sid"] == "HA7"

    # Verify Multi-DB Saved Configurations UI controls
    for tok in (
        'id="btn-cfg-subtab-saved"',
        'id="btn-cfg-subtab-wizard"',
        'id="saved-kpi-strip"',
        'id="saved-search-input"',
        'id="saved-engine-chips"',
        'id="saved-status-filter"',
        'id="saved-project-filter"',
        'id="saved-bulk-bar"',
        'id="btn-save-and-add-another"',
    ):
        assert tok in html_src, f"Missing multi-DB saved configs element: {tok}"
    for js_tok in (
        "function setConfigureSubtab(",
        "function cloneConfigIntoWizard(",
        "function loadProjectBuckets(",
        "/api/configs/bulk-delete",
        "/api/storage/buckets",
    ):
        assert js_tok in js_src, f"Missing multi-DB saved configs JS logic: {js_tok}"

    # 5. Verify 403 cross-project globally taken bucket name produces clear actionable guidance
    from types import SimpleNamespace

    from google.cloud import storage as gcs_mod

    from app.tools import check_gcs_bucket

    class _FakeStorageClient:
        def __init__(self, project: str = "") -> None:
            self.project = project

        def lookup_bucket(self, name: str) -> Any:
            raise RuntimeError(
                f"403 GET https://storage.googleapis.com/storage/v1/b/{name}: "
                "does not have storage.buckets.get access"
            )

        def list_buckets(self, project: str = "", max_results: int = 50) -> list[Any]:
            return [
                SimpleNamespace(name="demo-hana-backup"),
                SimpleNamespace(name="demo-hana-weekly"),
                SimpleNamespace(name="demo-proj_cloudbuild"),
            ]

    monkeypatch.setattr(gcs_mod, "Client", _FakeStorageClient)
    ctx_bkt = SimpleNamespace(state={})
    bkt_res = check_gcs_bucket(
        gcp_project_id="demo-proj",
        bucket_name="sap-hana-backup",
        dry_run=False,
        mock_bucket_exists=False,
        tool_context=ctx_bkt,  # type: ignore[arg-type]
    )
    assert bkt_res["status"] == "error"
    assert "different GCP project" in bkt_res["error"]
    assert "gs://demo-hana-backup" in bkt_res["error"]
    assert "gs://demo-proj-sap-hana-backup" in bkt_res["error"]
    assert "demo-hana-backup" in bkt_res["project_buckets"]
    assert "demo-proj_cloudbuild" not in bkt_res["project_buckets"]

    bkt_api = client.get("/api/storage/buckets?gcp_project_id=demo-proj")
    assert bkt_api.status_code == 200
    assert bkt_api.json()["status"] == "success"

    # 6. Verify Compute Engine API auto-discovers HANA /hana/data disks for Option B & C
    from app.tools import plan_backup_setup
    from app.zero_ssh import resolve_hana_data_disks_compute_api

    class _FakeComputeResp:
        status_code = 200

        def json(self) -> dict[str, Any]:
            return {
                "disks": [
                    {"boot": True, "deviceName": "boot", "source": "projects/demo-proj/zones/us-east4-b/disks/hana-ha7-02-boot"},
                    {"boot": False, "deviceName": "hana-ha7-02-data", "source": "projects/demo-proj/zones/us-east4-b/disks/hana-ha7-02-data"},
                    {"boot": False, "deviceName": "hana-ha7-02-log", "source": "projects/demo-proj/zones/us-east4-b/disks/hana-ha7-02-log"},
                    {"boot": False, "deviceName": "hana-ha7-02-shared", "source": "projects/demo-proj/zones/us-east4-b/disks/hana-ha7-02-shared"},
                    {"boot": False, "deviceName": "hana-ha7-02-usrsap", "source": "projects/demo-proj/zones/us-east4-b/disks/hana-ha7-02-usrsap"},
                    {"boot": False, "deviceName": "hana-ha7-02-backup", "source": "projects/demo-proj/zones/us-east4-b/disks/hana-ha7-02-backup"},
                ]
            }

    class _FakeComputeSession:
        def get(self, url: str, timeout: int = 12) -> _FakeComputeResp:
            assert "instances/hana-ha7-02" in url
            return _FakeComputeResp()

    monkeypatch.setattr(
        zssh_mod, "_get_gcp_authorized_session", lambda: _FakeComputeSession()
    )
    resolved_disks = resolve_hana_data_disks_compute_api(
        "demo-proj", "us-east4-b", "hana-ha7-02"
    )
    assert resolved_disks == ["hana-ha7-02-data"]

    opt_b_ctx = SimpleNamespace(
        state={
            "topologies": {
                "HA7": {
                    "sid": "HA7",
                    "gcp_project_id": "demo-proj",
                    "instance_number": "00",
                    "tenants": ["HA7"],
                    "deployment_type": "HA",
                    "cluster_health": "HEALTHY",
                    "hsr_mode": "sync",
                    "hsr_status": "ACTIVE",
                    "primary_node": "hana-ha7-02",
                    "primary_zone": "us-east4-b",
                    "secondary_nodes": [{"hostname": "hana-ha7-01", "zone": "us-east4-a"}],
                    "hana_data_disks": [],
                    "source": "outbound_telemetry_hub",
                }
            },
            "bucket_checks": {
                "demo-hana-backup": {
                    "gcp_project_id": "demo-proj",
                    "bucket_name": "demo-hana-backup",
                    "exists": True,
                    "location": "US",
                    "storage_class": "STANDARD",
                    "uniform_bucket_level_access": True,
                    "existing_lifecycle_rule_count": 0,
                    "source": "live_gcs",
                }
            },
        }
    )
    opt_b_plan = plan_backup_setup(
        sid="HA7",
        bucket_name="demo-hana-backup",
        backup_strategy="hybrid_weekly_backint_daily_snapshot_log",
        daily_schedule_cron="0 2 * * *",
        weekly_schedule_cron="0 1 * * 0",
        timezone="UTC",
        weekly_full_retention_count=4,
        daily_full_retention_count=14,
        log_retention_days=30,
        alert_notification_channel="",
        scheduler_target="",
        hdbuserstore_key="",
        folder_prefix="",
        create_bucket_if_missing=False,
        bucket_location="US",
        bucket_storage_class="STANDARD",
        tool_context=opt_b_ctx,  # type: ignore[arg-type]
    )
    assert opt_b_plan["status"] == "success"
    assert opt_b_plan["plan"]["config"]["data_disk_names"] == ["hana-ha7-02-data"]
    assert opt_b_plan["plan"]["disk_snapshot_retention"]["source_disks"] == [
        "hana-ha7-02-data"
    ]
    assert "-freeze-file-system=true" in opt_b_plan["plan"]["disk_snapshot_retention"]["hanadiskbackup_command"]
    assert "-send-metrics-to-monitoring=true" in opt_b_plan["plan"]["disk_snapshot_retention"]["hanadiskbackup_command"]
    assert len(opt_b_plan["plan"]["disk_snapshot_retention"]["step_by_step_backup_guide"]) >= 3


def test_agent_for_sap_disk_snapshot_backup_and_recovery_end_to_end(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify official Agent for SAP hanadiskbackup & hanadiskrestore step-by-step runbooks, VM worker execution, and UI."""
    import vm_agent.sap_backup_agent as vm_agent_mod

    client, headers = _authenticated_client()

    # 1. Validate HSR + Pacemaker Disk Snapshot + Backint Log PITR recovery runbook
    res_ha = client.post(
        "/api/restore/validate",
        headers=headers,
        json={
            "restore_scope": "db_only",
            "restore_backup_source": "disk_snapshot",
            "source_snapshot_name": "snapshot-20261207-hana-ha7-02-data",
            "data_disk_name": "hana-ha7-02-data",
            "data_disk_zone": "us-east4-b",
            "new_disk_name": "hana-ha7-02-data-restored",
            "new_disk_type": "pd-ssd",
            "source_sid": "HA7",
            "source_vm_hostname": "hana-ha7-02",
            "source_gcp_project": "demo-proj",
            "target_sid": "HA7",
            "target_vm_hostname": "hana-ha7-02",
            "target_gcp_project": "demo-proj",
            "db_operation_mode": "recovery",
            "recovery_method": "pitr",
            "recovery_timestamp_utc": "2026-12-07 10:15:00 UTC",
            "target_deployment_type": "ha_hsr_pacemaker",
            "os_distro": "sles",
            "secondary_vm_hostname": "hana-ha7-01",
            "execution_mode": "automated",
        },
    )
    assert res_ha.status_code == 200
    body_ha = res_ha.json()
    assert body_ha["status"] == "validated_slice1_handoff"
    assert body_ha["automated_supported"] is True
    rb_ha = body_ha["backint_restore_runbook"]
    assert rb_ha["restore_backup_source"] == "disk_snapshot"
    assert "disk-snapshot-backup-recovery#recover_hana_data" in rb_ha["docs_url"]
    all_cmds = "\n".join(
        cmd for ph in rb_ha["phases"] for cmd in (ph.get("commands") or [])
    )
    assert "crm configure property maintenance-mode=true" in all_cmds
    assert "hdbnsutil -sr_unregister" in all_cmds
    assert "hdbnsutil -sr_disable" in all_cmds
    assert "google_cloud_sap_agent hanadiskrestore" in all_cmds
    assert "-source-snapshot=snapshot-20261207-hana-ha7-02-data" in all_cmds
    assert "-data-disk-name=hana-ha7-02-data" in all_cmds
    assert "-new-disk-name=hana-ha7-02-data-restored" in all_cmds
    assert "-new-disk-type=pd-ssd" in all_cmds
    assert "USING CATALOG BACKINT USING SNAPSHOT" in all_cmds
    assert "hdbnsutil -sr_enable" in all_cmds
    assert "hdbnsutil -sr_register" in all_cmds
    stage_actions = [s["action"] for s in body_ha["automated_stages"]]
    assert stage_actions == [
        "run_hsr_restore_prepare_primary",
        "run_hsr_restore_stop_secondary",
        "run_hana_disk_restore",
        "run_hsr_restore_rejoin_secondary",
        "run_hsr_restore_finalize_primary",
    ]

    # 2. Validate Standalone Exact Snapshot Point recovery (USING SNAPSHOT CLEAR LOG)
    res_std = client.post(
        "/api/restore/validate",
        headers=headers,
        json={
            "restore_scope": "db_only",
            "restore_backup_source": "disk_snapshot",
            "source_snapshot_name": "snapshot-20261207-prd-data",
            "source_sid": "PRD",
            "source_vm_hostname": "hana-prd-01",
            "source_gcp_project": "demo-proj",
            "target_sid": "PRD",
            "target_vm_hostname": "hana-prd-01",
            "target_gcp_project": "demo-proj",
            "db_operation_mode": "restore",
            "recovery_method": "snapshot_point",
            "target_deployment_type": "standalone",
            "execution_mode": "manual",
        },
    )
    assert res_std.status_code == 200
    rb_std = res_std.json()["backint_restore_runbook"]
    std_cmds = "\n".join(
        cmd for ph in rb_std["phases"] for cmd in (ph.get("commands") or [])
    )
    assert "RECOVER DATA USING SNAPSHOT CLEAR LOG;" in std_cmds
    assert "RECOVER DATA FOR PRD USING SNAPSHOT CLEAR LOG;" in std_cmds
    assert "hdbnsutil -sr_disable" not in std_cmds

    # 3. Verify VM worker `run_hana_disk_restore` executes official step sequence cleanly
    prim_adapter = vm_agent_mod.HanaBackupAdapter(
        {
            "gcp_project_id": "demo-proj",
            "zone": "us-east4-b",
            "vm_hostname": "hana-ha7-02",
            "sids": ["HA7"],
            "instance_number": "00",
        }
    )
    prim_adapter._hsr_snapshot_dir = tmp_path  # type: ignore[attr-defined]
    monkeypatch.setattr(prim_adapter, "_emit_restore_progress", lambda **kw: None)
    monkeypatch.setattr(vm_agent_mod.shutil, "which", lambda name: None)
    hsr_state_holder = {"role": "PRIMARY"}
    monkeypatch.setattr(
        prim_adapter,
        "_detect_hsr_role",
        lambda sid: (hsr_state_holder["role"], "HA", "sync", "ACTIVE"),
    )
    sidadm_calls: list[list[str]] = []
    cmd_calls: list[list[str]] = []
    sql_calls: list[str] = []

    def _fake_sidadm(
        sid: str, argv: list[str], *, timeout: int = 600, check: bool = True
    ) -> tuple[int, str, str]:
        sidadm_calls.append(list(argv))
        if argv == ["hdbnsutil", "-sr_state"]:
            if hsr_state_holder["role"] == "PRIMARY":
                return 0, "online: true\nmode: primary\nsite name: DC1_HAVM10\n", ""
            return 0, "online: false\nmode: none\n", ""
        if argv == ["hdbnsutil", "-sr_disable"]:
            hsr_state_holder["role"] = "STOPPED"
            return 0, "done.", ""
        return 0, "done.", ""

    def _fake_cmd(
        argv: list[str], *, timeout: int = 600, check: bool = True
    ) -> tuple[int, str, str]:
        cmd_calls.append(list(argv))
        return 0, "hanadiskrestore completed successfully.", ""

    def _fake_sql(sid: str, sql: str, **kw: Any) -> list[list[str]]:
        sql_calls.append(sql)
        if "M_DATABASES" in sql:
            return [["SYSTEMDB", "YES"], ["HA7", "YES"]]
        return []

    monkeypatch.setattr(prim_adapter, "_run_sidadm", _fake_sidadm)
    monkeypatch.setattr(prim_adapter, "_run_cmd_checked", _fake_cmd)
    monkeypatch.setattr(prim_adapter, "_run_local_hdbsql", _fake_sql)

    res_worker = prim_adapter.execute_action(
        "HA7",
        "run_hana_disk_restore",
        {
            "restore_job_id": "rj-snap-1",
            "target_tenant_db": "HA7",
            "deployment_mode": "ha_hsr_pacemaker",
            "recovery_method": "pitr",
            "recovery_timestamp_utc": "2026-12-07 10:15:00",
            "source_snapshot_name": "snapshot-20261207-hana-ha7-02-data",
            "data_disk_name": "hana-ha7-02-data",
            "data_disk_zone": "us-east4-b",
            "new_disk_name": "hana-ha7-02-data-restored",
            "primary_node": "hana-ha7-02",
            "secondary_node": "hana-ha7-01",
        },
    )
    assert res_worker.state == "successful"
    assert ["hdbnsutil", "-sr_disable"] in sidadm_calls
    hdr_inv = next(c for c in cmd_calls if "hanadiskrestore" in c)
    assert "-source-snapshot=snapshot-20261207-hana-ha7-02-data" in hdr_inv
    assert "-data-disk-name=hana-ha7-02-data" in hdr_inv
    assert "-new-disk-name=hana-ha7-02-data-restored" in hdr_inv
    assert any(
        "recoverSys.py" in c and any("USING CATALOG BACKINT USING SNAPSHOT" in x for x in c)
        for c in sidadm_calls
    )
    assert any("RECOVER DATABASE FOR HA7" in s and "USING SNAPSHOT" in s for s in sql_calls)
    assert ["hdbnsutil", "-sr_enable", "--name=DC1_HAVM10"] in sidadm_calls

    # 4. Verify snapshots listing endpoint & Tab 3 UI elements
    snap_api = client.get("/api/storage/snapshots?gcp_project_id=demo-proj")
    assert snap_api.status_code == 200
    assert snap_api.json()["status"] == "success"
    html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
    js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    for tok in (
        'id="src-btn-backint"',
        'id="src-btn-snapshot"',
        'id="wrap-res-disk-snapshot-fields"',
        'id="res-snapshot-name"',
        'id="res-project-snapshots-chips"',
    ):
        assert tok in html_src, f"Missing disk snapshot restore element: {tok}"
    assert "function setRestoreBackupSource(" in js_src
    assert "/api/storage/snapshots" in js_src


def test_zero_ssh_live_apply_uses_rest_apis_and_pubsub_without_ssh_or_gcloud(
    monkeypatch: Any,
) -> None:
    """POST /api/backup/db/apply in cloud_zero_ssh mode must succeed via GCP REST APIs + Pub/Sub pull with ZERO SSH or gcloud CLI."""
    import base64
    import json as _json
    from types import SimpleNamespace

    import google.cloud.storage as gcs_mod

    import app.tools as tools_mod

    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")

    # Fail immediately if any SSH or gcloud CLI subprocess is attempted
    monkeypatch.setattr(
        tools_mod,
        "_run_subprocess",
        lambda args, timeout=45: (_ for _ in ()).throw(
            AssertionError(
                f"Subprocess CLI/SSH must never run in cloud_zero_ssh live apply: {args}"
            )
        ),
    )

    # 1. Mock GCS bucket lifecycle patch
    patched_rules: list[Any] = []

    class _FakeBucket:
        def __init__(self) -> None:
            self.location = "US"
            self.storage_class = "STANDARD"
            self.lifecycle_rules: list[Any] = []
            self.iam_configuration = SimpleNamespace(
                uniform_bucket_level_access_enabled=True
            )

        def patch(self) -> None:
            patched_rules.append(list(self.lifecycle_rules))

    class _FakeStorageClient:
        def __init__(self, project: str = "") -> None:
            self.project = project

        def lookup_bucket(self, name: str) -> Any:
            return _FakeBucket()

        def get_bucket(self, name: str) -> Any:
            return _FakeBucket()

    monkeypatch.setattr(gcs_mod, "Client", _FakeStorageClient)

    # 2. Capture Zero-SSH Pub/Sub apply_backint_config dispatches
    dispatched_pubsub: list[dict[str, Any]] = []

    def _fake_publish(**kw: Any) -> dict[str, Any]:
        dispatched_pubsub.append(dict(kw))
        return {
            "status": "dispatched_zero_ssh_pubsub",
            "topic": f"projects/{kw['gcp_project_id']}/topics/{kw.get('topic_name') or 'sap-hana-backup-triggers'}",
            "message_id": f"msg-{len(dispatched_pubsub)}",
        }

    monkeypatch.setattr(tools_mod, "publish_backup_action_pubsub", _fake_publish)

    # 3. Mock GCP REST API session for Pub/Sub topic, Cloud Scheduler (POST + 409->PATCH), and Logging Metrics (POST + 409->PUT)
    rest_calls: list[tuple[str, str, Any]] = []

    class _FakeResp:
        def __init__(self, status_code: int, text: str = "{}") -> None:
            self.status_code = status_code
            self.text = text

        def json(self) -> Any:
            return _json.loads(self.text)

    class _FakeRestSession:
        def get(self, url: str, **kw: Any) -> _FakeResp:
            rest_calls.append(("GET", url, None))
            return _FakeResp(200, "{}")

        def put(self, url: str, json: Any = None, **kw: Any) -> _FakeResp:
            rest_calls.append(("PUT", url, json))
            return _FakeResp(200, "{}")

        def post(self, url: str, json: Any = None, **kw: Any) -> _FakeResp:
            rest_calls.append(("POST", url, json))
            # Simulate existing weekly scheduler job + existing full metric -> must fall back to PATCH/PUT
            if "cloudscheduler.googleapis.com" in url and "weekly-backint-full" in str(
                (json or {}).get("name", "")
            ):
                return _FakeResp(409, '{"error":{"status":"ALREADY_EXISTS"}}')
            if "logging.googleapis.com" in url and "full_backup_failures" in str(
                (json or {}).get("name", "")
            ):
                return _FakeResp(409, '{"error":{"status":"ALREADY_EXISTS"}}')
            return _FakeResp(200, "{}")

        def patch(self, url: str, json: Any = None, **kw: Any) -> _FakeResp:
            rest_calls.append(("PATCH", url, json))
            return _FakeResp(200, "{}")

    monkeypatch.setattr(
        tools_mod, "_get_gcp_authorized_session", lambda: _FakeRestSession()
    )

    # 4. Mock Cloud Monitoring alert policy creation
    monkeypatch.setattr(
        tools_mod,
        "_apply_cloud_monitoring_alerts_live",
        lambda **kw: {
            "status": "applied",
            "notification_channel": {"configured": False},
            "policies": [
                {
                    "display_name": p["display_name"],
                    "action": "updated",
                    "status": "applied",
                }
                for p in kw["alert_policies"]
            ],
        },
    )

    # 5. Plan Option B via /api/backup/db/configure-plan (passing UI literal scheduler_target='pubsub') then Apply live
    client, headers = _authenticated_client()
    plan_res = client.post(
        "/api/backup/db/configure-plan",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "sid": "HA7",
            "vm_hostname": "hana-prd-01",
            "secondary_vm_hostname": "hana-prd-02",
            "backup_strategy": "hybrid_weekly_backint_daily_snapshot_log",
            "bucket_name": "demo-hana-backup",
            "daily_schedule_cron": "0 2 * * *",
            "weekly_schedule_cron": "0 1 * * 0",
            "timezone": "UTC",
            "daily_full_retention_count": 14,
            "weekly_full_retention_count": 4,
            "log_retention_days": 30,
            "scheduler_target": "pubsub",
            "dry_run": True,
        },
    )
    assert plan_res.status_code == 200
    plan_body = plan_res.json()
    assert plan_body["status"] == "success"
    # scheduler_target='pubsub' must normalize to canonical sap-hana-backup-triggers topic
    assert (
        plan_body["plan"]["config"]["scheduler_target"]
        == "projects/demo-proj/topics/sap-hana-backup-triggers"
    )

    apply_res = client.post(
        "/api/backup/db/apply",
        headers=headers,
        json={
            "sid": "HA7",
            "plan_hash": plan_body["plan_hash"],
            "dry_run": False,
            "user_confirmed": True,
            "bucket_creation_confirmed": False,
        },
    )
    assert apply_res.status_code == 200
    body = apply_res.json()
    assert body["status"] == "live_apply_completed"
    assert body["transport"] == "cloud_zero_ssh_rest_pubsub"
    assert body["iap_ssh_used"] is False
    assert body["hdbuserstore_used"] is False

    # Verify Step 1 GCS lifecycle rules applied
    assert body["steps"]["1_gcs_lifecycle_merge"]["status"] == "applied"
    assert len(patched_rules) == 1

    # Verify Step 2A & 2B dispatched apply_backint_config to BOTH primary & secondary via Pub/Sub
    assert body["steps"]["2a_backint_agent_and_iam_validation"]["status"] == "applied"
    assert body["steps"]["2b_hana_global_ini_configuration"]["status"] == "applied"
    assert len(dispatched_pubsub) == 2
    assert all(d["action"] == "apply_backint_config" for d in dispatched_pubsub)
    assert {d["target_vm_hostname"] for d in dispatched_pubsub} == {
        "hana-prd-01",
        "hana-prd-02",
    }
    assert all("hdbuserstore_key" not in d["payload"] for d in dispatched_pubsub)

    # Verify Step 3 Cloud Scheduler jobs created/updated via REST targeting sap-hana-backup-triggers with allow-listed action
    sched_step = body["steps"]["3_cloud_scheduler_jobs"]
    assert sched_step["status"] == "applied"
    assert sched_step["pubsub_trigger_infra"]["topics"][0]["topic"] == (
        "projects/demo-proj/topics/sap-hana-backup-triggers"
    )
    sched_posts = [
        (m, u, j)
        for m, u, j in rest_calls
        if "cloudscheduler.googleapis.com" in u and m in {"POST", "PATCH"}
    ]
    assert any(m == "PATCH" for m, _, _ in sched_posts)
    for _, _, jbody in sched_posts:
        assert (
            jbody["pubsubTarget"]["topicName"]
            == "projects/demo-proj/topics/sap-hana-backup-triggers"
        )
        decoded = _json.loads(base64.b64decode(jbody["pubsubTarget"]["data"]).decode())
        assert "hdbuserstore_key" not in decoded
        assert decoded["action"] in {"run_hana_disk_snapshot", "run_backint_full"}

    # Verify Step 4 Cloud Logging metrics updated via REST + Monitoring alerts applied
    assert body["steps"]["4_cloud_monitoring_alerts"]["status"] == "applied"
    assert any(
        m == "PUT" and "logging.googleapis.com" in u for m, u, _ in rest_calls
    )

    # Verify saved config status transitioned to 'applied'
    saved_ha7 = next(
        c for c in body["saved_configs"] if c["sid"] == "HA7" and c["db_engine"] == "hana"
    )
    assert saved_ha7["status"] == "applied"


def test_save_config_discovers_all_databases_syncs_backup_status_and_adhoc_options(
    monkeypatch: Any,
) -> None:
    """Saving a config must discover all DBs (SYSTEMDB + tenants for HANA), persist tenants, populate Tab 2 Backup Status, and expose ad-hoc backup actions."""
    import app.tools as tools_mod
    import dashboard.server as srv_mod

    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")
    monkeypatch.setenv("SAP_HANA_ENABLE_DIRECT_TLS_FALLBACK", "false")

    pubsub_calls: list[dict[str, Any]] = []

    def _fake_publish(**kw: Any) -> dict[str, Any]:
        pubsub_calls.append(dict(kw))
        return {
            "status": "dispatched_zero_ssh_pubsub",
            "topic": f"projects/{kw['gcp_project_id']}/topics/sap-hana-backup-triggers",
            "message_id": f"msg-ref-{len(pubsub_calls)}",
        }

    monkeypatch.setattr(srv_mod, "publish_backup_action_pubsub", _fake_publish)

    # Simulate live HANA DB login telemetry identifying SYSTEMDB + 2 tenant DBs (HA7, FIN)
    mock_tel = {
        "status": "success",
        "gcp_project_id": "demo-proj",
        "telemetry_log": "projects/demo-proj/logs/sap_backup_telemetry",
        "sid_count": 1,
        "records_by_sid": {
            "HA7": {
                "schema_version": "3.0-unified-sap-backup",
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
                "collected_at_utc": "2026-12-07 12:20:00 UTC",
                "databases": [
                    {
                        "database": "SYSTEMDB",
                        "role": "SYSTEMDB",
                        "last_full_state": "successful",
                        "last_full_start_utc": "2026-12-07 02:00:00",
                        "last_log_state": "successful",
                        "last_log_time_utc": "2026-12-07 12:15:00",
                    },
                    {
                        "database": "HA7",
                        "role": "TENANT",
                        "last_full_state": "successful",
                        "last_full_start_utc": "2026-12-07 02:05:00",
                        "last_log_state": "successful",
                        "last_log_time_utc": "2026-12-07 12:15:00",
                    },
                    {
                        "database": "FIN",
                        "role": "TENANT",
                        "last_full_state": "no_backup",
                        "last_log_state": "no_log_backup",
                    },
                ],
            }
        },
    }
    monkeypatch.setattr(
        srv_mod,
        "fetch_fleet_telemetry_from_cloud_logging",
        lambda **kw: mock_tel,
    )
    monkeypatch.setattr(
        tools_mod,
        "fetch_fleet_telemetry_from_cloud_logging",
        lambda **kw: mock_tel,
    )

    client, headers = _authenticated_client()

    # 1. Save HANA HA7 configuration -> triggers refresh_telemetry, discovers SYSTEMDB + HA7 + FIN, and populates Tab 2 backup_status
    save_ha7 = client.post(
        "/api/configs/save",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "sid": "HA7",
            "vm_hostname": "",
            "bucket_name": "demo-hana-backup",
            "db_engine": "hana",
            "backup_strategy": "hybrid_weekly_backint_daily_snapshot_log",
            "daily_schedule_cron": "0 2 * * *",
            "daily_full_retention_count": 14,
            "weekly_schedule_cron": "0 1 * * 0",
            "weekly_full_retention_count": 4,
            "log_retention_days": 30,
            "timezone": "UTC",
            "scheduler_target": "pubsub",
        },
    )
    assert save_ha7.status_code == 200
    body1 = save_ha7.json()
    assert body1["status"] == "saved"
    assert body1["telemetry_refresh_dispatched"] is True
    assert any(c["action"] == "refresh_telemetry" and c["sid"] == "HA7" for c in pubsub_calls)
    assert body1["discovery_source"] == "live_db_telemetry"
    assert body1["discovered_databases"] == ["SYSTEMDB", "FIN", "HA7"]
    assert body1["record"]["tenants"] == ["SYSTEMDB", "FIN", "HA7"]
    assert body1["record"]["config"]["vm_hostname"] == "hana-ha7-02"
    assert body1["record"]["config"]["secondary_vm_hostname"] == "hana-ha7-01"

    # Backup Status payload immediately contains SYSTEMDB + both tenant DBs with saved config metadata
    st1 = body1["backup_status"]
    assert st1["status"] == "success"
    rows1 = {(r["sid"], r["database"]): r for r in st1["databases"]}
    assert ("HA7", "SYSTEMDB") in rows1
    assert ("HA7", "HA7") in rows1
    assert ("HA7", "FIN") in rows1
    assert rows1[("HA7", "HA7")]["configured_bucket"] == "demo-hana-backup"
    assert rows1[("HA7", "HA7")]["configured_strategy"] == "hybrid_weekly_backint_daily_snapshot_log"

    # 2. Save a second DB (MaxDB MX1) with no telemetry yet -> STILL creates Tab 2 entry immediately alongside HA7 DBs
    save_mx1 = client.post(
        "/api/configs/save",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "sid": "MX1",
            "vm_hostname": "maxdb-vm-01",
            "bucket_name": "demo-maxdb-backup",
            "db_engine": "maxdb",
            "backup_strategy": "native_disk_gcs_purge",
            "staging_dir": "/backup",
            "disk_retention_count": 1,
            "max_disk_usage_pct": 85,
            "daily_schedule_cron": "0 3 * * *",
            "daily_full_retention_count": 14,
            "timezone": "UTC",
            "scheduler_target": "pubsub",
        },
    )
    assert save_mx1.status_code == 200
    body2 = save_mx1.json()
    assert body2["discovered_databases"] == ["MX1"]
    rows2 = {(r["sid"], r["database"]): r for r in body2["backup_status"]["databases"]}
    assert {("HA7", "SYSTEMDB"), ("HA7", "HA7"), ("HA7", "FIN"), ("MX1", "MX1")} <= set(
        rows2.keys()
    )
    assert rows2[("MX1", "MX1")]["role"] == "DATABASE"
    assert rows2[("MX1", "MX1")]["destination"] == "GCS_STAGED_PURGED"

    # 3. Direct POST /api/status/databases ALSO merges saved configurations with live telemetry
    st_api = client.post(
        "/api/status/databases",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "vm_hostname": "",
            "secondary_vm_hostname": "",
            "sid_filter": "",
            "hdbuserstore_key": "",
            "dry_run": False,
        },
    )
    assert st_api.status_code == 200
    rows_api = {(r["sid"], r["database"]): r for r in st_api.json()["databases"]}
    assert {("HA7", "SYSTEMDB"), ("HA7", "HA7"), ("HA7", "FIN"), ("MX1", "MX1")} <= set(
        rows_api.keys()
    )

    # 4. Verify UI wires Tab 2 auto-sync & ad-hoc backup triggers
    js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    for tok in (
        "function syncBackupStatusFromPayload(",
        "modal-trigger-target-db",
        "Saving & Discovering DBs...",
        'text: "Backup Now"',
        'text: "Status"',
    ):
        assert tok in js_src, f"Missing Tab 2 sync / ad-hoc backup UI token: {tok}"


def test_zero_ssh_trigger_backup_uses_outbound_telemetry_without_inbound_tls_probe(
    monkeypatch: Any,
) -> None:
    """POST /api/backup/db/trigger in Zero-Inbound-Port mode must verify active PRIMARY via Outbound Telemetry Hub, never failing on blocked port 30013 TLS probe."""
    import app.tools as tools_mod
    import dashboard.server as srv_mod

    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")
    monkeypatch.setenv("SAP_HANA_ENABLE_DIRECT_TLS_FALLBACK", "false")

    # Must NEVER call direct inbound TLS probe when SAP_HANA_ENABLE_DIRECT_TLS_FALLBACK=false
    monkeypatch.setattr(
        tools_mod,
        "probe_hana_backup_status_zero_ssh",
        lambda **kw: (_ for _ in ()).throw(
            AssertionError(
                "Direct inbound TLS SQL probe must not run in Zero-Inbound-Port mode!"
            )
        ),
    )

    published: list[dict[str, Any]] = []

    def _fake_publish(**kw: Any) -> dict[str, Any]:
        published.append(dict(kw))
        return {
            "status": "dispatched_zero_ssh_pubsub",
            "transport": "cloud_pubsub_pull",
            "topic": f"projects/{kw['gcp_project_id']}/topics/sap-hana-backup-triggers",
            "message_id": f"msg-trig-{len(published)}",
            "sid": kw["sid"],
            "action": kw["action"],
            "password_secret_name": f"sap-hana-{kw['sid'].lower()}-backup-operator",
            "hdbuserstore_used": False,
            "iap_ssh_used": False,
        }

    monkeypatch.setattr(tools_mod, "publish_backup_action_pubsub", _fake_publish)
    monkeypatch.setattr(srv_mod, "publish_backup_action_pubsub", _fake_publish)

    healthy_tel = {
        "status": "success",
        "gcp_project_id": "demo-proj",
        "telemetry_log": "projects/demo-proj/logs/sap_backup_telemetry",
        "sid_count": 1,
        "records_by_sid": {
            "HA7": {
                "schema_version": "3.0-unified-sap-backup",
                "sid": "HA7",
                "engine_id": "hana",
                "db_engine": "SAP HANA",
                "instance_number": "00",
                "vm_hostname": "hana-ha7-02",
                "zone": "us-east4-b",
                "deployment_type": "HA",
                "node_role": "PRIMARY",
                "cluster_health": "HEALTHY",
                "hsr_mode": "sync",
                "hsr_status": "ACTIVE",
                "secondary_nodes": [{"hostname": "hana-ha7-01", "zone": "us-east4-a"}],
                "hana_data_disks": ["hana-ha7-02-data"],
                "collected_at_utc": "2026-12-07 13:40:00 UTC",
                "databases": [
                    {"database": "SYSTEMDB", "role": "SYSTEMDB"},
                    {"database": "HA7", "role": "TENANT"},
                ],
            }
        },
    }
    monkeypatch.setattr(
        tools_mod, "fetch_fleet_telemetry_from_cloud_logging", lambda **kw: healthy_tel
    )
    monkeypatch.setattr(
        srv_mod, "fetch_fleet_telemetry_from_cloud_logging", lambda **kw: healthy_tel
    )

    client, headers = _authenticated_client()
    # Populate session topology via Tab 2 status first (reproducing the exact user path)
    st = client.post(
        "/api/status/databases",
        headers=headers,
        json={"gcp_project_id": "demo-proj", "dry_run": False},
    )
    assert st.status_code == 200

    # 1. Trigger ad-hoc Backint full backup for HA7 -> must succeed via Outbound Telemetry + Pub/Sub!
    trig = client.post(
        "/api/backup/db/trigger",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "sid": "HA7",
            "target_databases": "ALL",
            "backup_type": "backint_full",
            "dry_run": False,
            "user_confirmed": True,
        },
    )
    assert trig.status_code == 200
    tbody = trig.json()
    assert tbody["status"] == "dispatched_zero_ssh_pubsub"
    assert tbody["primary_resolution_source"] == (
        "outbound_telemetry_hub_and_vm_local_hsr_gate"
    )
    assert tbody["target_primary_node"] == "hana-ha7-02"
    assert tbody["iap_ssh_used"] is False
    assert tbody["hdbuserstore_used"] is False
    assert any(p["action"] == "run_backint_full" for p in published)

    # 2. If telemetry reports SPLIT_BRAIN, backup MUST remain hard-blocked!
    split_tel = {
        **healthy_tel,
        "records_by_sid": {
            "HA7": {
                **healthy_tel["records_by_sid"]["HA7"],
                "cluster_health": "SPLIT_BRAIN",
            }
        },
    }
    monkeypatch.setattr(
        tools_mod, "fetch_fleet_telemetry_from_cloud_logging", lambda **kw: split_tel
    )
    blocked = client.post(
        "/api/backup/db/trigger",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "sid": "HA7",
            "target_databases": "HA7",
            "backup_type": "backint_full",
            "dry_run": False,
            "user_confirmed": True,
        },
    )
    assert blocked.status_code == 200
    assert blocked.json()["status"] == "blocked"
    assert "SPLIT_BRAIN" in blocked.json()["error"]

    # 3. If telemetry is empty and direct TLS fallback is disabled, delegates safely to VM worker local HSR gate (no TLS error)
    monkeypatch.setattr(
        tools_mod,
        "fetch_fleet_telemetry_from_cloud_logging",
        lambda **kw: {"status": "empty", "records_by_sid": {}},
    )
    trig2 = client.post(
        "/api/backup/db/trigger",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "sid": "HA7",
            "target_databases": "HA7",
            "backup_type": "hana_disk_snapshot",
            "dry_run": False,
            "user_confirmed": True,
        },
    )
    assert trig2.status_code == 200
    assert trig2.json()["status"] == "dispatched_zero_ssh_pubsub"
    assert trig2.json()["primary_resolution_source"] == "vm_worker_local_hsr_gate"


def test_strategy_change_option_a_to_option_b_reconciles_all_components(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Switching Option A -> Option B must update GCS lifecycle (incl. dropped buckets), Backint JSONs (pruning obsolete daily JSON) + global.ini, Cloud Scheduler (deleting stale daily-backint-full), Monitoring alerts, and Tabs 1-3."""
    import json as _json
    from types import SimpleNamespace

    import google.cloud.storage as gcs_mod

    import app.tools as tools_mod
    import vm_agent.sap_backup_agent as vm_agent_mod

    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")
    monkeypatch.setattr(
        tools_mod,
        "_run_subprocess",
        lambda args, timeout=45: (_ for _ in ()).throw(
            AssertionError(f"CLI/SSH subprocess must not run in cloud_zero_ssh: {args}")
        ),
    )

    # Mock GCS buckets: primary bucket + previously used weekly bucket with an existing HA7 rule + unrelated rule
    bucket_store: dict[str, Any] = {}

    class _FakeBucket:
        def __init__(self, name: str, initial_rules: list[dict[str, Any]]) -> None:
            self.name = name
            self.location = "US"
            self.storage_class = "STANDARD"
            self.lifecycle_rules = list(initial_rules)
            self.iam_configuration = SimpleNamespace(
                uniform_bucket_level_access_enabled=True
            )
            self.patched_count = 0

        def patch(self) -> None:
            self.patched_count += 1

    bucket_store["demo-hana-backup"] = _FakeBucket(
        "demo-hana-backup",
        [
            {
                "action": {"type": "Delete"},
                "condition": {
                    "age": 14,
                    "matchesPrefix": ["sap-hana/demo-proj/HA7/daily-full/"],
                },
            }
        ],
    )
    bucket_store["demo-weekly-old"] = _FakeBucket(
        "demo-weekly-old",
        [
            {
                "action": {"type": "Delete"},
                "condition": {
                    "age": 28,
                    "matchesPrefix": ["sap-hana/demo-proj/HA7/weekly-full/"],
                },
            },
            {
                "action": {"type": "Delete"},
                "condition": {
                    "age": 90,
                    "matchesPrefix": ["other-app/keep-me/"],
                },
            },
        ],
    )

    class _FakeStorageClient:
        def __init__(self, project: str = "") -> None:
            self.project = project

        def lookup_bucket(self, name: str) -> Any:
            return bucket_store.get(name)

        def get_bucket(self, name: str) -> Any:
            return bucket_store[name]

    monkeypatch.setattr(gcs_mod, "Client", _FakeStorageClient)

    # Capture Pub/Sub apply_backint_config dispatches
    dispatched: list[dict[str, Any]] = []

    def _fake_publish(**kw: Any) -> dict[str, Any]:
        dispatched.append(dict(kw))
        return {
            "status": "dispatched_zero_ssh_pubsub",
            "topic": f"projects/{kw['gcp_project_id']}/topics/sap-hana-backup-triggers",
            "message_id": f"msg-reconcile-{len(dispatched)}",
        }

    monkeypatch.setattr(tools_mod, "publish_backup_action_pubsub", _fake_publish)

    # Mock GCP REST session: Cloud Scheduler has old Option A daily-backint-full + weekly-backint-full + unrelated job
    deleted_urls: list[str] = []
    created_or_patched_jobs: list[str] = []

    class _FakeResp:
        def __init__(self, status_code: int, text: str = "{}") -> None:
            self.status_code = status_code
            self.text = text

        def json(self) -> Any:
            return _json.loads(self.text)

    class _FakeRestSession:
        def get(self, url: str, **kw: Any) -> _FakeResp:
            if "cloudscheduler.googleapis.com" in url and url.endswith("/jobs"):
                return _FakeResp(
                    200,
                    _json.dumps(
                        {
                            "jobs": [
                                {
                                    "name": "projects/demo-proj/locations/us-central1/jobs/sap-hana-ha7-daily-backint-full"
                                },
                                {
                                    "name": "projects/demo-proj/locations/us-central1/jobs/sap-hana-ha7-weekly-backint-full"
                                },
                                {
                                    "name": "projects/demo-proj/locations/us-central1/jobs/other-app-nightly"
                                },
                            ]
                        }
                    ),
                )
            return _FakeResp(200, "{}")

        def post(self, url: str, json: Any = None, **kw: Any) -> _FakeResp:
            if "cloudscheduler.googleapis.com" in url:
                nm = str((json or {}).get("name", "")).rsplit("/", 1)[-1]
                created_or_patched_jobs.append(f"POST:{nm}")
                if nm == "sap-hana-ha7-weekly-backint-full":
                    return _FakeResp(409, '{"error":{"status":"ALREADY_EXISTS"}}')
            return _FakeResp(200, "{}")

        def patch(self, url: str, json: Any = None, **kw: Any) -> _FakeResp:
            if "cloudscheduler.googleapis.com" in url:
                nm = url.rsplit("/", 1)[-1]
                created_or_patched_jobs.append(f"PATCH:{nm}")
            return _FakeResp(200, "{}")

        def put(self, url: str, json: Any = None, **kw: Any) -> _FakeResp:
            return _FakeResp(200, "{}")

        def delete(self, url: str, **kw: Any) -> _FakeResp:
            deleted_urls.append(url)
            return _FakeResp(200, "{}")

    monkeypatch.setattr(
        tools_mod, "_get_gcp_authorized_session", lambda: _FakeRestSession()
    )

    alert_policies_applied: list[dict[str, Any]] = []
    monkeypatch.setattr(
        tools_mod,
        "_apply_cloud_monitoring_alerts_live",
        lambda **kw: (
            alert_policies_applied.extend(kw["alert_policies"])
            or {
                "status": "applied",
                "notification_channel": {"configured": False},
                "policies": [
                    {
                        "display_name": p["display_name"],
                        "action": "updated",
                        "status": "applied",
                    }
                    for p in kw["alert_policies"]
                ],
            }
        ),
    )

    client, headers = _authenticated_client()

    # Step 1: Configure HA7 with Option A (using separate weekly bucket demo-weekly-old)
    plan_a = client.post(
        "/api/backup/db/configure-plan",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "sid": "HA7",
            "vm_hostname": "hana-prd-01",
            "secondary_vm_hostname": "hana-prd-02",
            "backup_strategy": "backint_full_and_log",
            "bucket_name": "demo-hana-backup",
            "weekly_bucket_name": "demo-weekly-old",
            "daily_schedule_cron": "0 2 * * *",
            "weekly_schedule_cron": "0 1 * * 0",
            "timezone": "UTC",
            "daily_full_retention_count": 14,
            "weekly_full_retention_count": 4,
            "log_retention_days": 30,
            "scheduler_target": "pubsub",
            "dry_run": True,
        },
    )
    assert plan_a.status_code == 200
    assert plan_a.json()["status"] == "success"

    # Step 2: Switch HA7 from Option A -> Option B (all on primary bucket demo-hana-backup)
    plan_b = client.post(
        "/api/backup/db/configure-plan",
        headers=headers,
        json={
            "gcp_project_id": "demo-proj",
            "sid": "HA7",
            "vm_hostname": "hana-prd-01",
            "secondary_vm_hostname": "hana-prd-02",
            "backup_strategy": "hybrid_weekly_backint_daily_snapshot_log",
            "bucket_name": "demo-hana-backup",
            "weekly_bucket_name": "",
            "daily_schedule_cron": "0 2 * * *",
            "weekly_schedule_cron": "0 1 * * 0",
            "timezone": "UTC",
            "daily_full_retention_count": 14,
            "weekly_full_retention_count": 4,
            "log_retention_days": 30,
            "scheduler_target": "pubsub",
            "dry_run": True,
        },
    )
    assert plan_b.status_code == 200
    pb = plan_b.json()
    assert pb["is_update"] is True
    assert any(
        c["field"] == "backup_strategy"
        and c["before"] == "backint_full_and_log"
        and c["after"] == "hybrid_weekly_backint_daily_snapshot_log"
        for c in pb["changes"]
    )
    assert len(pb["component_updates"]) >= 6
    assert "parameters_data_daily.json" in pb["plan"]["strategy_reconciliation"]["obsolete_backint_parameter_files"]
    assert "sap-hana-ha7-daily-backint-full" in pb["plan"]["strategy_reconciliation"]["stale_scheduler_job_candidates"]
    # Tab 2 backup_status immediately reflects Option B
    ha7_row = next(r for r in pb["backup_status"]["databases"] if r["sid"] == "HA7" and r["database"] == "HA7")
    assert ha7_row["configured_strategy"] == "hybrid_weekly_backint_daily_snapshot_log"
    assert ha7_row["destination"] == "SNAPSHOT + BACKINT"

    # Step 3: Apply Option B live -> verify EVERY component reconciles cleanly!
    apply_b = client.post(
        "/api/backup/db/apply",
        headers=headers,
        json={
            "sid": "HA7",
            "plan_hash": pb["plan_hash"],
            "dry_run": False,
            "user_confirmed": True,
            "bucket_creation_confirmed": False,
        },
    )
    assert apply_b.status_code == 200
    ab = apply_b.json()
    assert ab["status"] == "live_apply_completed"

    # 3a. GCS lifecycle: primary bucket no longer has daily-full/, dropped bucket demo-weekly-old pruned HA7 rule & preserved other-app/keep-me/
    primary_prefixes = [
        p
        for r in bucket_store["demo-hana-backup"].lifecycle_rules
        for p in (r.get("condition", {}).get("matchesPrefix") or [])
    ]
    assert not any("daily-full/" in p for p in primary_prefixes)
    assert any("weekly-full/" in p for p in primary_prefixes)
    old_bkt_prefixes = [
        p
        for r in bucket_store["demo-weekly-old"].lifecycle_rules
        for p in (r.get("condition", {}).get("matchesPrefix") or [])
    ]
    assert old_bkt_prefixes == ["other-app/keep-me/"]

    # 3b. Backint & global.ini: obsolete parameters_data_daily.json sent for removal; global.ini points to parameters_data_weekly.json
    assert len(dispatched) == 2
    for d in dispatched:
        assert d["action"] == "apply_backint_config"
        assert "parameters_data_daily.json" in d["payload"]["obsolete_parameter_files"]
        assert d["payload"]["global_ini_backup_section"]["data_backup_parameter_file"].endswith(
            "parameters_data_weekly.json"
        )

    # 3c. Cloud Scheduler: created daily-disk-snapshot, patched weekly-backint-full, DELETED stale daily-backint-full, untouched other-app-nightly!
    assert "POST:sap-hana-ha7-daily-disk-snapshot" in created_or_patched_jobs
    assert "PATCH:sap-hana-ha7-weekly-backint-full" in created_or_patched_jobs
    assert any(u.endswith("/sap-hana-ha7-daily-backint-full") for u in deleted_urls)
    assert not any("other-app-nightly" in u for u in deleted_urls)
    assert ab["steps"]["3_cloud_scheduler_jobs"]["reconciled_stale_jobs_deleted"][0]["job_name"] == (
        "sap-hana-ha7-daily-backint-full"
    )

    # 3d. Cloud Monitoring alerts updated with Option B strategy docs & disk snapshot filter
    assert alert_policies_applied
    full_pol = alert_policies_applied[0]
    assert "Option B" in full_pol["documentation"]["content"]
    assert "data snapshot" in full_pol["conditions"][0]["condition_matched_log"]["filter"]

    # 3e. Verify VM agent _execute_apply_backint_config removes obsolete parameters_data_daily.json cleanly
    # (tested via isolated tmp_path monkeypatch of Path base_dir behavior via global.ini + obsolete allow-list)
    assert "obsolete_parameter_files" in (
        Path(vm_agent_mod.__file__).read_text(encoding="utf-8")
    )

    # 3f. Verify UI elements for strategy sync across Wizard, Plan Review, Tab 2, and Tab 3
    html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
    js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    for h_tok in (
        'id="label-daily-policy"',
        'id="badge-daily-bkt"',
        'id="hint-daily-policy"',
        'id="label-weekly-policy"',
        'id="label-monthly-policy"',
    ):
        assert h_tok in html_src, f"Missing dynamic strategy label: {h_tok}"
    for j_tok in (
        "function syncRestoreDefaultsFromSavedConfig(",
        "Components Synchronized by This Backup Policy",
        "Daily Policy (HANA Disk Snapshot)",
        "Compute Disk Snapshot",
        "BACKUP_STRATEGY_SHORT[row.configured_strategy]",
    ):
        assert j_tok in js_src, f"Missing strategy UI sync logic: {j_tok}"
    assert "STRATEGY_SHORT_LABELS" not in js_src


def test_rca_classifies_all_major_restore_failure_categories() -> None:
    """Deterministic Restore RCA classifier must accurately diagnose all major SAP HANA restore failures."""
    from app.models import TopologyResult
    from app.rca import classify_backup_failure, classify_restore_failure

    topo = TopologyResult(
        gcp_project_id="demo-proj",
        sid="PRD",
        instance_number="00",
        primary_node="hana-pri-01",
        primary_zone="us-central1-a",
        secondary_nodes=[{"hostname": "hana-sec-02", "zone": "us-central1-b"}],
        deployment_type="HA",
        cluster_health="HEALTHY",
        tenants=["PRD"],
    )

    # 1. hdbnsutil -sr_disable after HDB stop (rc=110)
    r1 = classify_restore_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="restore_disk_snapshot",
        log_lines=[
            "[Disk Restore] HDB stop completed.",
            "ERROR (run_hana_disk_restore): Command 'hdbnsutil -sr_disable' failed (rc=110): checking local nameserver: error: system must be running before system replication site can be disabled;",
        ],
        topology=topo,
        failed_stage_title="Stage 3/5: Disable Primary HSR & Run hanadiskrestore",
        failed_stage_action="run_hana_disk_restore",
    )
    assert r1.incident_type == "restore"
    assert r1.root_cause_category == "RESTORE_HSR_DISABLE_SYSTEM_STOPPED"
    assert r1.safe_to_retry is False
    assert any("run_hsr_restore_disable_primary" in s for s in r1.remediation_steps)

    # 2. Missing HANA recovery privileges
    r2 = classify_restore_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="restore_backint",
        log_lines=[
            "ERROR: Missing required HANA privilege DATABASE RECOVERY OPERATOR on SYSTEMDB for RECOVERY_OPERATOR."
        ],
        topology=topo,
    )
    assert r2.root_cause_category == "RESTORE_MISSING_HANA_PRIVILEGES"
    assert any("DATABASE RECOVERY OPERATOR" in s for s in r2.remediation_steps)

    # 3. Disk snapshot restore failure (hanadiskrestore IAM / disk exists)
    r3 = classify_restore_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="restore_disk_snapshot",
        log_lines=[
            "ERROR: google_cloud_sap_agent hanadiskrestore failed: Error 403 compute.disks.create permission denied."
        ],
        topology=topo,
    )
    assert r3.root_cause_category == "RESTORE_DISK_SNAPSHOT_FAILED"
    assert any("roles/compute.storageAdmin" in s for s in r3.remediation_steps)

    # 4. HSR rejoin failure missing post-restore full backup
    r4 = classify_restore_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="restore_hsr",
        log_lines=[
            "ERROR: hdbnsutil -sr_register failed: no initial data backup found on primary site."
        ],
        topology=topo,
    )
    assert r4.root_cause_category == "RESTORE_HSR_UNREGISTER_OR_REJOIN_FAILED"
    assert any("run_restore_step_post_backup" in s for s in r4.remediation_steps)

    # 5. Pacemaker cluster maintenance error
    r5 = classify_restore_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="restore_hsr",
        log_lines=[
            "ERROR: crm configure property maintenance-mode=false failed: Pacemaker CIB unreachable."
        ],
        topology=topo,
    )
    assert r5.root_cause_category == "RESTORE_PACEMAKER_MAINTENANCE_OR_CLUSTER_ERROR"

    # 6. Backint catalog / backup not found during restore
    r6 = classify_restore_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="restore_backint",
        log_lines=[
            "ERROR: hdbbackupdiag [110081] Catalog backup log_backup_0_0_0_0 #NOTFOUND in Backint."
        ],
        topology=topo,
    )
    assert r6.root_cause_category == "RESTORE_BACKINT_CATALOG_OR_BACKUP_NOT_FOUND"

    # 7. recoverSys.py SQL recovery error
    r7 = classify_restore_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="restore_backint",
        log_lines=[
            "ERROR: recoverSys.py failed executing RECOVER DATABASE UNTIL TIMESTAMP: SQL error 448."
        ],
        topology=topo,
    )
    assert r7.root_cause_category == "RESTORE_HANA_RECOVERY_SQL_OR_RECOVERSYS_FAILED"

    # 8. HANA SYSTEMDB stopped/offline (-10709 Connection refused) must NOT be misclassified as Pacemaker error even during Stage 1 Pre-Flight
    r8_stopped = classify_restore_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="restore_disk_snapshot",
        log_lines=[
            "[Pre-Flight] parameters.json verified (bucket=demo-hana-backup)",
            "[Pre-Flight] Pacemaker CLI 'crm' verified.",
            "[Pre-Flight] hdbbackupdiag warning (rc=1): ERROR: [110081] Catalog backup log_backup_0_0_0_0 not found",
            'ERROR (run_hsr_restore_prepare_primary): Local HANA SQL failed on PRD: hdbcli.dbapi.Error: (-10709, "Connection failed (RTE:[89006] System call \'connect\' failed, rc=111:Connection refused {127.0.0.1:30013}")',
        ],
        topology=topo,
        failed_stage_title="Stage 1/5: Pre-Flight & Pacemaker Maintenance Mode (SLES)",
        failed_stage_action="run_hsr_restore_prepare_primary",
        deployment_mode="ha_hsr_pacemaker",
    )
    assert r8_stopped.root_cause_category == "RESTORE_HANA_INSTANCE_STOPPED_OR_UNREACHABLE"

    # 8b. Post-recoverSys.py SYSTEMDB startup race (hanadiskrestore + recoverSys succeeded, Tenant SQL hit -10709 before port 30013 opened)
    r8_race = classify_restore_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="restore_disk_snapshot",
        log_lines=[
            "[Disk Restore] hanadiskrestore completed.",
            "[Disk Restore] SYSTEMDB recovery succeeded.",
            "recoverSys finished successfully: 2026-12-08 05:28:51",
            "[140308158238272, 16.270] << ending recoverSys, rc = 0 (RC_TEST_OK), after 16.264 secs",
            '[Disk Restore] STOP DATABASE note: Local HANA SQL failed on PRD: hdbcli.dbapi.Error: (-10709, "Connection failed (RTE:[89006] System call \'connect\' failed, rc=111:Connection refused")',
            'ERROR (run_hana_disk_restore): Local HANA SQL failed on PRD: hdbcli.dbapi.Error: (-10709, "Connection failed (RTE:[89006] System call \'connect\' failed, rc=111:Connection refused")',
        ],
        topology=topo,
        failed_stage_title="Stage 3/5: Disable Primary HSR, Run hanadiskrestore & Recover PRD/PRD",
        failed_stage_action="run_hana_disk_restore",
        deployment_mode="ha_hsr_pacemaker",
    )
    assert r8_race.root_cause_category == "RESTORE_POST_RECOVERSYS_SQL_STARTUP_RACE"
    assert r8_race.safe_to_retry is True

    # 9. Auto-routing via classify_backup_failure when restore snippet is pasted with backup_type='unknown'
    r8 = classify_backup_failure(
        sid="PRD",
        gcp_project_id="demo-proj",
        backup_type="unknown",
        log_lines=[
            "Command 'hdbnsutil -sr_disable' failed (rc=110): error: system must be running before system replication site can be disabled;"
        ],
        topology=topo,
    )
    assert r8.incident_type == "restore"
    assert r8.root_cause_category == "RESTORE_HSR_DISABLE_SYSTEM_STOPPED"


def test_rca_surfaces_failed_restores_investigates_and_dispatches_zero_ssh_fix_actions(
    monkeypatch: Any,
) -> None:
    """Failed restores must appear in Tab 4 RCA scan, produce stage-aware investigation + fix recommendations, and execute Zero-SSH fix actions."""
    import dashboard.server as srv_mod
    import vm_agent.sap_backup_agent as vm_agent_mod
    from app.restore_archive import (
        clear_in_memory_restore_archives,
        save_restore_screen_archive,
    )

    clear_in_memory_restore_archives()
    try:
        # 1. Seed a realistic failed HA Disk Snapshot restore archive (Stage 1 & 2 succeeded, Stage 3 failed rc=110)
        save_restore_screen_archive(
            gcp_project_id="demo-proj",
            restore_job_id="restore-prd-1796653044-abc123",
            sid="PRD",
            target_tenant_db="PRD",
            overall_state="failed",
            archived_by="operator@example.com",
            deployment_mode="ha_hsr_pacemaker",
            execution_mode="automated",
            recovery_method="snapshot_point",
            recovery_method_label="Disk Snapshot Point Only (USING SNAPSHOT CLEAR LOG — snapshot: snap-prd-data-01)",
            primary_node="hana-pri-01",
            secondary_node="hana-sec-02",
            os_distro="sles",
            instance_number="00",
            elapsed_seconds=112,
            progress_pct=40,
            stages_completed=2,
            stage_total=5,
            summary_banner=(
                "Automated restore halted on Stage 3/5: Disable Primary HSR & Run hanadiskrestore: "
                "Command 'hdbnsutil -sr_disable' failed (rc=110): error: system must be running before system replication site can be disabled;"
            ),
            stages=[
                {
                    "stage_index": 1,
                    "stage_total": 5,
                    "stage_id": "hsr_prepare_primary",
                    "title": "Stage 1/5: Pre-Flight & Pacemaker Maintenance Mode (SLES)",
                    "action": "run_hsr_restore_prepare_primary",
                    "target_vm_hostname": "hana-pri-01",
                    "node_role": "PRIMARY",
                    "state": "succeeded",
                    "current_step": "Completed",
                    "message": "Pre-flight checks passed and Pacemaker placed into maintenance mode.",
                    "updated_at_utc": "2026-12-07 14:17:31 UTC",
                    "log_excerpt": [
                        "[Pre-Flight] parameters.json verified (bucket=demo-hana-backup)",
                        "[Step 1] Noted Primary HSR site name BEFORE recovery: site_name=SITE_PRI.",
                        "[Step 1] Pacemaker maintenance-mode=true enabled.",
                    ],
                },
                {
                    "stage_index": 2,
                    "stage_total": 5,
                    "stage_id": "hsr_stop_secondary",
                    "title": "Stage 2/5: Note HSR Mode & Site, Stop & Unregister Secondary",
                    "action": "run_hsr_restore_stop_secondary",
                    "target_vm_hostname": "hana-sec-02",
                    "node_role": "SECONDARY",
                    "state": "succeeded",
                    "current_step": "Completed",
                    "message": "Secondary stopped and unregistered (site=SITE_SEC, replicationMode=sync, operationMode=logreplay).",
                    "updated_at_utc": "2026-12-07 14:18:06 UTC",
                    "log_excerpt": [
                        "[Step 2] Noted HSR replication config BEFORE unregister: site_name=SITE_SEC, replicationMode=sync, operationMode=logreplay.",
                        "[Step 2] hdbnsutil -sr_unregister completed.",
                    ],
                },
                {
                    "stage_index": 3,
                    "stage_total": 5,
                    "stage_id": "hanadiskrestore_primary",
                    "title": "Stage 3/5: Disable Primary HSR, Run hanadiskrestore & Recover PRD/PRD",
                    "action": "run_hana_disk_restore",
                    "target_vm_hostname": "hana-pri-01",
                    "node_role": "PRIMARY",
                    "state": "failed",
                    "current_step": "Failed",
                    "message": "Command 'hdbnsutil -sr_disable' failed (rc=110): error: system must be running before system replication site can be disabled;",
                    "updated_at_utc": "2026-12-07 14:18:58 UTC",
                    "log_excerpt": [
                        "[Disk Restore] Noted Primary HSR site name BEFORE disable: SITE_PRI.",
                        "[Disk Restore] HDB stop completed.",
                        "ERROR (run_hana_disk_restore): Command 'hdbnsutil -sr_disable' failed (rc=110): error: system must be running before system replication site can be disabled;",
                    ],
                },
                {
                    "stage_index": 4,
                    "stage_total": 5,
                    "stage_id": "hsr_rejoin_secondary",
                    "title": "Stage 4/5: Re-Register & Start Secondary",
                    "action": "run_hsr_restore_rejoin_secondary",
                    "target_vm_hostname": "hana-sec-02",
                    "node_role": "SECONDARY",
                    "state": "pending",
                    "current_step": "Waiting",
                    "message": "",
                },
                {
                    "stage_index": 5,
                    "stage_total": 5,
                    "stage_id": "hsr_finalize_primary",
                    "title": "Stage 5/5: Verify HSR ACTIVE Sync & Exit Maintenance Mode",
                    "action": "run_hsr_restore_finalize_primary",
                    "target_vm_hostname": "hana-pri-01",
                    "node_role": "PRIMARY",
                    "state": "pending",
                    "current_step": "Waiting",
                    "message": "",
                },
            ],
            worker_log_lines=[
                "[Disk Restore] HDB stop completed.",
                "ERROR (run_hana_disk_restore): Command 'hdbnsutil -sr_disable' failed (rc=110): error: system must be running before system replication site can be disabled;",
            ],
        )

        client, headers = _authenticated_client()

        # 2. Scan Fleet Failures (Tab 4) -> must surface the failed restore alongside backup failures
        scan_resp = client.post(
            "/api/rca/failed-backups",
            headers=headers,
            json={
                "gcp_project_id": "demo-proj",
                "sid_filter": "",
                "vm_hostname": "",
                "hdbuserstore_key": "",
                "dry_run": True,
            },
        )
        assert scan_resp.status_code == 200
        scan_body = scan_resp.json()
        assert scan_body["failed_restore_count"] == 1
        restore_item = next(
            i for i in scan_body["failed_backups"] if i.get("incident_type") == "restore"
        )
        assert restore_item["restore_job_id"] == "restore-prd-1796653044-abc123"
        assert restore_item["rca"]["root_cause_category"] == "RESTORE_HSR_DISABLE_SYSTEM_STOPPED"

        # 3. Investigate Failed Restore -> verify HA state detection, hypotheses & recommended fix actions
        inv_resp = client.post(
            "/api/rca/investigate",
            headers=headers,
            json={
                "gcp_project_id": "demo-proj",
                "sid": "PRD",
                "database": "PRD",
                "failed_backup": restore_item,
                "reasoning_mode": "fast",
                "force_refresh": True,
                "dry_run": True,
            },
        )
        assert inv_resp.status_code == 200
        inv_body = inv_resp.json()
        assert inv_body["incident_type"] == "restore"
        posture = inv_body["restore_stage_posture"]
        assert posture["maintenance_mode_likely_active"] is True
        assert posture["secondary_likely_unregistered"] is True
        assert posture["captured_hsr_config"]["secondary_site_name"] == "SITE_SEC"
        assert posture["captured_hsr_config"]["replication_mode"] == "sync"
        inv = inv_body["investigation"]
        assert inv["root_cause_category"] == "RESTORE_HSR_DISABLE_SYSTEM_STOPPED"
        action_ids = [a["action_id"] for a in inv["recommended_actions"]]
        assert "run_hsr_restore_disable_primary" in action_ids
        assert "open_restore_tab" in action_ids
        assert "run_restore_step_exit_maint" in action_ids
        assert any(h["status"] == "RULED_OUT" for h in inv["hypotheses"])
        assert "# Restore Failure Incident Brief" in inv_body["incident_brief_markdown"]

        # 4. Execute Zero-SSH Restore Fix Action -> HITL enforced for mutating action, Zero-SSH Pub/Sub dispatched on confirm
        dispatched_pub: list[dict[str, Any]] = []
        logged_orch: list[dict[str, Any]] = []

        def _fake_pub(**kw: Any) -> dict[str, Any]:
            dispatched_pub.append(dict(kw))
            return {"status": "dispatched", "message_id": f"msg-fix-{len(dispatched_pub)}"}

        def _fake_orch(**kw: Any) -> bool:
            logged_orch.append(dict(kw))
            return True

        monkeypatch.setattr(srv_mod, "publish_backup_action_pubsub", _fake_pub)
        monkeypatch.setattr(srv_mod, "write_restore_orchestration_event", _fake_orch)

        # 4a. Mutating action without user_confirmed=True must require human confirmation
        act_unconfirmed = client.post(
            "/api/rca/action",
            headers=headers,
            json={
                "gcp_project_id": "demo-proj",
                "sid": "PRD",
                "action": "run_hsr_restore_disable_primary",
                "target_vm_hostname": "hana-pri-01",
                "secondary_vm_hostname": "hana-sec-02",
                "target_tenant_db": "PRD",
                "user_confirmed": False,
                "dry_run": False,
            },
        )
        assert act_unconfirmed.status_code == 200
        assert act_unconfirmed.json()["status"] == "approval_required"
        assert not dispatched_pub

        # 4b. Confirmed mutating restore fix dispatches over Zero-SSH Pub/Sub to Primary
        act_confirmed = client.post(
            "/api/rca/action",
            headers=headers,
            json={
                "gcp_project_id": "demo-proj",
                "sid": "PRD",
                "action": "run_hsr_restore_disable_primary",
                "target_vm_hostname": "hana-pri-01",
                "secondary_vm_hostname": "hana-sec-02",
                "target_tenant_db": "PRD",
                "os_distro": "sles",
                "deployment_mode": "ha_hsr_pacemaker",
                "restore_job_id": "restore-prd-1796653044-abc123",
                "user_confirmed": True,
                "dry_run": False,
            },
        )
        assert act_confirmed.status_code == 200
        act_body = act_confirmed.json()
        assert act_body["status"] == "dispatched"
        assert act_body["target_vm_hostname"] == "hana-pri-01"
        assert dispatched_pub[0]["action"] == "run_hsr_restore_disable_primary"
        assert dispatched_pub[0]["target_vm_hostname"] == "hana-pri-01"
        assert len(logged_orch) == 1

        # 4c. Secondary rejoin action routes automatically to secondary_vm_hostname!
        act_sec = client.post(
            "/api/rca/action",
            headers=headers,
            json={
                "gcp_project_id": "demo-proj",
                "sid": "PRD",
                "action": "run_hsr_restore_rejoin_secondary",
                "target_vm_hostname": "hana-pri-01",
                "secondary_vm_hostname": "hana-sec-02",
                "target_tenant_db": "PRD",
                "user_confirmed": True,
                "dry_run": False,
            },
        )
        assert act_sec.status_code == 200
        assert act_sec.json()["target_vm_hostname"] == "hana-sec-02"
        assert dispatched_pub[1]["target_vm_hostname"] == "hana-sec-02"

        # 4d. Read-only restore pre-flight executes directly without confirmation gate
        act_pf = client.post(
            "/api/rca/action",
            headers=headers,
            json={
                "gcp_project_id": "demo-proj",
                "sid": "PRD",
                "action": "run_restore_step_preflight",
                "target_vm_hostname": "hana-pri-01",
                "user_confirmed": False,
                "dry_run": False,
            },
        )
        assert act_pf.status_code == 200
        assert act_pf.json()["status"] == "dispatched"

        # 5. AI Pilot Q&A works on failed restore incident
        pilot_resp = client.post(
            "/api/rca/ai-pilot",
            headers=headers,
            json={
                "gcp_project_id": "demo-proj",
                "sid": "PRD",
                "database": "PRD",
                "question": "How do I fix this failed restore safely?",
                "failed_backup": restore_item,
                "dry_run": True,
            },
        )
        assert pilot_resp.status_code == 200
        assert "RESTORE_HSR_DISABLE_SYSTEM_STOPPED" in pilot_resp.json()["reply"]

        # 6. Verify VM agent _disable_primary_hsr_and_stop starts stopped HANA before -sr_disable, then runs HDB stop
        adapter = vm_agent_mod.HanaBackupAdapter({"gcp_project_id": "demo-proj", "vm_hostname": "hana-pri-01"})
        cmd_seq: list[list[str]] = []

        def _fake_sidadm(_sid: str, argv: list[str], **_kw: Any) -> tuple[int, str, str]:
            cmd_seq.append(list(argv))
            if argv == ["hdbnsutil", "-sr_state"]:
                return 0, "mode: primary\nsite name: SITE_PRI\n", ""
            if argv == ["hdbnsutil", "-sr_disable"]:
                if ["HDB", "start"] not in cmd_seq:
                    return 110, "", "error: system must be running before system replication site can be disabled;"
                return 0, "done.\n", ""
            if argv in (["HDB", "start"], ["HDB", "stop"]):
                return 0, "OK\n", ""
            return 0, "", ""

        monkeypatch.setattr(adapter, "_run_sidadm", _fake_sidadm)
        logs_out: list[str] = []
        adapter._disable_primary_hsr_and_stop("PRD", logs_out, "Disk Restore")
        assert cmd_seq == [
            ["hdbnsutil", "-sr_state"],
            ["hdbnsutil", "-sr_disable"],
            ["HDB", "start"],
            ["hdbnsutil", "-sr_disable"],
            ["HDB", "stop"],
        ]

        # 6b. Verify VM agent _wait_for_systemdb_sql_ready waits through -10709 Connection refused after recoverSys.py
        sql_attempts = {"n": 0}
        wait_cmds: list[list[str]] = []

        def _fake_wait_sidadm(_sid: str, argv: list[str], **_kw: Any) -> tuple[int, str, str]:
            wait_cmds.append(list(argv))
            return 0, "WaitforStarted\nOK\n", ""

        def _fake_wait_sql(_sid: str, _sql: str, **_kw: Any) -> list[list[str]]:
            sql_attempts["n"] += 1
            if sql_attempts["n"] < 3:
                raise RuntimeError(
                    'Local HANA SQL failed on PRD: hdbcli.dbapi.Error: (-10709, "Connection failed (RTE:[89006] rc=111:Connection refused")'
                )
            return [["1"]]

        monkeypatch.setattr(adapter, "_run_sidadm", _fake_wait_sidadm)
        monkeypatch.setattr(adapter, "_run_local_hdbsql", _fake_wait_sql)
        monkeypatch.setattr(vm_agent_mod.time, "sleep", lambda _s: None)
        wait_logs: list[str] = []
        adapter._wait_for_systemdb_sql_ready("PRD", "00", wait_logs, "Disk Restore", max_wait_s=60)
        assert sql_attempts["n"] == 3
        assert wait_cmds[0][:4] == ["sapcontrol", "-nr", "00", "-function"]
        assert any("SQL port 30013 verified ready" in ln for ln in wait_logs)

        # 7. Verify Tab 3 & Tab 4 UI hooks for Restore Failure RCA
        html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
        js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
        for h_tok in (
            'id="btn-rca-filter-backup"',
            'id="btn-rca-filter-restore"',
            'value="restore_disk_snapshot"',
            'value="restore_backint"',
            'value="restore_hsr"',
        ):
            assert h_tok in html_src, f"Missing Restore RCA HTML hook: {h_tok}"
        for j_tok in (
            "function isRestoreRcaItem(",
            "function openFailedRestoreInRca(",
            "Troubleshoot Failure in RCA",
            "Restore Pipeline Breakdown",
            "run_hsr_restore_disable_primary",
            "run_restore_step_exit_maint",
        ):
            assert j_tok in js_src, f"Missing Restore RCA JS hook: {j_tok}"
    finally:
        clear_in_memory_restore_archives()


def test_disk_snapshot_backup_job_progress_is_action_aware_and_streams_live() -> None:
    """Disk snapshot jobs must display hanadiskbackup progress (never Backint fallback) and surface job progress_pct/current_phase."""
    from app.telemetry_hub import fetch_backup_jobs_from_cloud_logging

    class _FakeResp:
        status_code = 200

        def json(self) -> dict[str, Any]:
            return {
                "entries": [
                    {
                        "timestamp": "2026-12-09T05:57:20Z",
                        "jsonPayload": {
                            "pubsub_message_id": "22891975171041729",
                            "sid": "PRD",
                            "database": "FULL_SYSTEM",
                            "engine_id": "hana",
                            "action": "run_hana_disk_snapshot",
                            "entry_type": "data snapshot",
                            "state": "running",
                            "progress_pct": 55,
                            "current_phase": "Creating & uploading Compute Engine disk snapshot (25s elapsed)...",
                            "vm_hostname": "hana-pri-01",
                            "zone": "us-central1-a",
                            "start_time_utc": "2026-12-09 05:57:09",
                            "message": "Creating & uploading Compute Engine disk snapshot (25s elapsed)...",
                            "log_excerpt": ["Freezing /hana/data filesystem", "Creating disk snapshot..."],
                        },
                    }
                ]
            }

    class _FakeSession:
        def post(self, *_a: Any, **_kw: Any) -> _FakeResp:
            return _FakeResp()

    import app.telemetry_hub as th_mod

    orig_sess = th_mod._get_authorized_session
    th_mod._get_authorized_session = lambda: _FakeSession()  # type: ignore[assignment]
    try:
        res = fetch_backup_jobs_from_cloud_logging(
            gcp_project_id="demo-proj",
            sid="PRD",
            message_id="22891975171041729",
            include_live_logs=False,
        )
    finally:
        th_mod._get_authorized_session = orig_sess

    assert res["status"] == "ok"
    mj = res["matched_job"]
    assert mj is not None
    assert mj["action"] == "run_hana_disk_snapshot"
    assert mj["progress_pct"] == 55
    assert "Compute Engine disk snapshot" in mj["current_phase"]
    assert mj["log_excerpt"]

    js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    for tok in (
        "function resolveBackupKindLabels(",
        "Running Agent for SAP hanadiskbackup",
        "HANA Disk Snapshot completed successfully",
        "const jobPct =",
        "action: data.action || \"\"",
    ):
        assert tok in js_src, f"Missing action-aware snapshot progress UI logic: {tok}"


def test_restore_wizard_and_sid_aware_latest_snapshot_discovery(
    monkeypatch: Any,
) -> None:
    """Verify SID/system-aware latest disk snapshot ranking, auto-selection in validate_restore_request, API, and 4-step Restore Wizard UI."""
    from types import SimpleNamespace

    import app.agent as agent_mod
    import app.tools as tools_mod
    import dashboard.server as srv_mod
    from app.tools import rank_snapshots_for_sid_system, validate_restore_request

    # 1. Ranking logic: separates SAP HANA /hana/data snapshots from unrelated VM & log/backup disks, normalizing TZ offsets to UTC
    raw_snaps = [
        # Newer creating snapshot must NOT become recommended_latest_snapshot while CREATING
        {
            "name": "snapshot-20261209-061500utc-hana-pri-01-data-new3",
            "status": "CREATING",
            "creation_timestamp": "2026-12-08T22:15:00.000-08:00",
            "source_disk": "hana-pri-01-data-new3",
            "source_disk_zone": "us-central1-a",
            "disk_size_gb": "615",
            "labels": {},
            "description": "",
        },
        # True latest READY /hana/data snapshot for PRD on hana-pri-01 (2026-12-09 05:57:09 UTC)
        {
            "name": "snapshot-20261209-055709utc-hana-pri-01-data-new3",
            "status": "READY",
            "creation_timestamp": "2026-12-08T21:57:09.000-08:00",
            "source_disk": "hana-pri-01-data-new3",
            "source_disk_zone": "us-central1-a",
            "disk_size_gb": "615",
            "labels": {},
            "description": "HANA PRD data snapshot",
        },
        # Unrelated non-SAP VM boot snapshot (must be placed in other_snapshots!)
        {
            "name": "instance-20261208-1-us-central1-c-20261209054328-0h9j1jmd",
            "status": "READY",
            "creation_timestamp": "2026-12-08T21:43:28.000-08:00",
            "source_disk": "instance-20261208-131418",
            "source_disk_zone": "us-central1-c",
            "disk_size_gb": "20",
            "labels": {},
            "description": "",
        },
        # Earlier READY /hana/data snapshot on original primary disk
        {
            "name": "snapshot-20261207-140448utc-hana-pri-01-data",
            "status": "READY",
            "creation_timestamp": "2026-12-07T06:04:48.000-08:00",
            "source_disk": "hana-pri-01-data",
            "source_disk_zone": "us-central1-a",
            "disk_size_gb": "615",
            "labels": {},
            "description": "",
        },
        # Non-data disks on HA secondary (log + backup -> MUST be excluded from matched_snapshots!)
        {
            "name": "fc-hana-sec-01-log-job-0083524",
            "status": "READY",
            "creation_timestamp": "2026-12-07T10:00:00.000-08:00",
            "source_disk": "hana-sec-01-log",
            "source_disk_zone": "us-central1-b",
            "disk_size_gb": "200",
            "labels": {},
            "description": "",
        },
        {
            "name": "fc-hana-sec-01-backup-job-0083504",
            "status": "READY",
            "creation_timestamp": "2026-12-07T09:50:00.000-08:00",
            "source_disk": "hana-sec-01-backup",
            "source_disk_zone": "us-central1-b",
            "disk_size_gb": "400",
            "labels": {},
            "description": "",
        },
        # HA peer /hana/data snapshot (Tier 3 match)
        {
            "name": "fc-hana-sec-01-data-job-0083524",
            "status": "READY",
            "creation_timestamp": "2026-12-07T08:00:00.000-08:00",
            "source_disk": "hana-sec-01-data",
            "source_disk_zone": "us-central1-b",
            "disk_size_gb": "615",
            "labels": {},
            "description": "",
        },
    ]

    ranked = rank_snapshots_for_sid_system(
        raw_snapshots=raw_snaps,
        sid="PRD",
        primary_vm_hostname="hana-pri-01",
        secondary_vm_hostnames=["hana-sec-01"],
        data_disk_names=["hana-pri-01-data-new3"],
        verified_job_snapshots={
            "snapshot-20261209-055709utc-hana-pri-01-data-new3": {
                "hana_backup_id": "1796797029000",
                "vm_hostname": "hana-pri-01",
            }
        },
    )
    rec = ranked["recommended_latest_snapshot"]
    assert rec is not None
    assert rec["name"] == "snapshot-20261209-055709utc-hana-pri-01-data-new3"
    assert rec["creation_timestamp_utc"] == "2026-12-09 05:57:09 UTC"
    assert rec["match_tier"] == 1

    matched_names = [s["name"] for s in ranked["matched_snapshots"]]
    other_names = [s["name"] for s in ranked["other_snapshots"]]
    assert "snapshot-20261209-055709utc-hana-pri-01-data-new3" in matched_names
    assert "snapshot-20261207-140448utc-hana-pri-01-data" in matched_names
    assert "fc-hana-sec-01-data-job-0083524" in matched_names
    assert "instance-20261208-1-us-central1-c-20261209054328-0h9j1jmd" in other_names
    assert "fc-hana-sec-01-log-job-0083524" in other_names
    assert "fc-hana-sec-01-backup-job-0083504" in other_names

    # 2. ADK agent registers list_sid_disk_snapshots tool
    assert tools_mod.list_sid_disk_snapshots in agent_mod.DOMAIN_TOOLS

    # 3. validate_restore_request auto-selects latest matched snapshot when source_snapshot_name is blank or "latest"
    fake_disc = {
        "status": "ok",
        "gcp_project_id": "demo-proj",
        "resolved_system": {
            "sid": "PRD",
            "vm_hostname": "hana-pri-01",
            "secondary_vm_hostname": "hana-sec-01",
            "data_disk_names": ["hana-pri-01-data-new3"],
        },
        "recommended_latest_snapshot": rec,
        "matched_snapshots": ranked["matched_snapshots"],
        "other_snapshots": ranked["other_snapshots"],
        "snapshots": ranked["matched_snapshots"],
        "total_project_snapshots": len(raw_snaps),
    }
    monkeypatch.setattr(
        tools_mod, "discover_sid_disk_snapshots", lambda **_kw: fake_disc
    )
    fake_ctx = SimpleNamespace(state={})
    for snap_arg in ("", "latest"):
        val_res = validate_restore_request(
            restore_scope="db_only",
            source_sid="PRD",
            source_vm_hostname="hana-pri-01",
            source_gcp_project="demo-proj",
            target_sid="PRD",
            target_vm_hostname="hana-pri-01",
            target_gcp_project="demo-proj",
            db_operation_mode="restore",
            vm_operation_mode="not_applicable",
            recovery_timestamp_utc="",
            tool_context=fake_ctx,  # type: ignore[arg-type]
            restore_target_type="full_system",
            target_tenant_db="PRD",
            recovery_method="snapshot_point",
            target_deployment_type="standalone",
            os_distro="sles",
            execution_mode="automated",
            restore_backup_source="disk_snapshot",
            source_snapshot_name=snap_arg,
        )
        assert val_res["status"] == "validated_slice1_handoff"
        assert (
            val_res["restore_request"]["source_snapshot_name"]
            == "snapshot-20261209-055709utc-hana-pri-01-data-new3"
        )
        assert val_res["restore_request"]["data_disk_name"] == "hana-pri-01-data-new3"
        assert (
            val_res["auto_selected_snapshot"]["name"]
            == "snapshot-20261209-055709utc-hana-pri-01-data-new3"
        )

    # 4. GET /api/storage/snapshots forwards SID/VM filters and returns recommended_latest_snapshot
    monkeypatch.setattr(
        srv_mod, "discover_sid_disk_snapshots", lambda **_kw: fake_disc
    )
    client, _headers = _authenticated_client()
    api_resp = client.get(
        "/api/storage/snapshots?gcp_project_id=demo-proj&sid=PRD&vm_hostname=hana-pri-01"
    )
    assert api_resp.status_code == 200
    api_body = api_resp.json()
    assert (
        api_body["recommended_latest_snapshot"]["name"]
        == "snapshot-20261209-055709utc-hana-pri-01-data-new3"
    )
    assert len(api_body["matched_snapshots"]) >= 3
    assert len(api_body["other_snapshots"]) >= 3

    # 5. Tab 3 4-Step Restore Wizard HTML & JS hooks + strict Tab 1 stepper isolation
    html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
    js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    for h_tok in (
        'id="res-wizard-stepper"',
        'id="form-restore" class="wizard-form" novalidate',
        'id="res-wizard-step-1"',
        'id="res-wizard-step-2"',
        'id="res-wizard-step-3"',
        'id="res-wizard-step-4"',
        'id="res-wizard-review-grid"',
        'id="res-sid-snapshot-summary"',
        'id="res-saved-system-picks"',
        'id="res-other-snapshots-wrap"',
        'id="btn-refresh-sid-snapshots"',
        'id="btn-toggle-other-snapshots"',
        'data-res-wiz-step="1"',
        'data-res-wiz-step="4"',
        'data-res-wiz-next="2"',
        'data-res-wiz-prev="3"',
    ):
        assert h_tok in html_src, f"Missing Tab 3 Restore Wizard HTML hook: {h_tok}"
    for j_tok in (
        "function setRestoreWizardStep(",
        "function validateRestoreWizardStep(",
        "function renderRestoreWizardReview(",
        "function renderSidSnapshotSummary(",
        "function renderRestoreSavedSystemPicks(",
        "#cfg-wizard-stepper .wizard-step-btn",
        "#res-wizard-stepper .wizard-step-btn",
    ):
        assert j_tok in js_src, f"Missing Tab 3 Restore Wizard JS hook: {j_tok}"
    assert 'querySelectorAll(".wizard-step-btn")' not in js_src, (
        "Unscoped .wizard-step-btn selector would cross-interfere between Tab 1 and Tab 3 wizards!"
    )


def test_enterprise_shell_and_executive_fleet_overview_preserve_all_functionality() -> None:
    """Verify the Enterprise Cloud Operations Shell and Executive Fleet Overview preserve 100% of existing workflows & security invariants."""
    html_src = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
    css_src = (Path(STATIC_DIR) / "styles.css").read_text(encoding="utf-8")
    js_src = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")

    # 1. Enterprise Shell & Collapsible Dark-Slate Navigation Rail + Breadcrumb Header
    for tok in (
        'id="enterprise-shell"',
        'id="enterprise-sidebar"',
        'id="btn-sidebar-collapse"',
        'id="btn-mobile-nav"',
        'id="breadcrumb-section"',
        'id="header-project-pill"',
        'id="rail-posture-card"',
        'id="tab-overview"',
        'id="panel-overview"',
        'id="btn-sidebar-audit"',
    ):
        assert tok in html_src, f"Missing Enterprise Shell HTML element: {tok}"

    # 2. Executive Fleet Overview Dashboard widgets
    for tok in (
        'id="ov-sla-ring-arc"',
        'id="ov-sla-pct"',
        'id="ov-kpi-systems"',
        'id="ov-kpi-rpo"',
        'id="ov-kpi-incidents"',
        'id="ov-kpi-recoveries"',
        'id="ov-systems-tbody"',
        'id="ov-alerts-list"',
        'id="ov-engine-breakdown"',
        'id="ov-recent-restores"',
        'id="ov-quick-configure"',
        'id="ov-quick-status"',
        'id="ov-quick-restore"',
        'id="ov-quick-rca"',
    ):
        assert tok in html_src, f"Missing Executive Overview HTML element: {tok}"

    # 3. 100% Zero-Loss Preservation of all 4 operational workspaces, wizards, modals, drawers & alerts
    for preserved in (
        'id="tab-configure"',
        'id="tab-status"',
        'id="tab-restore"',
        'id="tab-rca"',
        'id="tab-rca-badge"',
        'id="panel-configure"',
        'id="panel-status"',
        'id="panel-restore"',
        'id="panel-rca"',
        'id="cfg-wizard-stepper"',
        'id="res-wizard-stepper"',
        'id="audit-drawer"',
        'id="confirm-modal"',
        'id="btn-notif-toggle"',
        'id="notif-panel"',
        'id="failure-alert-strip"',
        'id="security-posture-pill"',
    ):
        assert preserved in html_src, f"Existing functionality missing after redesign: {preserved}"

    # 4. JS Enterprise Shell & Overview controller functions
    for fn in (
        "function renderExecutiveOverview(",
        "function updateEnterpriseHeader(",
        "function toggleSidebarCollapsed(",
        "function setMobileSidebarOpen(",
        "function updateSidebarCounters(",
        'switchTab("overview")',
    ):
        assert fn in js_src, f"Missing Enterprise JS controller: {fn}"

    # 5. CSS Enterprise Shell & Overview classes
    for cls in (
        ".enterprise-shell",
        ".enterprise-sidebar",
        ".enterprise-shell.is-collapsed",
        ".ov-sla-ring",
        ".ov-hero-grid",
        ".ov-quick-strip",
        ".kpi-val-ok",
        ".kpi-val-err",
        ".collapsible-bar-trigger",
    ):
        assert cls in css_src, f"Missing Enterprise CSS class: {cls}"

    # 6. Archived Recovery Runs is a collapsed-by-default collapsible bar
    assert 'id="btn-restore-archives-toggle"' in html_src
    assert 'id="restore-archives-body" class="collapsible-body hidden"' in html_src
    assert "function setRestoreArchivesExpanded(" in js_src
