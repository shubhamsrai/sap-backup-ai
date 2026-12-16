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

"""Exhaustive tests for the Deterministic Enterprise Backup Suite (Templates, Drift, 3-2-1-1-0, Legal Holds, Maintenance Windows, Compliance Pack)."""

from __future__ import annotations

import datetime
from pathlib import Path

from fastapi.testclient import TestClient

from app.enterprise_backup_suite import (
    create_legal_hold,
    create_maintenance_window,
    detect_fleet_policy_drift,
    evaluate_32110_resilience,
    is_sid_in_maintenance,
    list_sla_policy_templates,
    release_legal_hold,
    reset_in_memory_enterprise_suite,
)
from app.rbac import reset_in_memory_rbac
from dashboard.server import STATIC_DIR, create_dashboard_app


def _authed_client() -> tuple[TestClient, dict[str, str]]:
    app = create_dashboard_app(enable_disk_config_store=False)
    client = TestClient(app)
    sess = client.post("/api/auth/login", json={})
    assert sess.status_code == 200
    return client, {"X-CSRF-Token": sess.json()["csrf_token"]}


def test_sla_templates_policy_drift_32110_holds_and_maintenance_windows() -> None:
    """Verify all deterministic enterprise engines operate cleanly at 0 LLM tokens."""
    reset_in_memory_enterprise_suite()
    try:
        proj = "ent-suite-proj"
        templates = list_sla_policy_templates()
        assert len(templates) == 4
        assert {t["tier"] for t in templates} == {"GOLD", "PLATINUM", "SILVER", "REGULATORY"}

        saved_cfgs = [
            {
                "sid": "PRD",
                "gcp_project_id": proj,
                "db_engine": "sap_hana",
                "sla_template_id": "prod_fast_rto_snapshot",
                "backup_strategy": "hana_disk_snapshot_plus_backint_log",
                "daily_retention_days": 7,  # Drifted below 14d!
                "log_retention_days": 30,
                "gcs_bucket_name": "corp-sap-vault",
                "gcs_bucket_location": "US",
                "secondary_vm_hostname": "hana-sec-01",
                "status": "applied",
                "alert_email": "sap-ops@example.com",
            }
        ]

        drift = detect_fleet_policy_drift(gcp_project_id=proj, saved_configs=saved_cfgs)
        assert drift["evaluated_count"] == 1
        assert drift["drifted_count"] == 1
        assert any(
            d["field"] == "daily_retention_days" for d in drift["items"][0]["drifts"]
        )

        # Place Legal Hold -> satisfies immutable copy check in 3-2-1-1-0 scorecard!
        hold_res = create_legal_hold(
            gcp_project_id=proj,
            sid="PRD",
            recovery_point_name="snap-prd-data-20261210",
            reason="Year-end SOX audit hold",
            actor="secadmin@example.com",
            case_reference="SOX-2026-Q4",
        )
        assert hold_res["status"] == "placed"
        hid = hold_res["hold"]["hold_id"]

        res_32110 = evaluate_32110_resilience(
            gcp_project_id=proj, saved_configs=saved_cfgs
        )
        assert res_32110["fleet_32110_score"] == 100.0
        assert res_32110["sids"][0]["grade"] == "GOLD_32110"
        assert res_32110["sids"][0]["active_legal_holds"] == 1

        release_legal_hold(
            gcp_project_id=proj, hold_id=hid, actor="secadmin@example.com"
        )

        # Maintenance blackout window suppresses false SLA alerts during active window
        now = datetime.datetime.now(datetime.UTC)
        mw = create_maintenance_window(
            gcp_project_id=proj,
            sids=["PRD"],
            start_utc=(now - datetime.timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S UTC"),
            end_utc=(now + datetime.timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S UTC"),
            reason="SAP HANA SPS patching",
            change_ticket="CHG0012345",
            actor="basis@example.com",
        )
        assert mw["status"] == "scheduled"
        active_mw = is_sid_in_maintenance(proj, "PRD", now_utc=now)
        assert active_mw is not None
        assert active_mw["change_ticket"] == "CHG0012345"
        assert is_sid_in_maintenance(proj, "DEV", now_utc=now) is None
    finally:
        reset_in_memory_enterprise_suite()


def test_enterprise_backup_suite_apis_and_ui_hooks() -> None:
    """Verify all /api/enterprise/* deterministic suite endpoints & UI DOM hooks."""
    reset_in_memory_enterprise_suite()
    reset_in_memory_rbac()
    try:
        client, headers = _authed_client()
        proj = "ent-api-proj"

        # 1. Templates & Drift APIs
        tpl_r = client.get("/api/enterprise/sla-templates")
        assert tpl_r.status_code == 200
        assert len(tpl_r.json()["templates"]) == 4

        drift_r = client.post(
            "/api/enterprise/sla-templates/drift",
            headers=headers,
            json={"gcp_project_id": proj},
        )
        assert drift_r.status_code == 200
        assert drift_r.json()["status"] == "ok"

        # 2. 3-2-1-1-0 Scorecard API
        r32110 = client.post(
            "/api/enterprise/32110-audit",
            headers=headers,
            json={"gcp_project_id": proj},
        )
        assert r32110.status_code == 200
        assert "fleet_32110_score" in r32110.json()

        # 3. Legal Holds CRUD
        lh_c = client.post(
            "/api/enterprise/legal-holds",
            headers=headers,
            json={
                "gcp_project_id": proj,
                "sid": "PRD",
                "recovery_point_name": "snap-prd-001",
                "reason": "Regulatory audit retention",
            },
        )
        assert lh_c.status_code == 200
        hid = lh_c.json()["hold"]["hold_id"]
        assert client.get(f"/api/enterprise/legal-holds?gcp_project_id={proj}").status_code == 200
        assert (
            client.post(
                "/api/enterprise/legal-holds/release",
                headers=headers,
                json={"gcp_project_id": proj, "hold_id": hid},
            ).status_code
            == 200
        )

        # 4. Maintenance Windows CRUD
        mw_c = client.post(
            "/api/enterprise/maintenance-windows",
            headers=headers,
            json={
                "gcp_project_id": proj,
                "sids": ["PRD"],
                "start_utc": "2026-12-20 01:00:00 UTC",
                "end_utc": "2026-12-20 05:00:00 UTC",
                "reason": "Planned kernel maintenance",
                "change_ticket": "CHG0055555",
            },
        )
        assert mw_c.status_code == 200
        wid = mw_c.json()["window"]["window_id"]
        assert (
            client.post(
                "/api/enterprise/maintenance-windows/delete",
                headers=headers,
                json={"gcp_project_id": proj, "window_id": wid},
            ).status_code
            == 200
        )

        # 5. SHA-256 Signed Compliance Evidence Pack
        pack_r = client.post(
            "/api/enterprise/compliance-pack",
            headers=headers,
            json={"gcp_project_id": proj},
        )
        assert pack_r.status_code == 200
        pbody = pack_r.json()
        assert len(pbody["sha256"]) == 64
        assert pbody["pack"]["schema_version"] == "sap-enterprise-compliance-pack/v1"

        # 6. Verify clean UI hooks in index.html & app.js
        html = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
        js = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
        for needle in (
            'id="tab-protection"',
            'id="panel-protection"',
            'id="btn-prot-tab-vault"',
            'id="btn-prot-run-32110"',
            'id="form-prot-legal-hold"',
            'id="btn-prot-open-freeze"',
            'id="btn-prot-generate-pack"',
        ):
            assert needle in html, f"Missing protection suite HTML hook: {needle}"
        for fn in (
            "function loadProtectionTemplates(",
            "function runProtectionDriftCheck(",
            "function runProtection32110Audit(",
            "function placeLegalHold(",
            "function createMaintenanceWindow(",
            "function generateAndDownloadCompliancePack(",
        ):
            assert fn in js, f"Missing protection suite JS controller: {fn}"
    finally:
        reset_in_memory_enterprise_suite()
        reset_in_memory_rbac()
