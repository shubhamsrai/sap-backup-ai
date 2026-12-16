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

"""Tests for Backend/Dashboard Performance Optimizations & Zero-SSH Custom Pre/Post Hook Scripts."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.custom_hooks import (
    reset_in_memory_custom_hooks,
    resolve_and_validate_hooks_for_execution,
    upsert_custom_hook,
    validate_hook_script_path,
    validate_safe_env_params,
)
from app.rbac import reset_in_memory_rbac
from app.zero_ssh import ALLOWED_PUBSUB_ACTIONS
from dashboard.server import STATIC_DIR, create_dashboard_app


def _authed_client() -> tuple[TestClient, dict[str, str]]:
    app = create_dashboard_app(enable_disk_config_store=False)
    client = TestClient(app)
    sess = client.post("/api/auth/login", json={})
    assert sess.status_code == 200
    return client, {"X-CSRF-Token": sess.json()["csrf_token"]}


def test_dashboard_gzip_compression_and_immutable_versioned_static_cache() -> None:
    """Verify GZip compression, immutable ?v= static cache, and strict no-store on / and /api/*."""
    client, _ = _authed_client()

    # 1. Versioned static asset returns immutable cache + ETag + gzip compression
    r_js = client.get(
        "/static/app.js?v=testver123",
        headers={"Accept-Encoding": "gzip"},
    )
    assert r_js.status_code == 200
    assert "immutable" in r_js.headers.get("cache-control", "")
    assert r_js.headers.get("etag")
    assert r_js.headers.get("content-encoding") == "gzip"

    # 2. Index HTML and /api/* strictly enforce no-store
    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "no-store" in r_idx.headers.get("cache-control", "")
    r_api = client.get("/api/enterprise/hooks")
    assert r_api.status_code == 200
    assert "no-store" in r_api.headers.get("cache-control", "")


def test_custom_hooks_security_validation_blocks_rce_traversal_and_unsafe_env() -> None:
    """Verify Zero-SSH custom hooks strictly reject arbitrary paths, traversal, shell injection & unsafe env vars."""
    # Valid allow-listed script paths
    assert (
        validate_hook_script_path("/opt/sap-backup-hooks/pre_restore_stop_sap.sh")
        == "/opt/sap-backup-hooks/pre_restore_stop_sap.sh"
    )
    assert (
        validate_hook_script_path("/usr/local/sap-hooks/post_qas_scrub.sql")
        == "/usr/local/sap-hooks/post_qas_scrub.sql"
    )

    # Reject path traversal, arbitrary paths, and shell metacharacters
    for bad_path in (
        "/tmp/evil.sh",
        "/opt/sap-backup-hooks/../etc/passwd",
        "/opt/sap-backup-hooks/run.sh;rm -rf /",
        "/opt/sap-backup-hooks/run.sh|cat",
        "/opt/sap-backup-hooks/no_ext",
        "bash -c 'id'",
    ):
        with pytest.raises(ValueError):
            validate_hook_script_path(bad_path)

    # Reject forbidden loader env vars & shell metacharacters in values
    for bad_env in (
        {"LD_PRELOAD": "/tmp/hack.so"},
        {"PATH": "/tmp"},
        {"SAFE_KEY": "val;id"},
        {"SAFE_KEY": "$(whoami)"},
    ):
        with pytest.raises(ValueError):
            validate_safe_env_params(bad_env)

    assert validate_safe_env_params({"SAP_CLIENT": "100", "MODE": "STRICT"}) == {
        "SAP_CLIENT": "100",
        "MODE": "STRICT",
    }
    assert "run_custom_hook" in ALLOWED_PUBSUB_ACTIONS


def test_custom_hooks_lifecycle_apis_scope_enforcement_and_ui_hooks() -> None:
    """Verify full custom hooks CRUD, SID/phase validation, dry-run preview API, and UI hooks."""
    reset_in_memory_custom_hooks()
    reset_in_memory_rbac()
    try:
        proj = "hooks-demo-proj"
        client, headers = _authed_client()

        # Register a Pre-Restore hook scoped to QAS with SHA-256 pin
        sha = "a" * 64
        create_r = client.post(
            "/api/enterprise/hooks",
            headers=headers,
            json={
                "gcp_project_id": proj,
                "name": "Pre-Restore Stop QAS Apps",
                "activity": "restore",
                "phase": "pre",
                "script_path": "/opt/sap-backup-hooks/pre_restore_stop_sap_apps.sh",
                "sha256": sha,
                "run_as_user": "sidadm",
                "on_failure": "abort",
                "timeout_seconds": 300,
                "sids": ["QAS"],
                "safe_env": {"SAP_CLIENT": "100"},
            },
        )
        assert create_r.status_code == 200
        hid = create_r.json()["hook"]["hook_id"]

        # Validated plan succeeds for restore/pre/QAS, fails on PRD or backup
        plan_ok = resolve_and_validate_hooks_for_execution(
            gcp_project_id=proj,
            activity="restore",
            sid="QAS",
            pre_hook_ids=[hid],
        )
        assert plan_ok["total_hooks"] == 1
        assert plan_ok["pre_hooks"][0]["sha256"] == sha
        assert plan_ok["pre_hooks"][0]["safe_env"]["SAP_HOOK_SID"] == "QAS"

        with pytest.raises(ValueError, match="restricted to SIDs"):
            resolve_and_validate_hooks_for_execution(
                gcp_project_id=proj, activity="restore", sid="PRD", pre_hook_ids=[hid]
            )
        with pytest.raises(ValueError, match="scoped to 'restore'"):
            resolve_and_validate_hooks_for_execution(
                gcp_project_id=proj, activity="backup", sid="QAS", pre_hook_ids=[hid]
            )

        # Dry-run ad-hoc hook execution preview succeeds via API
        run_r = client.post(
            "/api/enterprise/hooks/run",
            headers=headers,
            json={
                "gcp_project_id": proj,
                "sid": "QAS",
                "activity": "restore",
                "phase": "pre",
                "hook_id": hid,
                "dry_run": True,
            },
        )
        assert run_r.status_code == 200
        assert run_r.json()["status"] == "dry_run_preview"

        # Revoke hook cleanly
        del_r = client.post(
            "/api/enterprise/hooks/delete",
            headers=headers,
            json={"gcp_project_id": proj, "hook_id": hid},
        )
        assert del_r.status_code == 200
        assert del_r.json()["hooks"] == []

        # Verify UI hooks in index.html & app.js
        html = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
        js = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
        for needle in (
            'id="btn-prot-tab-hooks"',
            'id="form-prot-hook"',
            'id="prot-hooks-tbody"',
            'id="prot-hook-blueprints"',
        ):
            assert needle in html, f"Missing Custom Hooks HTML element: {needle}"
        for fn in (
            "function loadCustomHooks(",
            "function saveCustomHook(",
            "function runCustomHookAdhoc(",
            "_inFlightGets",
        ):
            assert fn in js, f"Missing Custom Hooks / Optimization JS symbol: {fn}"

        # Direct helper sanity check
        saved = upsert_custom_hook(
            gcp_project_id=proj,
            name="Post-Backup Notify",
            activity="backup",
            phase="post",
            script_path="/opt/sap-backup-hooks/post_backup_notify.py",
            actor="arch@example.com",
        )
        assert saved["status"] == "saved"
    finally:
        reset_in_memory_custom_hooks()
        reset_in_memory_rbac()


def test_custom_hooks_integrated_in_backup_and_restore_workflows() -> None:
    """Verify pre/post hooks are injected into restore execution stages and wired into UI workflows."""
    from types import SimpleNamespace

    from app.tools import execute_hana_restore

    plan_hash = "0123456789abcdef"
    base_stage = {
        "stage_index": 1,
        "stage_id": "primary_restore",
        "title": "Recover Primary Tenant",
        "action": "run_backint_restore",
        "target_vm_hostname": "sap-demo-vm1",
        "params": {"sid": "QAS"},
    }
    hooks_plan = {
        "total_hooks": 2,
        "pre_hooks": [
            {
                "hook_id": "pre_stop_sap",
                "name": "Stop SAP App Layer",
                "script_path": "/opt/sap-backup-hooks/pre_restore_stop_sap.sh",
                "run_as_user": "sidadm",
                "timeout_seconds": 300,
                "abort_on_failure": True,
            }
        ],
        "post_hooks": [
            {
                "hook_id": "post_smoke_test",
                "name": "Post-Restore Smoke Check",
                "script_path": "/opt/sap-backup-hooks/post_restore_smoke.sh",
                "run_as_user": "sidadm",
                "timeout_seconds": 180,
                "abort_on_failure": False,
            }
        ],
    }
    ctx = SimpleNamespace(
        state={
            "restore_plans": {
                plan_hash: {
                    "restore_request": {
                        "target_gcp_project": "hooks-demo-proj",
                        "target_sid": "QAS",
                    },
                    "backint_restore_runbook": {
                        "automated_supported": True,
                        "target_tenant_db": "QAS",
                        "deployment_mode": "standalone",
                        "automated_stages": [base_stage],
                    },
                    "custom_hooks_plan": hooks_plan,
                }
            }
        }
    )

    res = execute_hana_restore(
        restore_plan_hash=plan_hash,
        execution_mode="automated",
        user_confirmed=False,
        apps_stopped_confirmed=False,
        confirm_target_sid="",
        dry_run=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert res["status"] == "dry_run_preview"
    stages = res["stages"]
    assert len(stages) == 3
    assert [s["stage_index"] for s in stages] == [1, 2, 3]
    assert stages[0]["action"] == "run_custom_hook"
    assert stages[0]["params"]["phase"] == "pre"
    assert stages[1]["stage_id"] == "primary_restore"
    assert stages[2]["action"] == "run_custom_hook"
    assert stages[2]["params"]["phase"] == "post"

    # Verify UI workflow integration
    html = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
    js = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
    assert 'id="res-hooks-picker-wrap"' in html
    for sym in (
        "function buildHookSelectorSection(",
        "function renderRestoreHooksPicker(",
        "pre_hook_ids: selectedBackupPreHooks",
        "pre_hook_ids: state.restoreSelectedPreHooks",
    ):
        assert sym in js, f"Missing workflow hook integration symbol: {sym}"
