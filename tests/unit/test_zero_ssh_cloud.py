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

"""Security & Cloud Zero-SSH / Zero-hdbuserstore / IAP JWT / RBAC unit tests."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import app.fleet as fleet_mod
import app.tools as tools_mod
import app.zero_ssh as zero_ssh_mod
import dashboard.server as dash_mod
from app.models import TopologyResult
from app.planning import build_pubsub_backup_listener_script

REPO_ROOT = Path(__file__).resolve().parents[2]


def _fake_jwt(header: dict[str, Any], payload: dict[str, Any]) -> str:
    def _b64(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64(header)}.{_b64(payload)}.fakesig"


def test_cloud_zero_ssh_hard_blocks_iap_ssh_and_hdbuserstore(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In cloud_zero_ssh mode (or on Cloud Run / Agent Runtime), IAP SSH and hdbuserstore MUST fail closed."""
    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")
    assert zero_ssh_mod.is_cloud_zero_ssh_mode() is True

    with pytest.raises(PermissionError, match="IAP SSH"):
        tools_mod._run_fast_iap_ssh("example-sap-project", "us-east4-a", "hana-ha7-01", "echo hi")

    with pytest.raises(PermissionError, match="IAP SSH"):
        tools_mod._run_subprocess(
            ["gcloud", "compute", "ssh", "hana-ha7-01", "--tunnel-through-iap"]
        )

    with pytest.raises(PermissionError, match="IAP SSH"):
        fleet_mod.run_subprocess(["ssh", "hana-ha7-01", "echo hi"])

    with pytest.raises(PermissionError, match="IAP SSH"):
        fleet_mod.IAP_SSH_MUX_POOL.run_command(
            "example-sap-project", "us-east4-a", "hana-ha7-01", "echo hi"
        )

    with pytest.raises(PermissionError, match="hdbuserstore"):
        zero_ssh_mod.assert_hdbuserstore_permitted("hdbsql -U BACKUP")

    # Even if someone tries to override SAP_HANA_EXECUTION_MODE=local_iap_ssh on Cloud Run,
    # managed runtime forces fail-closed cloud_zero_ssh!
    monkeypatch.setenv("K_SERVICE", "sap-hana-backup-agent-dashboard")
    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "local_iap_ssh")
    assert zero_ssh_mod.get_execution_mode() == "cloud_zero_ssh"
    assert zero_ssh_mod.is_cloud_zero_ssh_mode() is True


def test_secret_manager_split_least_privilege_and_tls_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify split BACKUP_MONITOR/BACKUP_OPERATOR secret lookup rejects SYSTEM superuser and non-private IPs."""
    zero_ssh_mod.clear_secret_cache()

    secrets_map = {
        "sap-hana-ha7-backup-monitor": json.dumps(
            {"username": "BACKUP_MONITOR", "password": "mon-value-1"}
        ),
        "sap-hana-ha7-backup-operator": json.dumps(
            {"username": "BACKUP_OPERATOR", "password": "op-value-1"}
        ),
        "sap-hana-bad-backup-monitor": json.dumps(
            {"username": "SYSTEM", "password": "should-be-blocked"}
        ),
    }

    monkeypatch.setattr(
        zero_ssh_mod,
        "access_secret_payload",
        lambda proj, sec_id, version="latest", timeout_s=15: secrets_map[sec_id],
    )

    u_mon, _ = zero_ssh_mod.fetch_hana_db_credentials(
        "example-sap-project", "HA7", role="monitor"
    )
    u_op, _ = zero_ssh_mod.fetch_hana_db_credentials(
        "example-sap-project", "HA7", role="operator"
    )
    assert u_mon == "BACKUP_MONITOR"
    assert u_op == "BACKUP_OPERATOR"

    with pytest.raises(PermissionError, match="SYSTEM superuser"):
        zero_ssh_mod.fetch_hana_db_credentials("example-sap-project", "BAD", role="monitor")

    # Public IP and invalid CA cert MUST be rejected before opening HANA SQL connection
    with pytest.raises(PermissionError, match="non-private IP"):
        zero_ssh_mod._open_hana_tls_connection(
            host_ip="8.8.8.8",
            instance_number="00",
            username="BACKUP_MONITOR",
            password="pw",
            tls_ca_pem="-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----",
        )

    with pytest.raises(PermissionError, match="CA certificate"):
        zero_ssh_mod._open_hana_tls_connection(
            host_ip="10.128.0.10",
            instance_number="00",
            username="BACKUP_MONITOR",
            password="pw",
            tls_ca_pem="not-a-cert",
        )


def test_zero_ssh_status_rca_and_pubsub_trigger_end_to_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Tab 2 status, Tab 4 1-per-SID RCA, and backup triggers operate 100% Zero-SSH & Zero-hdbuserstore."""
    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")

    # Fail immediately if ANY subprocess/SSH call is attempted
    monkeypatch.setattr(
        tools_mod,
        "_run_subprocess",
        lambda *a, **kw: (_ for _ in ()).throw(
            AssertionError("Subprocess/SSH must NEVER run in cloud_zero_ssh mode")
        ),
    )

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

    # Simulate failover: hana-ha7-01 demoted, hana-ha7-02 active primary over private-VPC TLS SQL
    def _fake_zero_ssh_status(**kw: Any) -> dict[str, Any]:
        if kw["vm_hostname"] == "hana-ha7-01":
            return {"not_primary": True}
        return {
            "not_primary": False,
            "hsr_role": "primary",
            "discovered_dbs": ["SYSTEMDB", "HA7"],
            "full_ok_by_db": {
                "SYSTEMDB": {
                    "database": "SYSTEMDB",
                    "entry_type": "complete data backup",
                    "state": "successful",
                    "start_utc": "2026-12-02 02:00:00",
                    "end_utc": "2026-12-02 02:01:00",
                    "message": "<ok>",
                },
                "HA7": {
                    "database": "HA7",
                    "entry_type": "complete data backup",
                    "state": "successful",
                    "start_utc": "2026-12-01 02:00:00",
                    "end_utc": "2026-12-01 02:05:00",
                    "message": "<ok>",
                },
            },
            "log_ok_by_db": {
                "SYSTEMDB": {
                    "database": "SYSTEMDB",
                    "entry_type": "log backup",
                    "state": "successful",
                    "start_utc": "2026-12-02 12:00:00",
                    "end_utc": "2026-12-02 12:00:03",
                    "message": "<ok>",
                },
                "HA7": {
                    "database": "HA7",
                    "entry_type": "log backup",
                    "state": "successful",
                    "start_utc": "2026-12-02 12:01:00",
                    "end_utc": "2026-12-02 12:01:04",
                    "message": "<ok>",
                },
            },
            "full_fail_by_db": {
                "HA7": {
                    "database": "HA7",
                    "entry_type": "complete data backup",
                    "state": "canceled",
                    "start_utc": "2026-12-02 06:49:26",
                    "end_utc": "2026-12-02 06:49:42",
                    "message": "[110075] Backup was canceled by user",
                }
            },
            "log_fail_by_db": {},
            "catalog_rows": [],
            "full_catalog_rows": [],
            "failed_catalog_rows": [],
            "log_pct": 11,
            "listener_state": "pubsub_pull_zero_ssh",
        }

    monkeypatch.setattr(
        tools_mod,
        "fetch_fleet_telemetry_from_cloud_logging",
        lambda **kw: {"status": "empty", "records_by_sid": {}},
    )
    monkeypatch.setattr(
        tools_mod, "probe_hana_backup_status_zero_ssh", _fake_zero_ssh_status
    )

    class _Ctx:
        def __init__(self) -> None:
            self.state: dict[str, Any] = {}

    ctx = _Ctx()
    st_res = tools_mod.get_all_databases_backup_status(
        gcp_project_id="example-sap-project",
        vm_hostname="",
        secondary_vm_hostname="",
        hdbuserstore_key="",
        dry_run=False,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert st_res["status"] == "success"
    assert st_res["transport"] == "zero_ssh_tls_sql_secret_manager"
    assert st_res["iap_ssh_used"] is False
    assert st_res["hdbuserstore_used"] is False
    assert st_res["failover_detected"] is True
    rows = {r["database"]: r for r in st_res["databases"]}
    assert rows["HA7"]["primary_node"] == "hana-ha7-02"
    assert rows["HA7"]["full_backup_actively_failing"] is True

    # Verify Tab 4 RCA via Zero-SSH TLS SQL + Cloud Logging + Cloud Monitoring
    monkeypatch.setattr(
        tools_mod,
        "probe_hana_failed_backup_zero_ssh",
        lambda **kw: {
            "not_primary": kw["vm_hostname"] != "hana-ha7-02",
            "log_usage_pct": 11,
            "failed_rows": [
                {
                    "database": "HA7",
                    "backup_id": "1796194166941",
                    "entry_type": "complete data backup",
                    "state": "canceled",
                    "start_time_utc": "2026-12-02 06:49:26",
                    "end_time_utc": "2026-12-02 06:49:42",
                    "message": "[447] backup could not be completed, [110075] Backup was canceled by user",
                    "comment": "",
                }
            ],
            "latest_rows": [],
            "db_backup_logs": {
                "HA7": [
                    "2026-12-02T06:49:42+00:00 ERROR BACKUP SAVE DATA finished with error: [110075] Backup was canceled by user"
                ]
            },
            "db_backint_logs": {},
            "db_log_files": {
                "HA7": [
                    "cloud_logging://projects/example-sap-project/logs/sap_hana_backup_log"
                ]
            },
            "agent_logs": [],
        },
    )
    rca_res = tools_mod.scan_failed_backups_with_rca(
        gcp_project_id="example-sap-project",
        sid_filter="",
        vm_hostname="",
        hdbuserstore_key="",
        dry_run=False,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert rca_res["status"] == "success"
    assert rca_res["transport"] == "zero_ssh_tls_sql_cloud_logging"
    assert rca_res["iap_ssh_used"] is False
    assert rca_res["hdbuserstore_used"] is False
    assert rca_res["failed_count"] == 1
    assert (
        rca_res["failed_backups"][0]["rca"]["root_cause_category"] == "BACKUP_CANCELED"
    )

    # Verify backup trigger dispatches via Pub/Sub with -password-secret (zero hdbuserstore, zero SSH!)
    published: list[dict[str, Any]] = []

    def _fake_publish(**kw: Any) -> dict[str, Any]:
        published.append(kw)
        return {
            "status": "dispatched_zero_ssh_pubsub",
            "transport": "cloud_pubsub_pull",
            "topic": "projects/example-sap-project/topics/sap-hana-backup-triggers",
            "message_id": "msg-zero-ssh-1",
            "sid": kw["sid"],
            "action": kw["action"],
            "password_secret_name": "sap-hana-ha7-backup-operator",
            "hdbuserstore_used": False,
            "iap_ssh_used": False,
        }

    monkeypatch.setattr(tools_mod, "publish_backup_action_pubsub", _fake_publish)
    trig = tools_mod.trigger_hana_backup(
        gcp_project_id="example-sap-project",
        sid="HA7",
        target_databases="ALL",
        backup_type="hana_disk_snapshot",
        hdbuserstore_key="",
        dry_run=False,
        user_confirmed=True,
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert trig["status"] == "dispatched_zero_ssh_pubsub"
    assert trig["iap_ssh_used"] is False
    assert trig["hdbuserstore_used"] is False
    assert published and published[0]["action"] == "run_hana_disk_snapshot"
    assert (
        published[0]["payload"]["hanadiskbackup_password_secret_flag"]
        == "-password-secret=sap-hana-ha7-backup-operator"
    )

    # Verify Pub/Sub allow-list & hdbuserstore rejection
    with pytest.raises(PermissionError, match="allow-list"):
        zero_ssh_mod.publish_backup_action_pubsub(
            gcp_project_id="example-sap-project",
            sid="HA7",
            action="exec_arbitrary_shell",
            payload={},
        )
    with pytest.raises(PermissionError, match="hdbuserstore_key"):
        zero_ssh_mod.publish_backup_action_pubsub(
            gcp_project_id="example-sap-project",
            sid="HA7",
            action="run_backint_full",
            payload={"hdbuserstore_key": "BACKUP"},
        )

    # Verify Pub/Sub VM pull listener & hardening script support Secret Manager -password-secret
    listener = build_pubsub_backup_listener_script()
    assert "-password-secret=" in listener
    assert "HANA_PASSWORD_SECRET_NAME" in listener
    hardening = zero_ssh_mod.build_zero_ssh_vm_hardening_script(
        gcp_project_id="example-sap-project", sid="HA7", instance_number="00"
    )
    assert "hdbuserstore DELETE" in hardening
    assert "BACKUP_MONITOR" in hardening
    assert "BACKUP_OPERATOR" in hardening
    assert "sap_hana_backup_log" in hardening


def test_cloud_run_iap_jwt_auth_and_rbac_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Cloud Run IAP mode rejects missing/alg=none/HS256 JWTs and enforces viewer vs operator RBAC."""
    monkeypatch.setenv("DASHBOARD_AUTH_MODE", "cloud_iap")
    monkeypatch.setenv("SAP_HANA_EXECUTION_MODE", "cloud_zero_ssh")
    monkeypatch.setenv(
        "IAP_EXPECTED_AUDIENCE",
        "/projects/123456/locations/us-east1/services/sap-hana-backup-agent-dashboard",
    )
    monkeypatch.setenv("DASHBOARD_OPERATOR_EMAILS", "ops@example.com")

    app = dash_mod.create_dashboard_app(enable_disk_config_store=False)
    client = TestClient(app, base_url="https://dash.internal")

    # 0. Real cryptographic ES256 signature verification (unmocked verify_cloud_iap_jwt, zero PyJWT!)
    import time

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from google.auth import crypt as g_crypt
    from google.auth import jwt as g_jwt
    from google.oauth2 import id_token as g_id_token

    priv = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = (
        priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    signer = g_crypt.ES256Signer.from_string(priv_pem, key_id="iap-es256-kid")
    now_s = int(time.time())
    real_es256_jwt = g_jwt.encode(
        signer,
        {
            "iss": "https://cloud.google.com/iap",
            "aud": "/projects/123456/locations/us-east1/services/sap-hana-backup-agent-dashboard",
            "email": "ops@example.com",
            "sub": "accounts.google.com:999",
            "iat": now_s,
            "exp": now_s + 300,
        },
    ).decode("ascii")
    monkeypatch.setattr(
        g_id_token, "_fetch_certs", lambda req, url: {"iap-es256-kid": pub_pem}
    )
    verified = dash_mod.verify_cloud_iap_jwt(
        real_es256_jwt,
        "/projects/123456/locations/us-east1/services/sap-hana-backup-agent-dashboard",
    )
    assert verified["email"] == "ops@example.com"

    # 1. Fail-closed without IAP header (NO loopback auto-session!)
    r_no_hdr = client.get("/")
    assert r_no_hdr.status_code == 401

    # 2. Reject alg=none and alg=HS256 JWTs before touching JWKS
    none_jwt = _fake_jwt({"alg": "none", "typ": "JWT"}, {"email": "ops@example.com"})
    assert (
        client.get("/", headers={"x-goog-iap-jwt-assertion": none_jwt}).status_code
        == 401
    )
    hs_jwt = _fake_jwt({"alg": "HS256", "typ": "JWT"}, {"email": "ops@example.com"})
    assert (
        client.get("/", headers={"x-goog-iap-jwt-assertion": hs_jwt}).status_code == 401
    )

    # 3. Mock cryptographic ES256 verification for viewer vs operator identities
    def _mock_verify(token: str, aud: str) -> dict[str, Any]:
        if token == "valid-viewer-jwt":
            return {"email": "viewer@example.com", "sub": "accounts.google.com:1"}
        if token == "valid-ops-jwt":
            return {"email": "ops@example.com", "sub": "accounts.google.com:2"}
        raise dash_mod.HTTPException(status_code=401, detail="Invalid token")

    monkeypatch.setattr(dash_mod, "verify_cloud_iap_jwt", _mock_verify)

    # Viewer establishes __Host- hardened cookie session
    viewer_client = TestClient(app, base_url="https://dash.internal")
    r_v = viewer_client.get(
        "/", headers={"x-goog-iap-jwt-assertion": "valid-viewer-jwt"}
    )
    assert r_v.status_code == 200
    assert "__Host-hana_dash_sid=" in r_v.headers.get("set-cookie", "")

    posture_res = viewer_client.get(
        "/api/security/posture",
        headers={"x-goog-iap-jwt-assertion": "valid-viewer-jwt"},
    )
    assert posture_res.status_code == 200
    p_body = posture_res.json()
    assert p_body["role"] == "viewer"
    assert p_body["posture"]["iap_ssh_blocked"] is True
    assert p_body["posture"]["hdbuserstore_blocked"] is True

    sess_v = viewer_client.get(
        "/api/auth/session",
        headers={"x-goog-iap-jwt-assertion": "valid-viewer-jwt"},
    ).json()
    v_headers = {
        "x-goog-iap-jwt-assertion": "valid-viewer-jwt",
        "x-csrf-token": sess_v["csrf_token"],
    }

    # Viewer CAN read profiles / status, but is BLOCKED (403) from triggering live backups!
    assert (
        viewer_client.get("/api/fleet/profiles", headers=v_headers).status_code == 200
    )
    r_v_trig = viewer_client.post(
        "/api/backup/db/trigger",
        headers=v_headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "target_databases": "ALL",
            "backup_type": "backint_full",
            "hdbuserstore_key": "",
            "dry_run": True,
            "user_confirmed": True,
        },
    )
    assert r_v_trig.status_code == 403
    assert "Access denied (RBAC)" in r_v_trig.text
    assert "backup.trigger" in r_v_trig.text
    assert "backup_operator" in r_v_trig.text

    # Operator CAN execute mutating routes (with CSRF + HITL guardrails)
    ops_client = TestClient(app, base_url="https://dash.internal")
    assert (
        ops_client.get(
            "/", headers={"x-goog-iap-jwt-assertion": "valid-ops-jwt"}
        ).status_code
        == 200
    )
    sess_o = ops_client.get(
        "/api/auth/session",
        headers={"x-goog-iap-jwt-assertion": "valid-ops-jwt"},
    ).json()
    assert sess_o["role"] == "operator"
    o_headers = {
        "x-goog-iap-jwt-assertion": "valid-ops-jwt",
        "x-csrf-token": sess_o["csrf_token"],
    }
    r_o_trig = ops_client.post(
        "/api/backup/db/trigger",
        headers=o_headers,
        json={
            "gcp_project_id": "example-sap-project",
            "sid": "HA7",
            "target_databases": "ALL",
            "backup_type": "backint_full",
            "hdbuserstore_key": "",
            "dry_run": True,
            "user_confirmed": True,
        },
    )
    # Passes RBAC (not 403) — returns topology_required or preview JSON
    assert r_o_trig.status_code == 200


def test_terraform_and_dashboard_dockerfile_enforce_zero_ssh_hardening() -> None:
    """Static security audit of Terraform & Dockerfile.dashboard for Zero-IAP-SSH and Zero-hdbuserstore."""
    tf_path = (
        REPO_ROOT
        / "deployment"
        / "terraform"
        / "single-project"
        / "sap_hana_zero_ssh.tf"
    )
    tf_text = tf_path.read_text(encoding="utf-8")
    assert 'ports    = ["22"]' in tf_text
    assert "35.235.240.0/20" in tf_text
    assert 'default     = "30013-39913"' in tf_text
    assert "ports    = [var.sap_hana_tls_sql_port_range]" in tf_text
    assert "google_compute_network_attachment" in tf_text
    assert "sap-hana-${each.value}-backup-monitor" in tf_text
    assert "sap-hana-${each.value}-backup-operator" in tf_text
    assert "sap-hana-${each.value}-tls-ca" in tf_text
    assert 'value = "cloud_zero_ssh"' in tf_text
    assert 'value = "cloud_iap"' in tf_text
    # Ensure ZERO IAP SSH or OS Login IAM roles exist anywhere in single-project Terraform!
    for tf_file in (REPO_ROOT / "deployment" / "terraform" / "single-project").glob(
        "*.tf"
    ):
        txt = tf_file.read_text(encoding="utf-8")
        assert "roles/iap.tunnelResourceAccessor" not in txt
        assert "roles/compute.osLogin" not in txt
        assert "roles/compute.osAdminLogin" not in txt

    dock_text = (REPO_ROOT / "Dockerfile.dashboard").read_text(encoding="utf-8")
    dock_code = "\n".join(
        ln for ln in dock_text.splitlines() if not ln.lstrip().startswith("#")
    )
    assert "USER 10001" in dock_code
    assert "SAP_HANA_EXECUTION_MODE=cloud_zero_ssh" in dock_code
    assert "DASHBOARD_AUTH_MODE=cloud_iap" in dock_code
    assert "openssh-client" not in dock_code
    assert "google-cloud-cli" not in dock_code


def test_deployments_and_dashboard_are_multi_customer_zero_hardcoding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify ZERO customer-specific values are hardcoded in deployment IaC, scripts, or Dashboard UI."""
    forbidden_tokens = [
        "example-sap-project",
        "ssr-hana-backup",
        "123456789012",
        "example-operator",
        "altostrat",
        "hana-ha7-01",
        "hana-ha7-02",
        "gcbdr-sap-agent",
        "sap-vpc",
        "sap-subnet-internal",
        "10.0.2.0",
    ]
    files_to_audit = [
        *(
            p
            for p in (REPO_ROOT / "deployment").rglob("*")
            if p.is_file()
            and "customers" not in p.parts
            and ".terraform" not in p.parts
        ),
        REPO_ROOT / "dashboard" / "server.py",
        REPO_ROOT / "dashboard" / "static" / "index.html",
        REPO_ROOT / "dashboard" / "static" / "app.js",
        REPO_ROOT / "Dockerfile.dashboard",
        REPO_ROOT / ".env.example",
    ]
    for path in files_to_audit:
        content = path.read_text(encoding="utf-8", errors="ignore").lower()
        for tok in forbidden_tokens:
            assert tok not in content, (
                f"Customer-specific hardcoded token '{tok}' found in {path.relative_to(REPO_ROOT)}"
            )

    # Verify Dashboard dynamically resolves project & region per customer from environment
    for cust_proj, cust_reg in [
        ("acme-sap-prod", "europe-west3"),
        ("globex-hana-01", "us-central1"),
    ]:
        monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", cust_proj)
        monkeypatch.setenv("DASHBOARD_DEFAULT_REGION", cust_reg)
        monkeypatch.delenv("DASHBOARD_AUTH_MODE", raising=False)
        monkeypatch.delenv("K_SERVICE", raising=False)
        app = dash_mod.create_dashboard_app(enable_disk_config_store=False)
        client = TestClient(app)
        assert client.get("/").status_code == 200
        sess = client.get("/api/auth/session")
        assert sess.status_code == 200
        body = sess.json()
        assert body["default_project_id"] == cust_proj
        assert body["default_region"] == cust_reg
