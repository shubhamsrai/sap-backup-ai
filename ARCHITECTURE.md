# SAP Backup AI — 5-Pillar Architecture Guide

This guide maps every production engineering pillar directly to its implementation in the repository.

## 1. Tool & Interface Design
- **29 Typed, RBAC-Enforced Domain Tools** (`app/tool_contracts.py`, `app/tool_modules/`, `app/models.py`, `app/rbac.py`):
  - Domain-scoped tool packages under `app/tool_modules/` (`fleet_tools.py`, `backup_tools.py`, `restore_tools.py`, `governance_tools.py`, `rca_tools.py`) with machine-readable `ToolMetadata` and `ToolResponseEnvelope` Pydantic v2 contracts (`app/tool_contracts.py`) and a backward-compatible `app/tools.py` facade.
  - Strict Pydantic v2 input/output schemas (`SIDBackupConfig`, `RestoreRequest`, `TopologyResult`, `RCAResult`) with regex validation for GCP project IDs, 3-char SAP SIDs, GCS buckets, and disk names.
  - Role-scoped tool binding via `build_scoped_copilot_agent()` (`app/agent.py`) intersecting `DOMAIN_TOOLS` with live GCP IAM permissions (`TOOL_REQUIRED_PERMISSION` in `app/rbac.py`).
  - Progressive disclosure via ADK `SkillToolset` (`app/skills/*/SKILL.md`) and automatic output compaction (`compact_tool_output_callback` in `app/guardrails.py`).
- **Hardened Web & Agent Interfaces** (`dashboard/server.py`, `app/fast_api_app.py`):
  - FastAPI backend with Cloud IAP JWT verification, CSRF synchronizer tokens, strict CSP (zero `innerHTML`/`localStorage`), and A2A/ADK runtime endpoints.

## 2. Context & Memory
- **Tier-1 Strongly Consistent Operational Store** (`app/state_store.py`):
  - Cloud Firestore Native REST client (`firestore_get_doc`, `firestore_set_doc`, `firestore_delete_doc`, `firestore_list_docs`) storing `sap_governance/policy`, `sap_approvals/{approval_id}`, and `sap_sid_owners/{sid}` with graceful fallback.
- **Tier-2 Working Context & Compaction** (`app/guardrails.py`, `app/token_finops.py`, `app/app_utils/services.py`):
  - `after_tool_callback=compact_tool_output_callback` projects verbose tool outputs to `<= 600` tokens while stashing full payloads out-of-band in session state.
  - Vertex AI Agent Engine Sessions + compact static system instructions for Context Caching.
- **Tier-3 Immutable Audit & Institutional Memory** (`app/audit_log.py`, `app/rca_archive.py`, `app/restore_archive.py`):
  - Append-only Cloud Logging audit trails (`sap_backup_console_audit`, `sap_rca_archives`, `sap_restore_archives`) offloaded to async background threads.

## 3. Orchestration & Logic
- **Multi-Agent ADK Topology** (`app/agent.py`):
  - `root_agent` (`sap_hana_backup_agent`) coordinates 3 guardrailed domain specialist sub-agents:
    - `backup_architect_agent` (`BACKUP_ARCHITECT_TOOLS`)
    - `restore_conductor_agent` (`RESTORE_CONDUCTOR_TOOLS`)
    - `failure_investigator_agent` (`FAILURE_INVESTIGATOR_TOOLS`)
- **Deterministic Safety Guardrails** (`app/guardrails.py`, `app/governance.py`, `app/mfa.py`):
  - `before_tool_callback=backup_guardrail_callback` deterministically enforces zero-secret scanning, Change-Freeze / Maintenance Blackout windows, validated `plan_hash` confirmation, and idempotent single-use **Owner / Sub-Owner** restore approvals (via Dashboard live banner or Cloud IAP-verified Email links).

## 4. Observability & Tracing
- **OpenTelemetry Cloud Trace & W3C Correlation** (`app/observability.py`, `app/fast_api_app.py`, `app/zero_ssh.py`, `dashboard/server.py`):
  - `init_cloud_trace_telemetry()` configures `TracerProvider` + `CloudTraceSpanExporter`.
  - `get_current_trace_id()` and `inject_trace_attributes()` propagate `trace_id` / `x_cloud_trace_context` from FastAPI HTTP requests into Zero-SSH Pub/Sub message attributes for end-to-end correlation with SAP VM workers.
  - Privacy-safe telemetry: `ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false`, `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=NO_CONTENT`.
- **Token FinOps & Audit Telemetry** (`app/token_finops.py`, `app/audit_log.py`):
  - Per-turn token & cost accounting, autonomy-tier telemetry, and full Cloud Logging console audit trail.

## 5. Infrastructure & CI/CD
- **GitHub Actions + Cloud Build CI/CD** (`.github/workflows/ci.yml`, `deployment/ci/cloudbuild.pr.yaml`, `deployment/ci/cloudbuild.release.yaml`):
  - Automated hygiene gates (`uv.lock`, zero `innerHTML`/`localStorage`), `ruff`, `ty`, `node --check`, `pytest`, Terraform validation, and immutable `$SHORT_SHA` Cloud Run canary (`10% -> 100%`) rollouts.
- **Terraform IaC & Cloud Armor WAF** (`deployment/terraform/single-project/cloud_armor_and_firestore.tf`, `deployment/configure_cloud_armor.sh`, `deployment/deploy_cloud_and_publish.sh`):
  - Zero-SSH PSC-I + Direct VPC egress, Cloud IAP, Firestore Native DB, and Cloud Armor WAF (Adaptive L7 DDoS defense, OWASP Top-10 rules, restore endpoint burst rate-limiting, and RCA SQL-log false-positive exclusion).
