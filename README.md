# SAP Backup AI — Zero-SSH Multi-Agent SAP Backup, RCA & Recovery Platform on GCP

> **Problem**: Managing enterprise SAP HANA and multi-engine database backups and disaster recovery on Google Cloud is highly manual, error-prone, and operationally risky. Basis and Cloud Ops teams rely on SSH access to production VMs, host-pinned cron jobs that break after HSR/Pacemaker failovers, slow manual triage across scattered HANA/Backint/Pacemaker/GCS logs, and ad-hoc restores with no unified Change-Freeze or Owner approval guardrails.
>
> **Solution**: **SAP Backup AI** is a Zero-SSH, multi-agent AI platform built with **Google ADK**, **Vertex AI Agent Runtime**, **Gemini Enterprise**, **Cloud Run (IAP + Cloud Armor WAF)**, and **Cloud Firestore** that automates SAP topology discovery, backup configuration (Options A–D), on-demand failure RCA, and Owner-approved database recovery with full auditability.

---

## 5-Pillar Enterprise Architecture

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  Users: SAP Basis / Cloud Ops / SID Owners (Cloud IAP + Cloud Armor WAF)    │
│  ├── Hardened Cloud Run Enterprise Console (Dashboard UI)                    │
│  └── Gemini Enterprise Conversational Agent ("SAP Backup AI")                │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ W3C trace_id + GCP IAM RBAC
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  Orchestration & Logic (Google ADK Multi-Agent + Deterministic Guardrails)   │
│  ├── Tier-0 Deterministic Control Plane (0 LLM tokens: Status, CRUD, Queue)  │
│  └── Root Coordinator Agent (Gemini 2.5 Flash / Pro)                         │
│      ├── backup_architect_agent     (Fleet Discovery, Options A–D, Ad-Hoc)   │
│      ├── restore_conductor_agent    (Restore Intake, Owners, Approvals, DR)  │
│      └── failure_investigator_agent (On-Demand 10-Day Failed-Only RCA)       │
└──────────────────┬───────────────────────────────────┬───────────────────────┘
                   │                                   │
     ┌─────────────▼──────────────┐     ┌──────────────▼───────────────────────┐
     │ Context & Memory           │     │ Zero-SSH Execution Plane             │
     │ • Firestore Native (Tier1) │     │ • Private Pub/Sub Allow-List Topic   │
     │   Approvals, Owners, Policy│     │ • Secret Manager Credentials         │
     │ • Cloud Logging (Tier 3)   │     │ • PSC-I / Direct VPC Egress          │
     │   Immutable Audit Trail    │     │ • SAP VM Pull Workers (No Port 22)   │
     └────────────────────────────┘     └──────────────────────────────────────┘
```

### Pillar Highlights
1. **Tool & Interface Design**: 29 RBAC-enforced domain tools shared across the Dashboard API and Gemini Enterprise ADK agents, with `SkillToolset` progressive disclosure and automatic output compaction.
2. **Context & Memory**: Strongly consistent **Cloud Firestore (Native)** operational store (`sap_governance`, `sap_approvals`, `sap_sid_owners`) eliminating cross-replica eventual-consistency races, paired with immutable **Cloud Logging** audit logs (`sap_backup_console_audit`, `sap_restore_jobs`, `sap_rca_archives`).
3. **Orchestration & Logic**: Hybrid deterministic + multi-agent ADK topology (`backup_architect_agent`, `restore_conductor_agent`, `failure_investigator_agent`) with mandatory `before_tool_callback` guardrails enforcing Change-Freeze / Maintenance Blackout windows, validated `plan_hash`, and single-use **Owner / Sub-Owner** approvals.
4. **Observability & Tracing**: OpenTelemetry W3C `trace_id` propagation (`app/observability.py`) from FastAPI → ADK → Pub/Sub attributes → VM workers, with zero PII/secret capture in spans.
5. **Infrastructure & CI/CD**: Multi-customer Terraform IaC (`deployment/terraform/`), **Cloud Armor WAF** (OWASP Top-10, Adaptive L7 DDoS, restore burst rate-limiting, RCA SQL-log false-positive exclusion), and Cloud Build PR & Canary Release pipelines (`deployment/ci/`).

---

## Core Capabilities

- **Zero-SSH Multi-Engine Backup Management**: Supports SAP HANA (Backint Full/Diff/Log, GCE Disk Snapshots, Hybrid) and Option D Native SQL → GCS → Purge for Oracle, ASE, MaxDB, Db2, and SQL Server, with automatic `SYSTEMDB` + Tenant discovery and HSR Primary/Secondary failover awareness.
- **Guardrailed Restore & Targeted Owner Approval Workflow**:
  - 3-step Restore Wizard + clean 3-tab Execution Workspace (`Execution Pipeline`, `Manual Runbook`, `Plan Details & Pre-Flight`).
  - Per-SID **Owner & optional Sub-Owner** (same organization domain, full Create / Edit / Delete).
  - Idempotent single `approval_id` per `(SID, plan_hash)` — notifications delivered ONLY to intended Owner/Sub-Owner via live Dashboard banner and Zero-SMTP Cloud Monitoring Email (with Cloud IAP-verified direct Approve/Reject links). **Any one** approval from either Owner or Sub-Owner unlocks recovery.
  - Integrated **Zero-SSH Custom Pre/Post Hook Scripts** (path allow-listed + SHA-256 verified) for both Backup and Restore workflows.
- **On-Demand AI Failure RCA**:
  - Shows **only active Failed/Error incidents from the last 10 days** (older or recovered incidents are automatically archived to `sap_rca_archives`).
  - Runs AI RCA strictly on demand when clicked, presenting plain-English **Root Cause**, prioritized **Recommended Fix & Actions**, and a collapsible **Technical Diagnostics** accordion.
- **Native GCP IAM RBAC**: Roles (`sapBackupViewer`, `sapBackupOperator`, `sapBackupArchitect`, `sapRecoveryOperator`, `sapBackupAdmin`) mapped directly to GCP IAM — no separate user database required.

---

## Quick Start (Local Development & Testing)

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
# Install dev & lint dependencies
uv sync --frozen --group dev --extra lint

# Run static checks & unit test suite
uv run --frozen ruff check app dashboard tests
uv run --frozen ty check app dashboard
node --check dashboard/static/app.js
uv run --frozen pytest tests/unit -q
```

---

## Multi-Customer GCP Deployment

1. Copy the customer configuration template and fill in your GCP project, existing VPC/subnet, SAP SIDs, and IAP operator emails:
   ```bash
   mkdir -p deployment/customers
   cp deployment/customer.env.example deployment/customers/<customer>.env
   ```
2. Preview (dry-run) or deploy the full stack (Zero-SSH infra, Vertex AI Agent Runtime, Cloud Run IAP Dashboard, Cloud Armor WAF, and Gemini Enterprise registration):
   ```bash
   # Dry-run preview
   bash deployment/deploy_cloud_and_publish.sh --config deployment/customers/<customer>.env

   # Live deployment
   bash deployment/deploy_cloud_and_publish.sh --config deployment/customers/<customer>.env --apply
   ```
3. Standalone Cloud Armor WAF setup (also automatically invoked when `ENABLE_CLOUD_ARMOR="true"`):
   ```bash
   bash deployment/configure_cloud_armor.sh --config deployment/customers/<customer>.env --apply
   ```

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| `app/agent.py` | Multi-agent ADK coordinator (`root_agent` + 3 domain specialist sub-agents + `SkillToolset`). |
| `app/tools.py` | 29 RBAC-enforced SAP fleet, backup, restore, governance, and RCA tools. |
| `app/guardrails.py` | Mandatory `before_tool_callback` safety gates (Change-Freeze, `plan_hash`, Owner approval, zero-secret). |
| `app/governance.py` & `app/mfa.py` | Change-Freeze, idempotent approval lifecycle, SID Owners CRUD, Zero-SMTP Cloud Monitoring email alerts. |
| `app/state_store.py` | Tier-1 strongly consistent Cloud Firestore REST client with graceful fallback. |
| `app/observability.py` | OpenTelemetry W3C `trace_id` extraction and Pub/Sub attribute propagation. |
| `app/rca.py` & `app/rca_archive.py` | Deterministic + Gemini structured RCA engine and Cloud Logging institutional memory. |
| `dashboard/` | Hardened FastAPI + IAP + CSP Enterprise Operations Console (`server.py`, `static/`). |
| `deployment/` | Multi-customer deploy scripts, Cloud Armor WAF script, Terraform IaC (`terraform/`), and Cloud Build CI/CD (`ci/`). |
| `tests/unit/` | Unit test suite covering Zero-SSH guardrails, RBAC, MFA/approvals, hooks, and enterprise AI workflows. |

---

## License

Apache 2.0 — see `LICENSE` headers in source files.
