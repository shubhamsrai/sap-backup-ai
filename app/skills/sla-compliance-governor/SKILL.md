---
name: sla-compliance-governor
description: >
  Use when auditing fleet-wide backup SLA compliance, checking RPO/RTO freshness targets,
  detecting Cloud Scheduler cron schedule collisions across SAP SIDs, or generating
  compliance attestation reports (SOC2 / ISO-27001 / HIPAA).
metadata:
  domain: enterprise-backup-governance
  version: "1.0.0"
  adk_additional_tools:
    - evaluate_fleet_sla
    - get_all_databases_backup_status
    - discover_sap_hana_fleet
---

# Enterprise SLA Compliance & Schedule Collision Governor Skill

Follow this workflow when auditing backup protection SLAs, RPO drift, schedule collisions, or compliance readiness across a GCP project.

## Workflow
1. Call `evaluate_fleet_sla(gcp_project_id=..., sid_filter=...)` (L0 read-only) to compute per-database Full/Snapshot and Log RPO age against the active Enterprise Governance Policy targets.
2. Highlight:
   - Overall **Fleet SLA Compliance %** (`compliant`, `at_risk`, `breached`, `pending`).
   - Any database exceeding `max_full_rpo_hours` or `max_log_rpo_minutes`.
   - Any overlapping backup schedule windows (`collisions`) with the exact recommended staggered cron expressions.
3. Load `references/sla-policy-matrix.md` via `load_skill_resource` when advising on production vs. non-production tiering standards.
4. **Never mutate schedules automatically** (schedule updates are L3 Change Management requiring explicit confirmation).
