---
name: finops-storage-optimizer
description: >
  Use when analyzing backup storage spend, identifying aged or orphaned GCE snapshots
  outside the PITR retention safety floor, or recommending GCS cold-tiering savings
  (Standard -> Nearline / Coldline / Archive) across SAP systems.
metadata:
  domain: enterprise-backup-finops
  version: "1.0.0"
  adk_additional_tools:
    - analyze_backup_finops
    - list_sid_disk_snapshots
---

# Backup FinOps & Storage Optimization Skill

Follow this workflow when optimizing backup cloud spend or identifying orphaned/aged snapshots.

## Workflow
1. Call `analyze_backup_finops(gcp_project_id=..., sid=...)` (L1 read-only) to inspect provisioned snapshot GiB, aged/orphaned candidates strictly outside the PITR retention floor, and GCS storage class tiering opportunities.
2. Report:
   - Total snapshots vs. snapshots protected inside the PITR safety floor.
   - Reclaimable snapshot GiB & estimated monthly USD savings.
   - GCS storage-class tiering recommendations (Weekly -> `NEARLINE`, Monthly -> `COLDLINE`/`ARCHIVE`).
3. **Strict Safety Invariant:** NEVER auto-delete snapshots or recommend pruning the latest matched snapshot or anything inside the configured PITR retention safety floor.
