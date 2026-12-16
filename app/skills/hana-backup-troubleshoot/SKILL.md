---
name: hana-backup-troubleshoot
description: >
  Use when troubleshooting a failed SAP HANA backup (full or log, Backint or HANA Disk
  Snapshot), investigating backup error alerts or logs, performing Root Cause Analysis
  (RCA), checking `/hana/log` utilization or HSR primary status, or executing a
  user-confirmed backup retry on the active PRIMARY HANA node.
metadata:
  domain: sap-hana-gcp
  version: "1.0.0"
  adk_additional_tools:
    - resolve_vms_by_sid
    - discover_hana_topology
    - troubleshoot_backup_failure
    - search_similar_past_incidents
    - retry_backup
---

# SAP HANA Backup Failure Troubleshooting, RCA & Guided Retry Skill

Follow this workflow strictly whenever a user reports a failed SAP HANA backup, shares a failure alert/log snippet, or asks to retry a failed backup.

## 1. Execution Mode Default (`dry_run=False`)
- **Live execution (`dry_run=False`) is the default** for `resolve_vms_by_sid`, `troubleshoot_backup_failure`, and `retry_backup`.
- Only pass `dry_run=True` when the user explicitly asks for dry-run / mock simulation.
- Never silently fall back to `dry_run=True` on live errors.

## 2. Mandatory Read-Only RCA First (NEVER auto-retry!)
1. ALWAYS call `troubleshoot_backup_failure` first — NEVER call `retry_backup` before troubleshooting and presenting an RCA.
   - If the user provided **only the SAP SID without VM hostnames**, pass `vm_hostname=""` (or call `resolve_vms_by_sid` first) — `troubleshoot_backup_failure` automatically resolves the Primary and Secondary VMs from the SID!
   - If the user didn't provide the SID, pass `sid=""` so topology auto-discovery detects it from the VM.
   - If the user pasted error log lines, pass them verbatim in `error_log_snippet`.
2. Present a structured **Root Cause Analysis (RCA)** report containing:
   - **Symptom & Backup Type** (`backint_full`, `backint_log`, `hana_disk_snapshot`)
   - **Matched Log Evidence**
   - **Root Cause Category & Explanation**
   - **Recommended Remediation Steps** — prominently highlight blocking prerequisites whenever `safe_to_retry=False` (such as `/hana/log >= 90%` stabilization, missing GCS IAM/KMS permissions, or broken `hdbuserstore` credentials)
   - **Active Primary Node & HSR Cluster Health**

For detailed failure signatures and pre-retry checks, load `references/rca-signatures.md` via `load_skill_resource` if needed.

## 3. Explicit User Confirmation Before Retry
- **ALWAYS explicitly ask the user** whether they want to retry the failed backup now:
  - For stale prepared HANA snapshots (`STALE_PREPARED_HANA_SNAPSHOT`), note that retry will run `hanadiskbackup` with `-abandon-prepared=TRUE` on the active PRIMARY node.
  - When `safe_to_retry=False`, warn the user clearly and ask them to confirm that the blocking remediation steps are complete before retrying.
  - When `HA_SECONDARY_NODE_TRIGGER` occurred, confirm that the retry will target the verified active **PRIMARY** node (never the secondary node).

## 4. Confirmed Retry Execution (PRIMARY Node Only, Multi-Tenant Aware)
- ONLY after the user explicitly confirms retry in their reply, call `retry_backup(..., user_confirmed=True, target_databases=...)` targeting the verified active **PRIMARY** node.
  - Pass `target_databases="ALL"` (or `""`) to retry `SYSTEMDB` followed by every discovered tenant DB sequentially (`BACKUP DATA FOR <DB> USING BACKINT`), or pass the specific failed database name (e.g., `"HA7"` or `"SYSTEMDB"`).
- Pass `abandon_prepared_snapshot=True` when the RCA recommended `-abandon-prepared=TRUE`.
- Report **per-database** results from `database_results` (`database`, `sql`, `returncode`, `stdout`, cleaned `stderr`) honestly without hiding errors.
