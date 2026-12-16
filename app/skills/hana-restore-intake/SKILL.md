---
name: hana-restore-intake
description: >
  Use when the user asks to restore or perform point-in-time recovery (PITR) of an SAP
  HANA database (`db_only`) or both a GCE VM and SAP HANA database (`vm_and_db`) using
  Backint or Disk Snapshots, including Self-SID vs. Cross-SID, Standalone vs. HSR +
  Pacemaker HA Cluster (SLES/RHEL), Tenant-only vs. Full-System (SYSTEMDB + Tenant),
  and specific Backup ID (`CLEAR LOG`) runbooks.
metadata:
  domain: sap-hana-gcp
  version: "3.0.0"
  adk_additional_tools:
    - resolve_vms_by_sid
    - list_sid_disk_snapshots
    - list_approved_custom_hooks
    - get_sid_restore_owners
    - set_sid_restore_owners
    - send_restore_mfa_email
    - list_pending_restore_approvals
    - request_restore_approval
    - review_restore_approval
    - request_restore_mfa_challenge
    - validate_restore_request
    - execute_hana_restore
    - get_restore_job_status
    - discover_hana_topology
---

# SAP HANA Restore & Recovery Skill (Backint Self-SID & Cross-SID — Standalone & HSR + Pacemaker)

Follow this workflow whenever a user requests a database restore, point-in-time recovery (PITR), full system rollback, system copy/refresh, or VM + database restore.

## Key Guardrails
- **Self-SID Backint Restore (`source_sid == target_sid`)**: Requires **NO temporary cross-SID folder remapping** — existing `/usr/sap/<SID>/SYS/global/hdb/opt/backint/backint-gcs/parameters.json` already points to the right GCS bucket and SID prefix.
- **SYSTEMDB First Rule**: Always recover `SYSTEMDB` first **only if** a full system/catalog restore is required (`restore_target_type="full_system"`), followed by the Tenant DB. If `SYSTEMDB` is healthy, use **Option 1: Tenant Database Restore Only (`restore_target_type="tenant_only"`)**.
- **HSR + Pacemaker Safety Rule**: In an HSR cluster, **NEVER restore while Pacemaker is active** — cluster monitoring will detect the stopped database and trigger failover or STONITH fencing. Always put Pacemaker into maintenance mode (`crm` on SLES / `pcs` on RHEL), **first record the Secondary's live HSR site name, replication mode (`sync`/`syncmem`/`async`), and operation mode (`logreplay`/`logreplay_readaccess`) via `hdbnsutil -sr_state` before breaking replication**, stop & unregister the Secondary (`HDB stop` + `hdbnsutil -sr_unregister`), restore strictly on Primary, take a fresh full backup on Primary, re-register & start Secondary using the exact recorded site name & replication mode, validate `systemReplicationStatus.py` shows `ACTIVE`, then clean up & exit maintenance mode.

## 1. Collect & Auto-Resolve Required Parameters
Collect all missing required fields (never invent projects, SIDs, VM names, timestamps, or backup IDs):
- **Restore Scope**: `db_only` (DB only) or `vm_and_db` (VM first → HANA DB second).
- **Source & Target**: Source/Target SID, GCP Project ID, VM hostname (if omitted, call `resolve_vms_by_sid(...)` to auto-resolve Primary + Secondary + Instance # + HSR mode).
- **Backup Source (`backint` vs `disk_snapshot`)**:
  - When restoring via **GCE Disk Snapshot** (`restore_backup_source="disk_snapshot"`), **ALWAYS call `list_sid_disk_snapshots(gcp_project_id=..., sid=..., vm_hostname=...)` first** to automatically identify the latest `/hana/data` snapshots belonging to that exact SAP system & SID (filtering out unrelated VM boot disks and `-log`/`-backup` disks). Present the auto-identified `recommended_latest_snapshot` (name, UTC timestamp, disk size, source disk, match reason) and other recent matched snapshots, and allow passing `source_snapshot_name="latest"` (or the chosen snapshot name) to `validate_restore_request(...)`.
- **Restore Target Type**: `tenant_only` (Option 1 — most common, SYSTEMDB stays running) or `full_system` (Option 2 — `SYSTEMDB` via `recoverSys.py` first, then Tenant DB).
- **Recovery Method**:
  - `pitr`: Point-in-Time Recovery (`UNTIL TIMESTAMP 'YYYY-MM-DD HH:MM:SS' USING CATALOG BACKINT CHECK ACCESS USING BACKINT`) — requires `recovery_timestamp_utc`.
  - `most_recent`: Most Recent State (`UNTIL TIMESTAMP '2099-12-31 23:59:59' USING CATALOG BACKINT`).
  - `specific_backup_id`: Specific Data Backup Only without log replay (`RECOVER DATA ... USING BACKUP_ID <BACKUP_ID> USING CATALOG BACKINT CLEAR LOG`) — requires `specific_backup_id`.
  - `snapshot_point`: Exact Disk Snapshot Point Only (`USING SNAPSHOT CLEAR LOG`) when using `disk_snapshot` without log replay.
- **Disk Snapshot Overrides (Optional when `disk_snapshot`)**: `source_snapshot_group_name`, `data_disk_name` (auto-detected if blank), `new_disk_name`, `new_disk_type` (`pd-ssd`/`pd-balanced`/`pd-extreme`/`hyperdisk-balanced`/`hyperdisk-extreme`).
- **Optional Custom Pre-Restore / Post-Restore Hook Scripts**: Call `list_approved_custom_hooks(gcp_project_id=target_gcp_project, activity="restore", sid=target_sid)` and offer any approved Pre-Restore / Post-Restore scripts (`pre_hook_ids`, `post_hook_ids`) to run automatically before/after recovery stages.
- **Target Deployment & OS**: `target_deployment_type` (`auto`, `standalone`, or `ha_hsr_pacemaker`) and `os_distro` (`sles` for `crm` or `rhel` for `pcs`).

## 2. Validate & Offer Execution Mode Choice (Automated vs. Manual)
1. Call `validate_restore_request(...)` with all collected parameters (including `execution_mode="manual"` or `"automated"` if specified).
2. **Never silently override rejected parameters**: If `validate_restore_request` returns `validation_error`, STOP immediately, report the exact validation error, and ask the user for a corrected value.
3. Present the summary, `restore_plan_hash`, and explicitly offer BOTH options:
   - **Option A — Automated Recovery via Tool (Zero-SSH)**: Supported for Self-SID `db_only` restores (both Standalone and 5-stage HSR + Pacemaker SLES/RHEL). Automatically runs Pre-Flight checks (Backint agent, `parameters.json`, `hdbbackupdiag --check`, and HANA recovery privileges BEFORE touching Pacemaker or stopping DBs), orchestrates Pacemaker maintenance mode & Secondary unregister/re-register on HA clusters, executes the Backint recovery, takes fresh post-restore full backups, validates HSR `ACTIVE`, and exits maintenance mode.
   - **Option B — Manual Recovery (Copy-Ready Phased Runbook)**: Produces the complete phased copy-ready commands with zero live system mutations so the operator can execute each phase manually.

## 3. Execute Based on User Selection
- **If the user selects Manual Recovery**:
  - Call `execute_hana_restore(restore_plan_hash=..., execution_mode="manual", user_confirmed=False, apps_stopped_confirmed=False, confirm_target_sid="", dry_run=False)` and present the full phased runbook (`Phase 1`, `Phase 2A` or `Phase 2B` Steps 1–9, and `Common Pitfalls & Watch-Outs`).
- **If the user selects Automated Recovery via Tool**:
  - Verify `automated_supported=True` (if `False`, explain `automated_block_reason` and guide Manual Recovery).
  - **MANDATORY DESTRUCTIVE HITL + 4-EYES APPROVAL + MFA GATE**: Before calling `execute_hana_restore(..., execution_mode="automated", dry_run=False)`, you MUST explicitly collect and confirm with the user:
    1. SAP ABAP/Java Application Servers are stopped and scheduled backups are paused (`apps_stopped_confirmed=True`).
    2. Explicit approval to stop & overwrite the target database (`user_confirmed=True`).
    3. User explicitly types the exact target SID (`confirm_target_sid="<TARGET_SID>"`).
    4. **Owner Approval Workflow** (MANDATORY when enabled):
       - Ensure SID Restore Owner email(s) (from the same organization domain) are configured (`get_sid_restore_owners` / `set_sid_restore_owners`).
       - When `execute_hana_restore` is triggered without an approved `approval_id`, it automatically pauses (`status="awaiting_owner_approval"`), creates the pending approval request, and emails the SID Owner(s).
       - Once the Owner approves via `review_restore_approval(gcp_project_id, approval_id, decision="approved")` or the Dashboard Approval Queue, re-call `execute_hana_restore(..., approval_id=...)` to trigger the restore steps!
    5. **Change-Freeze & ITSM Ticket**: respects Change-Freeze Window and ITSM Change Ticket (`change_ticket`, e.g. `CHG0012345`) when enabled.
  - Note: For automated Tenant DB recovery (`ALTER SYSTEM STOP DATABASE` + `RECOVER DATABASE FOR <TENANT>`), `BACKUP_OPERATOR` (or dedicated `sap-hana-<sid>-recovery-operator` secret) requires `DATABASE RECOVERY OPERATOR` and `DATABASE ADMIN` on `SYSTEMDB`. The VM worker checks this automatically during Pre-Flight BEFORE touching Pacemaker or stopping any DB.
  - Once confirmed, call `execute_hana_restore(...)` -> returns `restore_job_id`, then call `get_restore_job_status(gcp_project_id=..., restore_job_id=..., sid=..., auto_advance=True)` to monitor live stage progress, stream HANA `backup.log`/`backint.log`, and advance HSR stages until completion!
- Load `references/restore-handoff-checklist.md` with `load_skill_resource` whenever detailed Backint commands or pitfalls are requested.
