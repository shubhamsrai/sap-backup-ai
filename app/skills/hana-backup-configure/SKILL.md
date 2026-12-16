---
name: hana-backup-configure
description: >
  Use when configuring, planning, applying, or triggering on-demand SAP HANA database
  backups on Google Cloud (multi-SID, SYSTEMDB + all tenant DBs, HA/HSR or standalone),
  auto-discovering SIDs/tenants/disks via IAP SSH, checking or creating GCS backup
  buckets with lifecycle policies, setting up Backint (`installbackint`,
  `configurebackint`, VM IAM `roles/storage.objectAdmin`, `google_cloud_sap_agent status
  -f=backint`, and SAP HANA `global.ini`), staggered per-database Cloud Scheduler jobs,
  or Cloud Monitoring backup failure alerts.
metadata:
  domain: sap-hana-gcp
  version: "1.0.0"
  adk_additional_tools:
    - resolve_vms_by_sid
    - discover_sap_hana_fleet
    - plan_fleet_backup_setup
    - discover_hana_topology
    - check_gcs_bucket
    - plan_backup_setup
    - apply_backup_setup
    - list_approved_custom_hooks
    - trigger_hana_backup
---

# SAP HANA Multi-SID Backup Configuration Skill

Follow this workflow strictly in order whenever a user asks to configure, plan, or apply SAP HANA backups on Google Cloud.

## 1. Execution Mode Default (`dry_run=False`)
- **Live execution (`dry_run=False`) is the default** for `resolve_vms_by_sid`, `discover_sap_hana_fleet`, `discover_hana_topology`, `check_gcs_bucket`, and `apply_backup_setup`.
- Only pass `dry_run=True` when the user explicitly requests dry-run, mock, or preview-only simulation.
- **Never silently fall back to `dry_run=True`**: if a live call returns an error (VM lookup, auth, or IAP SSH failure), STOP and report the exact error to the user.

## 2. Minimal Initial Intake (SID-First OR VM-Optional!)
Only ask for what is missing from these items before starting discovery:
1. **GCP Project ID**
2. **Target SAP SID(s)** (e.g., `HA7` or `PRD,QAS`) **OR** VM Hostname(s) (optional — if the user provides SID(s) without VM names, automatically call `resolve_vms_by_sid` or `discover_sap_hana_fleet` to identify the Primary & Secondary GCE VMs!)
3. **GCS Bucket Name**

NEVER ask the user for GCP zone, HANA instance number, tenant database names, or `/hana/data` disk names — and do NOT force the user to look up GCE VM hostnames if they already gave the SAP SID(s)!

## 3. Auto-Discovery & GCS Bucket Check
1. Resolve topology automatically:
   - If the user gave **SID(s) without VM hostnames** (or asked to configure all HANA DBs in a project), call `resolve_vms_by_sid(gcp_project_id, sid, force_refresh=False, dry_run=False)` or `discover_sap_hana_fleet(gcp_project_id, sid_filter, force_refresh=False, dry_run=False)`.
   - If the user gave explicit **VM hostname(s)**, call `discover_hana_topology(gcp_project_id, vm_hostname, secondary_vm_hostname, dry_run=False, mock_cluster_state="")`.
   - Report all discovered SIDs, resolved Primary & Secondary VMs, tenants (`SYSTEMDB` + tenants), instance numbers, `/hana/data` disks, zones, and HSR roles.
   - If any SID reports `SPLIT_BRAIN` or `UNKNOWN` cluster health, **STOP immediately** for that SID and explain Pacemaker/HSR remediation. Never plan or schedule backups on an unhealthy cluster or secondary node.
2. Call `check_gcs_bucket(gcp_project_id, bucket_name, dry_run=False, mock_bucket_exists=True)` as soon as you have the GCS bucket name.
   - If `status == "bucket_not_found"`, explicitly inform the user that `gs://<bucket_name>` does not exist and **ask for explicit confirmation to create it with the same name and defined lifecycle policies** (confirming location such as `US` and storage class such as `STANDARD`).
   - NEVER set `create_bucket_if_missing=True` or `bucket_creation_confirmed=True` until the user explicitly confirms.

## 4. Backup Policy Collection (per discovered SID — Flexible Daily / Weekly / Monthly Tiers & Buckets)
Ask ONLY for missing policy inputs, configuring ONLY the tiers that exist per customer requirements:
- **Backup Strategy**:
  - **Option A** (`backint_full_and_log`): Full Backint + Log Backint (supports any combination of Daily, Weekly, and/or Monthly full backups)
  - **Option B** (`hybrid_weekly_backint_daily_snapshot_log`): Weekly Backint Full + Daily HANA Disk Snapshot + Log Backint (+ optional Monthly Backint archive)
  - **Option C** (`daily_snapshot_and_backint_log`): Daily HANA Disk Snapshot + Log Backint (+ optional Weekly and/or Monthly Backint archive)
  - **Option D** (`native_disk_gcs_purge`): Pre-Check & Purge -> Native SQL Disk Backup -> GCS Upload (works for `hana`, `maxdb`, `ase`, `oracle`, `db2`, `mssql`; also collect `db_engine`, `staging_dir` default `/backup`, `disk_retention_count` default `1`, `max_disk_usage_pct` default `85`)
- **Active Tiers & Retention Policies** (only enable the tiers the customer's retention policy requires; pass `""` and `0` for unused tiers):
  - **Daily** (optional): `daily_schedule_cron` + `daily_full_retention_count`
  - **Weekly** (optional): `weekly_schedule_cron` + `weekly_full_retention_count` + **same bucket or different bucket** (`weekly_bucket_name`, plus optional `weekly_storage_class` such as `STANDARD`/`NEARLINE`)
  - **Monthly** (optional): `monthly_schedule_cron` (e.g., `0 1 1 * *`) + `monthly_full_retention_count` (e.g., `12` months = `360d`) + **same bucket or different bucket** (`monthly_bucket_name`, plus optional `monthly_storage_class` such as `COLDLINE`/`ARCHIVE`)
  - **Logs**: `log_retention_days` (must satisfy operational PITR floor `>= max(daily_days, weekly_days)`)
- If the customer specifies a **separate GCS bucket** for weekly and/or monthly backups, also call `check_gcs_bucket` on those buckets before calling `plan_backup_setup`!
- **Timezone**: IANA timezone (e.g., `UTC`, `America/New_York`)
- **Alert Notification Target**: Cloud Monitoring notification channel resource name or email
- **Optional**: `hdbuserstore` key alias (default `BACKUP_KEY`), custom GCS `folder_prefix`

## 5. Deterministic Plan & PITR Safety Floor
1. Call `plan_backup_setup` for each discovered SID.
2. **Never silently override rejected user parameters**: If `plan_backup_setup` returns `validation_error` (e.g., PITR safety violation where `log_retention_days` is shorter than the longest full backup retention window), STOP immediately — do NOT adjust the parameter and retry. Report the exact error and ask the user to confirm a corrected value.
3. Present a clear plan summary including:
   - Step 0: GCS bucket creation (if missing)
   - Step 1: GCS SID-scoped non-destructive lifecycle rules
   - Step 2A: Agent for SAP Backint (`installbackint`, default `parameters.json` + tier `parameters_*.json` via `configurebackint`, VM service account `roles/storage.objectAdmin`, and `google_cloud_sap_agent status -b=... -f=backint`) on PRIMARY + HA SECONDARY nodes
   - Step 2B: SAP HANA `global.ini` `[backup]` live reconfiguration via `hdbsql` (`WITH RECONFIGURE`) on PRIMARY + `[backup]` sync on HA SECONDARY + `[persistence]` fallback path check
   - Step 3: **Pub/Sub Trigger Infrastructure + Completion-Gated Sequential Cloud Scheduler Jobs** — creates the Pub/Sub topic (`sap-hana-backup-triggers`), per-VM pull subscriptions (`sap-hana-<sid>-<vm>-sub`) with `roles/pubsub.subscriber` IAM, and deploys/starts `sap-hana-backup-listener-<sid>.service` (systemd) on BOTH PRIMARY and HA SECONDARY nodes (verifying HSR `PRIMARY` at runtime so only the active primary runs backups even after HA failover). Backint full backups run `run_sequential_backint.sh` (`flock`-locked, `SYSTEMDB` -> Tenant 1 -> Tenant 2 ..., where Tenant #2 ONLY triggers after Tenant #1 completely finishes via synchronous `hdbsql` + `SYS_DATABASES.M_BACKUP_CATALOG` `running == 0`). HANA Disk Snapshots run once per SID covering `FULL_SYSTEM`. Present the exact ordered `database_sequence`!
   - Step 4: Cloud Logging failure metrics + Cloud Monitoring notification channel & alert policies
   - Exact SHA-256 `plan_hash`

For detailed Backint parameter and `global.ini` requirements, load `references/backint-checklist.md` with `load_skill_resource` when needed.

## 6. Approval-Gated Apply & Honest Outcome Grounding
- If the user explicitly asked for dry-run mode, call `apply_backup_setup(..., dry_run=True, user_confirmed=False, bucket_creation_confirmed=...)` to return the dry-run preview.
- In default live mode (`dry_run=False`), wait for explicit user approval of `plan_hash` (and missing bucket creation if applicable), then call `apply_backup_setup(..., dry_run=False, user_confirmed=True, bucket_creation_confirmed=...)`.
- **Report ONLY verified tool outcomes**: Never claim a step (`global.ini`, Backint status/IAM, Cloud Scheduler, or Alert Policies) succeeded unless that sub-step returned `status` in `{"applied", "created", "already_exists"}`. Surface verified `google_cloud_sap_agent status` and `M_INIFILE_CONTENTS` values when present, and report any failed sub-step with its exact error.

## 7. On-Demand Multi-Tenant Backup Execution (`trigger_hana_backup`)
When the user asks to trigger or run a database backup immediately (NOT troubleshooting a failure):
1. Ensure topology has been discovered so ALL installed databases (`SYSTEMDB` + every tenant DB such as `HA7`, `FIN`, etc.) and the active **PRIMARY** node are verified.
2. **List ALL discovered databases** (`SYSTEMDB` + every tenant DB) clearly to the user and ask for explicit confirmation on:
   - Which database(s) to back up: **`ALL`** (strictly sequential completion-gated chain: `SYSTEMDB` -> Tenant 1 -> Tenant 2 ..., where Tenant #2 ONLY triggers after Tenant #1 completely finishes via `SYS_DATABASES.M_BACKUP_CATALOG` check), or specific tenant database(s) (e.g., `HA7`, `SYSTEMDB,HA7`).
   - Backup type (`backint_full`, `backint_log`, `hana_disk_snapshot`, or `native_disk_gcs_purge` with Option D params if selected).
   - Optional Pre-Backup / Post-Backup Hook Scripts: call `list_approved_custom_hooks(gcp_project_id, activity="backup", sid=sid)` and if approved hooks exist, ask whether to attach any `pre_hook_ids` / `post_hook_ids`.
3. ONLY after explicit user confirmation, call `trigger_hana_backup(..., target_databases=..., pre_hook_ids=..., post_hook_ids=..., user_confirmed=True)`.
   - Notice: In SAP HANA MDC, `BACKUP DATA USING BACKINT` without `FOR <TENANT>` only backs up `SYSTEMDB`. `trigger_hana_backup` explicitly runs `BACKUP DATA FOR SYSTEMDB USING BACKINT (...)` and `BACKUP DATA FOR <TENANT> USING BACKINT (...)` strictly sequentially — waiting for `SYS_DATABASES.M_BACKUP_CATALOG` to report 0 running data backups before triggering the next tenant, and skipping remaining tenants if an earlier DB fails.
4. Report **per-database** results from `database_results` (`order`, `database`, `wait_for_database`, `status`, `started_at_utc`, `finished_at_utc`, `duration_seconds`, executed SQL, returncode, and any skipped/failed details) — NEVER claim a tenant DB was backed up unless its entry in `database_results` returned `status == "succeeded"`.
