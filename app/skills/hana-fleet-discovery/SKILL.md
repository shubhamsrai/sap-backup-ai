---
name: hana-fleet-discovery
description: >
  Use when identifying GCE VM(s) strictly from an SAP HANA SID (without knowing VM
  hostnames), scanning an entire GCP project for all SAP HANA SIDs/tenants/HA pairs
  in parallel, checking multi-SID fleet backup status across all databases, listing
  reusable backup policy profiles (`prod_gold`, `prod_fast_rto_hybrid`, `nonprod_silver`),
  or generating cron-staggered multi-SID batch backup plans.
metadata:
  domain: sap-hana-gcp
  version: "1.0.0"
  adk_additional_tools:
    - resolve_vms_by_sid
    - discover_sap_hana_fleet
    - plan_fleet_backup_setup
    - get_all_databases_backup_status
    - discover_hana_topology
---

# SAP HANA Multi-SID / Multi-VM Fleet Discovery & SID-to-VM Resolution Skill

Follow this workflow whenever a user provides ONLY a **GCP Project ID + SAP SID(s)** (without VM hostnames), asks to discover all SAP HANA systems in a project, checks fleet-wide backup status, or wants to apply a standardized backup policy profile across multiple SIDs.

## 1. Execution Mode Default (`dry_run=False`)
- Default to `dry_run=False` for live GCP Compute Engine + parallel IAP SSH discovery.
- Pass `dry_run=True` ONLY when the user explicitly requests dry-run / demo preview.
- Never fabricate mock fleet data when a live call fails.

## 2. SID-First VM Identification (`resolve_vms_by_sid`)
When the user names a specific SAP SID (e.g., *"Find VMs for PRD in my-sap-prod-project"* or *"Configure backup for QAS in sap-nonprod-123"*) without giving VM hostnames:
1. Call `resolve_vms_by_sid(gcp_project_id, sid, force_refresh=False, dry_run=False)`.
   - **Tier 1**: Warm `FleetRegistry` TTL cache (instant O(1)).
   - **Tier 2**: Single `gcloud compute instances list` scanning GCE labels (`sap-sid`, `sid`, `hana-sid`, `sap-sids`, `goog-sap-sid`), metadata, network tags, disks, and hostnames.
   - **Tier 3**: Bounded `ThreadPoolExecutor` parallel IAP SSH probe across candidate SAP HANA VMs, automatically correlating HA `PRIMARY` vs. `SECONDARY` nodes.
   - **Tier 4**: Indexes all discovered SIDs into `FleetRegistry` and `tool_context.state["topologies"]`.
2. Report:
   - Resolved **Primary VM** + Zone, **Secondary HA VM(s)** + Zone, HSR health, all tenant databases (`SYSTEMDB` + tenants), `/hana/data` disks, and `resolution_tier`.
   - If `recommended_label_commands` is non-empty, optionally show those `gcloud compute instances add-labels` commands so future lookups resolve directly at Tier 2.

## 3. Full-Project Fleet Discovery (`discover_sap_hana_fleet`)
When the user asks to discover all SAP HANA databases/VMs across a project (or multiple SIDs like `"HA7,PRD,DEV"`):
1. Call `discover_sap_hana_fleet(gcp_project_id, sid_filter="", force_refresh=False, dry_run=False)`.
2. Summarize the discovered fleet cleanly in a table (SID, Deployment Type, Primary VM, Secondary VM, Databases `SYSTEMDB` + tenants, Cluster Health).
3. If the user also wants backup health across every database, call `get_all_databases_backup_status(gcp_project_id, vm_hostname="", secondary_vm_hostname="", hdbuserstore_key="", dry_run=False)` which queries `SYS_DATABASES.M_BACKUP_CATALOG` across all primary nodes in parallel.

## 4. Reusable Multi-SID Batch Planning (`plan_fleet_backup_setup`)
When configuring backups for **multiple SIDs** using a standardized profile:
1. Present the available reusable policy templates (`prod_gold`, `prod_fast_rto_hybrid`, `prod_compliance_tiered`, `nonprod_silver`) and confirm the primary GCS bucket, optional separate `weekly_bucket_name` / `monthly_bucket_name` (or same bucket), profile, timezone, and alert notification channel.
2. Call `plan_fleet_backup_setup(...)` — it automatically resolves VMs per SID, staggers daily/weekly/monthly cron start times across SIDs (preventing GCS/network/snapshot quota contention while preserving completion-gated sequential tenant execution inside each SID), skips unhealthy (`SPLIT_BRAIN`/`UNKNOWN`) SIDs safely, and outputs per-SID `plan_hash` values + combined `fleet_plan_hash`.
3. Hand off to `hana-backup-configure` (`apply_backup_setup`) ONLY after explicit user confirmation of each SID's `plan_hash`.

Load `references/fleet-discovery-guide.md` via `load_skill_resource` when explaining GCE labeling best practices or multi-SID staggering mechanics.
