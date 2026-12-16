# SAP HANA Multi-SID / Multi-VM Fleet Discovery & Labeling Guide

## 4-Tier SID -> VM Resolution Waterfall

| Tier | Mechanism | Latency | Notes |
| --- | --- | --- | --- |
| **Tier 1** | `FleetRegistry` TTL cache (in-memory + 0600 local JSON) | `< 5 ms` | Bypass with `force_refresh=True` after HSR failover or VM changes |
| **Tier 2** | Single `gcloud compute instances list` inspecting labels, metadata, tags, disks, hostnames | `~1-2 s` | Evaluates all project VMs in 1 API call; filters out GKE/bastion/NAT VMs |
| **Tier 3** | Bounded `ThreadPoolExecutor(max_workers=6)` parallel IAP SSH probe | `~3-8 s` | Confirms live `/usr/sap/<SID>/HDB<NN>`, `hdbnsutil -sr_state`, `M_DATABASES`, `hdbuserstore` |
| **Tier 4** | Registry sync + optional GCE label commands | `< 5 ms` | Caches neighboring SIDs discovered on shared VMs automatically |

## Recommended GCE Labels for Instant SID Identification
Label every SAP HANA VM (both Primary and HA Secondary nodes) with:
- Single-SID VM: `sap-sid=<sid_lowercase>`, `sap-role=hana`
- Multi-SID shared VM: `sap-sids=<sid1>_<sid2>`, `sap-role=hana`

Example:
```bash
gcloud compute instances add-labels hana-node-1 \
  --zone=us-central1-a --project=my-sap-prod-project \
  --labels=sap-sid=prd,sap-role=hana
```

## Reusable Enterprise Backup Policy Profiles

| Profile ID | Strategy | Default Schedule | Retention | Stagger Step |
| --- | --- | --- | --- | --- |
| `prod_gold` | Option A (`backint_full_and_log`) | Daily `0 2 * * *` + Weekly `0 1 * * 0` | 14 daily, 4 weekly, 30d logs | `30 min` |
| `prod_fast_rto_hybrid` | Option B (`hybrid_weekly_backint_daily_snapshot_log`) | Daily `0 2 * * *` + Weekly `0 1 * * 0` | 14 daily snapshots, 4 weekly Backint, 30d logs | `25 min` |
| `nonprod_silver` | Option C (`daily_snapshot_and_backint_log`) | Daily `0 3 * * *` | 7 daily snapshots, 14d logs | `20 min` |

## Two-Level Concurrency Protection
1. **Across SIDs (Fleet Level)**: `plan_fleet_backup_setup` staggers Cloud Scheduler cron start times by `stagger_minutes_between_sids` across SIDs so GCS bandwidth and Compute Snapshot API quotas are not saturated simultaneously.
2. **Within Each SID (Database Level)**: `run_sequential_backint.sh` runs `SYSTEMDB -> Tenant 1 -> Tenant 2` strictly sequentially with `flock` and `SYS_DATABASES.M_BACKUP_CATALOG` completion gates (`running == 0`) before triggering the next tenant.
