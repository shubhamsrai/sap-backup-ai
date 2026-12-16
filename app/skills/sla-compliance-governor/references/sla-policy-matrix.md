# Enterprise Backup SLA & RPO/RTO Policy Reference

| Environment Tier | Full / Snapshot RPO Target | Log Backup RPO Target | Recommended Strategy | Minimum Log Retention |
| :--- | :--- | :--- | :--- | :--- |
| **Tier-1 Production (Mission-Critical)** | <= 24 hours | <= 15–60 minutes | Option B (Disk Snapshot + Log) or Option C (Hybrid Weekly Backint + Daily Snapshot) | >= 30 days (PITR floor) |
| **Tier-2 Production / Business Critical** | <= 24 hours | <= 60 minutes | Option A (GCS Backint Full + Log) or Option B | >= 14–30 days |
| **Non-Production (QA / Dev / Sandbox)** | <= 48–168 hours | <= 4 hours (or log overwrite if approved) | Option B or Option D (Native Disk -> GCS -> Purge) | >= 7 days |

## Schedule Staggering Rules
- Separate concurrent full backups on the same VM or shared VPC egress by at least **45 minutes**.
- Never schedule weekly Backint full backups and daily disk snapshots at the same minute on the same SID.
