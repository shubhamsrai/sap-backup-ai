# Ransomware & Backup Immutability Indicators

## High-Signal Ransomware Backup Anomalies
1. **Sudden Backup Delta / Disk Size Spike (>= 2.5x median):** Encrypted data compresses poorly and triggers full-block rewrites across `/hana/data` volumes.
2. **Abnormal Snapshot Burst (> 6 snapshots in 24h for a single disk):** May indicate misconfigured automation or unauthorized snapshot cycling aimed at pushing clean snapshots past retention limits.
3. **Unlocked GCS Retention Policy:** Without `retentionPolicy.isLocked = true` (WORM Bucket Lock) or Soft Delete, a compromised IAM principal with `storage.objects.delete` can wipe backups prior to ransom demand.

## Recommended Hardening Controls
- Enforce **GCS Bucket Lock (WORM)** on compliance backup buckets.
- Enforce **Uniform Bucket-Level Access** and **Public Access Prevention = enforced**.
- Keep **Zero-SSH + Split Least-Privilege DB Secrets** active so backup monitoring credentials cannot drop or alter databases.
