# SAP HANA on GCP Backup Failure RCA Signatures

| Root Cause Category | Key Log / Diagnostic Signals | Safe to Retry Immediately? | Recommended Remediation / Retry Flag |
|---|---|---|---|
| `ORPHANED_EBID_OR_LOG_FULL` | `/hana/log >= 90%` OR orphaned Backint EBID / log volume full | **No (`False`)** | Stabilize `/hana/log` (temporary filesystem backup / reclaim log) before re-enabling Backint log archiving. |
| `GCS_IAM_OR_KMS_FORBIDDEN` | HTTP `403`, `storage.objects.create`, `kms`, `PERMISSION_DENIED` | **No (`False`)** | Grant `roles/storage.objectAdmin` on bucket and `roles/cloudkms.cryptoKeyEncrypterDecrypter` (if CMEK) to VM service account; verify with `google_cloud_sap_agent status -f=backint`. |
| `HDBUSERSTORE_AUTH_FAILURE` | `authentication failed`, `hdbuserstore`, `key not found`, `SQLCODE 10` | **No (`False`)** | Repair/re-create `hdbuserstore` key as `<sid>adm` (`hdbuserstore list`) and verify `hdbsql -U <key>`. |
| `STALE_PREPARED_HANA_SNAPSHOT` | `data snapshot already exists`, `prepared snapshot`, `BACKUP DATA FOR FULL SYSTEM` conflict | **Yes (`True`)** | Retry `hanadiskbackup` with `-abandon-prepared=TRUE` on the active PRIMARY node. |
| `GCS_QUOTA_RATE_LIMIT_429` | HTTP `429`, `rateLimitExceeded`, `Too Many Requests` | **Yes (`True`)** | Retry with backoff; check `parallel_streams` and GCS bucket object mutation rate. |
| `DISK_SNAPSHOT_RATE_LIMIT` | `snapshot rate limit`, `6 snapshots per hour`, `RESOURCE_EXHAUSTED` | **Yes (`True`)** | Wait out the GCE 6-snapshots/60-min per-disk window before retrying `hanadiskbackup`. |
| `HA_SECONDARY_NODE_TRIGGER` | Triggered on HSR secondary (`mode=sync`/`syncmem`), SQL port unavailable | **Yes (`True`)** | Redirect backup retry strictly to the verified active `PRIMARY` node. |
