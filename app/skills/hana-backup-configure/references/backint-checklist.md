# Official Google Cloud Agent for SAP Backint Configuration Checklist

Aligned with `https://docs.cloud.google.com/sap/docs/agent-for-sap/latest/configure-backint-backup-recovery`:

1. **Cloud Storage Bucket & Lifecycle**
   - Bucket exists (or confirmed creation with Uniform Bucket-Level Access enabled).
   - Non-destructive SID-scoped lifecycle deletion rules under `sap-hana/<project>/<SID>/{weekly-full,daily-full,log,catalog}/`.
   - PITR safety floor: `log_retention_days >= max(weekly_full_days, daily_full_days)`.

2. **IAM Roles on GCE VM Service Account**
   - Least-privilege `roles/storage.objectAdmin` on `gs://<bucket>` (or project-level `roles/storage.objectAdmin`).
   - Verified automatically via `google_cloud_sap_agent status -b=<param_file> -f=backint` (`IAM Permissions: All granted`).

3. **Backint Feature Enablement & Parameter Files (ALL Nodes: Primary + HA Secondary)**
   - Run `/usr/bin/google_cloud_sap_agent installbackint -sid=<SID>` as `<sid>adm` if `/usr/sap/<SID>/SYS/global/hdb/opt/hdbbackint` or `backint-gcs/` is absent.
   - Stage & validate via `configurebackint` (using only supported CLI flags: `-f`, `-bucket`, `-folder_prefix`, `-log_to_cloud`, `-compress`, `-parallel_streams` — never `-send_metrics_to_monitoring` as a CLI flag):
     - `parameters.json` (default file, never left at `<GCS Bucket Name>`)
     - `parameters_data_weekly.json` / `parameters_data_daily.json` (with `parallel_streams: 4`, `xml_multipart_upload: true`)
     - `parameters_log.json`
     - `parameters_catalog.json`

4. **SAP HANA `global.ini` Configuration**
   - `[backup]` section (applied live on PRIMARY via `hdbsql -U <key>` with `ALTER SYSTEM ALTER CONFIGURATION ('global.ini', 'SYSTEM') SET ('backup', ...) = ... WITH RECONFIGURE`, and synced on HA SECONDARY):
     - `catalog_backup_using_backint = true`
     - `log_backup_using_backint = true`
     - `parallel_data_backup_backint_channels = 4`
     - `data_backup_parameter_file = /usr/sap/<SID>/SYS/global/hdb/opt/backint/backint-gcs/<data_file>.json`
     - `log_backup_parameter_file = /usr/sap/<SID>/SYS/global/hdb/opt/backint/backint-gcs/parameters_log.json`
     - `catalog_backup_parameter_file = /usr/sap/<SID>/SYS/global/hdb/opt/backint/backint-gcs/parameters_catalog.json`
   - `[persistence]` section verification: confirm `basepath_logbackup` and `basepath_catalogbackup` local fallback directories exist in `M_INIFILE_CONTENTS`.

5. **Validation**
   - Automated: `sudo /usr/bin/google_cloud_sap_agent status -b=<primary_param_file> -f=backint` (`Backint: Enabled`, `Status: Fully Functional`, `IAM Permissions: All granted`).
   - Optional self-test (requires >= 18 GB free disk space): `sudo /usr/bin/google_cloud_sap_agent backint -u=DIAG_<SID> -p=<primary_param_file> -f=diagnose`.
