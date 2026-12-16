# SAP HANA Backint Self-SID Restore & Recovery Reference (Standalone vs. HSR + Pacemaker)

> **Key Takeaway:** Always recover `SYSTEMDB` first (only if a full system/catalog restore is required), followed by the Tenant DB. In an HSR + Pacemaker HA cluster, **never restore while Pacemaker is active** — cluster monitoring will detect the stopped database and trigger failover or STONITH fencing.
> **Self-SID Backint:** Restoring to the same SID requires **no temporary cross-SID folder remapping** because `/usr/sap/<SID>/SYS/global/hdb/opt/backint/backint-gcs/parameters.json` already points to the correct Cloud Storage bucket and SID folder path.

## Standalone vs. HSR Cluster Restore at a Glance
| Phase | Standalone Target | HSR + Pacemaker HA Cluster Target |
| :--- | :--- | :--- |
| **Pre-Restore** | Stop SAP Apps & disable scheduled backups. | Stop SAP Apps, disable backups, enable Pacemaker maintenance mode, and stop/unregister Secondary. |
| **Backint Config** | Use existing `parameters.json` (same SID/bucket). | Use existing `parameters.json` (both nodes share the same bucket/config). |
| **Restore Execution** | Run `recoverSys.py` (`SYSTEMDB`) and/or `RECOVER DATABASE` (Tenant). | Run restore strictly on the Primary node only. |
| **Post-Restore** | Validate DB, fresh full backup if `CLEAR LOG`, re-enable backups, start SAP Apps. | Take fresh full backup, re-register & start Secondary, verify HSR `ACTIVE`, cleanup & exit maintenance mode. |

## Phase 1: Pre-Recovery Preparation (Common to Both)
1. Validate Agent for SAP (Backint v3.7+) status: `sudo /usr/bin/google_cloud_sap_agent status` and verify `/usr/sap/<SID>/SYS/global/hdb/opt/backint/backint-gcs/parameters.json`.
2. Stop SAP Application Servers & pause scheduled Cloud Scheduler / cron / Cockpit backups.
3. Inspect backup catalog as `<sid>adm`: `hdbbackupdiag -d /usr/sap/<SID>/SYS/global/hdb/backint/SYSTEMDB --check`.

## Phase 2A: Standalone SAP HANA Self-SID Restore
- **Option 1 — Tenant Database Only (Most Common):**
  1. `ALTER SYSTEM STOP DATABASE <TENANT_SID>;` (via `hdbsql` on `SYSTEMDB`)
  2. PITR: `RECOVER DATABASE FOR <TENANT_SID> UNTIL TIMESTAMP 'YYYY-MM-DD HH:MM:SS' USING CATALOG BACKINT CHECK ACCESS USING BACKINT;`
     Most Recent: `RECOVER DATABASE FOR <TENANT_SID> UNTIL TIMESTAMP '2099-12-31 23:59:59' USING CATALOG BACKINT;`
     Specific Backup ID (`CLEAR LOG`): `RECOVER DATA FOR <TENANT_SID> USING BACKUP_ID <BACKUP_ID> USING CATALOG BACKINT CLEAR LOG;`
  3. Verify: `SELECT DATABASE_NAME, ACTIVE_STATUS FROM M_DATABASES;`
- **Option 2 — Full System (`SYSTEMDB` + Tenant DB):**
  1. `HDB stop`
  2. `HDBSettings.sh recoverSys.py --command="RECOVER DATABASE UNTIL TIMESTAMP 'YYYY-MM-DD HH:MM:SS' USING CATALOG BACKINT"` (or `RECOVER DATA USING BACKUP_ID <BACKUP_ID> USING CATALOG BACKINT CLEAR LOG`)
  3. Once `SYSTEMDB` starts, recover Tenant DB(s) via Option 1.
- **Standalone Post-Recovery:** Verify `HDB info` / `sapcontrol -nr <NR> -function GetProcessList`, take a fresh full backup if `CLEAR LOG` was used, re-enable scheduled backups, start SAP Apps.

## Phase 2B: HSR + Pacemaker HA Cluster Self-SID Restore (Strict 9-Step Sequence)
1. **Maintenance Mode (root):** SLES `crm configure property maintenance-mode=true` (`crm_mon -rfn`) | RHEL `pcs property set maintenance-mode=true` (`pcs status`).
2. **Record HSR Mode & Site Name, Then Stop & Unregister Secondary (`<sid>adm` on Secondary):** `hdbnsutil -sr_state | grep -iE 'mode:|operation mode:|site name:'` (note exact site name, replicationMode, and operationMode BEFORE unregistering), then `HDB stop && hdbnsutil -sr_unregister`.
3. **Restore Strictly on Primary:** Run Phase 2A (`SYSTEMDB` first if needed, then Tenant DB); confirm `HDB info` green.
4. **Fresh Full Backup on Primary (Required for HSR):** `BACKUP DATA USING BACKINT ('initial_post_restore_sysdb');` and `BACKUP DATA FOR <TENANT_SID> USING BACKINT ('initial_post_restore_tenant');`.
5. **Verify Primary HSR Enablement (`<sid>adm` on Primary):** `hdbnsutil -sr_state` (confirm `mode: primary`; if needed `hdbnsutil -sr_enable --name=<PRIMARY_SITE>`).
6. **Re-Register & Start Secondary (`<sid>adm` on Secondary):** `hdbnsutil -sr_register --remoteHost=<PRIMARY> --remoteInstance=<NR> --replicationMode=<CAPTURED_MODE> --operationMode=<CAPTURED_OP_MODE> --name=<CAPTURED_SECONDARY_SITE> && HDB start` (using the exact values recorded in Step 2 before `-sr_unregister`).
7. **Validate HSR Sync (`<sid>adm` on Primary):** `python $DIR_INSTANCE/exe/python_support/systemReplicationStatus.py` until all services show `ACTIVE`.
8. **Clean Up & Exit Maintenance Mode (root):** SLES `crm resource cleanup && crm configure property maintenance-mode=false` (`crm_mon -rfn`, `SAPHanaSR-showAttr`) | RHEL `pcs resource cleanup && pcs property set maintenance-mode=false` (`pcs status`).
9. **Final Validation:** Verify VIP / ILB health check on Primary, re-enable scheduled backups, start SAP Application Servers.

## Common Pitfalls & Watch-Outs
- **Log Locations:** Check HANA `backup.log`, `/usr/sap/<SID>/SYS/global/hdb/opt/backint/backint-gcs/logs`, and `/var/log/google-cloud-sap-agent/`.
- **Never Rename GCS Folders or Files:** Modifying GCS object paths breaks Backint recovery until reverted.
- **Encryption Keys:** Confirm VM SA has KMS/CSEK decrypt IAM and `encryption_key` path in `parameters.json` is intact.
- **Split-Brain Backup Overwrite Risk:** Never start the secondary node standalone while Pacemaker is in maintenance mode with scheduled backups enabled.
