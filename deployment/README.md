# Multi-Customer Scalable Deployment Guide (HANA + Non-HANA)

This repository contains **zero customer-specific hardcoded values** and supports **any number of SAP HANA and Non-HANA SIDs** (SAP MaxDB, SAP ASE, Oracle, IBM Db2, and GCE VMs) across multiple VPCs and GCP projects.

---

## Recommended Architecture: Unified Zero-Inbound-Port Hub (`deploy_hub.sh`)

```
Gemini Enterprise (A2A) ──► Cloud Run Hub (1 Container Image, ZERO VPC / ZERO PSC-I)
Browser Operators (IAP) ──►   • IAP-Protected Dashboard UI + RBAC (SERVE_MODE=dashboard)
                              • A2A Agent Endpoint (SERVE_MODE=a2a, Discovery Engine IAM)
                              • Gemini AI Pilot RCA (Vertex AI via IAM)
                              • NEVER holds DB passwords or TLS CA certs!
                                    │ Read-only GCP APIs       │ Publish allow-listed jobs
                                    ▼                          ▼
                          Cloud Logging (sap_backup_telemetry)  1 Cloud Pub/Sub Topic
                                    ▲                          │ Outbound HTTPS pull
                                    └──────────┬───────────────┘ (Private Google Access)
                   Customer SAP VPC(s) — ZERO INBOUND PORTS (DENY tcp:22, NO DB ports!)
                   ├── SAP HANA VMs    : vm_agent/sap_backup_agent.py (Backint + hanadiskbackup)
                   ├── SAP MaxDB VMs   : vm_agent/sap_backup_agent.py (dbmcli -> stage -> GCS -> purge)
                   └── SAP ASE / Db2   : vm_agent/sap_backup_agent.py (isql/db2 -> stage -> GCS -> purge)
```

### Why This Scales Effortlessly to 100+ SIDs (HANA + Non-HANA)
- **Zero VPC/Network Complexity**: No PSC-I, no Direct VPC Egress, no subnet CIDR plumbing, no inbound DB ports (`30013`, `4901`, `7210`, `1521`).
- **Zero `hdbuserstore` & Zero Cloud DB Credentials**: Cloud Run never reads DB passwords or TLS CA certs. Each VM authenticates locally via its VM SA + GCP Secret Manager.
- **Zero Per-SID Cloud Changes**: Adding SID #2 through #100 (HANA, MaxDB, SAP ASE, etc.) only requires labeling the VM (`sap-backup-managed=true`, `sap-sid=<sid>`, `sap-db-type=<hana|maxdb|ase|oracle|db2>`) — GCP VM Manager (OS Config) rolls out `vm_agent/sap_backup_agent.py` automatically with **zero SSH**.
- **Native Non-HANA Stage → GCS Copy → Safe Purge Pipeline**: MaxDB, SAP ASE, Oracle, and Db2 run native dumps to local staging disk, upload to GCS with strict size + MD5/SHA-256 verification, and purge local staging files **only after verification succeeds**, emitting the exact same canonical telemetry JSON to Cloud Logging for unified Tab 2 status & Tab 4 Gemini AI Pilot RCA.

---

### Deploy in 3 Steps (No Hardcoding, Terraform Optional)

#### Step 1: Create Customer Config (Git-Ignored)
```bash
mkdir -p deployment/customers
cp deployment/customer.env.example deployment/customers/<customer>.env
# Fill in PROJECT_ID, REGION, DASHBOARD_OPERATOR_EMAILS, DASHBOARD_IAP_MEMBERS,
# optional SAP_VPC_NETWORK (for priority-50 DENY tcp:22), HANA_VM_SERVICE_ACCOUNT,
# and optional GEMINI_ENTERPRISE_APP_ID.
```

#### Step 2: One-Command Cloud Deployment (Auto-Uses Terraform or Pure `gcloud`)
```bash
# Dry-run preview:
./deployment/deploy_hub.sh --config deployment/customers/<customer>.env

# Live deployment (1 container build -> Cloud Run IAP Dashboard + A2A + GCS VM Agent + Gemini Enterprise):
./deployment/deploy_hub.sh --config deployment/customers/<customer>.env --apply
```

#### Step 3: Fleet-Wide VM Onboarding (1 to 100+ HANA & Non-HANA VMs, Zero SSH)
1. Label each SAP VM (primary & HA secondary):
   ```bash
   gcloud compute instances add-labels "<VM_NAME>" \
     --project="<PROJECT_ID>" --zone="<ZONE>" \
     --labels="sap-backup-managed=true,sap-sid=<sid>,sap-db-type=<hana|maxdb|ase|oracle|db2>,sap-instance-number=00"
   ```
   For Non-HANA VMs (MaxDB, SAP ASE, etc.), also set instance metadata attributes `sap-backup-bucket=<bucket>`, `sap-staging-dir=/backup`, `sap-staging-retention-hours=0` (immediate purge after verified GCS copy).
2. Roll out `vm_agent/sap_backup_agent.py` across every labeled VM in each zone using **GCP VM Manager (OS Config)** via [osconfig_vm_rollout.yaml.tmpl](osconfig_vm_rollout.yaml.tmpl) (zero SSH required!).
3. Enforce Zero-IAP-SSH lockdown on SAP VMs by adding network tag `sap-hana` (activates priority-50 `DENY tcp:22`) and `block-project-ssh-keys=TRUE`, and deleting any legacy `hdbuserstore` `BACKUP` keys (preserving `<SID>SAPDBCTRL` for Pacemaker).

---

### Legacy / Alternative Direct-VPC Mode
If an environment requires direct private-VPC TLS SQL (`hdbcli`) via Vertex AI Agent Runtime (PSC-I) + Cloud Run Direct VPC Egress without installing `vm_agent/sap_backup_agent.py`, [deploy_cloud_and_publish.sh](deploy_cloud_and_publish.sh) and [deployment/terraform/single-project/](terraform/single-project/sap_hana_zero_ssh.tf) remain fully supported and 100% parameterized.
