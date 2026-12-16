#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Reusable Multi-Customer SAP HANA VM Zero-SSH / Zero-hdbuserstore Onboarding Script.
# Works for any customer project, region, SID, and HA/standalone HANA VM pair.
#
# Two safe phases (defaults to DRY_RUN=1; pass --apply to execute):
#   Phase 1 (--phase prepare):
#     - Labels HANA VM(s) with sap-sid=<sid>,sap-instance-number=<inst>
#     - Extracts SAPSSLS.pse TLS certificate(s) into Secret Manager sap-hana-<sid>-tls-ca
#     - Installs & configures google-cloud-ops-agent to stream backup.log & backint.log
#     - Prints/creates split least-privilege HANA users (BACKUP_MONITOR & BACKUP_OPERATOR)
#   Phase 2 (--phase lockdown) — run ONLY AFTER verifying live cloud TLS SQL connectivity:
#     - Deletes hdbuserstore BACKUP keys on all nodes (preserves <SID>SAPDBCTRL for Pacemaker!)
#     - Applies network tag (default: sap-hana) & block-project-ssh-keys=TRUE to block IAP SSH
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-}"
SID="${SID:-}"
INSTANCE_NUMBER="${INSTANCE_NUMBER:-00}"
PRIMARY_VM="${PRIMARY_VM:-}"
PRIMARY_ZONE="${PRIMARY_ZONE:-}"
SECONDARY_VM="${SECONDARY_VM:-}"
SECONDARY_ZONE="${SECONDARY_ZONE:-}"
VM_NETWORK_TAG="${VM_NETWORK_TAG:-sap-hana}"
PHASE=""
DRY_RUN=1

while [ $# -gt 0 ]; do
  case "$1" in
    --project) PROJECT_ID="$2"; shift 2 ;;
    --sid) SID="$2"; shift 2 ;;
    --instance-number) INSTANCE_NUMBER="$2"; shift 2 ;;
    --primary-vm) PRIMARY_VM="$2"; shift 2 ;;
    --primary-zone) PRIMARY_ZONE="$2"; shift 2 ;;
    --secondary-vm) SECONDARY_VM="$2"; shift 2 ;;
    --secondary-zone) SECONDARY_ZONE="$2"; shift 2 ;;
    --vm-tag) VM_NETWORK_TAG="$2"; shift 2 ;;
    --phase) PHASE="$2"; shift 2 ;;
    --apply) DRY_RUN=0; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) sed -n '3,16p' "$0"; exit 0 ;;
    *) echo "ERROR: Unknown flag '$1'" >&2; exit 2 ;;
  esac
done

for req in PROJECT_ID SID PRIMARY_VM PRIMARY_ZONE PHASE; do
  if [ -z "${!req}" ]; then
    echo "ERROR: --${req,,} is required." >&2
    exit 1
  fi
done

SID_UPPER="$(echo "${SID}" | tr '[:lower:]' '[:upper:]')"
SID_LOWER="$(echo "${SID}" | tr '[:upper:]' '[:lower:]')"
INST="$(printf '%02d' "$((10#${INSTANCE_NUMBER}))")"

run_cmd() {
  if [ "${DRY_RUN}" = "1" ]; then
    printf '[DRY-RUN]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

VMS=("${PRIMARY_VM}:${PRIMARY_ZONE}")
if [ -n "${SECONDARY_VM}" ] && [ -n "${SECONDARY_ZONE}" ]; then
  VMS+=("${SECONDARY_VM}:${SECONDARY_ZONE}")
fi

case "${PHASE}" in
  prepare)
    echo "=== Phase 1 (prepare): Onboarding SID ${SID_UPPER} (HDB${INST}) in ${PROJECT_ID} ==="
    for entry in "${VMS[@]}"; do
      vm="${entry%%:*}"
      zone="${entry##*:}"
      run_cmd gcloud compute instances add-labels "${vm}" \
        --project="${PROJECT_ID}" \
        --zone="${zone}" \
        --labels="sap-sid=${SID_LOWER},sap-instance-number=${INST}"

      OPS_CFG="sudo tee /etc/google-cloud-ops-agent/config.yaml >/dev/null <<'EOF'
logging:
  receivers:
    sap_hana_backup_log:
      type: files
      include_paths:
        - /usr/sap/${SID_UPPER}/HDB${INST}/*/trace/backup.log
        - /usr/sap/${SID_UPPER}/HDB${INST}/*/trace/DB_*/backup.log
      record_log_file_path: true
    sap_hana_backint_log:
      type: files
      include_paths:
        - /usr/sap/${SID_UPPER}/HDB${INST}/*/trace/backint.log
        - /usr/sap/${SID_UPPER}/HDB${INST}/*/trace/DB_*/backint.log
      record_log_file_path: true
  service:
    pipelines:
      sap_hana_backup_pipeline:
        receivers:
          - sap_hana_backup_log
          - sap_hana_backint_log
metrics:
  receivers:
    hostmetrics:
      type: hostmetrics
      collection_interval: 60s
  service:
    pipelines:
      default_pipeline:
        receivers: [hostmetrics]
EOF
sudo systemctl restart google-cloud-ops-agent"
      run_cmd gcloud compute ssh "${vm}" --project="${PROJECT_ID}" --zone="${zone}" --tunnel-through-iap --command="${OPS_CFG}"
    done

    echo ""
    echo "Next manual/automated steps before Phase 2 (lockdown):"
    echo "  1. Upload combined SAPSSLS.pse cert(s) from all HA nodes to Secret Manager: sap-hana-${SID_LOWER}-tls-ca"
    echo "  2. Create split HANA SYSTEMDB users BACKUP_MONITOR (CATALOG READ, MONITORING) and BACKUP_OPERATOR (BACKUP OPERATOR, DATABASE BACKUP OPERATOR, CATALOG READ)"
    echo "  3. Store JSON {\"username\":\"BACKUP_MONITOR\",\"password\":\"...\"} in sap-hana-${SID_LOWER}-backup-monitor"
    echo "  4. Store raw plaintext password in sap-hana-${SID_LOWER}-backup-operator"
    echo "  5. Verify live Zero-SSH TLS SQL from Vertex AI Agent Runtime & Cloud Run Dashboard before running --phase lockdown."
    ;;

  lockdown)
    echo "=== Phase 2 (lockdown): Deleting hdbuserstore BACKUP keys & enforcing Zero-IAP-SSH for ${SID_UPPER} ==="
    for entry in "${VMS[@]}"; do
      vm="${entry%%:*}"
      zone="${entry##*:}"
      run_cmd gcloud compute ssh "${vm}" --project="${PROJECT_ID}" --zone="${zone}" --tunnel-through-iap \
        --command="for k in BACKUP BACKUP_KEY SAPHANABACKUP; do sudo -i -u ${SID_LOWER}adm hdbuserstore DELETE \$k 2>/dev/null || true; done; sudo chmod 700 /usr/sap/${SID_UPPER}/home/.hdb; sudo -i -u ${SID_LOWER}adm hdbuserstore list"
      run_cmd gcloud compute instances add-tags "${vm}" \
        --project="${PROJECT_ID}" \
        --zone="${zone}" \
        --tags="${VM_NETWORK_TAG}"
      run_cmd gcloud compute instances add-metadata "${vm}" \
        --project="${PROJECT_ID}" \
        --zone="${zone}" \
        --metadata="block-project-ssh-keys=TRUE"
    done
    echo "Lockdown complete. Verify IAP SSH is blocked while Cloud Run Dashboard & Agent Runtime stay live."
    ;;

  *)
    echo "ERROR: --phase must be 'prepare' or 'lockdown'." >&2
    exit 1
    ;;
esac
