#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Simplified One-Command Multi-Customer Deployment — Unified SAP Backup Hub
# (Supports SAP HANA + Non-HANA: MaxDB, SAP ASE, Oracle, IBM Db2, GCE VMs)
#
# Why this is dramatically simpler & more scalable:
#   - ZERO PSC-I Network Attachments
#   - ZERO Direct VPC Egress / VPC Connectors / Subnet CIDR setup
#   - ZERO Inbound DB Firewall Ports (ONLY Priority-50 DENY tcp:22!)
#   - ZERO DB Credentials or TLS Certs in Cloud Run
#   - 1 single container build -> IAP Dashboard UI + Gemini Enterprise A2A
#   - Auto-scales to 100+ HANA & Non-HANA SIDs via outbound VM agent + OS Config!
#
# Usage:
#   # Dry-run preview (default):
#   ./deployment/deploy_hub.sh --config deployment/customers/<customer>.env
#
#   # Live deployment:
#   ./deployment/deploy_hub.sh --config deployment/customers/<customer>.env --apply
#
# Optional flags:
#   --infra-mode auto|gcloud|terraform   (default: auto -> Terraform if present, else gcloud)
#   --skip-infra                         Skip Step 1 IAM/PubSub/AR/Bucket/Firewall setup
#   --skip-build                         Skip Cloud Build image build
#   --skip-publish                       Skip Gemini Enterprise A2A registration
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

CONFIG_FILE=""
DRY_RUN="${DRY_RUN:-1}"
INFRA_MODE="${INFRA_MODE:-auto}"
SKIP_INFRA=0
SKIP_BUILD=0
SKIP_PUBLISH=0

while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG_FILE="${2:?--config requires a file path}"; shift 2 ;;
    --infra-mode) INFRA_MODE="${2:?--infra-mode requires auto, gcloud, or terraform}"; shift 2 ;;
    --apply) DRY_RUN=0; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-infra) SKIP_INFRA=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-publish) SKIP_PUBLISH=1; shift ;;
    -h|--help) sed -n '3,26p' "$0"; exit 0 ;;
    *) echo "ERROR: Unknown argument '$1'. Run with --help for usage." >&2; exit 2 ;;
  esac
done

if [ -n "${CONFIG_FILE}" ]; then
  [ -f "${CONFIG_FILE}" ] || { echo "ERROR: Config file not found: ${CONFIG_FILE}" >&2; exit 1; }
  # shellcheck disable=SC1090
  source "${CONFIG_FILE}"
fi

require_var() {
  local name="$1"
  local val="${!name:-}"
  if [ -z "${val}" ] || [[ "${val}" == YOUR_* ]]; then
    echo "ERROR: Required customer variable '${name}' is unset or still a placeholder." >&2
    echo "       Copy deployment/customer.env.example -> deployment/customers/<customer>.env and pass --config." >&2
    exit 1
  fi
}

require_var PROJECT_ID
require_var REGION
require_var DASHBOARD_OPERATOR_EMAILS

case "${INFRA_MODE}" in
  auto)
    if command -v terraform >/dev/null 2>&1; then
      EFFECTIVE_INFRA_MODE="terraform"
    else
      EFFECTIVE_INFRA_MODE="gcloud"
    fi
    ;;
  gcloud|terraform)
    EFFECTIVE_INFRA_MODE="${INFRA_MODE}"
    if [ "${EFFECTIVE_INFRA_MODE}" = "terraform" ] && ! command -v terraform >/dev/null 2>&1; then
      echo "ERROR: --infra-mode terraform requested, but 'terraform' is not installed." >&2
      exit 1
    fi
    ;;
  *)
    echo "ERROR: Invalid --infra-mode '${INFRA_MODE}'." >&2
    exit 2
    ;;
esac

SERVICE_PREFIX="${SERVICE_NAME_PREFIX:-sap-backup-hub}"
SAP_VPC_NETWORK="${SAP_VPC_NETWORK:-}"
SAP_VM_TAG="${SAP_HANA_VM_NETWORK_TAG:-sap-hana}"
FIREWALL_DENY_SSH_PRIORITY="${FIREWALL_DENY_SSH_PRIORITY:-50}"
PUBSUB_TOPIC="${PUBSUB_TOPIC_NAME:-sap-backup-triggers}"
PUBSUB_SUB="${PUBSUB_TOPIC}-vm-pull"
SAP_VM_SA="${HANA_VM_SERVICE_ACCOUNT:-}"
DASHBOARD_IAP_MEMBERS="${DASHBOARD_IAP_MEMBERS:-}"
GEMINI_ENTERPRISE_APP_ID="${GEMINI_ENTERPRISE_APP_ID:-}"
IMAGE_TAG="${DASHBOARD_IMAGE_TAG:-latest}"
AGENT_DISPLAY_NAME="${AGENT_DISPLAY_NAME:-SAP Backup & Recovery Agent (HANA + Non-HANA)}"
AGENT_DESCRIPTION="${AGENT_DESCRIPTION:-Zero-SSH, Zero-Inbound-Port SAP backup monitoring, automated Failure RCA with Gemini AI Pilot, and guarded backup triggers across SAP HANA, MaxDB, SAP ASE, Oracle, and Db2.}"

HUB_SA_ID="${SERVICE_PREFIX}-sa"
HUB_SA="${HUB_SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com"
DASHBOARD_SVC="${SERVICE_PREFIX}-dashboard"
A2A_SVC="${SERVICE_PREFIX}-a2a"
AR_REPO="${SERVICE_PREFIX}"
HUB_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/hub:${IMAGE_TAG}"
AGENT_BUCKET="${PROJECT_ID}-${SERVICE_PREFIX}-agent"

if [ -z "${PROJECT_NUMBER:-}" ]; then
  if [ "${DRY_RUN}" = "1" ]; then
    PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' 2>/dev/null || echo '<PROJECT_NUMBER>')"
  else
    PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
  fi
fi

IAP_AUDIENCE="/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${DASHBOARD_SVC}"
DISCOVERY_SA="service-${PROJECT_NUMBER}@gcp-sa-discoveryengine.iam.gserviceaccount.com"

run_cmd() {
  if [ "${DRY_RUN}" = "1" ]; then
    printf '[DRY-RUN]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

provision_hub_infra_gcloud() {
  local cb_sa="${PROJECT_NUMBER}@cloudbuild.gserviceaccount.com"
  local default_compute_sa="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"

  echo "[gcloud] Enabling required APIs (zero PSC-I / zero VPC connectors needed)..."
  run_cmd gcloud services enable \
    run.googleapis.com \
    cloudbuild.googleapis.com \
    artifactregistry.googleapis.com \
    aiplatform.googleapis.com \
    logging.googleapis.com \
    monitoring.googleapis.com \
    pubsub.googleapis.com \
    cloudscheduler.googleapis.com \
    secretmanager.googleapis.com \
    compute.googleapis.com \
    iap.googleapis.com \
    discoveryengine.googleapis.com \
    osconfig.googleapis.com \
    --project="${PROJECT_ID}"

  echo "[gcloud] Enabling full GCP VM Manager (OS Config) for Zero-SSH VM agent rollout..."
  run_cmd gcloud compute os-config project-feature-settings update \
    --project="${PROJECT_ID}" \
    --patch-and-config-feature-set=full

  echo "[gcloud] Creating single least-privilege Hub SA (${HUB_SA})..."
  if [ "${DRY_RUN}" = "1" ] || ! gcloud iam service-accounts describe "${HUB_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud iam service-accounts create "${HUB_SA_ID}" \
      --project="${PROJECT_ID}" \
      --display-name="SAP Backup Unified Hub SA (Zero-SSH, Zero-Inbound)"
  fi

  for role in \
    roles/aiplatform.user \
    roles/logging.viewer \
    roles/logging.logWriter \
    roles/logging.configWriter \
    roles/monitoring.viewer \
    roles/monitoring.alertPolicyEditor \
    roles/monitoring.notificationChannelEditor \
    roles/compute.viewer \
    roles/storage.admin \
    roles/pubsub.editor \
    roles/cloudscheduler.admin \
    roles/serviceusage.serviceUsageConsumer; do
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="serviceAccount:${HUB_SA}" --role="${role}" --condition=None --quiet
  done

  echo "[gcloud] Ensuring Artifact Registry repo & Cloud Build push access..."
  if [ "${DRY_RUN}" = "1" ] || ! gcloud artifacts repositories describe "${AR_REPO}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud artifacts repositories create "${AR_REPO}" \
      --project="${PROJECT_ID}" --location="${REGION}" --repository-format=docker
  fi
  run_cmd gcloud artifacts repositories add-iam-policy-binding "${AR_REPO}" \
    --project="${PROJECT_ID}" --location="${REGION}" \
    --member="serviceAccount:${cb_sa}" --role=roles/artifactregistry.writer --quiet
  run_cmd gcloud artifacts repositories add-iam-policy-binding "${AR_REPO}" \
    --project="${PROJECT_ID}" --location="${REGION}" \
    --member="serviceAccount:${default_compute_sa}" --role=roles/artifactregistry.writer --quiet

  echo "[gcloud] Ensuring shared Pub/Sub topic & pull subscription (${PUBSUB_TOPIC})..."
  if [ "${DRY_RUN}" = "1" ] || ! gcloud pubsub topics describe "${PUBSUB_TOPIC}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud pubsub topics create "${PUBSUB_TOPIC}" \
      --project="${PROJECT_ID}" --message-retention-duration=86400s
  fi
  if [ "${DRY_RUN}" = "1" ] || ! gcloud pubsub subscriptions describe "${PUBSUB_SUB}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud pubsub subscriptions create "${PUBSUB_SUB}" \
      --project="${PROJECT_ID}" --topic="${PUBSUB_TOPIC}" \
      --ack-deadline=600 --message-retention-duration=86400s
  fi

  echo "[gcloud] Ensuring private GCS bucket for VM agent distribution (gs://${AGENT_BUCKET})..."
  if [ "${DRY_RUN}" = "1" ] || ! gcloud storage buckets describe "gs://${AGENT_BUCKET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud storage buckets create "gs://${AGENT_BUCKET}" \
      --project="${PROJECT_ID}" --location="${REGION}" \
      --uniform-bucket-level-access --public-access-prevention
  fi

  if [ -n "${SAP_VM_SA}" ]; then
    run_cmd gcloud pubsub subscriptions add-iam-policy-binding "${PUBSUB_SUB}" \
      --project="${PROJECT_ID}" --member="serviceAccount:${SAP_VM_SA}" \
      --role=roles/pubsub.subscriber --quiet
    run_cmd gcloud storage buckets add-iam-policy-binding "gs://${AGENT_BUCKET}" \
      --member="serviceAccount:${SAP_VM_SA}" --role=roles/storage.objectViewer --quiet
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="serviceAccount:${SAP_VM_SA}" --role=roles/logging.logWriter --condition=None --quiet
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="serviceAccount:${SAP_VM_SA}" --role=roles/monitoring.metricWriter --condition=None --quiet
  fi

  if [ -n "${SAP_VPC_NETWORK}" ]; then
    local deny_fw="${SERVICE_PREFIX}-deny-iap-ssh"
    echo "[gcloud] Ensuring single zero-inbound-port firewall rule (${deny_fw} on ${SAP_VPC_NETWORK})..."
    if [ "${DRY_RUN}" = "1" ] || ! gcloud compute firewall-rules describe "${deny_fw}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      run_cmd gcloud compute firewall-rules create "${deny_fw}" \
        --project="${PROJECT_ID}" \
        --network="${SAP_VPC_NETWORK}" \
        --direction=INGRESS \
        --priority="${FIREWALL_DENY_SSH_PRIORITY}" \
        --action=DENY \
        --rules=tcp:22 \
        --source-ranges=35.235.240.0/20,0.0.0.0/0 \
        --target-tags="${SAP_VM_TAG}" \
        --enable-logging \
        --description="Zero-Inbound-Port SAP hardening: blocks IAP SSH and all tcp:22. No inbound DB ports required."
    fi
  fi
}

echo "========================================================================="
echo " Unified Zero-Inbound-Port SAP Backup Hub Deployment (HANA + Non-HANA)"
echo "   Project ID      : ${PROJECT_ID} (Number: ${PROJECT_NUMBER})"
echo "   Region          : ${REGION}"
echo "   VPC / PSC-I     : NONE required (Zero-Inbound Outbound Telemetry Hub!)"
echo "   Infra Engine    : ${EFFECTIVE_INFRA_MODE}"
echo "   Dashboard (IAP) : ${DASHBOARD_SVC}"
echo "   Gemini A2A      : ${A2A_SVC}"
echo "   VM Agent Dist   : gs://${AGENT_BUCKET}/vm_agent/sap_backup_agent.py"
echo "   Mode            : $([ "${DRY_RUN}" = "1" ] && echo "DRY-RUN PREVIEW" || echo "LIVE APPLY")"
echo "========================================================================="

cd "${REPO_ROOT}"

if [ "${SKIP_INFRA}" = "0" ]; then
  echo ""
  echo "=== Step 1: Provision Minimal Zero-Inbound Infrastructure (${EFFECTIVE_INFRA_MODE}) ==="
  if [ "${EFFECTIVE_INFRA_MODE}" = "terraform" ]; then
    TF_DIR="deployment/terraform/unified-hub"
    TF_VARS=(
      -var="project_id=${PROJECT_ID}"
      -var="region=${REGION}"
      -var="service_prefix=${SERVICE_PREFIX}"
      -var="sap_vpc_network=${SAP_VPC_NETWORK}"
      -var="sap_vm_network_tag=${SAP_VM_TAG}"
      -var="firewall_deny_ssh_priority=${FIREWALL_DENY_SSH_PRIORITY}"
      -var="pubsub_topic_name=${PUBSUB_TOPIC}"
      -var="sap_vm_service_account=${SAP_VM_SA}"
    )
    run_cmd terraform -chdir="${TF_DIR}" init
    if [ "${DRY_RUN}" = "1" ]; then
      run_cmd terraform -chdir="${TF_DIR}" plan "${TF_VARS[@]}"
    else
      terraform -chdir="${TF_DIR}" apply -auto-approve "${TF_VARS[@]}"
    fi
  else
    provision_hub_infra_gcloud
  fi

  echo ""
  echo "=== Step 1b: Upload Outbound Multi-Engine VM Agent to GCS for OS Config Rollout ==="
  run_cmd gcloud storage cp "${REPO_ROOT}/vm_agent/sap_backup_agent.py" \
    "gs://${AGENT_BUCKET}/vm_agent/sap_backup_agent.py" \
    --project="${PROJECT_ID}"
fi

if [ "${SKIP_BUILD}" = "0" ]; then
  echo ""
  echo "=== Step 2: Build ONE Unified Container Image (Dashboard + A2A Agent) ==="
  run_cmd gcloud builds submit "${REPO_ROOT}" \
    --project="${PROJECT_ID}" \
    --config="${REPO_ROOT}/deployment/cloudbuild.dashboard.yaml" \
    --substitutions="_REGION=${REGION},_AR_REPO=${AR_REPO},_IMAGE_NAME=hub,_IMAGE_TAG=${IMAGE_TAG}"
fi

echo ""
echo "=== Step 3a: Deploy Cloud Run IAP Dashboard (Zero VPC Plumbing) ==="
run_cmd gcloud beta run deploy "${DASHBOARD_SVC}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --image="${HUB_IMAGE}" \
  --service-account="${HUB_SA}" \
  --min-instances=1 --max-instances=5 --cpu=2 --memory=2Gi \
  --no-allow-unauthenticated \
  --iap \
  --set-env-vars="SERVE_MODE=dashboard,SAP_HANA_EXECUTION_MODE=cloud_zero_ssh,SAP_HANA_ENABLE_DIRECT_TLS_FALLBACK=false,DASHBOARD_AUTH_MODE=cloud_iap,IAP_EXPECTED_AUDIENCE=${IAP_AUDIENCE},DASHBOARD_OPERATOR_EMAILS=${DASHBOARD_OPERATOR_EMAILS},DASHBOARD_DEFAULT_REGION=${REGION},SAP_BACKUP_PUBSUB_TOPIC=${PUBSUB_TOPIC},GOOGLE_CLOUD_PROJECT=${PROJECT_ID},GOOGLE_CLOUD_LOCATION=global,GOOGLE_GENAI_USE_VERTEXAI=True"

if [ -n "${DASHBOARD_IAP_MEMBERS}" ]; then
  IFS=',' read -r -a _members <<< "${DASHBOARD_IAP_MEMBERS}"
  for m in "${_members[@]}"; do
    m="$(echo "${m}" | xargs)"
    [ -n "${m}" ] || continue
    run_cmd gcloud beta iap web add-iam-policy-binding \
      --resource-type=cloud-run \
      --service="${DASHBOARD_SVC}" \
      --region="${REGION}" \
      --project="${PROJECT_ID}" \
      --member="${m}" \
      --role=roles/iap.httpsResourceAccessor
  done
fi

echo ""
echo "=== Step 3b: Deploy Cloud Run A2A Endpoint for Gemini Enterprise (Same Image, Scale-to-Zero) ==="
A2A_URL="https://${A2A_SVC}-${PROJECT_NUMBER}.${REGION}.run.app"
run_cmd gcloud run deploy "${A2A_SVC}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --image="${HUB_IMAGE}" \
  --service-account="${HUB_SA}" \
  --min-instances=0 --max-instances=5 --cpu=1 --memory=2Gi \
  --no-allow-unauthenticated \
  --set-env-vars="SERVE_MODE=a2a,APP_URL=${A2A_URL},SAP_HANA_EXECUTION_MODE=cloud_zero_ssh,SAP_HANA_ENABLE_DIRECT_TLS_FALLBACK=false,SAP_BACKUP_PUBSUB_TOPIC=${PUBSUB_TOPIC},GOOGLE_CLOUD_PROJECT=${PROJECT_ID},GOOGLE_CLOUD_LOCATION=global,GOOGLE_GENAI_USE_VERTEXAI=True"

run_cmd gcloud run services add-iam-policy-binding "${A2A_SVC}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --member="serviceAccount:${DISCOVERY_SA}" \
  --role=roles/run.invoker --quiet

if [ "${SKIP_PUBLISH}" = "0" ]; then
  echo ""
  echo "=== Step 4: Register A2A Agent in Gemini Enterprise ==="
  if [ -n "${GEMINI_ENTERPRISE_APP_ID}" ]; then
    if [ "${DRY_RUN}" = "0" ]; then
      A2A_URL="$(gcloud run services describe "${A2A_SVC}" --project="${PROJECT_ID}" --region="${REGION}" --format='value(status.url)')"
    fi
    run_cmd agents-cli publish gemini-enterprise \
      --registration-type a2a \
      --deployment-target cloud_run \
      --agent-card-url "${A2A_URL}/a2a/app/.well-known/agent-card.json" \
      --gemini-enterprise-app-id "${GEMINI_ENTERPRISE_APP_ID}" \
      --display-name "${AGENT_DISPLAY_NAME}" \
      --description "${AGENT_DESCRIPTION}"
  else
    echo "Skipping Gemini Enterprise publish: GEMINI_ENTERPRISE_APP_ID is empty."
    echo "Discover apps: agents-cli publish gemini-enterprise --list --project-id=${PROJECT_ID}"
  fi
fi

echo ""
echo "Next step to onboard 1 to 100+ HANA & Non-HANA VMs (zero SSH, zero cloud changes):"
echo "  1. Label each SAP VM: sap-backup-managed=true, sap-sid=<sid>, sap-db-type=<hana|maxdb|ase|oracle|db2>"
echo "  2. Apply deployment/osconfig_vm_rollout.yaml.tmpl via GCP VM Manager (OS Config) per zone."
echo "Done ($([ "${DRY_RUN}" = "1" ] && echo "dry-run preview — re-run with --apply to deploy" || echo "live deployment completed for ${PROJECT_ID}"))."
