#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Reusable Multi-Customer Deployment & Gemini Enterprise Publishing Script.
# ZERO customer-specific values are hardcoded in this script.
#
# Infrastructure Engine (--infra-mode):
#   auto (default) : Uses `terraform` if installed; automatically falls back to
#                    idempotent pure-`gcloud` provisioning if `terraform` is absent.
#   gcloud         : Force idempotent pure-`gcloud` provisioning (no Terraform required).
#   terraform      : Force Terraform provisioning (requires `terraform` on PATH).
#
# Usage:
#   # Preview commands without mutating GCP (default DRY_RUN=1):
#   ./deployment/deploy_cloud_and_publish.sh --config deployment/customers/<customer>.env
#
#   # Execute live deployment for a customer:
#   ./deployment/deploy_cloud_and_publish.sh --config deployment/customers/<customer>.env --apply
#
# Optional flags:
#   --infra-mode auto|gcloud|terraform
#   --skip-infra       (alias: --skip-terraform) Skip Step 1 infrastructure provisioning
#   --skip-agent       Skip Step 2 Vertex AI Agent Runtime deploy
#   --skip-dashboard   Skip Step 3 Cloud Build + Cloud Run IAP deploy
#   --skip-publish     Skip Step 4 Gemini Enterprise registration
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

CONFIG_FILE=""
DRY_RUN="${DRY_RUN:-1}"
INFRA_MODE="${INFRA_MODE:-auto}"
SKIP_INFRA=0
SKIP_AGENT=0
SKIP_DASHBOARD=0
SKIP_PUBLISH=0

while [ $# -gt 0 ]; do
  case "$1" in
    --config)
      CONFIG_FILE="${2:?--config requires a file path}"
      shift 2
      ;;
    --infra-mode)
      INFRA_MODE="${2:?--infra-mode requires auto, gcloud, or terraform}"
      shift 2
      ;;
    --apply)
      DRY_RUN=0
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --skip-infra|--skip-terraform)
      SKIP_INFRA=1
      shift
      ;;
    --skip-agent)
      SKIP_AGENT=1
      shift
      ;;
    --skip-dashboard)
      SKIP_DASHBOARD=1
      shift
      ;;
    --skip-publish)
      SKIP_PUBLISH=1
      shift
      ;;
    -h|--help)
      sed -n '3,26p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument '$1'. Run with --help for usage." >&2
      exit 2
      ;;
  esac
done

if [ -n "${CONFIG_FILE}" ]; then
  if [ ! -f "${CONFIG_FILE}" ]; then
    echo "ERROR: Config file not found: ${CONFIG_FILE}" >&2
    exit 1
  fi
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
require_var SAP_VPC_NETWORK
require_var SAP_SUBNET_NAME
require_var HANA_SIDS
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
      echo "ERROR: --infra-mode terraform requested, but 'terraform' is not installed on PATH." >&2
      echo "       Install Terraform or re-run with --infra-mode gcloud." >&2
      exit 1
    fi
    ;;
  *)
    echo "ERROR: Invalid --infra-mode '${INFRA_MODE}'. Expected auto, gcloud, or terraform." >&2
    exit 2
    ;;
esac

# Generic reusable defaults (non-customer-specific)
SERVICE_NAME_PREFIX="${SERVICE_NAME_PREFIX:-sap-hana-backup-agent}"
SAP_HANA_VM_NETWORK_TAG="${SAP_HANA_VM_NETWORK_TAG:-sap-hana}"
FIREWALL_DENY_SSH_PRIORITY="${FIREWALL_DENY_SSH_PRIORITY:-50}"
FIREWALL_ALLOW_SQL_PRIORITY="${FIREWALL_ALLOW_SQL_PRIORITY:-200}"
HANA_TLS_SQL_PORT_RANGE="${HANA_TLS_SQL_PORT_RANGE:-30013-39913}"
PUBSUB_TOPIC_NAME="${PUBSUB_TOPIC_NAME:-sap-hana-backup-triggers}"
DASHBOARD_IMAGE_TAG="${DASHBOARD_IMAGE_TAG:-latest}"
DASHBOARD_MIN_INSTANCES="${DASHBOARD_MIN_INSTANCES:-1}"
DASHBOARD_MAX_INSTANCES="${DASHBOARD_MAX_INSTANCES:-5}"
DASHBOARD_CPU="${DASHBOARD_CPU:-2}"
DASHBOARD_MEMORY="${DASHBOARD_MEMORY:-2Gi}"
ENABLE_VPC_FIREWALL_HARDENING="${ENABLE_VPC_FIREWALL_HARDENING:-true}"
HANA_VM_SERVICE_ACCOUNT="${HANA_VM_SERVICE_ACCOUNT:-}"
DASHBOARD_IAP_MEMBERS="${DASHBOARD_IAP_MEMBERS:-}"
GEMINI_ENTERPRISE_APP_ID="${GEMINI_ENTERPRISE_APP_ID:-}"
AGENT_DISPLAY_NAME="${AGENT_DISPLAY_NAME:-SAP HANA Backup & Recovery Agent}"
AGENT_DESCRIPTION="${AGENT_DESCRIPTION:-Zero-SSH SAP HANA on GCP backup configuration, real-time 30-day catalog monitoring, automated Failure RCA with Gemini AI Pilot, and guarded recovery.}"

# Derived customer resource identifiers (never hardcoded)
APP_SA_ID="${SERVICE_NAME_PREFIX}-app"
DASHBOARD_SA_ID="${SERVICE_NAME_PREFIX}-ui"
APP_SA="${APP_SA_EMAIL:-${APP_SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com}"
DASHBOARD_SA="${DASHBOARD_SA_EMAIL:-${DASHBOARD_SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com}"
DASHBOARD_SERVICE_NAME="${SERVICE_NAME_PREFIX}-dashboard"
DASHBOARD_REPO="${SERVICE_NAME_PREFIX}-dashboard"
DASHBOARD_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${DASHBOARD_REPO}/dashboard:${DASHBOARD_IMAGE_TAG}"
PSC_NA_NAME="${SERVICE_NAME_PREFIX}-psc-na"
PSC_NA="${PSC_NETWORK_ATTACHMENT_ID:-projects/${PROJECT_ID}/regions/${REGION}/networkAttachments/${PSC_NA_NAME}}"

# Auto-resolve GCP project number for Cloud Run IAP expected audience & service agents
if [ -z "${PROJECT_NUMBER:-}" ]; then
  if [ "${DRY_RUN}" = "1" ]; then
    PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' 2>/dev/null || echo '<PROJECT_NUMBER>')"
  else
    PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
  fi
fi
IAP_EXPECTED_AUDIENCE="${IAP_EXPECTED_AUDIENCE:-/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${DASHBOARD_SERVICE_NAME}}"

# Auto-resolve existing subnet CIDR (no new VPC or subnet is ever created)
if [ -z "${SAP_SUBNET_CIDR:-}" ]; then
  if [ "${DRY_RUN}" = "1" ]; then
    SAP_SUBNET_CIDR="$(gcloud compute networks subnets describe "${SAP_SUBNET_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(ipCidrRange)' 2>/dev/null || echo '<EXISTING_SUBNET_CIDR>')"
  else
    SAP_SUBNET_CIDR="$(gcloud compute networks subnets describe "${SAP_SUBNET_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(ipCidrRange)')"
  fi
fi

# Parse HANA_SIDS ("prd,qas") and DASHBOARD_OPERATOR_EMAILS into clean arrays + HCL lists
IFS=',' read -r -a _raw_sids <<< "${HANA_SIDS}"
CLEAN_SIDS=()
TF_HANA_SIDS="["
for _s in "${_raw_sids[@]}"; do
  _s="$(echo "${_s}" | tr '[:upper:]' '[:lower:]' | xargs)"
  [ -n "${_s}" ] || continue
  [ "${#CLEAN_SIDS[@]}" -gt 0 ] && TF_HANA_SIDS+=","
  CLEAN_SIDS+=("${_s}")
  TF_HANA_SIDS+="\"${_s}\""
done
TF_HANA_SIDS+="]"

IFS=',' read -r -a _op_arr <<< "${DASHBOARD_OPERATOR_EMAILS}"
TF_OPERATORS="["
_op_count=0
for _e in "${_op_arr[@]}"; do
  _e="$(echo "${_e}" | xargs)"
  [ -n "${_e}" ] || continue
  [ "${_op_count}" -gt 0 ] && TF_OPERATORS+=","
  TF_OPERATORS+="\"${_e}\""
  _op_count=$((_op_count + 1))
done
TF_OPERATORS+="]"

run_cmd() {
  if [ "${DRY_RUN}" = "1" ]; then
    printf '[DRY-RUN]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

provision_infra_gcloud() {
  local vertex_sa="service-${PROJECT_NUMBER}@gcp-sa-aiplatform.iam.gserviceaccount.com"
  local vertex_re_sa="service-${PROJECT_NUMBER}@gcp-sa-aiplatform-re.iam.gserviceaccount.com"
  local cb_sa="${PROJECT_NUMBER}@cloudbuild.gserviceaccount.com"
  local default_compute_sa="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"

  echo "[gcloud] Enabling required Google Cloud APIs..."
  run_cmd gcloud services enable \
    aiplatform.googleapis.com \
    run.googleapis.com \
    cloudbuild.googleapis.com \
    secretmanager.googleapis.com \
    pubsub.googleapis.com \
    cloudscheduler.googleapis.com \
    monitoring.googleapis.com \
    logging.googleapis.com \
    compute.googleapis.com \
    iap.googleapis.com \
    iam.googleapis.com \
    cloudresourcemanager.googleapis.com \
    artifactregistry.googleapis.com \
    discoveryengine.googleapis.com \
    cloudtrace.googleapis.com \
    serviceusage.googleapis.com \
    --project="${PROJECT_ID}"

  echo "[gcloud] Ensuring Vertex AI service identity exists..."
  run_cmd gcloud beta services identity create \
    --service=aiplatform.googleapis.com \
    --project="${PROJECT_ID}"

  echo "[gcloud] Ensuring least-privilege runtime service accounts exist (zero IAP SSH / OS Login)..."
  if [ "${DRY_RUN}" = "1" ] || ! gcloud iam service-accounts describe "${APP_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud iam service-accounts create "${APP_SA_ID}" \
      --project="${PROJECT_ID}" \
      --display-name="${SERVICE_NAME_PREFIX} Agent Runtime Service Account (Zero-SSH)"
  fi
  if [ "${DRY_RUN}" = "1" ] || ! gcloud iam service-accounts describe "${DASHBOARD_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud iam service-accounts create "${DASHBOARD_SA_ID}" \
      --project="${PROJECT_ID}" \
      --display-name="${SERVICE_NAME_PREFIX} Hardened Dashboard UI Service Account (Zero-SSH)"
  fi

  local zero_ssh_roles=(
    roles/logging.viewer
    roles/logging.configWriter
    roles/monitoring.viewer
    roles/monitoring.alertPolicyEditor
    roles/monitoring.notificationChannelEditor
    roles/compute.viewer
    roles/pubsub.editor
    roles/cloudscheduler.admin
    roles/storage.admin
    roles/iam.securityReviewer
  )
  local runtime_extra_roles=(
    roles/aiplatform.user
    roles/logging.logWriter
    roles/cloudtrace.agent
    roles/serviceusage.serviceUsageConsumer
  )

  echo "[gcloud] Applying least-privilege IAM roles..."
  for role in "${zero_ssh_roles[@]}"; do
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${APP_SA}" --role="${role}" --condition=None --quiet
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${DASHBOARD_SA}" --role="${role}" --condition=None --quiet
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${vertex_re_sa}" --role="${role}" --condition=None --quiet
  done
  for role in "${runtime_extra_roles[@]}"; do
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${APP_SA}" --role="${role}" --condition=None --quiet
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${DASHBOARD_SA}" --role="${role}" --condition=None --quiet
  done

  # Vertex AI PSC-I prerequisite
  run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${vertex_sa}" \
    --role=roles/compute.networkAdmin \
    --condition=None --quiet

  if [ -n "${HANA_VM_SERVICE_ACCOUNT}" ]; then
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${HANA_VM_SERVICE_ACCOUNT}" --role=roles/logging.logWriter --condition=None --quiet
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${HANA_VM_SERVICE_ACCOUNT}" --role=roles/monitoring.metricWriter --condition=None --quiet
  fi

  echo "[gcloud] Ensuring 7 native GCP Custom IAM Roles for SAP Backup & Recovery RBAC..."
  ensure_custom_iam_role() {
    local role_id="$1"
    local title="$2"
    local desc="$3"
    local perms="$4"
    if [ "${DRY_RUN}" = "1" ] || ! gcloud iam roles describe "${role_id}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      run_cmd gcloud iam roles create "${role_id}" \
        --project="${PROJECT_ID}" \
        --title="${title}" \
        --description="${desc}" \
        --permissions="${perms}" \
        --stage=GA --quiet
    else
      run_cmd gcloud iam roles update "${role_id}" \
        --project="${PROJECT_ID}" \
        --title="${title}" \
        --description="${desc}" \
        --permissions="${perms}" \
        --stage=GA --quiet
    fi
  }

  ensure_custom_iam_role "sapBackupViewer" \
    "SAP Backup Viewer" \
    "Read-only access to SAP backup fleet, status, restore archives, RCA, SLA, cyber-resilience, and FinOps views." \
    "resourcemanager.projects.get,logging.logEntries.list,monitoring.timeSeries.list,compute.instances.list"
  ensure_custom_iam_role "sapBackupOperator" \
    "SAP Backup Operator" \
    "Authorized strictly to trigger ad-hoc SAP backups, retry failed backups, and run backup-only RCA remediations (no recovery)." \
    "resourcemanager.projects.get,logging.logEntries.list,monitoring.timeSeries.list,compute.instances.get,compute.instances.list,compute.snapshots.list,pubsub.topics.get"
  ensure_custom_iam_role "sapBackupArchitect" \
    "SAP Backup Policy Architect" \
    "Authorized to design, save, plan, apply, and delete SAP backup policies, schedules, and storage classes (no DB recovery)." \
    "resourcemanager.projects.get,logging.logEntries.list,monitoring.timeSeries.list,compute.instances.list,storage.buckets.list,cloudscheduler.jobs.get,pubsub.topics.get"
  ensure_custom_iam_role "sapRecoveryOperator" \
    "SAP Recovery Specialist" \
    "Authorized strictly to validate and execute SAP database/snapshot recovery and HSR recovery RCA steps (no policy edits or L4 self-approval)." \
    "resourcemanager.projects.get,logging.logEntries.list,monitoring.timeSeries.list,compute.instances.get,compute.instances.list,compute.disks.get,compute.snapshots.get,compute.snapshots.list"
  ensure_custom_iam_role "sapRecoveryApprover" \
    "SAP Recovery Approver (4-Eyes CAB)" \
    "Authorized strictly to review and approve/reject 4-Eyes L4 recovery requests from other operators (cannot execute recovery directly)." \
    "resourcemanager.projects.get,logging.logEntries.list,monitoring.timeSeries.list"
  ensure_custom_iam_role "sapSecurityGovernanceAdmin" \
    "SAP Backup Security & Governance Admin" \
    "Authorized to configure AI autonomy ceilings, change-freeze windows, ITSM enforcement, and review IAM governance (separated from DB execution)." \
    "resourcemanager.projects.get,resourcemanager.projects.getIamPolicy,iam.roles.get,iam.roles.list,logging.logEntries.list"
  ensure_custom_iam_role "sapPlatformSuperAdmin" \
    "SAP Backup Platform Super Admin (Break-Glass)" \
    "Full administrative role for bootstrap or JIT emergency use (still subject to 4-Eyes L4 approver != requester separation)." \
    "resourcemanager.projects.get,resourcemanager.projects.getIamPolicy,iam.roles.get,iam.roles.list,logging.logEntries.list,monitoring.timeSeries.list,compute.instances.get,compute.instances.list,compute.disks.get,compute.snapshots.get,compute.snapshots.list,storage.buckets.list,cloudscheduler.jobs.get,pubsub.topics.get"

  for _op_email in "${_op_arr[@]}"; do
    _op_email="$(echo "${_op_email}" | xargs)"
    [ -n "${_op_email}" ] || continue
    run_cmd gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="user:${_op_email}" \
      --role="projects/${PROJECT_ID}/roles/sapPlatformSuperAdmin" \
      --condition=None --quiet
  done

  echo "[gcloud] Ensuring Artifact Registry repository & Cloud Build push permissions..."
  if [ "${DRY_RUN}" = "1" ] || ! gcloud artifacts repositories describe "${DASHBOARD_REPO}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud artifacts repositories create "${DASHBOARD_REPO}" \
      --project="${PROJECT_ID}" \
      --location="${REGION}" \
      --repository-format=docker \
      --description="Hardened Zero-SSH Cloud Run images for SAP HANA Backup & Recovery Dashboard."
  fi
  run_cmd gcloud artifacts repositories add-iam-policy-binding "${DASHBOARD_REPO}" \
    --project="${PROJECT_ID}" --location="${REGION}" \
    --member="serviceAccount:${cb_sa}" --role=roles/artifactregistry.writer --quiet
  run_cmd gcloud artifacts repositories add-iam-policy-binding "${DASHBOARD_REPO}" \
    --project="${PROJECT_ID}" --location="${REGION}" \
    --member="serviceAccount:${default_compute_sa}" --role=roles/artifactregistry.writer --quiet

  echo "[gcloud] Ensuring PSC-I Network Attachment on existing subnet '${SAP_SUBNET_NAME}'..."
  if [ "${DRY_RUN}" = "1" ] || ! gcloud compute network-attachments describe "${PSC_NA_NAME}" --region="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud compute network-attachments create "${PSC_NA_NAME}" \
      --project="${PROJECT_ID}" \
      --region="${REGION}" \
      --connection-preference=ACCEPT_AUTOMATIC \
      --subnets="${SAP_SUBNET_NAME}" \
      --description="Private Service Connect Interface for Vertex AI Agent Runtime private VPC egress to SAP HANA VMs."
  fi

  echo "[gcloud] Ensuring private Cloud Pub/Sub topic & VM pull subscription..."
  if [ "${DRY_RUN}" = "1" ] || ! gcloud pubsub topics describe "${PUBSUB_TOPIC_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud pubsub topics create "${PUBSUB_TOPIC_NAME}" \
      --project="${PROJECT_ID}" \
      --message-retention-duration=86400s
  fi
  local pull_sub="${PUBSUB_TOPIC_NAME}-vm-pull"
  if [ "${DRY_RUN}" = "1" ] || ! gcloud pubsub subscriptions describe "${pull_sub}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    run_cmd gcloud pubsub subscriptions create "${pull_sub}" \
      --project="${PROJECT_ID}" \
      --topic="${PUBSUB_TOPIC_NAME}" \
      --ack-deadline=600 \
      --message-retention-duration=86400s
  fi
  if [ -n "${HANA_VM_SERVICE_ACCOUNT}" ]; then
    run_cmd gcloud pubsub subscriptions add-iam-policy-binding "${pull_sub}" \
      --project="${PROJECT_ID}" \
      --member="serviceAccount:${HANA_VM_SERVICE_ACCOUNT}" \
      --role=roles/pubsub.subscriber --quiet
  fi

  echo "[gcloud] Ensuring split Secret Manager secrets & separation-of-duties IAM..."
  for sid in "${CLEAN_SIDS[@]}"; do
    local mon_sec="sap-hana-${sid}-backup-monitor"
    local op_sec="sap-hana-${sid}-backup-operator"
    local ca_sec="sap-hana-${sid}-tls-ca"

    for sec_id in "${mon_sec}" "${op_sec}" "${ca_sec}"; do
      if [ "${DRY_RUN}" = "1" ] || ! gcloud secrets describe "${sec_id}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
        run_cmd gcloud secrets create "${sec_id}" \
          --project="${PROJECT_ID}" \
          --replication-policy=automatic \
          --labels="sap_sid=${sid}"
      fi
    done

    for sec_id in "${mon_sec}" "${ca_sec}"; do
      run_cmd gcloud secrets add-iam-policy-binding "${sec_id}" --project="${PROJECT_ID}" --member="serviceAccount:${APP_SA}" --role=roles/secretmanager.secretAccessor --quiet
      run_cmd gcloud secrets add-iam-policy-binding "${sec_id}" --project="${PROJECT_ID}" --member="serviceAccount:${DASHBOARD_SA}" --role=roles/secretmanager.secretAccessor --quiet
      run_cmd gcloud secrets add-iam-policy-binding "${sec_id}" --project="${PROJECT_ID}" --member="serviceAccount:${vertex_re_sa}" --role=roles/secretmanager.secretAccessor --quiet
    done

    if [ -n "${HANA_VM_SERVICE_ACCOUNT}" ]; then
      run_cmd gcloud secrets add-iam-policy-binding "${op_sec}" \
        --project="${PROJECT_ID}" \
        --member="serviceAccount:${HANA_VM_SERVICE_ACCOUNT}" \
        --role=roles/secretmanager.secretAccessor --quiet
    fi
  done

  if [ "${ENABLE_VPC_FIREWALL_HARDENING}" = "true" ]; then
    echo "[gcloud] Ensuring Zero-IAP-SSH VPC firewall rules on existing VPC '${SAP_VPC_NETWORK}'..."
    local deny_fw="${SERVICE_NAME_PREFIX}-deny-iap-ssh-hana"
    local allow_fw="${SERVICE_NAME_PREFIX}-allow-hana-tls-sql"
    if [ "${DRY_RUN}" = "1" ] || ! gcloud compute firewall-rules describe "${deny_fw}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      run_cmd gcloud compute firewall-rules create "${deny_fw}" \
        --project="${PROJECT_ID}" \
        --network="${SAP_VPC_NETWORK}" \
        --direction=INGRESS \
        --priority="${FIREWALL_DENY_SSH_PRIORITY}" \
        --action=DENY \
        --rules=tcp:22 \
        --source-ranges=35.235.240.0/20,0.0.0.0/0 \
        --target-tags="${SAP_HANA_VM_NETWORK_TAG}" \
        --enable-logging \
        --description="Hard-block IAP TCP forwarding (35.235.240.0/20) and all SSH tcp:22 to SAP HANA VMs."
    fi
    if [ "${DRY_RUN}" = "1" ] || ! gcloud compute firewall-rules describe "${allow_fw}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      run_cmd gcloud compute firewall-rules create "${allow_fw}" \
        --project="${PROJECT_ID}" \
        --network="${SAP_VPC_NETWORK}" \
        --direction=INGRESS \
        --priority="${FIREWALL_ALLOW_SQL_PRIORITY}" \
        --action=ALLOW \
        --rules="tcp:${HANA_TLS_SQL_PORT_RANGE}" \
        --source-ranges="${SAP_SUBNET_CIDR}" \
        --target-tags="${SAP_HANA_VM_NETWORK_TAG}" \
        --enable-logging \
        --description="Allow TLS-encrypted SAP HANA SYSTEMDB SQL strictly from existing egress subnet ${SAP_SUBNET_NAME} (${SAP_SUBNET_CIDR})."
    fi
  fi
}

echo "========================================================================="
echo " Multi-Customer Zero-SSH SAP HANA Agent & Dashboard Deployment"
echo "   Project ID        : ${PROJECT_ID} (Number: ${PROJECT_NUMBER})"
echo "   Region            : ${REGION}"
echo "   Existing VPC      : ${SAP_VPC_NETWORK} / ${SAP_SUBNET_NAME} (${SAP_SUBNET_CIDR})"
echo "   SAP HANA SIDs     : ${HANA_SIDS}"
echo "   Infra Engine      : ${EFFECTIVE_INFRA_MODE} (requested: ${INFRA_MODE})"
echo "   Dashboard Service : ${DASHBOARD_SERVICE_NAME} (IAP Audience: ${IAP_EXPECTED_AUDIENCE})"
echo "   Mode              : $([ "${DRY_RUN}" = "1" ] && echo "DRY-RUN PREVIEW" || echo "LIVE APPLY")"
echo "========================================================================="

cd "${REPO_ROOT}"

if [ "${SKIP_INFRA}" = "0" ]; then
  echo ""
  echo "=== Step 1: Provision Zero-SSH Cloud Infrastructure (${EFFECTIVE_INFRA_MODE}) ==="
  if [ "${EFFECTIVE_INFRA_MODE}" = "terraform" ]; then
    TF_DIR="deployment/terraform/single-project"
    TF_COMMON_VARS=(
      -var="project_name=${SERVICE_NAME_PREFIX}"
      -var="project_id=${PROJECT_ID}"
      -var="region=${REGION}"
      -var="sap_vpc_network=${SAP_VPC_NETWORK}"
      -var="zero_ssh_egress_subnetwork=${SAP_SUBNET_NAME}"
      -var="sap_hana_vm_network_tag=${SAP_HANA_VM_NETWORK_TAG}"
      -var="backup_pubsub_topic_name=${PUBSUB_TOPIC_NAME}"
      -var="hana_sids=${TF_HANA_SIDS}"
      -var="hana_vm_service_account=${HANA_VM_SERVICE_ACCOUNT}"
      -var="dashboard_operator_emails=${TF_OPERATORS}"
      -var="dashboard_iap_expected_audience=${IAP_EXPECTED_AUDIENCE}"
      -var="enable_vpc_firewall_hardening=${ENABLE_VPC_FIREWALL_HARDENING}"
    )
    run_cmd terraform -chdir="${TF_DIR}" init
    if [ "${DRY_RUN}" = "1" ]; then
      run_cmd terraform -chdir="${TF_DIR}" plan "${TF_COMMON_VARS[@]}"
    else
      terraform -chdir="${TF_DIR}" apply -auto-approve "${TF_COMMON_VARS[@]}"
    fi
  else
    provision_infra_gcloud
  fi
fi

if [ "${SKIP_AGENT}" = "0" ]; then
  echo ""
  echo "=== Step 2: Deploy ADK Agent to Vertex AI Agent Runtime (PSC-I + Zero-SSH) ==="
  AGENT_ENV_VARS="SAP_HANA_EXECUTION_MODE=cloud_zero_ssh,SAP_HANA_BACKUP_PUBSUB_TOPIC=${PUBSUB_TOPIC_NAME},GOOGLE_CLOUD_LOCATION=global,GOOGLE_GENAI_USE_VERTEXAI=True"
  if [ -n "${DASHBOARD_PUBLIC_URL:-}" ]; then
    AGENT_ENV_VARS="${AGENT_ENV_VARS},DASHBOARD_PUBLIC_URL=${DASHBOARD_PUBLIC_URL}"
  fi
  run_cmd agents-cli deploy \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --service-account="${APP_SA}" \
    --network-attachment="${PSC_NA}" \
    --update-env-vars="${AGENT_ENV_VARS}" \
    --no-confirm-project
fi

if [ "${SKIP_DASHBOARD}" = "0" ]; then
  echo ""
  echo "=== Step 3: Build & Deploy Hardened Dashboard UI to Cloud Run (Direct VPC + IAP) ==="
  run_cmd gcloud builds submit "${REPO_ROOT}" \
    --project="${PROJECT_ID}" \
    --config="${REPO_ROOT}/deployment/cloudbuild.dashboard.yaml" \
    --substitutions="_REGION=${REGION},_AR_REPO=${DASHBOARD_REPO},_IMAGE_NAME=dashboard,_IMAGE_TAG=${DASHBOARD_IMAGE_TAG}"

  run_cmd gcloud beta run deploy "${DASHBOARD_SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --image="${DASHBOARD_IMAGE}" \
    --service-account="${DASHBOARD_SA}" \
    --network="${SAP_VPC_NETWORK}" \
    --subnet="${SAP_SUBNET_NAME}" \
    --vpc-egress=private-ranges-only \
    --min-instances="${DASHBOARD_MIN_INSTANCES}" \
    --max-instances="${DASHBOARD_MAX_INSTANCES}" \
    --cpu="${DASHBOARD_CPU}" \
    --memory="${DASHBOARD_MEMORY}" \
    --no-allow-unauthenticated \
    --iap \
    --set-env-vars="SAP_HANA_EXECUTION_MODE=cloud_zero_ssh,DASHBOARD_AUTH_MODE=cloud_iap,DASHBOARD_RBAC_SOURCE=${DASHBOARD_RBAC_SOURCE:-gcp_iam},IAP_EXPECTED_AUDIENCE=${IAP_EXPECTED_AUDIENCE},DASHBOARD_OPERATOR_EMAILS=${DASHBOARD_OPERATOR_EMAILS},DASHBOARD_DEFAULT_REGION=${REGION},DASHBOARD_PUBLIC_URL=${DASHBOARD_PUBLIC_URL:-},SAP_HANA_BACKUP_PUBSUB_TOPIC=${PUBSUB_TOPIC_NAME},GOOGLE_CLOUD_PROJECT=${PROJECT_ID},GOOGLE_CLOUD_LOCATION=global,GOOGLE_GENAI_USE_VERTEXAI=True"

  if [ -n "${DASHBOARD_IAP_MEMBERS}" ]; then
    IFS=',' read -r -a _iap_members <<< "${DASHBOARD_IAP_MEMBERS}"
    for member in "${_iap_members[@]}"; do
      member="$(echo "${member}" | xargs)"
      [ -n "${member}" ] || continue
      run_cmd gcloud beta iap web add-iam-policy-binding \
        --resource-type=cloud-run \
        --service="${DASHBOARD_SERVICE_NAME}" \
        --region="${REGION}" \
        --project="${PROJECT_ID}" \
        --member="${member}" \
        --role=roles/iap.httpsResourceAccessor
    done
  fi
  if [ "${ENABLE_CLOUD_ARMOR:-false}" = "true" ] && [ -f "${REPO_ROOT}/deployment/configure_cloud_armor.sh" ]; then
    echo ""
    echo "=== Step 3b: Configure Cloud Armor WAF & DDoS Protection ==="
    if [ "${DRY_RUN}" = "1" ]; then
      bash "${REPO_ROOT}/deployment/configure_cloud_armor.sh" --config "${CONFIG_FILE}"
    else
      bash "${REPO_ROOT}/deployment/configure_cloud_armor.sh" --config "${CONFIG_FILE}" --apply
    fi
  fi
fi

if [ "${SKIP_PUBLISH}" = "0" ]; then
  echo ""
  echo "=== Step 4: Publish ADK Agent to Gemini Enterprise Agent Platform ==="
  if [ -n "${GEMINI_ENTERPRISE_APP_ID}" ]; then
    run_cmd agents-cli publish gemini-enterprise \
      --registration-type adk \
      --gemini-enterprise-app-id "${GEMINI_ENTERPRISE_APP_ID}" \
      --display-name "${AGENT_DISPLAY_NAME}" \
      --description "${AGENT_DESCRIPTION}"
  else
    echo "Skipping Gemini Enterprise publish: GEMINI_ENTERPRISE_APP_ID is empty."
    echo "Discover apps with: agents-cli publish gemini-enterprise --list --project-id=${PROJECT_ID}"
  fi
fi

echo ""
echo "Done ($([ "${DRY_RUN}" = "1" ] && echo "dry-run preview — re-run with --apply to deploy" || echo "live deployment completed for ${PROJECT_ID}"))."
