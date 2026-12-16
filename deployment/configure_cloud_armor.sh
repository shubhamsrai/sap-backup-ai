#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Provision an enterprise Cloud Armor Security Policy (OWASP Top-10 WAF,
# Adaptive Layer-7 DDoS Protection, Restore Burst Rate-Limiting, Global Per-IP
# Rate-Limiting, and SAP RCA Log-Paste False-Positive Exclusion) plus a
# Serverless NEG and Global Backend Service attached to the Cloud Run Dashboard.
#
# Usage:
#   ./deployment/configure_cloud_armor.sh --config deployment/customers/<customer>.env          # Dry-run
#   ./deployment/configure_cloud_armor.sh --config deployment/customers/<customer>.env --apply  # Live apply

set -euo pipefail

CONFIG_FILE=""
DRY_RUN=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config)
      CONFIG_FILE="${2:-}"
      shift 2
      ;;
    --apply)
      DRY_RUN=0
      shift
      ;;
    -h|--help)
      echo "Usage: $0 --config <customer.env> [--apply]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

if [[ -z "${CONFIG_FILE}" || ! -f "${CONFIG_FILE}" ]]; then
  echo "ERROR: --config <customer.env> is required and must exist." >&2
  exit 2
fi

# shellcheck disable=SC1090
source "${CONFIG_FILE}"

PROJECT_ID="${PROJECT_ID:?PROJECT_ID is required in config}"
REGION="${REGION:?REGION is required in config}"
SERVICE_NAME_PREFIX="${SERVICE_NAME_PREFIX:-sap-hana-backup-agent}"
DASHBOARD_SERVICE_NAME="${DASHBOARD_SERVICE_NAME:-${SERVICE_NAME_PREFIX}-dashboard}"
POLICY_NAME="${CLOUD_ARMOR_POLICY_NAME:-${SERVICE_NAME_PREFIX}-armor}"
NEG_NAME="${DASHBOARD_SERVICE_NAME}-neg"
BACKEND_NAME="${DASHBOARD_SERVICE_NAME}-backend"
ALLOWED_CIDRS="${CLOUD_ARMOR_ALLOWED_CIDRS:-}"
RESTORE_RPM_LIMIT="${CLOUD_ARMOR_RESTORE_RPM_LIMIT:-20}"
GLOBAL_RPM_LIMIT="${CLOUD_ARMOR_GLOBAL_RPM_LIMIT:-180}"

run_cmd() {
  if [[ "${DRY_RUN}" = "1" ]]; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

upsert_rule() {
  local priority="$1"
  shift
  if [[ "${DRY_RUN}" = "1" ]]; then
    echo "[DRY-RUN] gcloud compute security-policies rules [create|update] ${priority} --security-policy=${POLICY_NAME} --project=${PROJECT_ID} $*"
    return 0
  fi
  if gcloud compute security-policies rules describe "${priority}" \
      --security-policy="${POLICY_NAME}" \
      --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud compute security-policies rules update "${priority}" \
      --security-policy="${POLICY_NAME}" \
      --project="${PROJECT_ID}" \
      "$@" --quiet
  else
    gcloud compute security-policies rules create "${priority}" \
      --security-policy="${POLICY_NAME}" \
      --project="${PROJECT_ID}" \
      "$@" --quiet
  fi
}

echo "========================================================================="
echo " Enterprise Cloud Armor WAF & DDoS Protection Setup"
echo "   Project ID        : ${PROJECT_ID}"
echo "   Region            : ${REGION}"
echo "   Cloud Armor Policy: ${POLICY_NAME}"
echo "   Cloud Run Service : ${DASHBOARD_SERVICE_NAME}"
echo "   Serverless NEG    : ${NEG_NAME}"
echo "   Backend Service   : ${BACKEND_NAME}"
echo "   Mode              : $([ "${DRY_RUN}" = "1" ] && echo "DRY-RUN PREVIEW" || echo "LIVE APPLY")"
echo "========================================================================="

# 1. Create or update Cloud Armor Security Policy with Adaptive Protection L7 DDoS Defense
if [[ "${DRY_RUN}" = "1" ]]; then
  echo "[DRY-RUN] gcloud compute security-policies create ${POLICY_NAME} --project=${PROJECT_ID} --type=CLOUD_ARMOR --enable-layer7-ddos-defense --layer7-ddos-defense-rule-visibility=STANDARD"
else
  if ! gcloud compute security-policies describe "${POLICY_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud compute security-policies create "${POLICY_NAME}" \
      --project="${PROJECT_ID}" \
      --type=CLOUD_ARMOR \
      --description="Enterprise WAF, Adaptive DDoS & Restore Burst Protection for ${DASHBOARD_SERVICE_NAME}" \
      --quiet
  fi
  gcloud compute security-policies update "${POLICY_NAME}" \
    --project="${PROJECT_ID}" \
    --enable-layer7-ddos-defense \
    --layer7-ddos-defense-rule-visibility=STANDARD \
    --quiet || true
fi

# 2. Optional Priority 100: Corporate CIDR Allow-List (if configured in customer.env)
if [[ -n "${ALLOWED_CIDRS}" ]]; then
  upsert_rule 100 \
    --src-ip-ranges="${ALLOWED_CIDRS}" \
    --action=allow \
    --description="Allow trusted corporate CIDR ranges"
fi

# 3. Priority 200: Strict Restore & Approval Endpoint Burst Protection (prevents accidental loops/floods)
upsert_rule 200 \
  --expression="request.path.startsWith('/api/restore/execute') || request.path.startsWith('/api/enterprise/approvals') || request.path.startsWith('/api/enterprise/governance/approvals')" \
  --action=rate-based-ban \
  --rate-limit-threshold-count="${RESTORE_RPM_LIMIT}" \
  --rate-limit-threshold-interval-sec=60 \
  --ban-duration-sec=300 \
  --conform-action=allow \
  --exceed-action=deny-429 \
  --enforce-on-key=IP \
  --description="Burst rate-limit (${RESTORE_RPM_LIMIT}/min per IP) on destructive restore & approval endpoints"

# 4. Priority 300: Global Per-IP Rate Limiting (protects Cloud Run & Cloud Logging quota)
upsert_rule 300 \
  --expression="true" \
  --action=throttle \
  --rate-limit-threshold-count="${GLOBAL_RPM_LIMIT}" \
  --rate-limit-threshold-interval-sec=60 \
  --conform-action=allow \
  --exceed-action=deny-429 \
  --enforce-on-key=IP \
  --description="Global per-IP throttle (${GLOBAL_RPM_LIMIT}/min) for dashboard traffic"

# 5. Priority 400: False-Positive Exclusion for Authenticated SAP RCA Log Analyzer
#    (SAP HANA SQL/trace snippets pasted in /api/troubleshoot/rca & /api/rca/* are IAP + CSRF protected)
upsert_rule 400 \
  --expression="request.path.startsWith('/api/troubleshoot/rca') || request.path.startsWith('/api/rca/')" \
  --action=allow \
  --description="Allow SAP HANA SQL trace snippets on IAP-authenticated RCA endpoints without WAF SQLi false positives"

# 6. Priority 500-560: OWASP Top-10 Preconfigured WAF Rules (Deny 403)
upsert_rule 500 \
  --expression="evaluatePreconfiguredWaf('sqli-v33-stable')" \
  --action=deny-403 \
  --description="OWASP SQL Injection protection"

upsert_rule 510 \
  --expression="evaluatePreconfiguredWaf('xss-v33-stable')" \
  --action=deny-403 \
  --description="OWASP Cross-Site Scripting (XSS) protection"

upsert_rule 520 \
  --expression="evaluatePreconfiguredWaf('lfi-v33-stable')" \
  --action=deny-403 \
  --description="OWASP Local File Inclusion (LFI) protection"

upsert_rule 530 \
  --expression="evaluatePreconfiguredWaf('rfi-v33-stable')" \
  --action=deny-403 \
  --description="OWASP Remote File Inclusion (RFI) protection"

upsert_rule 540 \
  --expression="evaluatePreconfiguredWaf('rce-v33-stable')" \
  --action=deny-403 \
  --description="OWASP Remote Code Execution (RCE) protection"

upsert_rule 550 \
  --expression="evaluatePreconfiguredWaf('scannerdetection-v33-stable')" \
  --action=deny-403 \
  --description="Block automated vulnerability scanners"

upsert_rule 560 \
  --expression="evaluatePreconfiguredWaf('protocolattack-v33-stable')" \
  --action=deny-403 \
  --description="OWASP HTTP protocol attack protection"

# 7. Serverless NEG + Global Backend Service with Cloud Armor Attached
#    (Preserves direct Cloud Run --iap URL with zero downtime until custom-domain HTTPS LB is cut over)
if [[ "${DRY_RUN}" = "1" ]]; then
  echo "[DRY-RUN] gcloud compute network-endpoint-groups create ${NEG_NAME} --region=${REGION} --network-endpoint-type=serverless --cloud-run-service=${DASHBOARD_SERVICE_NAME} --project=${PROJECT_ID}"
  echo "[DRY-RUN] gcloud compute backend-services create ${BACKEND_NAME} --global --load-balancing-scheme=EXTERNAL_MANAGED --project=${PROJECT_ID}"
  echo "[DRY-RUN] gcloud compute backend-services add-backend ${BACKEND_NAME} --global --network-endpoint-group=${NEG_NAME} --network-endpoint-group-region=${REGION} --project=${PROJECT_ID}"
  echo "[DRY-RUN] gcloud compute backend-services update ${BACKEND_NAME} --global --security-policy=${POLICY_NAME} --project=${PROJECT_ID}"
else
  if ! gcloud compute network-endpoint-groups describe "${NEG_NAME}" --region="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud compute network-endpoint-groups create "${NEG_NAME}" \
      --region="${REGION}" \
      --network-endpoint-type=serverless \
      --cloud-run-service="${DASHBOARD_SERVICE_NAME}" \
      --project="${PROJECT_ID}" \
      --quiet
  fi

  if ! gcloud compute backend-services describe "${BACKEND_NAME}" --global --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud compute backend-services create "${BACKEND_NAME}" \
      --global \
      --load-balancing-scheme=EXTERNAL_MANAGED \
      --project="${PROJECT_ID}" \
      --quiet
    gcloud compute backend-services add-backend "${BACKEND_NAME}" \
      --global \
      --network-endpoint-group="${NEG_NAME}" \
      --network-endpoint-group-region="${REGION}" \
      --project="${PROJECT_ID}" \
      --quiet
  fi

  gcloud compute backend-services update "${BACKEND_NAME}" \
    --global \
    --security-policy="${POLICY_NAME}" \
    --project="${PROJECT_ID}" \
    --quiet
fi

echo ""
echo "Cloud Armor WAF policy '${POLICY_NAME}' attached to backend '${BACKEND_NAME}' (Serverless NEG -> ${DASHBOARD_SERVICE_NAME})."
echo "Note: Existing Cloud Run IAP URL remains active with zero downtime. To enforce LB-only ingress after binding a custom domain + SSL cert, run:"
echo "  gcloud run services update ${DASHBOARD_SERVICE_NAME} --region=${REGION} --project=${PROJECT_ID} --ingress=internal-and-cloud-load-balancing"
