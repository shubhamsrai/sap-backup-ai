# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# =============================================================================
# Zero-SSH & Zero-hdbuserstore Enterprise Security Infrastructure
# Multi-Customer Reusable Module (ZERO hardcoded project/VPC/SID/user values)
# - Uses customer's EXISTING VPC & subnet (never creates new VPCs/subnets)
# - Decoupled Vertex AI Agent Runtime (PSC-I) + Cloud Run Dashboard UI (IAP)
# - Priority-50 VPC Firewall DENY tcp:22 (blocks IAP 35.235.240.0/20 & all SSH)
# - Split Least-Privilege HANA Credentials in GCP Secret Manager:
#     * BACKUP_MONITOR (CATALOG READ + MONITORING) -> Runtime SAs only
#     * BACKUP_OPERATOR (BACKUP OPERATOR + CATALOG READ) -> HANA VM SA only
# - Private Cloud Pub/Sub Pull Channel for allow-listed backup actions
# =============================================================================

variable "sap_vpc_network" {
  type        = string
  description = "Name of the customer's EXISTING VPC network hosting SAP HANA VMs."
}

variable "zero_ssh_egress_subnetwork" {
  type        = string
  description = "Name of the customer's EXISTING subnetwork in var.region used for PSC-I Network Attachment and Cloud Run Direct VPC Egress (Private Google Access must be enabled)."
}

variable "zero_ssh_egress_cidr" {
  type        = string
  description = "Optional CIDR override allowed to reach HANA TLS SQL ports. Leave empty (default) to automatically derive ip_cidr_range from var.zero_ssh_egress_subnetwork."
  default     = ""
}

variable "sap_hana_vm_network_tag" {
  type        = string
  description = "Network tag applied to SAP HANA VMs for firewall isolation (DENY tcp:22, ALLOW TLS SQL)."
  default     = "sap-hana"
}

variable "sap_hana_firewall_deny_ssh_priority" {
  type        = number
  description = "Priority for the INGRESS DENY tcp:22 rule (must be lower/higher-precedence than any existing ALLOW tcp:22 or IAP rule in the VPC)."
  default     = 50
}

variable "sap_hana_firewall_allow_tls_sql_priority" {
  type        = number
  description = "Priority for the INGRESS ALLOW HANA TLS SQL rule from the existing egress subnet."
  default     = 200
}

variable "sap_hana_tls_sql_port_range" {
  type        = string
  description = "TCP port range for TLS-encrypted SAP HANA SYSTEMDB SQL connections (3<NN>13)."
  default     = "30013-39913"
}

variable "backup_pubsub_topic_name" {
  type        = string
  description = "Name of the private Cloud Pub/Sub topic for zero-SSH backup trigger/retry dispatch."
  default     = "sap-hana-backup-triggers"
}

variable "hana_sids" {
  type        = list(string)
  description = "Lowercase SAP HANA SIDs in this customer project to provision split Secret Manager entries for (BACKUP_MONITOR, BACKUP_OPERATOR, TLS CA), e.g. [\"prd\", \"qas\"]."
  default     = []
}

variable "hana_vm_service_account" {
  type        = string
  description = "Service account email attached to the customer's SAP HANA GCE VMs (granted Secret Manager access to BACKUP_OPERATOR and Pub/Sub subscriber ONLY)."
  default     = ""
}

variable "dashboard_container_image" {
  type        = string
  description = "Optional Artifact Registry image URI built from Dockerfile.dashboard. Leave empty to default to <region>-docker.pkg.dev/<project_id>/<project_name>-dashboard/dashboard:latest."
  default     = ""
}

variable "dashboard_iap_expected_audience" {
  type        = string
  description = "Optional expected Cloud Run IAP JWT audience override. Leave empty (recommended) to auto-compute /projects/<PROJECT_NUMBER>/locations/<REGION>/services/<SERVICE_NAME>."
  default     = ""
}

variable "dashboard_operator_emails" {
  type        = list(string)
  description = "Google emails allowed to execute mutating backup/recovery operations in the Cloud Run Dashboard (all other IAP-authenticated users get read-only viewer role)."
  default     = []
}

variable "enable_vpc_firewall_hardening" {
  type        = bool
  description = "Set true to enforce VPC Firewall DENY tcp:22 (blocks IAP SSH 35.235.240.0/20) and ALLOW TLS SQL strictly from the existing egress subnet CIDR."
  default     = true
}

locals {
  effective_zero_ssh_egress_cidr = (
    trimspace(var.zero_ssh_egress_cidr) != ""
    ? trimspace(var.zero_ssh_egress_cidr)
    : data.google_compute_subnetwork.zero_ssh_egress.ip_cidr_range
  )

  effective_dashboard_image = (
    trimspace(var.dashboard_container_image) != ""
    ? trimspace(var.dashboard_container_image)
    : "${var.region}-docker.pkg.dev/${var.project_id}/${var.project_name}-dashboard/dashboard:latest"
  )

  effective_dashboard_iap_audience = (
    trimspace(var.dashboard_iap_expected_audience) != ""
    ? trimspace(var.dashboard_iap_expected_audience)
    : "/projects/${data.google_project.project.number}/locations/${var.region}/services/${var.project_name}-dashboard"
  )

  zero_ssh_apis = [
    "secretmanager.googleapis.com",
    "pubsub.googleapis.com",
    "cloudscheduler.googleapis.com",
    "monitoring.googleapis.com",
    "compute.googleapis.com",
    "iap.googleapis.com",
    "iam.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "artifactregistry.googleapis.com",
    "discoveryengine.googleapis.com",
  ]

  # Strictly least-privilege runtime roles — ZERO IAP SSH, ZERO OS Login, ZERO Instance Admin!
  # Includes read-only roles/iam.securityReviewer so the console evaluates RBAC directly from GCP IAM v3
  # without ever holding setIamPolicy write permissions or maintaining a separate RBAC store.
  zero_ssh_runtime_roles = [
    "roles/logging.viewer",
    "roles/logging.configWriter",
    "roles/monitoring.viewer",
    "roles/monitoring.alertPolicyEditor",
    "roles/monitoring.notificationChannelEditor",
    "roles/compute.viewer",
    "roles/pubsub.editor",
    "roles/cloudscheduler.admin",
    "roles/storage.admin",
    "roles/iam.securityReviewer",
  ]

  # 7 Native GCP Custom IAM Roles (Single Source of Truth RBAC — zero separate app RBAC DB)
  sap_backup_custom_iam_roles = {
    sapBackupViewer = {
      title       = "SAP Backup Viewer"
      description = "Read-only access to SAP backup fleet, status, restore archives, RCA, SLA, cyber-resilience, and FinOps views."
      permissions = [
        "resourcemanager.projects.get",
        "logging.logEntries.list",
        "monitoring.timeSeries.list",
        "compute.instances.list",
      ]
    }
    sapBackupOperator = {
      title       = "SAP Backup Operator"
      description = "Authorized strictly to trigger ad-hoc SAP backups, retry failed backups, and run backup-only RCA remediations (no recovery)."
      permissions = [
        "resourcemanager.projects.get",
        "logging.logEntries.list",
        "monitoring.timeSeries.list",
        "compute.instances.get",
        "compute.instances.list",
        "compute.snapshots.list",
        "pubsub.topics.get",
      ]
    }
    sapBackupArchitect = {
      title       = "SAP Backup Policy Architect"
      description = "Authorized to design, save, plan, apply, and delete SAP backup policies, schedules, and storage classes (no DB recovery)."
      permissions = [
        "resourcemanager.projects.get",
        "logging.logEntries.list",
        "monitoring.timeSeries.list",
        "compute.instances.list",
        "storage.buckets.list",
        "cloudscheduler.jobs.get",
        "pubsub.topics.get",
      ]
    }
    sapRecoveryOperator = {
      title       = "SAP Recovery Specialist"
      description = "Authorized strictly to validate and execute SAP database/snapshot recovery and HSR recovery RCA steps (no policy edits or L4 self-approval)."
      permissions = [
        "resourcemanager.projects.get",
        "logging.logEntries.list",
        "monitoring.timeSeries.list",
        "compute.instances.get",
        "compute.instances.list",
        "compute.disks.get",
        "compute.snapshots.get",
        "compute.snapshots.list",
      ]
    }
    sapRecoveryApprover = {
      title       = "SAP Recovery Approver (4-Eyes CAB)"
      description = "Authorized strictly to review and approve/reject 4-Eyes L4 recovery requests from other operators (cannot execute recovery directly)."
      permissions = [
        "resourcemanager.projects.get",
        "logging.logEntries.list",
        "monitoring.timeSeries.list",
      ]
    }
    sapSecurityGovernanceAdmin = {
      title       = "SAP Backup Security & Governance Admin"
      description = "Authorized to configure AI autonomy ceilings, change-freeze windows, ITSM enforcement, and review IAM governance (separated from DB execution)."
      permissions = [
        "resourcemanager.projects.get",
        "resourcemanager.projects.getIamPolicy",
        "iam.roles.get",
        "iam.roles.list",
        "logging.logEntries.list",
      ]
    }
    sapPlatformSuperAdmin = {
      title       = "SAP Backup Platform Super Admin (Break-Glass)"
      description = "Full administrative role for bootstrap or JIT emergency use (still subject to 4-Eyes L4 approver != requester separation)."
      permissions = [
        "resourcemanager.projects.get",
        "resourcemanager.projects.getIamPolicy",
        "iam.roles.get",
        "iam.roles.list",
        "logging.logEntries.list",
        "monitoring.timeSeries.list",
        "compute.instances.get",
        "compute.instances.list",
        "compute.disks.get",
        "compute.snapshots.get",
        "compute.snapshots.list",
        "storage.buckets.list",
        "cloudscheduler.jobs.get",
        "pubsub.topics.get",
      ]
    }
  }

  dashboard_sa_roles = concat(
    local.zero_ssh_runtime_roles,
    [
      "roles/aiplatform.user",
      "roles/logging.logWriter",
      "roles/cloudtrace.agent",
      "roles/serviceusage.serviceUsageConsumer",
    ]
  )

  hana_sids_set = toset([for s in var.hana_sids : lower(trimspace(s))])
}

# Enable additional GCP APIs required for Zero-SSH architecture & Gemini Enterprise
resource "google_project_service" "zero_ssh_services" {
  for_each           = toset(local.zero_ssh_apis)
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# -----------------------------------------------------------------------------
# 1. Dedicated Decoupled Cloud Run Dashboard Service Account (Zero IAP SSH IAM)
# -----------------------------------------------------------------------------

resource "google_service_account" "dashboard_sa" {
  account_id   = "${var.project_name}-ui"
  display_name = "${var.project_name} Hardened Dashboard UI Service Account (Zero-SSH)"
  project      = var.project_id
  depends_on   = [google_project_service.services, google_project_service.zero_ssh_services]
}

resource "google_project_iam_member" "dashboard_sa_roles" {
  for_each = toset(local.dashboard_sa_roles)
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.dashboard_sa.email}"
}

# Grant Agent Runtime app_sa and Vertex service identity the same read-only observability & Pub/Sub roles
resource "google_project_iam_member" "app_sa_zero_ssh_roles" {
  for_each = toset(local.zero_ssh_runtime_roles)
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.app_sa.email}"
}

resource "google_project_iam_member" "vertex_sa_zero_ssh_roles" {
  for_each = toset(local.zero_ssh_runtime_roles)
  project  = var.project_id
  role     = each.value
  member   = google_project_service_identity.vertex_sa.member
}

# 7 Native GCP Custom IAM Roles for Functional Separation of Duties (Zero Separate RBAC DB)
resource "google_project_iam_custom_role" "sap_backup_functional_roles" {
  for_each    = local.sap_backup_custom_iam_roles
  project     = var.project_id
  role_id     = each.key
  title       = each.value.title
  description = each.value.description
  permissions = each.value.permissions
  stage       = "GA"

  depends_on = [google_project_service.services, google_project_service.zero_ssh_services]
}

# Required for Vertex AI Private Service Connect Interface (PSC-I) network attachment access
resource "google_project_iam_member" "aiplatform_service_agent_psc_network_admin" {
  project    = var.project_id
  role       = "roles/compute.networkAdmin"
  member     = "serviceAccount:service-${data.google_project.project.number}@gcp-sa-aiplatform.iam.gserviceaccount.com"
  depends_on = [google_project_service.services, google_project_service.zero_ssh_services]
}

# -----------------------------------------------------------------------------
# 2. GCP Secret Manager — Split Least-Privilege HANA Users (Zero hdbuserstore)
# -----------------------------------------------------------------------------

resource "google_secret_manager_secret" "hana_backup_monitor" {
  for_each  = local.hana_sids_set
  project   = var.project_id
  secret_id = "sap-hana-${each.value}-backup-monitor"

  replication {
    auto {}
  }

  labels = {
    sap_sid    = each.value
    hana_role  = "backup_monitor_readonly"
    managed_by = "terraform"
  }

  depends_on = [google_project_service.zero_ssh_services]
}

resource "google_secret_manager_secret" "hana_backup_operator" {
  for_each  = local.hana_sids_set
  project   = var.project_id
  secret_id = "sap-hana-${each.value}-backup-operator"

  replication {
    auto {}
  }

  labels = {
    sap_sid    = each.value
    hana_role  = "backup_operator_exec"
    managed_by = "terraform"
  }

  depends_on = [google_project_service.zero_ssh_services]
}

resource "google_secret_manager_secret" "hana_tls_ca" {
  for_each  = local.hana_sids_set
  project   = var.project_id
  secret_id = "sap-hana-${each.value}-tls-ca"

  replication {
    auto {}
  }

  labels = {
    sap_sid    = each.value
    purpose    = "hana_tls_ca_cert"
    managed_by = "terraform"
  }

  depends_on = [google_project_service.zero_ssh_services]
}

# Read-only BACKUP_MONITOR secret: accessible ONLY by Agent Runtime + Dashboard SAs (zero human access)
resource "google_secret_manager_secret_iam_member" "monitor_secret_app_sa" {
  for_each  = google_secret_manager_secret.hana_backup_monitor
  project   = var.project_id
  secret_id = each.value.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.app_sa.email}"
}

resource "google_secret_manager_secret_iam_member" "monitor_secret_vertex_sa" {
  for_each  = google_secret_manager_secret.hana_backup_monitor
  project   = var.project_id
  secret_id = each.value.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_project_service_identity.vertex_sa.member
}

resource "google_secret_manager_secret_iam_member" "monitor_secret_dashboard_sa" {
  for_each  = google_secret_manager_secret.hana_backup_monitor
  project   = var.project_id
  secret_id = each.value.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.dashboard_sa.email}"
}

# HANA TLS CA cert secret: accessible by Agent Runtime + Dashboard SAs
resource "google_secret_manager_secret_iam_member" "tls_ca_app_sa" {
  for_each  = google_secret_manager_secret.hana_tls_ca
  project   = var.project_id
  secret_id = each.value.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.app_sa.email}"
}

resource "google_secret_manager_secret_iam_member" "tls_ca_vertex_sa" {
  for_each  = google_secret_manager_secret.hana_tls_ca
  project   = var.project_id
  secret_id = each.value.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_project_service_identity.vertex_sa.member
}

resource "google_secret_manager_secret_iam_member" "tls_ca_dashboard_sa" {
  for_each  = google_secret_manager_secret.hana_tls_ca
  project   = var.project_id
  secret_id = each.value.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.dashboard_sa.email}"
}

# BACKUP_OPERATOR secret: accessible ONLY by the SAP HANA VM SA (for hanadiskbackup -password-secret=...)
# Separation of duties: Dashboard & Agent Runtime SAs CANNOT read BACKUP_OPERATOR credentials!
resource "google_secret_manager_secret_iam_member" "operator_secret_hana_vm_sa" {
  for_each  = var.hana_vm_service_account != "" ? google_secret_manager_secret.hana_backup_operator : {}
  project   = var.project_id
  secret_id = each.value.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${var.hana_vm_service_account}"
}

# -----------------------------------------------------------------------------
# 3. VPC Firewall Hardening — Block IAP SSH & Allow Only Private TLS SQL 3<NN>13
# -----------------------------------------------------------------------------

resource "google_compute_firewall" "deny_iap_and_all_ssh_to_sap_hana" {
  count       = var.enable_vpc_firewall_hardening ? 1 : 0
  name        = "${var.project_name}-deny-iap-ssh-hana"
  project     = var.project_id
  network     = var.sap_vpc_network
  direction   = "INGRESS"
  priority    = var.sap_hana_firewall_deny_ssh_priority
  description = "Hard-block IAP TCP forwarding (35.235.240.0/20) and all SSH tcp:22 to SAP HANA VMs."

  deny {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["35.235.240.0/20", "0.0.0.0/0"]
  target_tags   = [var.sap_hana_vm_network_tag]

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }

  depends_on = [google_project_service.zero_ssh_services]
}

resource "google_compute_firewall" "allow_zero_ssh_hana_tls_sql_only" {
  count       = var.enable_vpc_firewall_hardening ? 1 : 0
  name        = "${var.project_name}-allow-hana-tls-sql"
  project     = var.project_id
  network     = var.sap_vpc_network
  direction   = "INGRESS"
  priority    = var.sap_hana_firewall_allow_tls_sql_priority
  description = "Allow TLS-encrypted SAP HANA SYSTEMDB SQL strictly from the customer's existing PSC-I / Cloud Run Direct VPC Egress subnet."

  allow {
    protocol = "tcp"
    ports    = [var.sap_hana_tls_sql_port_range]
  }

  source_ranges = [local.effective_zero_ssh_egress_cidr]
  target_tags   = [var.sap_hana_vm_network_tag]

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }

  depends_on = [google_project_service.zero_ssh_services]
}

# -----------------------------------------------------------------------------
# 4. Private Service Connect Interface (PSC-I) for Vertex AI Agent Runtime
# -----------------------------------------------------------------------------

data "google_compute_subnetwork" "zero_ssh_egress" {
  name    = var.zero_ssh_egress_subnetwork
  region  = var.region
  project = var.project_id
}

resource "google_compute_network_attachment" "agent_runtime_psc" {
  name                  = "${var.project_name}-psc-na"
  project               = var.project_id
  region                = var.region
  description           = "Private Service Connect Interface for Vertex AI Agent Runtime private VPC egress to SAP HANA VMs."
  connection_preference = "ACCEPT_AUTOMATIC"
  subnetworks           = [data.google_compute_subnetwork.zero_ssh_egress.self_link]

  depends_on = [google_project_service.zero_ssh_services]
}

# -----------------------------------------------------------------------------
# 5. Private Cloud Pub/Sub Pull Channel (Zero-SSH Backup Execution & Retries)
# -----------------------------------------------------------------------------

resource "google_pubsub_topic" "hana_backup_triggers" {
  name    = var.backup_pubsub_topic_name
  project = var.project_id

  message_retention_duration = "86400s"

  depends_on = [google_project_service.zero_ssh_services]
}

resource "google_pubsub_subscription" "hana_backup_worker_pull" {
  name    = "${var.backup_pubsub_topic_name}-vm-pull"
  project = var.project_id
  topic   = google_pubsub_topic.hana_backup_triggers.name

  ack_deadline_seconds       = 600
  message_retention_duration = "86400s"
  retain_acked_messages      = false
}

resource "google_pubsub_subscription_iam_member" "hana_vm_sa_subscriber" {
  count        = var.hana_vm_service_account != "" ? 1 : 0
  project      = var.project_id
  subscription = google_pubsub_subscription.hana_backup_worker_pull.name
  role         = "roles/pubsub.subscriber"
  member       = "serviceAccount:${var.hana_vm_service_account}"
}

# -----------------------------------------------------------------------------
# 6. Artifact Registry + Decoupled Cloud Run Dashboard UI (IAP + Direct VPC)
# -----------------------------------------------------------------------------

resource "google_artifact_registry_repository" "dashboard_repo" {
  location      = var.region
  repository_id = "${var.project_name}-dashboard"
  description   = "Hardened Zero-SSH Cloud Run images for SAP HANA Backup & Recovery Dashboard."
  format        = "DOCKER"
  project       = var.project_id

  depends_on = [google_project_service.zero_ssh_services]
}

resource "google_artifact_registry_repository_iam_member" "dashboard_repo_cloudbuild_writer" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.dashboard_repo.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${data.google_project.project.number}@cloudbuild.gserviceaccount.com"
}

resource "google_artifact_registry_repository_iam_member" "dashboard_repo_compute_writer" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.dashboard_repo.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${data.google_project.project.number}-compute@developer.gserviceaccount.com"
}

resource "google_cloud_run_v2_service" "dashboard" {
  # Created by Terraform only when an already-built container image URI is supplied;
  # on first-time customer onboarding, deploy_cloud_and_publish.sh builds the image
  # via Cloud Build and deploys Cloud Run with native `--iap` in Step 3.
  count               = trimspace(var.dashboard_container_image) != "" ? 1 : 0
  name                = "${var.project_name}-dashboard"
  location            = var.region
  project             = var.project_id
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  template {
    service_account = google_service_account.dashboard_sa.email

    scaling {
      min_instance_count = 1
      max_instance_count = 5
    }

    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = var.sap_vpc_network
        subnetwork = var.zero_ssh_egress_subnetwork
      }
    }

    containers {
      image = local.effective_dashboard_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "2"
          memory = "2Gi"
        }
      }

      env {
        name  = "SAP_HANA_EXECUTION_MODE"
        value = "cloud_zero_ssh"
      }

      env {
        name  = "DASHBOARD_AUTH_MODE"
        value = "cloud_iap"
      }

      env {
        name  = "DASHBOARD_RBAC_SOURCE"
        value = "gcp_iam"
      }

      env {
        name  = "IAP_EXPECTED_AUDIENCE"
        value = local.effective_dashboard_iap_audience
      }

      env {
        name  = "DASHBOARD_OPERATOR_EMAILS"
        value = join(",", var.dashboard_operator_emails)
      }

      env {
        name  = "DASHBOARD_DEFAULT_REGION"
        value = var.region
      }

      env {
        name  = "SAP_HANA_BACKUP_PUBSUB_TOPIC"
        value = google_pubsub_topic.hana_backup_triggers.name
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }

      env {
        name  = "GOOGLE_CLOUD_LOCATION"
        value = "global"
      }

      env {
        name  = "GOOGLE_GENAI_USE_VERTEXAI"
        value = "True"
      }

      startup_probe {
        http_get {
          path = "/api/health"
        }
        initial_delay_seconds = 5
        period_seconds        = 10
        failure_threshold     = 3
      }

      liveness_probe {
        http_get {
          path = "/api/health"
        }
        period_seconds = 30
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
    ]
  }

  depends_on = [
    google_project_service.services,
    google_project_service.zero_ssh_services,
    google_project_iam_member.dashboard_sa_roles,
  ]
}

# -----------------------------------------------------------------------------
# 7. Outputs for agents-cli deploy & Gemini Enterprise Registration
# -----------------------------------------------------------------------------

output "psc_network_attachment_id" {
  description = "Pass to `agents-cli deploy --network-attachment` for private VPC connectivity from Vertex AI Agent Runtime."
  value       = google_compute_network_attachment.agent_runtime_psc.id
}

output "app_service_account_email" {
  description = "Pass to `agents-cli deploy --service-account` for Vertex AI Agent Runtime."
  value       = google_service_account.app_sa.email
}

output "dashboard_service_url" {
  description = "HTTPS URL of the decoupled Cloud Run SAP HANA Operations Dashboard (populated when managed by Terraform; otherwise printed by deploy_cloud_and_publish.sh)."
  value       = try(google_cloud_run_v2_service.dashboard[0].uri, "")
}

output "dashboard_service_account_email" {
  description = "Least-privilege Cloud Run Dashboard service account (zero IAP SSH / zero OS Login)."
  value       = google_service_account.dashboard_sa.email
}

output "backup_triggers_pubsub_topic" {
  description = "Private Cloud Pub/Sub topic for zero-SSH backup execution and retries."
  value       = google_pubsub_topic.hana_backup_triggers.id
}

output "secret_manager_monitor_secrets" {
  description = "Read-only BACKUP_MONITOR Secret Manager IDs (populate with JSON {\"username\":\"BACKUP_MONITOR\",\"password\":\"...\"})."
  value       = { for k, v in google_secret_manager_secret.hana_backup_monitor : k => v.secret_id }
}

output "secret_manager_operator_secrets" {
  description = "BACKUP_OPERATOR Secret Manager IDs (populate and use with hanadiskbackup -password-secret=...)."
  value       = { for k, v in google_secret_manager_secret.hana_backup_operator : k => v.secret_id }
}

output "secret_manager_tls_ca_secrets" {
  description = "HANA TLS CA certificate Secret Manager IDs (populate with HANA server CA PEM)."
  value       = { for k, v in google_secret_manager_secret.hana_tls_ca : k => v.secret_id }
}

output "sap_iam_custom_role_ids" {
  description = "7 Native GCP Custom IAM Role IDs (Single Source of Truth RBAC — bind users/groups in GCP IAM)."
  value       = { for k, v in google_project_iam_custom_role.sap_backup_functional_roles : k => v.id }
}
