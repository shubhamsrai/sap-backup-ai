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
# Simplified Multi-Customer Unified SAP Backup Hub (HANA + Non-HANA)
# - ZERO PSC-I Network Attachments
# - ZERO Direct VPC Egress / VPC Connectors / Subnet Plumbing
# - ZERO Inbound DB Firewall Ports (ONLY Priority-50 DENY tcp:22!)
# - ZERO DB Passwords or TLS Certs in Cloud Run
# - Auto-scales from 1 to 100+ HANA, MaxDB, SAP ASE, Oracle, Db2 SIDs via
#   outbound VM agent telemetry (Cloud Logging) + 1 shared Pub/Sub topic!
# =============================================================================

terraform {
  required_version = ">= 1.0.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0.0"
    }
  }
}

variable "project_id" {
  type        = string
  description = "Target customer Google Cloud Project ID."
}

variable "region" {
  type        = string
  description = "Google Cloud region for Cloud Run, Artifact Registry, and GCS agent distribution."
}

variable "service_prefix" {
  type        = string
  description = "Base naming prefix for Cloud Run, SA, Artifact Registry, and firewall resources."
  default     = "sap-backup-hub"
}

variable "sap_vpc_network" {
  type        = string
  description = "Optional existing SAP VPC name to attach the priority-50 DENY tcp:22 firewall rule (leave empty to skip VPC firewall creation)."
  default     = ""
}

variable "sap_vm_network_tag" {
  type        = string
  description = "Network tag applied to SAP VMs (HANA & Non-HANA) to hard-block IAP SSH and all tcp:22."
  default     = "sap-hana"
}

variable "firewall_deny_ssh_priority" {
  type        = number
  description = "Ingress firewall priority for DENY tcp:22 (must override existing ALLOW tcp:22/IAP rules)."
  default     = 50
}

variable "pubsub_topic_name" {
  type        = string
  description = "Shared private Cloud Pub/Sub topic for allow-listed HANA & Non-HANA backup triggers."
  default     = "sap-backup-triggers"
}

variable "sap_vm_service_account" {
  type        = string
  description = "Service account email attached to SAP VMs (granted logWriter, metricWriter, pubsub.subscriber, and agent bucket objectViewer ONLY)."
  default     = ""
}

provider "google" {
  project               = var.project_id
  region                = var.region
  user_project_override = true
}

data "google_project" "current" {
  project_id = var.project_id
}

locals {
  required_apis = [
    "run.googleapis.com",
    "cloudbuild.googleapis.com",
    "artifactregistry.googleapis.com",
    "aiplatform.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "pubsub.googleapis.com",
    "cloudscheduler.googleapis.com",
    "secretmanager.googleapis.com",
    "compute.googleapis.com",
    "iap.googleapis.com",
    "discoveryengine.googleapis.com",
    "osconfig.googleapis.com",
  ]

  # Strictly least-privilege Cloud Run Hub SA:
  # ZERO Secret Manager DB password access, ZERO IAP SSH, ZERO OS Login, ZERO Compute write!
  hub_sa_roles = [
    "roles/aiplatform.user",
    "roles/logging.viewer",
    "roles/logging.logWriter",
    "roles/logging.configWriter",
    "roles/monitoring.viewer",
    "roles/monitoring.alertPolicyEditor",
    "roles/monitoring.notificationChannelEditor",
    "roles/compute.viewer",
    "roles/storage.admin",
    "roles/pubsub.editor",
    "roles/cloudscheduler.admin",
    "roles/serviceusage.serviceUsageConsumer",
  ]
}

resource "google_project_service" "apis" {
  for_each           = toset(local.required_apis)
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# 1. Single Least-Privilege Hub Service Account (serves both IAP Dashboard + Gemini A2A)
resource "google_service_account" "hub_sa" {
  account_id   = "${var.service_prefix}-sa"
  display_name = "SAP Backup Unified Hub SA (Zero-SSH, Zero-Inbound, Zero-DB-Creds)"
  project      = var.project_id
  depends_on   = [google_project_service.apis]
}

resource "google_project_iam_member" "hub_sa_roles" {
  for_each = toset(local.hub_sa_roles)
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.hub_sa.email}"
}

# 2. Artifact Registry Repository (1 single container image for Dashboard + A2A)
resource "google_artifact_registry_repository" "hub_repo" {
  project       = var.project_id
  location      = var.region
  repository_id = var.service_prefix
  format        = "DOCKER"
  description   = "Unified Zero-SSH SAP Backup Hub container images (HANA + Non-HANA)."
  depends_on    = [google_project_service.apis]
}

resource "google_artifact_registry_repository_iam_member" "cloudbuild_writer" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.hub_repo.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${data.google_project.current.number}@cloudbuild.gserviceaccount.com"
}

resource "google_artifact_registry_repository_iam_member" "compute_cb_writer" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.hub_repo.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${data.google_project.current.number}-compute@developer.gserviceaccount.com"
}

# 3. Single Shared Private Pub/Sub Topic + Pull Subscription (all HANA & Non-HANA VMs)
resource "google_pubsub_topic" "triggers" {
  project                    = var.project_id
  name                       = var.pubsub_topic_name
  message_retention_duration = "86400s"
  depends_on                 = [google_project_service.apis]
}

resource "google_pubsub_subscription" "vm_pull" {
  project                    = var.project_id
  name                       = "${var.pubsub_topic_name}-vm-pull"
  topic                      = google_pubsub_topic.triggers.name
  ack_deadline_seconds       = 600
  message_retention_duration = "86400s"
  retain_acked_messages      = false
}

resource "google_pubsub_subscription_iam_member" "vm_sa_sub" {
  count        = trimspace(var.sap_vm_service_account) != "" ? 1 : 0
  project      = var.project_id
  subscription = google_pubsub_subscription.vm_pull.name
  role         = "roles/pubsub.subscriber"
  member       = "serviceAccount:${var.sap_vm_service_account}"
}

# 4. GCS Distribution Bucket for Outbound VM Agent Rollout via OS Config / VM Manager
resource "google_storage_bucket" "agent_dist" {
  project                     = var.project_id
  name                        = "${var.project_id}-${var.service_prefix}-agent"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  depends_on                  = [google_project_service.apis]
}

resource "google_storage_bucket_iam_member" "vm_sa_agent_reader" {
  count  = trimspace(var.sap_vm_service_account) != "" ? 1 : 0
  bucket = google_storage_bucket.agent_dist.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${var.sap_vm_service_account}"
}

resource "google_project_iam_member" "vm_sa_log_writer" {
  count   = trimspace(var.sap_vm_service_account) != "" ? 1 : 0
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${var.sap_vm_service_account}"
}

resource "google_project_iam_member" "vm_sa_metric_writer" {
  count   = trimspace(var.sap_vm_service_account) != "" ? 1 : 0
  project = var.project_id
  role    = "roles/monitoring.metricWriter"
  member  = "serviceAccount:${var.sap_vm_service_account}"
}

# 5. Single VPC Firewall Rule: Hard-Block IAP SSH & All tcp:22 (NO inbound DB ports opened!)
resource "google_compute_firewall" "deny_iap_ssh" {
  count       = trimspace(var.sap_vpc_network) != "" ? 1 : 0
  project     = var.project_id
  name        = "${var.service_prefix}-deny-iap-ssh"
  network     = var.sap_vpc_network
  direction   = "INGRESS"
  priority    = var.firewall_deny_ssh_priority
  description = "Zero-Inbound-Port SAP hardening: blocks IAP SSH (35.235.240.0/20) and all tcp:22. No inbound DB ports required."

  deny {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["35.235.240.0/20", "0.0.0.0/0"]
  target_tags   = [var.sap_vm_network_tag]

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }

  depends_on = [google_project_service.apis]
}

output "hub_service_account_email" {
  value = google_service_account.hub_sa.email
}

output "artifact_registry_repo" {
  value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.hub_repo.repository_id}"
}

output "agent_distribution_bucket" {
  value = google_storage_bucket.agent_dist.name
}

output "pubsub_topic_name" {
  value = google_pubsub_topic.triggers.name
}
