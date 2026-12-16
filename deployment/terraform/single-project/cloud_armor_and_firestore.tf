# Copyright 2026 Google LLC
#
# Pillar 2 & Pillar 5 Terraform IaC Module:
# - Strongly Consistent Firestore Native DB for Operational State (Approvals, SID Owners, Governance)
# - Enterprise Cloud Armor WAF & Adaptive L7 DDoS Security Policy
# - Serverless NEG + Global Backend Service attachment for Cloud Run Dashboard

resource "google_project_service" "firestore" {
  project            = var.project_id
  service            = "firestore.googleapis.com"
  disable_on_destroy = false
}

resource "google_firestore_database" "operational_state" {
  project     = var.project_id
  name        = "(default)"
  location_id = var.region
  type        = "FIRESTORE_NATIVE"
  depends_on  = [google_project_service.firestore]
}

resource "google_compute_security_policy" "dashboard_armor" {
  project     = var.project_id
  name        = "${var.project_name}-armor"
  description = "Enterprise WAF, Adaptive L7 DDoS, and Restore Burst Protection for SAP Backup AI"

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable          = true
      rule_visibility = "STANDARD"
    }
  }

  rule {
    action      = "rate_based_ban"
    priority    = 200
    description = "Burst rate-limit (20/min per IP) on destructive restore & approval endpoints"
    match {
      expr {
        expression = "request.path.startsWith('/api/restore/execute') || request.path.startsWith('/api/enterprise/approvals') || request.path.startsWith('/api/enterprise/governance/approvals')"
      }
    }
    rate_limit_options {
      conform_action   = "allow"
      exceed_action    = "deny(429)"
      enforce_on_key   = "IP"
      ban_duration_sec = 300
      rate_limit_threshold {
        count        = 20
        interval_sec = 60
      }
    }
  }

  rule {
    action      = "throttle"
    priority    = 300
    description = "Global per-IP throttle (180/min) for dashboard traffic"
    match {
      expr {
        expression = "true"
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = 180
        interval_sec = 60
      }
    }
  }

  rule {
    action      = "allow"
    priority    = 400
    description = "Allow SAP HANA SQL trace snippets on IAP-authenticated RCA endpoints without WAF SQLi false positives"
    match {
      expr {
        expression = "request.path.startsWith('/api/troubleshoot/rca') || request.path.startsWith('/api/rca/')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 500
    description = "OWASP SQL Injection protection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('sqli-v33-stable')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 510
    description = "OWASP Cross-Site Scripting (XSS) protection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('xss-v33-stable')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 520
    description = "OWASP Local File Inclusion (LFI) protection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('lfi-v33-stable')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 530
    description = "OWASP Remote File Inclusion (RFI) protection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('rfi-v33-stable')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 540
    description = "OWASP Remote Code Execution (RCE) protection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('rce-v33-stable')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 550
    description = "Block automated vulnerability scanners"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('scannerdetection-v33-stable')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 560
    description = "OWASP HTTP protocol attack protection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('protocolattack-v33-stable')"
      }
    }
  }

  rule {
    action      = "allow"
    priority    = 2147483647
    description = "Default allow authenticated IAP traffic"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}

resource "google_compute_region_network_endpoint_group" "dashboard_serverless_neg" {
  project               = var.project_id
  name                  = "${var.project_name}-dashboard-neg"
  network_endpoint_type = "SERVERLESS"
  region                = var.region
  cloud_run {
    service = "${var.project_name}-dashboard"
  }
}

resource "google_compute_backend_service" "dashboard_backend" {
  project               = var.project_id
  name                  = "${var.project_name}-dashboard-backend"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  security_policy       = google_compute_security_policy.dashboard_armor.id
  backend {
    group = google_compute_region_network_endpoint_group.dashboard_serverless_neg.id
  }
}
