---
name: cyber-resilience-sentinel
description: >
  Use when auditing backup cyber-resilience, checking GCS WORM Bucket Lock immutability,
  detecting ransomware backup anomalies (unexpected size spikes or snapshot bursts),
  verifying Zero-SSH posture, or identifying the latest Verified Clean Recovery Point.
metadata:
  domain: enterprise-cyber-resilience
  version: "1.0.0"
  adk_additional_tools:
    - scan_cyber_resilience_posture
    - list_sid_disk_snapshots
    - check_gcs_bucket
---

# Cyber-Resilience & Ransomware Sentinel Skill

Follow this workflow whenever evaluating backup immutability, ransomware resilience, or selecting a verified clean recovery point.

## Workflow
1. Call `scan_cyber_resilience_posture(gcp_project_id=..., sid=...)` (L1 read-only) to inspect:
   - Zero-SSH / outbound-only control plane status.
   - GCS Bucket Lock (`retentionPolicy.isLocked`), Uniform Bucket-Level Access, and Public Access Prevention.
   - GCE `/hana/data` snapshot anomaly baselines (sudden disk-size spikes or rapid burst creation).
   - The **Verified Clean Recovery Point** (newest `READY` matched snapshot passing anomaly checks).
2. Present the **Cyber-Resilience Score (0–100)**, posture grade (`STRONG`/`MODERATE`/`AT_RISK`), and each finding with concrete remediation guidance.
3. Load `references/ransomware-indicators.md` via `load_skill_resource` when investigating suspicious backup growth or retention tampering.
4. **Safety Rule:** NEVER delete suspect snapshots automatically; always preserve evidence and point operators to the last Verified Clean Recovery Point.
