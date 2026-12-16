---
name: autonomous-dr-drill
description: >
  Use when planning or verifying an automated, non-disruptive isolated sandbox Disaster
  Recovery (DR) fire-drill to prove that the latest SAP HANA disk snapshot is genuinely
  recoverable and measure actual RTO without touching production hosts or networks.
metadata:
  domain: enterprise-dr-verification
  version: "1.0.0"
  adk_additional_tools:
    - plan_sandbox_dr_drill
    - list_sid_disk_snapshots
    - resolve_vms_by_sid
---

# Autonomous Isolated Sandbox DR Fire-Drill Skill

Follow this workflow whenever a user wants to test recoverability, run a DR fire-drill, or generate a Recovery Readiness Certificate preview.

## Mandatory Isolation Guardrails
1. **NEVER target a live production VM or production subnet.** Always require an explicitly isolated non-production `drill_vpc` and `drill_subnet` (the deterministic planner hard-blocks production subnets).
2. Always call `list_sid_disk_snapshots(gcp_project_id=..., sid=...)` or pass `source_snapshot_name="latest"` to `plan_sandbox_dr_drill(...)` so the drill verifies the latest `READY` `/hana/data` snapshot for that SID.
3. Present the 5-phase drill plan (ephemeral VM creation with `--no-address`, snapshot hydration, offline `hanadiskrestore` + SQL verification, automatic TTL teardown, and Recovery Certificate preview).
4. Load `references/dr-drill-guardrails.md` via `load_skill_resource` when explaining sandbox isolation guarantees to security or CAB reviewers.
