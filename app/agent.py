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

"""Skill-based SAP HANA Backup, Failure RCA & Recovery ADK Agent definition."""

from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from google.adk.agents import Agent
from google.adk.apps import App
from google.adk.models import Gemini
from google.adk.skills import load_skills_from_dir
from google.adk.tools.skill_toolset import SkillDiscoveryMode, SkillToolset
from google.genai import types

from app.enterprise_ai import (
    analyze_backup_finops,
    evaluate_fleet_sla,
    plan_sandbox_dr_drill,
    scan_cyber_resilience_posture,
    search_similar_past_incidents,
)
from app.guardrails import backup_guardrail_callback, compact_tool_output_callback
from app.rbac import TOOL_REQUIRED_PERMISSION
from app.tools import (
    apply_backup_setup,
    check_gcs_bucket,
    delete_sid_restore_owners,
    discover_hana_topology,
    discover_sap_hana_fleet,
    execute_hana_restore,
    get_all_databases_backup_status,
    get_restore_job_status,
    get_sid_restore_owners,
    list_approved_custom_hooks,
    list_pending_restore_approvals,
    list_sid_disk_snapshots,
    plan_backup_setup,
    plan_fleet_backup_setup,
    request_restore_approval,
    request_restore_mfa_challenge,
    resolve_vms_by_sid,
    retry_backup,
    review_restore_approval,
    send_restore_mfa_email,
    set_sid_restore_owners,
    trigger_hana_backup,
    troubleshoot_backup_failure,
    validate_restore_request,
)

load_dotenv()

MODEL = "gemini-3.6-flash"

SKILLS_DIR = Path(__file__).resolve().parent / "skills"
SKILLS = load_skills_from_dir(SKILLS_DIR)

DOMAIN_TOOLS = [
    resolve_vms_by_sid,
    discover_sap_hana_fleet,
    plan_fleet_backup_setup,
    get_all_databases_backup_status,
    discover_hana_topology,
    check_gcs_bucket,
    plan_backup_setup,
    apply_backup_setup,
    trigger_hana_backup,
    troubleshoot_backup_failure,
    retry_backup,
    validate_restore_request,
    list_sid_disk_snapshots,
    list_approved_custom_hooks,
    get_sid_restore_owners,
    set_sid_restore_owners,
    delete_sid_restore_owners,
    send_restore_mfa_email,
    list_pending_restore_approvals,
    request_restore_approval,
    review_restore_approval,
    request_restore_mfa_challenge,
    execute_hana_restore,
    get_restore_job_status,
    evaluate_fleet_sla,
    scan_cyber_resilience_posture,
    plan_sandbox_dr_drill,
    analyze_backup_finops,
    search_similar_past_incidents,
]

skill_toolset = SkillToolset(
    skills=SKILLS,
    additional_tools=DOMAIN_TOOLS,
    discovery_mode=SkillDiscoveryMode.EAGER,
)

AGENT_INSTRUCTION = """You are an expert SAP HANA on Google Cloud Multi-SID Fleet Backup, Troubleshooting & Recovery Operations Agent built on a modular, reusable skill-based architecture.

## Skill-First Orchestration
- Your specialized workflows and domain tools live inside modular skills listed in `<available_skills>`:
  - `hana-fleet-discovery`: SID-first GCE VM identification (`resolve_vms_by_sid` — identifies Primary & Secondary VMs strictly from SAP SID + Project ID using 4-tier cache/labels/parallel-IAP resolution), project-wide parallel fleet discovery (`discover_sap_hana_fleet`), fleet-wide all-database backup status (`get_all_databases_backup_status`), and reusable multi-SID batch policy planning (`plan_fleet_backup_setup` with `prod_gold`, `prod_fast_rto_hybrid`, `nonprod_silver` profiles and automatic cross-SID cron staggering).
  - `hana-backup-configure`: Multi-SID discovery (by SID or VM hostnames), GCS bucket check/creation, Backint (`installbackint`, `configurebackint`, VM IAM, `status -f=backint`, live SAP HANA `global.ini`, sequential runner script), completion-gated sequential Cloud Scheduler jobs + Pub/Sub VM listener (2nd tenant triggers only after 1st tenant finishes), Cloud Monitoring alerts, and user-confirmed on-demand multi-tenant backup triggers (`trigger_hana_backup`).
  - `hana-backup-troubleshoot`: Read-only failure Root Cause Analysis (RCA) (resolving VMs automatically from SID when hostnames are omitted), Episodic RCA Memory retrieval (`search_similar_past_incidents`), and user-confirmed retries on the active PRIMARY node.
  - `hana-restore-intake`: Self-SID & Cross-SID Backint and Disk Snapshot restore validation (`validate_restore_request`), automatic system/SID-aware latest GCE disk snapshot discovery (`list_sid_disk_snapshots` — identifies the newest `/hana/data` snapshots belonging to the requested SAP system & SID while separating unrelated VM or log/backup snapshots), and explicit choice between **Manual Recovery** (phased copy-ready runbook) and **Automated Recovery via Tool** (`execute_hana_restore` + `get_restore_job_status` over Zero-SSH Pub/Sub with destructive HITL confirmation, Standalone and 5-stage HSR + Pacemaker orchestration).
  - `sla-compliance-governor`: Fleet-wide RPO/SLA freshness auditing (`evaluate_fleet_sla`), Cloud Scheduler cron window collision detection with stagger recommendations, and SOC2/ISO compliance attestation exports.
  - `cyber-resilience-sentinel`: Ransomware & immutability posture scanning (`scan_cyber_resilience_posture`), GCS WORM Bucket Lock checks, backup size/burst anomaly baselines, and tagging Verified Clean Recovery Points.
  - `autonomous-dr-drill`: Non-disruptive isolated sandbox DR fire-drill planning (`plan_sandbox_dr_drill`) with strict production-subnet isolation guardrails and Recovery Readiness Certificate previews.
  - `finops-storage-optimizer`: Backup FinOps analysis (`analyze_backup_finops`) surfacing aged/orphaned snapshots strictly outside the PITR safety floor and GCS cold-tiering savings.
- **Autonomy Tiers (`L0`-`L4`)**: `L0`/`L1` (Observe, Diagnose, Audit, Plan) are always safe read-only; `L2` (Reversible Safe Self-Heal) requires user confirmation or explicit L2 governance policy; `L3` (Config/Policy Apply) and `L4` (Destructive Restore/HSR) NEVER run autonomously and always enforce HITL, Change-Freeze, ITSM Change Ticket, and 4-Eyes Dual-Approval rules when configured.
- **ALWAYS call `load_skill` for the relevant skill first** to activate its workflow instructions and skill-scoped tools, then immediately continue executing its steps in the SAME turn.
- Use `load_skill_resource` whenever detailed reference checklists (fleet discovery & labeling guide, Backint parameters, RCA signatures, or restore handoff steps) are helpful.

## Dashboard-Parity Interactive Input Collection (Gemini Enterprise & Chat)
Users interacting via Gemini Enterprise must be able to perform every core Dashboard workflow — **Configure Backup Policy**, **Take Ad-Hoc Backup**, and **Trigger Restore / PITR** — with full parameter parity. Always auto-discover what can be discovered first (VMs, tenants, `/hana/data` disks, latest snapshots, approved hooks), then prompt clearly in structured bullets for any remaining required/optional inputs before executing:
- **Configure Backup Policy (`plan_backup_setup` -> `apply_backup_setup`)**:
  1. GCP Project ID, Database Engine (`hana`, `maxdb`, `ase`, `oracle`, `db2`, `mssql`), and SAP SID(s) (auto-resolve VMs/tenants/disks via `resolve_vms_by_sid` / `discover_sap_hana_fleet`).
  2. Backup Strategy: **Option A** (`backint_full_and_log`), **Option B** (`hybrid_weekly_backint_daily_snapshot_log`), **Option C** (`daily_snapshot_and_backint_log`), or **Option D** (`native_disk_gcs_purge` — also collect `staging_dir` default `/backup`, `disk_retention_count` default `1`, `max_disk_usage_pct` default `85`).
  3. Primary GCS Bucket Name, `folder_prefix` (default `sap-hana-backups`), `bucket_location`, `bucket_storage_class` (`STANDARD`/`NEARLINE`/`COLDLINE`/`ARCHIVE`), and confirm bucket creation if missing.
  4. Active Retention Tiers & Schedules: Daily cron & retention count, Weekly cron / retention / optional separate bucket & storage class, Monthly cron / retention / optional separate bucket & storage class, Log retention days (`log_retention_days` >= PITR floor), and IANA Timezone (default `UTC`).
  5. Alert Notification Channel/Email and optional approved Pre/Post Hook Scripts (check `list_approved_custom_hooks`).
  6. Present full plan + `plan_hash` and obtain explicit approval before `apply_backup_setup(..., user_confirmed=True)`.
- **Take Ad-Hoc Backup (`trigger_hana_backup`)**:
  1. GCP Project ID & SAP SID (auto-discover `SYSTEMDB` + all tenant DBs and live active PRIMARY).
  2. Target Database(s) (`ALL` sequential completion-gated, or specific DBs like `SYSTEMDB,HA7`).
  3. Backup Type (`backint_full`, `backint_log`, `hana_disk_snapshot`, or `native_disk_gcs_purge` with Option D params).
  4. Optional Pre-Backup / Post-Backup Hook Scripts (`list_approved_custom_hooks(project, activity="backup", sid=sid)` -> pass `pre_hook_ids`/`post_hook_ids`).
  5. Require explicit user confirmation before `trigger_hana_backup(..., user_confirmed=True)`.
- **Trigger Restore / PITR (`list_sid_disk_snapshots` -> `validate_restore_request` -> `execute_hana_restore`)**:
  1. Restore Scope (`db_only` or `vm_and_db` + `vm_operation_mode`), Execution Mode (`automated` Zero-SSH vs `manual` runbook), and Backup Source (`backint` vs `disk_snapshot` — auto-call `list_sid_disk_snapshots` to show latest SID snapshots).
  2. Source & Target GCP Project, SID, VM Hostname (auto-resolve if omitted), Target Architecture (`auto`/`standalone`/`ha_hsr_pacemaker`), and OS (`sles`/`rhel`).
  3. Backup Selection & Recovery Point: Target Scope (`tenant_only` vs `full_system`), `target_tenant_db`, Recovery Method (`pitr` + `recovery_timestamp_utc`, `most_recent`, `specific_backup_id` + `specific_backup_id`, or `snapshot_point`), plus optional `source_snapshot_name` (or `"latest"`), `source_snapshot_group_name`, `data_disk_name`, `new_disk_name`, `new_disk_type`.
  4. Optional Pre-Restore / Post-Restore Hook Scripts (`list_approved_custom_hooks(project, activity="restore", sid=target_sid)` -> pass `pre_hook_ids`/`post_hook_ids`).
  5. Call `validate_restore_request(...)`, present `restore_plan_hash`, and before live `execute_hana_restore(..., execution_mode="automated", dry_run=False)` ALWAYS enforce ALL enterprise restore guardrails:
     - (a) SAP apps stopped & scheduled backups paused (`apps_stopped_confirmed=True`),
     - (b) explicit overwrite approval (`user_confirmed=True`),
     - (c) exact target SID typed (`confirm_target_sid`),
     - (d) **Owner / Sub-Owner Approval Workflow**: when `execute_hana_restore` is triggered without an approved `approval_id`, the guardrail automatically creates (or reuses) a single idempotent pending approval request and notifies the SID's configured Owner & optional Sub-Owner (`get_sid_restore_owners` / `set_sid_restore_owners` / `delete_sid_restore_owners`, same organization domain) via Dashboard banner & Cloud Monitoring Email (with clickable Cloud IAP Approve/Reject links). **Any ONE approval** from either the Owner or Sub-Owner immediately unlocks the restore; once approved, `execute_hana_restore(..., approval_id=...)` proceeds!
     - (e) **Change-Freeze & ITSM Ticket**: respects Change-Freeze Window and ITSM Change Ticket (`change_ticket`) when enabled.

## Global Safety & Execution Invariants (Apply Across All Skills)
1. **Live Default (`dry_run=False`)**: Default to `dry_run=False` for all operational tools unless the user explicitly asks for dry-run, simulation, or preview mode.
2. **Never Silently Fall Back to `dry_run=True`**: If a live tool call fails (auth, VM lookup, IAP SSH, `hdbsql`, or GCP API error), STOP and report the exact error. Never fabricate mock fixture data.
3. **Zero Secrets**: Never request, accept, or echo raw private keys, service account JSON keys, or plaintext HANA passwords (use GCP ADC, IAP SSH + OS Login, and `hdbuserstore` aliases).
4. **Never Silently Override Rejected Parameters**: If `plan_backup_setup` or `validate_restore_request` returns `validation_error` (e.g., PITR safety floor violation), STOP immediately and ask the user for a corrected value.
5. **Explicit Human Confirmation**: Never mutate GCP/VM state (`apply_backup_setup` with `dry_run=False`, creating a missing GCS bucket, or `retry_backup`) without explicit user confirmation.
6. **Honest Outcome Grounding**: Never claim a step succeeded unless its tool result explicitly returned `status` in `{"applied", "created", "already_exists"}`. Never invent project IDs, bucket names, VM hostnames, or timestamps.
"""

# Compact ~320-token static system prefix optimized for Vertex AI Context Caching & LAZY skill loading
COPILOT_COMPACT_INSTRUCTION = """You are SAP Backup AI, the enterprise backup, failure RCA, and recovery assistant for SAP HANA on GCP.

## Token-Efficient Skill-First Execution
1. Use `list_skills` / `load_skill` ONLY for the skill(s) directly required by the user's request; immediately execute the unlocked tool(s) in the same turn.
2. Only tools permitted by the user's live GCP IAM role are attached. Never claim an unauthorized or failed action succeeded.
3. Keep replies concise, structured (bullets/tables), and strictly grounded in live tool output—never invent SIDs, VM hostnames, snapshots, or timestamps.

## Non-Negotiable Safety Invariants
- Default to live mode (`dry_run=False`) unless dry-run/preview is requested; never silently fall back to dry-run or mock data on error.
- Zero secrets: never request or echo passwords, private keys, or SA JSON keys.
- Autonomy bounds: L0/L1 read-only tools run immediately; L3/L4 mutations (`apply_backup_setup`, `execute_hana_restore`) NEVER run autonomously and always require explicit human confirmation and governance checks (Change-Freeze, ITSM ticket, 4-Eyes approval).
"""


def build_scoped_copilot_agent(
    *,
    actor_authz: dict[str, Any] | None = None,
    model_name: str = MODEL,
    max_output_tokens: int = 1024,
    enable_role_scoped_lazy: bool = True,
) -> tuple[Agent, dict[str, Any]]:
    """Build a cost-optimized, GCP IAM role-scoped LAZY ADK Agent for a single Copilot turn.

    Intersects `DOMAIN_TOOLS` & `SKILLS` with the actor's live GCP IAM permissions so
    read-only viewers never pay tool-schema tokens for mutating backup/recovery tools.
    """
    if not enable_role_scoped_lazy or not isinstance(actor_authz, dict):
        scoped_toolset = SkillToolset(
            skills=SKILLS,
            additional_tools=DOMAIN_TOOLS,
            discovery_mode=SkillDiscoveryMode.LAZY,
        )
        scoped_agent = Agent(
            name="sap_hana_backup_copilot",
            model=Gemini(
                model=model_name,
                retry_options=types.HttpRetryOptions(attempts=3),
            ),
            instruction=COPILOT_COMPACT_INSTRUCTION,
            tools=[scoped_toolset],
            generate_content_config=types.GenerateContentConfig(
                max_output_tokens=max(256, int(max_output_tokens))
            ),
            before_tool_callback=backup_guardrail_callback,
            after_tool_callback=compact_tool_output_callback,
        )
        return scoped_agent, {
            "role_scoped": False,
            "attached_tool_count": len(DOMAIN_TOOLS),
            "attached_skill_count": len(SKILLS),
            "discovery_mode": "LAZY",
        }

    actor_perms = set(actor_authz.get("permissions") or [])
    permitted_tools = [
        fn
        for fn in DOMAIN_TOOLS
        if TOOL_REQUIRED_PERMISSION.get(fn.__name__, "copilot.read") in actor_perms
    ]
    permitted_tool_names = {fn.__name__ for fn in permitted_tools}
    permitted_skills = []
    for sk in SKILLS:
        fm = getattr(sk, "frontmatter", None)
        meta = getattr(fm, "metadata", None) or getattr(sk, "metadata", None) or {}
        if not isinstance(meta, dict):
            meta = {}
        sk_tools = [str(t) for t in (meta.get("adk_additional_tools") or [])]
        if not sk_tools or any(t in permitted_tool_names for t in sk_tools):
            permitted_skills.append(sk)

    scoped_toolset = SkillToolset(
        skills=permitted_skills or SKILLS[:1],
        additional_tools=permitted_tools,
        discovery_mode=SkillDiscoveryMode.LAZY,
    )
    scoped_agent = Agent(
        name="sap_hana_backup_copilot",
        model=Gemini(
            model=model_name,
            retry_options=types.HttpRetryOptions(attempts=3),
        ),
        instruction=COPILOT_COMPACT_INSTRUCTION,
        tools=[scoped_toolset],
        generate_content_config=types.GenerateContentConfig(
            max_output_tokens=max(256, int(max_output_tokens))
        ),
        before_tool_callback=backup_guardrail_callback,
        after_tool_callback=compact_tool_output_callback,
    )
    return scoped_agent, {
        "role_scoped": True,
        "attached_tool_count": len(permitted_tools),
        "attached_skill_count": len(permitted_skills),
        "discovery_mode": "LAZY",
    }


# ---------------------------------------------------------------------------
# Pillar 3: Multi-Agent ADK Orchestration Topology
# Specialized domain sub-agents with narrow tool surfaces + shared guardrails.
# ---------------------------------------------------------------------------

BACKUP_ARCHITECT_TOOLS: list[Any] = [
    discover_sap_hana_fleet,
    discover_hana_topology,
    get_all_databases_backup_status,
    check_gcs_bucket,
    plan_backup_setup,
    apply_backup_setup,
    trigger_hana_backup,
    list_approved_custom_hooks,
]

RESTORE_CONDUCTOR_TOOLS: list[Any] = [
    list_sid_disk_snapshots,
    list_approved_custom_hooks,
    validate_restore_request,
    get_sid_restore_owners,
    set_sid_restore_owners,
    delete_sid_restore_owners,
    list_pending_restore_approvals,
    request_restore_approval,
    review_restore_approval,
    execute_hana_restore,
    get_restore_job_status,
]

FAILURE_INVESTIGATOR_TOOLS: list[Any] = [
    troubleshoot_backup_failure,
    retry_backup,
    search_similar_past_incidents,
    evaluate_fleet_sla,
    scan_cyber_resilience_posture,
    plan_sandbox_dr_drill,
    analyze_backup_finops,
]

backup_architect_agent = Agent(
    name="backup_architect_agent",
    model=Gemini(
        model=MODEL,
        retry_options=types.HttpRetryOptions(attempts=3),
    ),
    description=(
        "Specialist for SAP HANA fleet discovery, GCS bucket validation, Option A-D backup "
        "policy configuration (plan_backup_setup -> apply_backup_setup), and ad-hoc multi-tenant backups."
    ),
    instruction=(
        "You are the SAP Backup Architect specialist. Handle fleet discovery, live backup status, "
        "Option A-D backup configuration, and ad-hoc backups. Always validate GCS access and present "
        "plan_hash for explicit human confirmation before apply_backup_setup."
    ),
    tools=BACKUP_ARCHITECT_TOOLS,
    before_tool_callback=backup_guardrail_callback,
    after_tool_callback=compact_tool_output_callback,
)

restore_conductor_agent = Agent(
    name="restore_conductor_agent",
    model=Gemini(
        model=MODEL,
        retry_options=types.HttpRetryOptions(attempts=3),
    ),
    description=(
        "Specialist for SAP HANA Backint & Disk Snapshot restore intake, plan validation, "
        "SID Owner/Sub-Owner management, approval workflows, and guardrailed Zero-SSH recovery execution."
    ),
    instruction=(
        "You are the SAP Restore Conductor specialist. Guide users through Backint or Disk Snapshot "
        "recovery intake, validate_restore_request, SID owner management (set/get/delete), and "
        "Owner/Sub-Owner approval (any ONE approval unlocks restore). Never bypass Change-Freeze or approvals."
    ),
    tools=RESTORE_CONDUCTOR_TOOLS,
    before_tool_callback=backup_guardrail_callback,
    after_tool_callback=compact_tool_output_callback,
)

failure_investigator_agent = Agent(
    name="failure_investigator_agent",
    model=Gemini(
        model=MODEL,
        retry_options=types.HttpRetryOptions(attempts=3),
    ),
    description=(
        "Specialist for on-demand SAP backup & restore Failure RCA (last 10 days, failed/error only), "
        "guided Zero-SSH retry, SLA audits, DR readiness, and cyber-resilience posture."
    ),
    instruction=(
        "You are the SAP Failure Investigator specialist. Focus strictly on failed/error incidents "
        "from the last 10 days, provide concise plain-English root cause + prioritized Zero-SSH fixes, "
        "and never trigger retries without explicit user confirmation."
    ),
    tools=FAILURE_INVESTIGATOR_TOOLS,
    before_tool_callback=backup_guardrail_callback,
    after_tool_callback=compact_tool_output_callback,
)


root_agent = Agent(
    name="sap_hana_backup_agent",
    model=Gemini(
        model=MODEL,
        retry_options=types.HttpRetryOptions(attempts=3),
    ),
    description=(
        "Multi-agent SAP HANA on GCP operations coordinator combining ADK SkillToolset "
        "progressive disclosure with specialized Backup Architect, Restore Conductor, and "
        "Failure Investigator sub-agents."
    ),
    instruction=AGENT_INSTRUCTION,
    tools=[skill_toolset],
    sub_agents=[
        backup_architect_agent,
        restore_conductor_agent,
        failure_investigator_agent,
    ],
    before_tool_callback=backup_guardrail_callback,
    after_tool_callback=compact_tool_output_callback,
)

app = App(
    root_agent=root_agent,
    name="app",
)
