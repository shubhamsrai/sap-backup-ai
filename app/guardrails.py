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

"""Lightweight before_tool_callback safety guardrails & HITL helper.

Follows the before_tool_callback contract and request_user_confirmation helper
from google/adk-samples/core/python/long-horizon-harness.
"""

from __future__ import annotations

import json
import re
from typing import Any

from google.adk.tools import BaseTool, ToolContext

READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "list_skills",
        "load_skill",
        "load_skill_resource",
        "resolve_vms_by_sid",
        "discover_sap_hana_fleet",
        "plan_fleet_backup_setup",
        "discover_hana_topology",
        "get_all_databases_backup_status",
        "scan_failed_backups_with_rca",
        "check_gcs_bucket",
        "plan_backup_setup",
        "plan_vm_backup_setup",
        "troubleshoot_backup_failure",
        "validate_restore_request",
        "list_sid_disk_snapshots",
        "list_approved_custom_hooks",
        "get_sid_restore_owners",
        "send_restore_mfa_email",
        "list_pending_restore_approvals",
        "request_restore_mfa_challenge",
        "get_restore_job_status",
        "evaluate_fleet_sla",
        "scan_cyber_resilience_posture",
        "plan_sandbox_dr_drill",
        "analyze_backup_finops",
        "search_similar_past_incidents",
    }
)

_BENIGN_BACKINT_PARAM_RE = re.compile(
    r"\bhdbbackint\b[^\n\"']*-p\s+['\"]?[^\s'\"\\]+['\"]?",
    re.IGNORECASE,
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN\s+[A-Z ]*PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r'"private_key"\s*:\s*"[^"]+"', re.IGNORECASE),
    re.compile(r'"type"\s*:\s*"service_account"', re.IGNORECASE),
    re.compile(r"(?:hana_)?password\s*[:=]\s*['\"]?[^\s,'\"]{4,}", re.IGNORECASE),
    # Detect plaintext CLI passwords (e.g. `hdbsql -u SYSTEM -p Secret123`),
    # while never false-positiving on filesystem paths (`-p /usr/sap/.../parameters_log.json`),
    # config files (`-p parameters.json`), or numeric PIDs/ports (`-p 30015`).
    re.compile(
        r"(?:^|[\s\"'])-p\s+['\"]?(?!/)(?!\d+\b)(?![^\s'\"\\]*\.(?:json|ini|cfg|conf|yaml|yml)\b)[^\s'\"\\]{4,}['\"]?",
        re.IGNORECASE,
    ),
)


def contains_secret_material(payload: Any) -> str | None:
    """Detect raw private keys, SA key JSONs, or plaintext passwords in tool args."""
    serialized = json.dumps(payload, default=str)
    # Strip benign SAP HANA `hdbbackint -f ... -p <param_file>` command lines before checking `-p`
    cleaned = _BENIGN_BACKINT_PARAM_RE.sub("hdbbackint [param_file]", serialized)
    for pattern in _SECRET_PATTERNS:
        if pattern.search(cleaned):
            return (
                "Blocked by safety guardrail: raw credential or secret material detected "
                "in tool arguments. Use GCP ADC, Workload Identity, and Secret Manager "
                "instead of passing private keys or passwords."
            )
    return None


def request_user_confirmation(
    tool_context: Any,
    *,
    hint: str,
    payload: dict[str, Any] | None = None,
) -> Any:
    """Dispatch ADK request_confirmation when resumable HITL confirmation is supported.

    Adapted from core/python/long-horizon-harness/horizon/tools/_hitl.py.
    """
    tc = getattr(tool_context, "tool_confirmation", None)
    if tc is not None:
        return tc
    request = getattr(tool_context, "request_confirmation", None)
    if callable(request):
        kwargs: dict[str, Any] = {"hint": hint}
        if payload is not None:
            kwargs["payload"] = payload
        try:
            request(**kwargs)
        except Exception:
            return None
    return None


async def backup_guardrail_callback(
    tool: BaseTool,
    args: dict[str, Any],
    tool_context: ToolContext,
) -> dict[str, Any] | None:
    """Enforce zero-secret, primary-node-only, and HITL approval rules before tool calls.

    Returns None to allow execution, or a dict with 'status': 'blocked' and 'error'
    to prevent execution cleanly.
    """
    secret_error = contains_secret_material(args)
    if secret_error:
        return {"status": "blocked", "error": secret_error}

    tool_name = getattr(tool, "name", "")
    state = getattr(tool_context, "state", {}) or {}

    # Deterministic Max-Tool-Calls-Per-Turn Circuit Breaker (stops runaway token/retry loops)
    max_calls = state.get("_max_tool_calls_per_turn")
    if isinstance(max_calls, int) and max_calls > 0 and tool_name not in {
        "list_skills",
        "load_skill",
        "load_skill_resource",
    }:
        cur_calls = int(state.get("_turn_tool_calls") or 0)
        if cur_calls >= max_calls:
            return {
                "status": "blocked_loop_limit",
                "error": (
                    f"AI FinOps circuit breaker: reached max {max_calls} domain tool call(s) "
                    "in this turn. Synthesize an answer from collected tool results or ask the user to narrow scope."
                ),
            }
        state["_turn_tool_calls"] = cur_calls + 1

    # Deterministic RBAC Enforcement for ADK Skill Copilot & Tool Calls
    actor_authz = state.get("_actor_authz")
    if isinstance(actor_authz, dict):
        from app.rbac import TOOL_REQUIRED_PERMISSION, check_permission

        req_perm = TOOL_REQUIRED_PERMISSION.get(tool_name)
        if tool_name == "execute_hana_restore" and (
            str(args.get("execution_mode", "manual")).strip().lower() == "manual"
        ):
            req_perm = "restore.validate"
        if req_perm:
            target_proj = str(
                args.get("target_gcp_project")
                or args.get("gcp_project_id")
                or args.get("source_gcp_project")
                or ""
            ).strip()
            target_sid = str(
                args.get("target_sid")
                or args.get("sid")
                or args.get("source_sid")
                or args.get("confirm_target_sid")
                or ""
            ).strip().upper()
            if not target_sid and tool_name in {
                "execute_hana_restore",
                "execute_hana_restore_steps",
            }:
                p_hash = str(args.get("restore_plan_hash") or "").strip()
                p_entry = (state.get("restore_plans") or {}).get(p_hash) or {}
                req_d = p_entry.get("restore_request") or {}
                target_sid = str(req_d.get("target_sid") or "").strip().upper()
                target_proj = target_proj or str(req_d.get("target_gcp_project") or "")
            if not target_proj and tool_name == "apply_backup_setup" and target_sid:
                p_entry = (state.get("plans") or {}).get(target_sid) or {}
                target_proj = str(p_entry.get("gcp_project_id") or "")

            rbac_dec = check_permission(
                actor_authz,
                req_perm,
                gcp_project_id=target_proj,
                sid=target_sid,
            )
            if not rbac_dec.get("allowed", False):
                return {
                    "status": "forbidden_rbac",
                    "missing_permission": req_perm,
                    "required_roles": rbac_dec.get("required_roles") or [],
                    "actor_roles": rbac_dec.get("actor_roles") or [],
                    "error": str(
                        rbac_dec.get("reason")
                        or f"RBAC denied: missing permission '{req_perm}'."
                    ),
                }

    if tool_name in READ_ONLY_TOOLS:
        return None

    if tool_name == "apply_backup_setup":
        sid = str(args.get("sid", "")).strip().upper()
        dry_run = bool(args.get("dry_run", False))
        plan_hash = str(args.get("plan_hash", "")).strip()
        user_confirmed = bool(args.get("user_confirmed", False))

        plans = state.get("plans", {})
        if sid not in plans:
            return {
                "status": "blocked",
                "error": (
                    f"No validated backup plan found for SID '{sid}'. "
                    "Run discover_hana_topology and plan_backup_setup first."
                ),
            }

        expected_hash = str(plans[sid].get("plan_hash", ""))
        if plan_hash != expected_hash:
            return {
                "status": "blocked",
                "error": (
                    f"Plan hash mismatch for SID '{sid}' (got '{plan_hash}', expected '{expected_hash}'). "
                    "Re-verify the latest plan and obtain fresh approval before applying."
                ),
            }

        topologies = state.get("topologies", {})
        topo = topologies.get(sid, {})
        cluster_health = topo.get("cluster_health", "UNKNOWN")
        if cluster_health in {"SPLIT_BRAIN", "UNKNOWN"}:
            return {
                "status": "blocked",
                "error": (
                    f"Blocked apply for SID '{sid}': HA cluster health is '{cluster_health}'. "
                    "Cannot apply backup triggers until a single healthy PRIMARY node is verified."
                ),
            }

        if not dry_run:
            tc = getattr(tool_context, "tool_confirmation", None)
            adk_confirmed = (
                bool(getattr(tc, "confirmed", False)) if tc is not None else False
            )
            bucket_plan = plans[sid].get("bucket_creation_plan", {})
            needs_bucket_create = bool(bucket_plan.get("create_required", False))
            bucket_creation_confirmed = bool(
                args.get("bucket_creation_confirmed", False)
            )
            if needs_bucket_create and not (bucket_creation_confirmed or adk_confirmed):
                bucket_name = bucket_plan.get("bucket_name", "")
                request_user_confirmation(
                    tool_context,
                    hint=(
                        f"Bucket gs://{bucket_name} does not exist. Confirm creating "
                        f"gs://{bucket_name} with the defined lifecycle policies?"
                    ),
                    payload={
                        "sid": sid,
                        "bucket_name": bucket_name,
                        "plan_hash": expected_hash,
                    },
                )
                return {
                    "status": "approval_required",
                    "error": (
                        f"GCS bucket 'gs://{bucket_name}' does not exist and requires explicit "
                        "user confirmation to create it with the defined lifecycle policies. "
                        "Ask the user to confirm bucket creation before retrying with "
                        "bucket_creation_confirmed=True and user_confirmed=True."
                    ),
                }

            if not (user_confirmed or adk_confirmed):
                request_user_confirmation(
                    tool_context,
                    hint=(
                        f"Approve live backup configuration apply for SID {sid} "
                        f"(plan_hash={expected_hash})?"
                    ),
                    payload={"sid": sid, "plan_hash": expected_hash},
                )
                return {
                    "status": "approval_required",
                    "error": (
                        f"Live apply for SID '{sid}' (plan_hash={expected_hash}) requires "
                        "explicit human approval. Present the plan summary and plan_hash to "
                        "the user and wait for explicit confirmation before retrying with user_confirmed=True."
                    ),
                }
            approved = dict(state.get("approved_plan_hashes", {}))
            approved[sid] = expected_hash
            state["approved_plan_hashes"] = approved

            from app.governance import evaluate_governance_gate

            plan_proj = str(plans[sid].get("gcp_project_id") or "")
            gov = evaluate_governance_gate(
                gcp_project_id=plan_proj,
                action_name="apply_backup_setup",
                actor=str(state.get("verified_actor") or "operator"),
                plan_hash=expected_hash,
                change_ticket=str(
                    args.get("change_ticket") or state.get("change_ticket") or ""
                ),
                emergency_override=bool(state.get("emergency_override", False)),
                emergency_reason=str(state.get("emergency_reason") or ""),
            )
            if not gov.get("allowed", False):
                return {
                    "status": "blocked",
                    "governance_decision": gov.get("decision"),
                    "error": str(
                        gov.get("reason") or "Blocked by Enterprise Governance policy."
                    ),
                }

        return None

    if tool_name in {"retry_backup", "trigger_hana_backup"}:
        sid = str(args.get("sid", "")).strip().upper()
        target_vm = str(args.get("target_vm_hostname", "")).strip().lower()
        user_confirmed = bool(args.get("user_confirmed", False))
        dry_run = bool(args.get("dry_run", False))
        action_word = "retry" if tool_name == "retry_backup" else "backup trigger"

        tc = getattr(tool_context, "tool_confirmation", None)
        adk_confirmed = (
            bool(getattr(tc, "confirmed", False)) if tc is not None else False
        )
        if not (user_confirmed or adk_confirmed):
            if not dry_run:
                request_user_confirmation(
                    tool_context,
                    hint=f"Confirm {action_word} for SID {sid} on active primary node?",
                    payload={"sid": sid, "target_vm_hostname": target_vm},
                )
            return {
                "status": "approval_required",
                "error": (
                    f"Blocked silent {action_word} for SID '{sid}': "
                    + (
                        "never auto-retry a failed backup without first presenting the RCA and asking the user for explicit confirmation to retry."
                        if tool_name == "retry_backup"
                        else "list all discovered databases (SYSTEMDB + tenants) and ask the user for explicit confirmation of target_databases before triggering a live backup."
                    )
                ),
            }

        topologies = state.get("topologies", {})
        topo = topologies.get(sid)
        if topo:
            cluster_health = topo.get("cluster_health", "UNKNOWN")
            if cluster_health in {"SPLIT_BRAIN", "UNKNOWN"}:
                return {
                    "status": "blocked",
                    "error": (
                        f"Blocked {action_word} for SID '{sid}': HA cluster health is '{cluster_health}'. "
                        "Resolve cluster state before running any backup."
                    ),
                }
            primary_node = str(topo.get("primary_node", "")).strip().lower()
            secondary_hosts = {
                str(n.get("hostname", "")).strip().lower()
                for n in topo.get("secondary_nodes", [])
            }
            if target_vm and (
                target_vm in secondary_hosts
                or (primary_node and target_vm != primary_node)
            ):
                return {
                    "status": "blocked",
                    "error": (
                        f"Blocked {action_word} on node '{target_vm}' for SID '{sid}': node is not the "
                        f"active PRIMARY HANA node ('{primary_node}'). Backups and retries may "
                        "only execute on the primary HANA node."
                    ),
                }

        return None

    if tool_name == "execute_hana_restore":
        execution_mode = str(args.get("execution_mode", "manual")).strip().lower()
        plan_hash = str(args.get("restore_plan_hash", "")).strip()
        dry_run = bool(args.get("dry_run", False))
        user_confirmed = bool(args.get("user_confirmed", False))
        apps_stopped_confirmed = bool(args.get("apps_stopped_confirmed", False))
        confirm_target_sid = str(args.get("confirm_target_sid", "")).strip().upper()

        restore_plans = state.get("restore_plans", {})
        if not plan_hash or plan_hash not in restore_plans:
            return {
                "status": "blocked",
                "error": (
                    f"No validated restore plan found for restore_plan_hash '{plan_hash}'. "
                    "Run validate_restore_request first and review the phased runbook before executing."
                ),
            }

        plan_entry = restore_plans[plan_hash]
        req_dict = plan_entry.get("restore_request") or {}
        runbook = plan_entry.get("backint_restore_runbook") or {}
        tgt_sid = str(req_dict.get("target_sid") or "").strip().upper()

        # Manual mode never mutates live systems — always allowed once validated
        if execution_mode == "manual":
            return None

        if execution_mode != "automated":
            return {
                "status": "blocked",
                "error": "execution_mode must be either 'manual' or 'automated'.",
            }

        if not runbook.get("automated_supported", False):
            return {
                "status": "blocked",
                "error": str(
                    runbook.get("automated_block_reason")
                    or "Automated restore is not supported for this restore plan; use Manual Recovery mode."
                ),
            }

        if not dry_run:
            tc = getattr(tool_context, "tool_confirmation", None)
            adk_confirmed = (
                bool(getattr(tc, "confirmed", False)) if tc is not None else False
            )
            if not (user_confirmed or adk_confirmed):
                request_user_confirmation(
                    tool_context,
                    hint=(
                        f"DESTRUCTIVE RESTORE APPROVAL: Execute automated Backint restore for "
                        f"SID {tgt_sid} (restore_plan_hash={plan_hash})?"
                    ),
                    payload={"target_sid": tgt_sid, "restore_plan_hash": plan_hash},
                )
                return {
                    "status": "approval_required",
                    "error": (
                        f"Automated destructive Backint restore for SID '{tgt_sid}' "
                        f"(restore_plan_hash={plan_hash}) requires explicit user confirmation. "
                        "Ask the user to confirm stopping SAP apps, overwriting the database, "
                        f"and typing target SID '{tgt_sid}' before retrying with user_confirmed=True, "
                        "apps_stopped_confirmed=True, and confirm_target_sid matching the target SID."
                    ),
                }
            if not apps_stopped_confirmed:
                return {
                    "status": "approval_required",
                    "error": (
                        "Cannot execute automated restore until the user explicitly confirms "
                        "that SAP Application Servers are stopped and scheduled backups are paused "
                        "(apps_stopped_confirmed=True)."
                    ),
                }
            if confirm_target_sid != tgt_sid:
                return {
                    "status": "blocked",
                    "error": (
                        f"Target SID confirmation mismatch: got '{confirm_target_sid}', "
                        f"expected '{tgt_sid}'. Type the exact target SID to authorize automated recovery."
                    ),
                }

            from app.governance import evaluate_governance_gate

            tgt_proj = str(req_dict.get("target_gcp_project") or "")
            gov = evaluate_governance_gate(
                gcp_project_id=tgt_proj,
                action_name="execute_hana_restore",
                actor=str(state.get("verified_actor") or "operator"),
                plan_hash=plan_hash,
                target_sid=tgt_sid,
                change_ticket=str(
                    args.get("change_ticket") or state.get("change_ticket") or ""
                ),
                approval_id=str(
                    args.get("approval_id") or state.get("approval_id") or ""
                ),
                mfa_code=str(args.get("mfa_code") or state.get("mfa_code") or ""),
                mfa_challenge_id=str(
                    args.get("mfa_challenge_id")
                    or state.get("mfa_challenge_id")
                    or ""
                ),
                consume_approval=True,
                emergency_override=bool(
                    args.get("emergency_override")
                    or state.get("emergency_override", False)
                ),
                emergency_reason=str(
                    args.get("emergency_reason")
                    or state.get("emergency_reason")
                    or ""
                ),
            )
            if not gov.get("allowed", False):
                decision = str(gov.get("decision") or "")
                # When restore is triggered without Owner Approval yet, automatically create the
                # approval request & email the SID Owner(s) so next steps only run once approved!
                if decision == "blocked_dual_approval_required":
                    from app.governance import list_dual_approval_requests
                    from app.mfa import dispatch_sid_owner_restore_mfa, get_sid_owners

                    # Reuse an existing pending approval for this exact SID & plan_hash instead of creating duplicates!
                    req_apr_id = str(
                        args.get("approval_id") or state.get("approval_id") or ""
                    ).strip()
                    recent_pending = list_dual_approval_requests(
                        tgt_proj, only_recent_pending=True
                    )
                    existing_pending = next(
                        (
                            p
                            for p in recent_pending
                            if (req_apr_id and str(p.get("approval_id") or "") == req_apr_id)
                            or (
                                str(p.get("target_sid") or "").upper() == tgt_sid
                                and str(p.get("plan_hash") or "").strip() == plan_hash
                            )
                        ),
                        None,
                    )
                    if existing_pending is not None:
                        owners_rec = get_sid_owners(tgt_proj, tgt_sid, force_sync=False) or {}
                        notified = [
                            e
                            for e in (
                                owners_rec.get("owner_email"),
                                owners_rec.get("subowner_email"),
                            )
                            if e
                        ]
                        eid = str(existing_pending.get("approval_id") or "")
                        return {
                            "status": "awaiting_owner_approval",
                            "governance_decision": "awaiting_owner_approval",
                            "approval_id": eid,
                            "notified_emails": notified,
                            "error": (
                                f"Restore is still awaiting Owner Approval ({eid}). "
                                f"Approve '{eid}' in AI & Governance -> Restore Approval Queue, then click Check Approval & Proceed."
                            ),
                        }

                    try:
                        dispatched = dispatch_sid_owner_restore_mfa(
                            gcp_project_id=tgt_proj,
                            target_sid=tgt_sid,
                            plan_hash=plan_hash,
                            requester=str(state.get("verified_actor") or "operator"),
                            recovery_summary=f"Restore {tgt_sid} (plan {plan_hash})",
                            change_ticket=str(
                                args.get("change_ticket")
                                or state.get("change_ticket")
                                or ""
                            ),
                            dashboard_base_url=str(
                                state.get("dashboard_base_url") or ""
                            ),
                        )
                        return {
                            "status": "awaiting_owner_approval",
                            "governance_decision": "awaiting_owner_approval",
                            "approval_id": dispatched.get("approval_id", ""),
                            "notified_emails": dispatched.get("notified_emails", []),
                            "email_delivery": dispatched.get("email_delivery", {}),
                            "error": (
                                f"Restore paused awaiting Owner Approval ({dispatched.get('approval_id', '')}). "
                                f"Approval notification sent to {', '.join(dispatched.get('notified_emails') or [])}. "
                                "Once approved, click Proceed / re-run with this approval_id to trigger the restore steps."
                            ),
                        }
                    except ValueError as exc:
                        return {
                            "status": "blocked",
                            "governance_decision": decision,
                            "error": str(exc),
                        }
                return {
                    "status": "blocked",
                    "governance_decision": decision,
                    "error": str(gov.get("reason") or "Blocked by Enterprise Governance policy."),
                }

        return None

    if tool_name == "execute_hana_restore_steps":
        plan_hash = str(args.get("restore_plan_hash", "")).strip()
        raw_steps = args.get("step_ids") or []
        dry_run = bool(args.get("dry_run", False))
        user_confirmed = bool(args.get("user_confirmed", False))
        apps_stopped_confirmed = bool(args.get("apps_stopped_confirmed", False))
        confirm_target_sid = str(args.get("confirm_target_sid", "")).strip().upper()

        restore_plans = state.get("restore_plans", {})
        if not plan_hash or plan_hash not in restore_plans:
            return {
                "status": "blocked",
                "error": (
                    f"No validated restore plan found for restore_plan_hash '{plan_hash}'. "
                    "Generate a restore plan first before executing manual steps."
                ),
            }
        if not isinstance(raw_steps, list) or not raw_steps:
            return {
                "status": "blocked",
                "error": "Select at least one manual restore step to execute.",
            }

        plan_entry = restore_plans[plan_hash]
        req_dict = plan_entry.get("restore_request") or {}
        runbook = plan_entry.get("backint_restore_runbook") or {}
        tgt_sid = str(req_dict.get("target_sid") or "").strip().upper()
        phases_by_id = {
            str(p.get("id") or ""): p
            for p in (runbook.get("phases") or [])
            if isinstance(p, dict)
        }
        selected_phases: list[dict[str, Any]] = []
        for sid_step in raw_steps:
            st_id = str(sid_step).strip()
            ph = phases_by_id.get(st_id)
            if ph is None:
                return {
                    "status": "blocked",
                    "error": f"Unknown manual step ID '{st_id}' for restore plan {plan_hash}.",
                }
            if not ph.get("automatable", False):
                return {
                    "status": "blocked",
                    "error": str(
                        ph.get("block_reason")
                        or f"Step '{ph.get('title', st_id)}' cannot be executed automatically via Zero-SSH."
                    ),
                }
            selected_phases.append(ph)

        if not dry_run:
            if not user_confirmed:
                return {
                    "status": "approval_required",
                    "error": (
                        f"Explicit operator confirmation required before executing selected step(s) for SID '{tgt_sid}'."
                    ),
                }
            has_destructive = any(
                str(p.get("risk_level") or "") == "destructive" for p in selected_phases
            )
            if has_destructive:
                if not apps_stopped_confirmed:
                    return {
                        "status": "approval_required",
                        "error": (
                            "Executing the database restore step requires confirming SAP Application Servers "
                            "are stopped and scheduled backups are paused (apps_stopped_confirmed=True)."
                        ),
                    }
                if confirm_target_sid != tgt_sid:
                    return {
                        "status": "blocked",
                        "error": (
                            f"Target SID confirmation mismatch: got '{confirm_target_sid}', "
                            f"expected '{tgt_sid}'."
                        ),
                    }
                from app.governance import evaluate_governance_gate

                tgt_proj = str(req_dict.get("target_gcp_project") or "")
                gov = evaluate_governance_gate(
                    gcp_project_id=tgt_proj,
                    action_name="execute_hana_restore",
                    actor=str(state.get("verified_actor") or "operator"),
                    plan_hash=plan_hash,
                    target_sid=tgt_sid,
                    change_ticket=str(
                        args.get("change_ticket") or state.get("change_ticket") or ""
                    ),
                    approval_id=str(
                        args.get("approval_id") or state.get("approval_id") or ""
                    ),
                    mfa_code=str(args.get("mfa_code") or state.get("mfa_code") or ""),
                    mfa_challenge_id=str(
                        args.get("mfa_challenge_id")
                        or state.get("mfa_challenge_id")
                        or ""
                    ),
                    consume_approval=True,
                    emergency_override=bool(
                        args.get("emergency_override")
                        or state.get("emergency_override", False)
                    ),
                    emergency_reason=str(
                        args.get("emergency_reason")
                        or state.get("emergency_reason")
                        or ""
                    ),
                )
                if not gov.get("allowed", False):
                    return {
                        "status": "blocked",
                        "governance_decision": gov.get("decision"),
                        "error": str(
                            gov.get("reason")
                            or "Blocked by Enterprise Governance policy."
                        ),
                    }

        return None

    return None


async def compact_tool_output_callback(
    tool: BaseTool,
    args: dict[str, Any],
    tool_context: ToolContext,
    tool_response: dict[str, Any],
) -> dict[str, Any] | None:
    """Project verbose tool responses to <=600 tokens for LLM context while stashing raw output out-of-band."""
    tool_name = getattr(tool, "name", "")
    if tool_name in {"list_skills", "load_skill", "load_skill_resource"}:
        return None
    if not isinstance(tool_response, dict):
        return None

    state = getattr(tool_context, "state", None)
    if isinstance(state, dict):
        artifacts = state.setdefault("_last_full_artifacts", {})
        if isinstance(artifacts, dict):
            artifacts[tool_name] = tool_response

    from app.token_finops import compact_tool_payload_for_llm

    compacted = compact_tool_payload_for_llm(tool_response, max_chars=2400)
    if isinstance(compacted, dict) and compacted.get("_context_compacted"):
        return compacted
    return None
