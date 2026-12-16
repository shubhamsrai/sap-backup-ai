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

"""Enterprise AI Token FinOps, Tier 0 Zero-Token Router & Budget Circuit Breaker.

Implements the 6-lever cost & token optimization control plane for Agentic AI Hub v2:
  1. Tier 0 Zero-Token Deterministic Fast Path + Shared Short-TTL Action Cache ($0 / <300ms)
  2. 3-Tier Adaptive Model Router (Tier 0 Python -> Tier 1 Flash-Lite -> Tier 2 Reasoning)
  3. Real Vertex AI `usage_metadata` Token, Prefix Cache Hit & USD Cost Metering
  4. Per-User Daily Token Quotas & Per-Project Monthly USD Spend Ceiling (Cloud Logging backed)
  5. Graceful Budget Degradation -> Tier 0 Deterministic-Only Mode (zero ops downtime!)
  6. Compact Tool-Output Projection Helper (<=600 tokens entering LLM context)
"""

from __future__ import annotations

import datetime
import json
import logging
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.audit_log import sanitize_audit_value
from app.models import PROJECT_ID_RE
from app.rbac import (
    TOOL_REQUIRED_PERMISSION,
    check_permission,
    roles_granting_permission,
)

logger = logging.getLogger("sap_ai_finops")

AI_TOKEN_USAGE_LOG = "sap_ai_token_usage"
AI_BUDGET_POLICY_LOG = "sap_ai_budget_policy"

ModelMode = Literal["auto", "fast", "reasoning", "zero_token"]
ModelTierId = Literal["tier0_deterministic", "tier1_fast", "tier2_reasoning"]

# Indicative Vertex AI pricing ($ per 1M tokens) — configurable via env if enterprise CUDs apply
MODEL_TIER_CONFIG: dict[str, dict[str, Any]] = {
    "tier0_deterministic": {
        "label": "Tier 0 · Deterministic (0 Tokens)",
        "model": "deterministic-python",
        "input_per_1m_usd": 0.0,
        "cached_input_per_1m_usd": 0.0,
        "output_per_1m_usd": 0.0,
        "default_max_output_tokens": 0,
    },
    "tier1_fast": {
        "label": "Tier 1 · Fast (Flash-Lite)",
        "model": os.environ.get("AGENT_TIER1_MODEL", "gemini-2.5-flash-lite").strip()
        or "gemini-2.5-flash-lite",
        "input_per_1m_usd": 0.10,
        "cached_input_per_1m_usd": 0.025,
        "output_per_1m_usd": 0.40,
        "default_max_output_tokens": 1024,
    },
    "tier2_reasoning": {
        "label": "Tier 2 · Reasoning (Flash)",
        "model": os.environ.get("AGENT_TIER2_MODEL", "gemini-3.6-flash").strip()
        or "gemini-3.6-flash",
        "input_per_1m_usd": 0.50,
        "cached_input_per_1m_usd": 0.125,
        "output_per_1m_usd": 3.00,
        "default_max_output_tokens": 2048,
    },
}

# Measured v1 baseline per unoptimized EAGER query (20 tools + 1,261-tok instruction * ~2.5 turns)
V1_BASELINE_TOKENS_PER_INTERACTION = 28500
V1_BASELINE_COST_PER_INTERACTION_USD = (27700 * 0.50 + 800 * 3.00) / 1_000_000.0


class TokenBudgetPolicy(BaseModel):
    """Per-project enterprise AI token budget, loop limits, and routing switches."""

    gcp_project_id: str = ""
    monthly_budget_usd: float = Field(default=50.0, ge=1.0, le=10000.0)
    daily_user_token_limit: int = Field(default=150_000, ge=5_000, le=5_000_000)
    max_tool_calls_per_turn: int = Field(default=4, ge=1, le=12)
    max_output_tokens_fast: int = Field(default=1024, ge=256, le=4096)
    max_output_tokens_reasoning: int = Field(default=2048, ge=512, le=8192)
    max_history_turns: int = Field(default=4, ge=1, le=12)
    deterministic_cache_ttl_seconds: int = Field(default=60, ge=0, le=600)
    enable_tier0_fast_path: bool = True
    enable_role_scoped_lazy_tools: bool = True
    auto_downgrade_to_tier0_on_budget: bool = True
    soft_alert_pct: int = Field(default=80, ge=50, le=99)
    updated_by: str = ""
    updated_at_utc: str = ""


_FINOPS_LOCK = threading.Lock()
_BUDGET_POLICIES: dict[str, dict[str, Any]] = {}
_USAGE_EVENTS: dict[str, list[dict[str, Any]]] = {}
_TIER0_CACHE: dict[tuple[str, str, str], tuple[float, dict[str, Any]]] = {}


def reset_in_memory_token_finops() -> None:
    """Clear all in-memory token FinOps budgets, usage history, and Tier 0 caches (tests)."""
    with _FINOPS_LOCK:
        _BUDGET_POLICIES.clear()
        _USAGE_EVENTS.clear()
        _TIER0_CACHE.clear()


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _sanitize_finops_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Preserve numeric LLM token/cost counters while sanitizing string fields (never redact token counts)."""
    cleaned: dict[str, Any] = {}
    for k, v in payload.items():
        if isinstance(v, (int, float, bool)) or v is None:
            cleaned[k] = v
        else:
            cleaned[k] = sanitize_audit_value(v)
    return cleaned


def _write_finops_log(
    *, gcp_project_id: str, log_name: str, payload: dict[str, Any], timeout_s: int = 8
) -> bool:
    proj = str(gcp_project_id or "").strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:write",
            json={
                "logName": f"projects/{proj}/logs/{log_name}",
                "resource": {"type": "global", "labels": {"project_id": proj}},
                "entries": [
                    {
                        "severity": "INFO",
                        "jsonPayload": _sanitize_finops_payload(payload),
                    }
                ],
            },
            timeout=timeout_s,
        )
        return resp.status_code == 200
    except Exception:
        return False


def _read_finops_logs(
    *, gcp_project_id: str, log_name: str, limit: int = 200, timeout_s: int = 8
) -> list[dict[str, Any]]:
    proj = str(gcp_project_id or "").strip()
    if not proj or not PROJECT_ID_RE.match(proj):
        return []
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return []
    try:
        from app.telemetry_hub import _get_authorized_session

        session = _get_authorized_session()
        resp = session.post(
            "https://logging.googleapis.com/v2/entries:list",
            json={
                "resourceNames": [f"projects/{proj}"],
                "filter": f'logName="projects/{proj}/logs/{log_name}"',
                "orderBy": "timestamp desc",
                "pageSize": max(1, min(300, limit)),
            },
            timeout=timeout_s,
        )
        if resp.status_code != 200:
            return []
        out: list[dict[str, Any]] = []
        for entry in resp.json().get("entries") or []:
            jp = entry.get("jsonPayload")
            if isinstance(jp, dict):
                out.append(jp)
        return out
    except Exception:
        return []


def get_token_budget_policy(
    gcp_project_id: str = "", *, force_sync: bool = False
) -> dict[str, Any]:
    """Return active AI token budget policy for `gcp_project_id`."""
    proj = str(gcp_project_id or "").strip() or "_default"
    with _FINOPS_LOCK:
        cached = _BUDGET_POLICIES.get(proj)
    if cached and not force_sync:
        return dict(cached)

    if proj != "_default":
        entries = _read_finops_logs(
            gcp_project_id=proj, log_name=AI_BUDGET_POLICY_LOG, limit=1
        )
        if entries:
            try:
                pol = TokenBudgetPolicy(**entries[0]).model_dump(mode="json")
                with _FINOPS_LOCK:
                    _BUDGET_POLICIES[proj] = pol
                return dict(pol)
            except Exception:
                pass

    default_pol = TokenBudgetPolicy(
        gcp_project_id="" if proj == "_default" else proj
    ).model_dump(mode="json")
    with _FINOPS_LOCK:
        _BUDGET_POLICIES.setdefault(proj, default_pol)
    return dict(default_pol)


def save_token_budget_policy(
    *, gcp_project_id: str, actor: str, updates: dict[str, Any]
) -> dict[str, Any]:
    """Validate and persist updated AI Token FinOps & circuit-breaker policy."""
    proj = str(gcp_project_id or "").strip() or "_default"
    current = get_token_budget_policy(proj)
    merged = {
        **current,
        **updates,
        "gcp_project_id": "" if proj == "_default" else proj,
        "updated_by": str(actor or "admin").strip()[:120],
        "updated_at_utc": datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
    }
    validated = TokenBudgetPolicy(**merged).model_dump(mode="json")
    with _FINOPS_LOCK:
        _BUDGET_POLICIES[proj] = validated
    persisted = False
    if proj != "_default":
        persisted = _write_finops_log(
            gcp_project_id=proj, log_name=AI_BUDGET_POLICY_LOG, payload=validated
        )
    return {
        "status": "saved",
        "policy": validated,
        "persisted_to_cloud_logging": persisted,
    }


def compute_call_cost_usd(
    *,
    model_tier: str,
    prompt_tokens: int,
    cached_tokens: int,
    output_tokens: int,
) -> float:
    """Compute exact USD cost for an inference turn using Vertex AI tier rates."""
    cfg = MODEL_TIER_CONFIG.get(model_tier) or MODEL_TIER_CONFIG["tier2_reasoning"]
    p_tok = max(0, int(prompt_tokens))
    c_tok = max(0, min(p_tok, int(cached_tokens)))
    uncached_p = p_tok - c_tok
    o_tok = max(0, int(output_tokens))
    usd = (
        uncached_p * float(cfg["input_per_1m_usd"])
        + c_tok * float(cfg["cached_input_per_1m_usd"])
        + o_tok * float(cfg["output_per_1m_usd"])
    ) / 1_000_000.0
    return round(usd, 6)


def record_token_usage(
    *,
    gcp_project_id: str,
    actor_email: str,
    model_tier: str,
    model_name: str,
    prompt_tokens: int = 0,
    cached_tokens: int = 0,
    output_tokens: int = 0,
    sid: str = "",
    skills_loaded: list[str] | None = None,
    tools_called: list[str] | None = None,
    zero_token_fast_path: bool = False,
    cache_hit: bool = False,
    latency_ms: int = 0,
) -> dict[str, Any]:
    """Record one Copilot/AI turn into in-memory ring buffer & Cloud Logging (`sap_ai_token_usage`)."""
    proj = str(gcp_project_id or "").strip() or "_default"
    p_tok = max(0, int(prompt_tokens))
    c_tok = max(0, min(p_tok, int(cached_tokens)))
    o_tok = max(0, int(output_tokens))
    total_tok = p_tok + o_tok
    est_usd = compute_call_cost_usd(
        model_tier=model_tier,
        prompt_tokens=p_tok,
        cached_tokens=c_tok,
        output_tokens=o_tok,
    )
    saved_usd = round(max(0.0, V1_BASELINE_COST_PER_INTERACTION_USD - est_usd), 6)
    now_dt = datetime.datetime.now(datetime.UTC)
    rec: dict[str, Any] = {
        "timestamp_utc": now_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "day_utc": now_dt.strftime("%Y-%m-%d"),
        "month_utc": now_dt.strftime("%Y-%m"),
        "gcp_project_id": "" if proj == "_default" else proj,
        "actor_email": str(actor_email or "unknown").strip().lower(),
        "sid": str(sid or "").strip().upper(),
        "model_tier": model_tier,
        "model_name": model_name,
        "prompt_tokens": p_tok,
        "cached_tokens": c_tok,
        "output_tokens": o_tok,
        "total_tokens": total_tok,
        "estimated_usd": est_usd,
        "baseline_v1_usd": round(V1_BASELINE_COST_PER_INTERACTION_USD, 6),
        "saved_usd": saved_usd,
        "skills_loaded": list(skills_loaded or []),
        "tools_called": list(tools_called or []),
        "zero_token_fast_path": bool(zero_token_fast_path),
        "cache_hit": bool(cache_hit),
        "latency_ms": max(0, int(latency_ms)),
    }
    with _FINOPS_LOCK:
        bucket = _USAGE_EVENTS.setdefault(proj, [])
        bucket.insert(0, rec)
        if len(bucket) > 500:
            del bucket[500:]
    if proj != "_default":
        _write_finops_log(
            gcp_project_id=proj, log_name=AI_TOKEN_USAGE_LOG, payload=rec
        )
    return rec


def _load_usage_events(
    gcp_project_id: str, *, force_sync: bool = False
) -> list[dict[str, Any]]:
    proj = str(gcp_project_id or "").strip() or "_default"
    with _FINOPS_LOCK:
        local = list(_USAGE_EVENTS.get(proj) or [])
    if proj != "_default" and (force_sync or not local):
        remote = _read_finops_logs(
            gcp_project_id=proj, log_name=AI_TOKEN_USAGE_LOG, limit=250
        )
        if remote:
            with _FINOPS_LOCK:
                existing_ts = {
                    (e.get("timestamp_utc"), e.get("actor_email"), e.get("total_tokens"))
                    for e in (_USAGE_EVENTS.get(proj) or [])
                }
                merged = list(_USAGE_EVENTS.get(proj) or [])
                for r in remote:
                    key = (r.get("timestamp_utc"), r.get("actor_email"), r.get("total_tokens"))
                    if key not in existing_ts:
                        merged.append(r)
                        existing_ts.add(key)
                merged.sort(key=lambda x: str(x.get("timestamp_utc") or ""), reverse=True)
                _USAGE_EVENTS[proj] = merged[:500]
                return list(_USAGE_EVENTS[proj])
    return local


def get_ai_finops_summary(
    gcp_project_id: str = "",
    *,
    actor_email: str = "",
    force_sync: bool = False,
) -> dict[str, Any]:
    """Compute real-time AI Token & Cost FinOps dashboard summary."""
    proj = str(gcp_project_id or "").strip() or "_default"
    policy = get_token_budget_policy(proj, force_sync=force_sync)
    events = _load_usage_events(proj, force_sync=force_sync)

    now_dt = datetime.datetime.now(datetime.UTC)
    cur_month = now_dt.strftime("%Y-%m")
    cur_day = now_dt.strftime("%Y-%m-%d")
    actor_lc = str(actor_email or "").strip().lower()

    month_events = [e for e in events if str(e.get("month_utc") or "") == cur_month]
    total_interactions = len(month_events)
    tier0_count = sum(1 for e in month_events if e.get("zero_token_fast_path"))
    total_prompt = sum(_safe_int(e.get("prompt_tokens"), 0) for e in month_events)
    total_cached = sum(_safe_int(e.get("cached_tokens"), 0) for e in month_events)
    total_output = sum(_safe_int(e.get("output_tokens"), 0) for e in month_events)
    total_tokens = total_prompt + total_output
    month_spend_usd = round(
        sum(_safe_float(e.get("estimated_usd"), 0.0) for e in month_events), 4
    )
    baseline_v1_usd = round(
        sum(
            _safe_float(e.get("baseline_v1_usd"), V1_BASELINE_COST_PER_INTERACTION_USD)
            for e in month_events
        ),
        4,
    )
    saved_usd = round(max(0.0, baseline_v1_usd - month_spend_usd), 4)
    savings_pct = (
        round((saved_usd / baseline_v1_usd) * 100.0, 1)
        if baseline_v1_usd > 0
        else 0.0
    )

    budget_usd = _safe_float(policy.get("monthly_budget_usd"), 50.0)
    budget_used_pct = round(min(999.0, (month_spend_usd / max(0.01, budget_usd)) * 100.0), 1)
    cache_hit_pct = round((total_cached / total_prompt) * 100.0, 1) if total_prompt > 0 else 0.0
    zero_token_pct = (
        round((tier0_count / total_interactions) * 100.0, 1)
        if total_interactions > 0
        else 0.0
    )

    actor_today_tokens = sum(
        _safe_int(e.get("total_tokens"), 0)
        for e in month_events
        if str(e.get("day_utc") or "") == cur_day
        and (not actor_lc or str(e.get("actor_email") or "").lower() == actor_lc)
    )

    by_tier: dict[str, dict[str, Any]] = {}
    by_user: dict[str, dict[str, Any]] = {}
    by_skill: dict[str, dict[str, Any]] = {}
    for e in month_events:
        t = str(e.get("model_tier") or "tier2_reasoning")
        bt = by_tier.setdefault(t, {"tier": t, "calls": 0, "tokens": 0, "usd": 0.0})
        bt["calls"] += 1
        bt["tokens"] += _safe_int(e.get("total_tokens"), 0)
        bt["usd"] = round(bt["usd"] + _safe_float(e.get("estimated_usd"), 0.0), 5)

        u = str(e.get("actor_email") or "unknown")
        user_rec = by_user.setdefault(u, {"actor_email": u, "calls": 0, "tokens": 0, "usd": 0.0})
        user_rec["calls"] += 1
        user_rec["tokens"] += _safe_int(e.get("total_tokens"), 0)
        user_rec["usd"] = round(user_rec["usd"] + _safe_float(e.get("estimated_usd"), 0.0), 5)

        for sk in (e.get("skills_loaded") or ["zero-token-fast-path"]):
            bs = by_skill.setdefault(str(sk), {"skill": str(sk), "calls": 0, "tokens": 0, "usd": 0.0})
            bs["calls"] += 1
            bs["tokens"] += _safe_int(e.get("total_tokens"), 0)
            bs["usd"] = round(bs["usd"] + _safe_float(e.get("estimated_usd"), 0.0), 5)

    return {
        "status": "ok",
        "gcp_project_id": "" if proj == "_default" else proj,
        "month_utc": cur_month,
        "policy": policy,
        "model_tiers": MODEL_TIER_CONFIG,
        "metrics": {
            "total_interactions": total_interactions,
            "tier0_zero_token_calls": tier0_count,
            "zero_token_pct": zero_token_pct,
            "prompt_tokens": total_prompt,
            "cached_tokens": total_cached,
            "output_tokens": total_output,
            "total_tokens": total_tokens,
            "prefix_cache_hit_pct": cache_hit_pct,
            "month_spend_usd": month_spend_usd,
            "monthly_budget_usd": budget_usd,
            "budget_used_pct": budget_used_pct,
            "baseline_v1_usd": baseline_v1_usd,
            "estimated_saved_usd": saved_usd,
            "estimated_savings_pct": savings_pct,
            "actor_today_tokens": actor_today_tokens,
            "daily_user_token_limit": int(policy.get("daily_user_token_limit") or 150_000),
        },
        "by_tier": sorted(by_tier.values(), key=lambda x: x["calls"], reverse=True),
        "by_user": sorted(by_user.values(), key=lambda x: x["tokens"], reverse=True)[:10],
        "by_skill": sorted(by_skill.values(), key=lambda x: x["tokens"], reverse=True)[:10],
        "recent_events": month_events[:25],
    }


def check_token_budget_gate(
    *, gcp_project_id: str, actor_email: str
) -> dict[str, Any]:
    """Enforce monthly project budget & per-user daily token quota with graceful Tier 0 downgrade."""
    summary = get_ai_finops_summary(gcp_project_id, actor_email=actor_email)
    pol = summary["policy"]
    m = summary["metrics"]

    monthly_exceeded = m["month_spend_usd"] >= float(pol["monthly_budget_usd"])
    daily_exceeded = m["actor_today_tokens"] >= int(pol["daily_user_token_limit"])
    soft_warn = m["budget_used_pct"] >= float(pol.get("soft_alert_pct", 80))

    if monthly_exceeded or daily_exceeded:
        reason = (
            f"Monthly project AI budget reached (${m['month_spend_usd']:.2f} / ${pol['monthly_budget_usd']:.2f})."
            if monthly_exceeded
            else f"Daily user token quota reached ({m['actor_today_tokens']:,} / {pol['daily_user_token_limit']:,} tokens)."
        )
        return {
            "allowed_llm": False,
            "fallback_tier0": bool(pol.get("auto_downgrade_to_tier0_on_budget", True)),
            "budget_status": "budget_exceeded_tier0_only",
            "reason": reason,
            "metrics": m,
            "policy": pol,
        }
    return {
        "allowed_llm": True,
        "fallback_tier0": False,
        "budget_status": "soft_warning" if soft_warn else "healthy",
        "reason": (
            f"Soft AI budget warning: {m['budget_used_pct']:.1f}% of monthly ceiling used."
            if soft_warn
            else "Within AI FinOps budget."
        ),
        "metrics": m,
        "policy": pol,
    }


# ---------------------------------------------------------------------------
# Tier 0 Zero-Token Deterministic Intent Detection & 3-Tier Adaptive Router
# ---------------------------------------------------------------------------

_REASONING_HINTS_RE = re.compile(
    r"\b(rca|root\s*cause|troubleshoot|why\s+did|failed|failure|error|broken|recover(?:y)?|"
    r"restore|cross[- ]sid|hsr|pacemaker|split[- ]brain|remediate|plan\s+(?:backup|fleet|dr)|"
    r"compare|diagnose|investigate|architect|design|configure|setup|migrate|explain\s+why)\b",
    re.IGNORECASE,
)

_TIER0_INTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "sla_audit",
        re.compile(
            r"^\s*(?:audit|check|show|evaluate|get|list)?\s*(?:our\s+|the\s+)?(?:fleet\s+)?(?:backup\s+)?(?:sla|rpo|cron\s+collisions?|compliance)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cyber_scan",
        re.compile(
            r"^\s*(?:scan|check|show|audit|get)?\s*(?:our\s+|the\s+)?(?:backup\s+)?(?:cyber[- ]?resilience|worm|bucket\s+lock|ransomware|clean\s+recovery\s+point)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "finops_audit",
        re.compile(
            r"^\s*(?:analyze|check|show|audit|get)?\s*(?:our\s+|the\s+)?(?:backup\s+)?(?:storage\s+)?(?:finops|cost|aged\s+snapshots?|cold[- ]?tiering|savings)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sid_snapshots",
        re.compile(
            r"^\s*(?:list|show|identify|find|get)\s+(?:the\s+)?(?:latest\s+)?(?:/hana/data\s+)?(?:gce\s+)?(?:disk\s+)?snapshots?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "backup_status",
        re.compile(
            r"^\s*(?:show|check|get|list)\s+(?:all\s+)?(?:the\s+)?(?:latest\s+)?(?:database\s+)?backup\s+status\b",
            re.IGNORECASE,
        ),
    ),
)

_TIER0_INTENT_PERMISSION: dict[str, str] = {
    "sla_audit": "sla.audit",
    "cyber_scan": "cyber.read",
    "finops_audit": "finops.read",
    "sid_snapshots": "restore.read",
    "backup_status": "status.read",
}

_TIER0_INTENT_SKILL: dict[str, str] = {
    "sla_audit": "sla-compliance-governor",
    "cyber_scan": "cyber-resilience-sentinel",
    "finops_audit": "finops-storage-optimizer",
    "sid_snapshots": "hana-restore-intake",
    "backup_status": "hana-fleet-discovery",
}


def detect_tier0_intent(message: str, explicit_action: str = "") -> str | None:
    """Detect whether a request can be served cleanly at Tier 0 (0 LLM tokens)."""
    act = str(explicit_action or "").strip().lower()
    if act in _TIER0_INTENT_PERMISSION:
        return act

    text = str(message or "").strip()
    if not text:
        return None
    # Multi-question compound prompts (e.g., asking to combine 2+ domains + explain) go to LLM
    if len(text) > 190 or " and explain " in text.lower() or " why " in text.lower():
        return None
    for intent, pat in _TIER0_INTENT_PATTERNS:
        if pat.search(text):
            return intent
    return None


def route_model_tier(
    *,
    message: str,
    requested_mode: str = "auto",
    explicit_action: str = "",
    budget_gate: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Select the lowest-cost tier (`tier0_deterministic` | `tier1_fast` | `tier2_reasoning`)."""
    pol = policy or {}
    mode = str(requested_mode or "auto").strip().lower()
    if mode not in {"auto", "fast", "reasoning", "zero_token"}:
        mode = "auto"

    tier0_intent = detect_tier0_intent(message, explicit_action=explicit_action)
    gate = budget_gate or {"allowed_llm": True, "fallback_tier0": False}

    if mode == "zero_token":
        return {
            "tier": "tier0_deterministic",
            "model": MODEL_TIER_CONFIG["tier0_deterministic"]["model"],
            "label": MODEL_TIER_CONFIG["tier0_deterministic"]["label"],
            "tier0_intent": tier0_intent,
            "reason": "User selected Zero-Token Deterministic Mode (0 LLM tokens).",
            "max_output_tokens": 0,
        }

    if not gate.get("allowed_llm", True):
        return {
            "tier": "tier0_deterministic",
            "model": MODEL_TIER_CONFIG["tier0_deterministic"]["model"],
            "label": MODEL_TIER_CONFIG["tier0_deterministic"]["label"],
            "tier0_intent": tier0_intent,
            "reason": f"Auto-downgraded to Tier 0 Deterministic-Only: {gate.get('reason', 'Budget limit reached')}",
            "max_output_tokens": 0,
            "budget_downgraded": True,
        }

    if mode == "auto" and pol.get("enable_tier0_fast_path", True) and tier0_intent:
        return {
            "tier": "tier0_deterministic",
            "model": MODEL_TIER_CONFIG["tier0_deterministic"]["model"],
            "label": MODEL_TIER_CONFIG["tier0_deterministic"]["label"],
            "tier0_intent": tier0_intent,
            "reason": f"Matched deterministic fast path '{tier0_intent}' (0 LLM tokens, <300ms).",
            "max_output_tokens": 0,
        }

    if mode == "fast":
        return {
            "tier": "tier1_fast",
            "model": MODEL_TIER_CONFIG["tier1_fast"]["model"],
            "label": MODEL_TIER_CONFIG["tier1_fast"]["label"],
            "tier0_intent": None,
            "reason": "User selected Tier 1 Fast / Low-Cost model.",
            "max_output_tokens": int(pol.get("max_output_tokens_fast") or 1024),
        }

    if mode == "reasoning" or _REASONING_HINTS_RE.search(message or ""):
        return {
            "tier": "tier2_reasoning",
            "model": MODEL_TIER_CONFIG["tier2_reasoning"]["model"],
            "label": MODEL_TIER_CONFIG["tier2_reasoning"]["label"],
            "tier0_intent": None,
            "reason": "Routed to Tier 2 Reasoning model for multi-step RCA / recovery / planning.",
            "max_output_tokens": int(pol.get("max_output_tokens_reasoning") or 2048),
        }

    return {
        "tier": "tier1_fast",
        "model": MODEL_TIER_CONFIG["tier1_fast"]["model"],
        "label": MODEL_TIER_CONFIG["tier1_fast"]["label"],
        "tier0_intent": None,
        "reason": "Routed to Tier 1 Fast (Flash-Lite) for concise single-skill Q&A & summaries.",
        "max_output_tokens": int(pol.get("max_output_tokens_fast") or 1024),
    }


def execute_tier0_fast_path(
    *,
    intent: str,
    gcp_project_id: str,
    sid: str = "",
    authz: dict[str, Any] | None = None,
    databases: list[dict[str, Any]] | None = None,
    ttl_seconds: int = 60,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Execute a 0-token deterministic audit/lookup with GCP IAM RBAC check & shared TTL cache."""
    t0 = time.monotonic()
    proj = str(gcp_project_id or "").strip()
    sid_clean = str(sid or "").strip().upper()
    perm = _TIER0_INTENT_PERMISSION.get(intent, "status.read")
    skill_name = _TIER0_INTENT_SKILL.get(intent, "hana-fleet-discovery")

    # Enforce GCP IAM RBAC before running even a read-only Tier 0 engine
    if isinstance(authz, dict):
        dec = check_permission(authz, perm, gcp_project_id=proj, sid=sid_clean)
        if not dec.get("allowed", False):
            return {
                "status": "forbidden_rbac",
                "reply": str(dec.get("reason") or f"Access denied: missing '{perm}'."),
                "skills_loaded": [skill_name],
                "tools_called": [],
                "cache_hit": False,
                "latency_ms": int((time.monotonic() - t0) * 1000),
            }

    cache_key = (proj, sid_clean or "*", intent)
    now_m = time.monotonic()
    if ttl_seconds > 0 and not force_refresh:
        with _FINOPS_LOCK:
            hit = _TIER0_CACHE.get(cache_key)
            if hit and (now_m - hit[0]) < ttl_seconds:
                cached_out = dict(hit[1])
                cached_out["cache_hit"] = True
                cached_out["latency_ms"] = int((time.monotonic() - t0) * 1000)
                return cached_out

    from app.enterprise_ai import (
        analyze_backup_finops_engine,
        evaluate_fleet_sla_and_collisions,
        scan_cyber_resilience_posture_engine,
    )
    from app.tools import discover_sid_disk_snapshots, get_all_databases_backup_status

    reply = ""
    tool_name = ""
    raw_data: dict[str, Any] = {}

    if intent == "sla_audit":
        tool_name = "evaluate_fleet_sla"
        raw_data = evaluate_fleet_sla_and_collisions(
            gcp_project_id=proj, databases=databases or []
        )
        comp = raw_data.get("compliance_pct", 100)
        br = raw_data.get("breached_count", 0)
        cols = raw_data.get("collision_count", 0)
        reply = (
            f"**SLA & Cron Collision Audit (`{proj or 'default'}` · 0 LLM Tokens)**\n"
            f"- **Fleet Compliance:** {comp}% ({raw_data.get('compliant_count', 0)}/{raw_data.get('evaluated_count', 0)} DBs compliant, {br} breached)\n"
            f"- **Scheduler Cron Collisions:** {cols} detected\n"
            f"- Tip: Click **Analyze with AI** if you want a leadership summary or stagger plan."
        )
    elif intent == "cyber_scan":
        tool_name = "scan_cyber_resilience_posture"
        raw_data = scan_cyber_resilience_posture_engine(
            gcp_project_id=proj, sid=sid_clean
        )
        score = raw_data.get("resilience_score", 0)
        grade = raw_data.get("grade", "UNKNOWN")
        clean = raw_data.get("verified_clean_recovery_point") or {}
        clean_name = clean.get("snapshot_name") or "None verified yet"
        reply = (
            f"**Cyber-Resilience & WORM Immutability Scan (`{proj or 'default'}`{f' / {sid_clean}' if sid_clean else ''} · 0 LLM Tokens)**\n"
            f"- **Score:** {score}/100 (**{grade}**)\n"
            f"- **Latest Verified Clean Recovery Point:** `{clean_name}`\n"
            f"- **Findings:** {len(raw_data.get('findings') or [])} check(s) evaluated."
        )
    elif intent == "finops_audit":
        tool_name = "analyze_backup_finops"
        raw_data = analyze_backup_finops_engine(gcp_project_id=proj, sid=sid_clean)
        aged = raw_data.get("aged_snapshot_count", 0)
        savings_usd = raw_data.get("estimated_total_monthly_savings_usd", 0.0)
        reply = (
            f"**Backup Storage FinOps Audit (`{proj or 'default'}` · 0 LLM Tokens)**\n"
            f"- **Aged Snapshots Outside PITR Floor:** {aged} ({raw_data.get('aged_snapshot_total_gb', 0)} GB)\n"
            f"- **Estimated Monthly Savings (Snapshot Cleanup + GCS Cold Tiering):** ${savings_usd:.2f}/month"
        )
    elif intent == "sid_snapshots":
        tool_name = "list_sid_disk_snapshots"
        raw_data = discover_sid_disk_snapshots(
            gcp_project_id=proj, sid=sid_clean
        )
        latest = raw_data.get("latest_data_snapshot") or {}
        snaps = raw_data.get("matched_snapshots") or []
        reply = (
            f"**Latest `/hana/data` GCE Disk Snapshots (`{proj or 'default'}` / `{sid_clean or 'ALL'}` · 0 LLM Tokens)**\n"
            f"- **Recommended Latest Snapshot:** `{latest.get('name', 'None found')}` "
            f"(Disk: `{latest.get('source_disk_name', '—')}`, Created: `{latest.get('creation_timestamp', '—')}`)\n"
            f"- **Total Matched Snapshots:** {len(snaps)}"
        )
    else:
        tool_name = "get_all_databases_backup_status"

        class _MinimalToolCtx:
            def __init__(self) -> None:
                self.state: dict[str, Any] = {}

        raw_data = get_all_databases_backup_status(
            gcp_project_id=proj,
            vm_hostname="",
            secondary_vm_hostname="",
            hdbuserstore_key="",
            dry_run=False,
            tool_context=_MinimalToolCtx(),  # type: ignore[arg-type]
            sid_filter=sid_clean,
        )
        dbs = raw_data.get("databases") or []
        reply = (
            f"**Fleet Backup Status (`{proj or 'default'}`{f' / {sid_clean}' if sid_clean else ''} · 0 LLM Tokens)**\n"
            f"- **Databases Monitored:** {len(dbs)}\n"
            f"- **Overall Status:** {raw_data.get('status', 'ok')}"
        )

    compact_summary = compact_tool_payload_for_llm(raw_data, max_chars=1400)
    out = {
        "status": "success",
        "reply": reply,
        "skills_loaded": [skill_name],
        "tools_called": [tool_name],
        "structured_data": compact_summary,
        "ai_explain_prompt": (
            f"Concisely summarize this {intent.replace('_', ' ')} finding for SAP leadership "
            f"and recommend top 2 concrete next actions:\n{json.dumps(compact_summary, default=str)}"
        ),
        "cache_hit": False,
        "latency_ms": int((time.monotonic() - t0) * 1000),
    }
    if ttl_seconds > 0:
        with _FINOPS_LOCK:
            _TIER0_CACHE[cache_key] = (now_m, dict(out))
    return out


# ---------------------------------------------------------------------------
# Tool Output Projection (<=600 Tokens into LLM Context) & Skill Token Audit
# ---------------------------------------------------------------------------


def compact_tool_payload_for_llm(payload: Any, *, max_chars: int = 2400) -> Any:
    """Project verbose tool responses to a bounded <=600-token summary for LLM context."""
    try:
        serialized = json.dumps(payload, default=str)
    except Exception:
        serialized = str(payload)
    if len(serialized) <= max_chars:
        return payload

    if isinstance(payload, dict):
        compact: dict[str, Any] = {}
        for k, v in payload.items():
            if isinstance(v, list):
                if len(v) > 5:
                    compact[k] = [
                        compact_tool_payload_for_llm(item, max_chars=320)
                        for item in v[:5]
                    ]
                    compact[f"_{k}_truncated_count"] = len(v) - 5
                else:
                    compact[k] = [
                        compact_tool_payload_for_llm(item, max_chars=400) for item in v
                    ]
            elif isinstance(v, str) and len(v) > 420:
                compact[k] = f"{v[:320]} ... [truncated {len(v) - 380} chars] ... {v[-60:]}"
            elif isinstance(v, dict):
                compact[k] = compact_tool_payload_for_llm(v, max_chars=600)
            else:
                compact[k] = v
        compact["_context_compacted"] = True
        final_s = json.dumps(compact, default=str)
        if len(final_s) <= max_chars + 400:
            return compact
        return {
            "status": payload.get("status", "ok"),
            "summary": final_s[:max_chars] + "... [compacted for token efficiency]",
            "_context_compacted": True,
        }

    if isinstance(payload, list):
        return [compact_tool_payload_for_llm(x, max_chars=360) for x in payload[:5]]

    s = str(payload)
    return s[:max_chars] + "... [compacted]"


def compute_skill_token_telemetry(
    skills_dir: Path,
    skill_obj: Any,
    actor_permissions: set[str] | None = None,
) -> dict[str, Any]:
    """Compute real token footprint, tool permissions, and GCP IAM unlock status for a skill."""
    name = str(getattr(skill_obj, "name", "") or "")
    sdir = skills_dir / name
    skill_md_bytes = 0
    ref_bytes = 0
    if sdir.exists():
        md = sdir / "SKILL.md"
        if md.exists():
            skill_md_bytes = md.stat().st_size
        refs = sdir / "references"
        if refs.exists():
            for rp in refs.rglob("*"):
                if rp.is_file():
                    ref_bytes += rp.stat().st_size

    fm = getattr(skill_obj, "frontmatter", None)
    meta = getattr(fm, "metadata", None) or getattr(skill_obj, "metadata", None) or {}
    if not isinstance(meta, dict):
        meta = {}
    tools_list = [str(t) for t in (meta.get("adk_additional_tools") or [])]
    req_perms = sorted(
        {
            TOOL_REQUIRED_PERMISSION[t]
            for t in tools_list
            if t in TOOL_REQUIRED_PERMISSION
        }
    )
    req_roles = sorted(
        {r for p in req_perms for r in roles_granting_permission(p)}
    )
    if actor_permissions is not None and req_perms:
        permitted_tools = [
            t
            for t in tools_list
            if TOOL_REQUIRED_PERMISSION.get(t, "copilot.read") in actor_permissions
        ]
        unlocked_for_actor = len(permitted_tools) > 0
    else:
        permitted_tools = list(tools_list)
        unlocked_for_actor = True

    return {
        "skill_md_tokens": max(1, skill_md_bytes // 4),
        "reference_tokens": ref_bytes // 4,
        "load_mode": "LAZY (on-demand)",
        "required_permissions": req_perms,
        "required_roles": req_roles,
        "permitted_tools_for_actor": permitted_tools,
        "unlocked_for_actor": unlocked_for_actor,
    }
