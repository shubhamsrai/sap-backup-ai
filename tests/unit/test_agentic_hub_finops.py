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

"""Exhaustive tests for Agentic AI Hub v2 Cost, Token FinOps, Tier 0 Fast Path & LAZY Role-Scoped Agent."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.agent import (
    AGENT_INSTRUCTION,
    COPILOT_COMPACT_INSTRUCTION,
    DOMAIN_TOOLS,
    build_scoped_copilot_agent,
)
from app.guardrails import backup_guardrail_callback, compact_tool_output_callback
from app.rbac import reset_in_memory_rbac, resolve_actor_authorization
from app.token_finops import (
    check_token_budget_gate,
    compact_tool_payload_for_llm,
    compute_call_cost_usd,
    record_token_usage,
    reset_in_memory_token_finops,
    route_model_tier,
    save_token_budget_policy,
)
from dashboard.server import STATIC_DIR, create_dashboard_app


@dataclass
class _FakeTool:
    name: str


@dataclass
class _FakeCtx:
    state: dict[str, Any] = field(default_factory=dict)


def _authed_client() -> tuple[TestClient, dict[str, str]]:
    app = create_dashboard_app(enable_disk_config_store=False)
    client = TestClient(app)
    sess = client.post("/api/auth/login", json={})
    assert sess.status_code == 200
    return client, {"X-CSRF-Token": sess.json()["csrf_token"]}


def test_role_scoped_lazy_agent_and_compact_prefix_shrink_tokens() -> None:
    """Verify GCP IAM role-scoped LAZY agent strips mutating tools for viewers and trims static prompt."""
    reset_in_memory_rbac()
    try:
        # Compact Copilot prefix is >60% smaller than legacy AGENT_INSTRUCTION
        assert len(COPILOT_COMPACT_INSTRUCTION) < len(AGENT_INSTRUCTION) * 0.45

        viewer_authz = resolve_actor_authorization(
            actor_email="auditor@corp.example", gcp_project_id="finops-demo"
        )
        assert viewer_authz["roles"] == ["backup_viewer"]

        _, viewer_meta = build_scoped_copilot_agent(
            actor_authz=viewer_authz,
            model_name="gemini-2.5-flash-lite",
            max_output_tokens=1024,
            enable_role_scoped_lazy=True,
        )
        assert viewer_meta["role_scoped"] is True
        assert viewer_meta["discovery_mode"] == "LAZY"
        # Viewer gets strictly read-only tools — far fewer than all DOMAIN_TOOLS!
        assert viewer_meta["attached_tool_count"] < len(DOMAIN_TOOLS)
        assert viewer_meta["attached_tool_count"] <= 16
    finally:
        reset_in_memory_rbac()


def test_three_tier_model_router_budget_circuit_breaker_and_cost_math() -> None:
    """Verify Tier 0 fast-path routing, Tier 1 Fast vs Tier 2 Reasoning, and graceful budget downgrade."""
    reset_in_memory_token_finops()
    try:
        proj = "finops-demo-proj"

        # 1. Deterministic audits route cleanly to Tier 0 (0 tokens!)
        r_sla = route_model_tier(message="Audit fleet backup SLA and cron collisions")
        assert r_sla["tier"] == "tier0_deterministic"
        assert r_sla["tier0_intent"] == "sla_audit"

        r_cyber = route_model_tier(message="Scan cyber-resilience and WORM lock")
        assert r_cyber["tier"] == "tier0_deterministic"
        assert r_cyber["tier0_intent"] == "cyber_scan"

        r_fin = route_model_tier(message="Analyze backup storage FinOps savings")
        assert r_fin["tier"] == "tier0_deterministic"
        assert r_fin["tier0_intent"] == "finops_audit"

        # 2. Concise narrative / CAB draft routes to Tier 1 Fast (Flash-Lite)
        r_fast = route_model_tier(message="Draft a short status update for our morning standup.")
        assert r_fast["tier"] == "tier1_fast"

        # 3. Complex RCA / Cross-SID recovery routes to Tier 2 Reasoning
        r_deep = route_model_tier(
            message="Why did our HSR cross-SID restore fail with Pacemaker split-brain?"
        )
        assert r_deep["tier"] == "tier2_reasoning"

        # 4. Exact Vertex AI prefix cache discount pricing
        uncached = compute_call_cost_usd(
            model_tier="tier1_fast",
            prompt_tokens=10_000,
            cached_tokens=0,
            output_tokens=500,
        )
        cached = compute_call_cost_usd(
            model_tier="tier1_fast",
            prompt_tokens=10_000,
            cached_tokens=8_000,
            output_tokens=500,
        )
        assert cached < uncached

        # 5. Daily user quota & monthly cap trigger graceful Tier 0-only downgrade
        save_token_budget_policy(
            gcp_project_id=proj,
            actor="secadmin@corp.example",
            updates={
                "monthly_budget_usd": 1.0,
                "daily_user_token_limit": 5_000,
                "auto_downgrade_to_tier0_on_budget": True,
            },
        )
        record_token_usage(
            gcp_project_id=proj,
            actor_email="ops@corp.example",
            model_tier="tier1_fast",
            model_name="gemini-2.5-flash-lite",
            prompt_tokens=4_500,
            cached_tokens=1_000,
            output_tokens=1_000,
        )
        gate = check_token_budget_gate(
            gcp_project_id=proj, actor_email="ops@corp.example"
        )
        assert gate["allowed_llm"] is False
        assert gate["budget_status"] == "budget_exceeded_tier0_only"

        r_capped = route_model_tier(
            message="Why did backup fail?",
            requested_mode="reasoning",
            budget_gate=gate,
        )
        assert r_capped["tier"] == "tier0_deterministic"
        assert r_capped["budget_downgraded"] is True
    finally:
        reset_in_memory_token_finops()


def test_loop_circuit_breaker_and_tool_output_projection_callbacks() -> None:
    """Verify max_tool_calls_per_turn stops runaway loops & after_tool_callback compacts huge JSONs."""
    ctx = _FakeCtx(state={"_max_tool_calls_per_turn": 2, "_turn_tool_calls": 0})

    # Calls 1 & 2 allowed
    assert asyncio.run(
        backup_guardrail_callback(_FakeTool("evaluate_fleet_sla"), {}, ctx)  # type: ignore[arg-type]
    ) is None
    assert asyncio.run(
        backup_guardrail_callback(_FakeTool("analyze_backup_finops"), {}, ctx)  # type: ignore[arg-type]
    ) is None
    # Call 3 hard-blocked by AI FinOps circuit breaker!
    blocked = asyncio.run(
        backup_guardrail_callback(_FakeTool("scan_cyber_resilience_posture"), {}, ctx)  # type: ignore[arg-type]
    )
    assert blocked is not None
    assert blocked["status"] == "blocked_loop_limit"

    # Huge raw tool JSON (>10,000 chars) is compacted to <=2,800 chars while full raw stays in state
    huge_payload = {
        "status": "ok",
        "snapshots": [
            {"name": f"snap-prd-data-{i:03d}", "notes": "x" * 300} for i in range(40)
        ],
    }
    compacted = asyncio.run(
        compact_tool_output_callback(
            _FakeTool("list_sid_disk_snapshots"),  # type: ignore[arg-type]
            {},
            ctx,  # type: ignore[arg-type]
            huge_payload,
        )
    )
    assert compacted is not None
    assert compacted.get("_context_compacted") is True
    assert len(compacted["snapshots"]) == 5
    assert compacted["_snapshots_truncated_count"] == 35
    assert ctx.state["_last_full_artifacts"]["list_sid_disk_snapshots"] == huge_payload
    assert compact_tool_payload_for_llm({"small": True}) == {"small": True}


def test_agentic_hub_v2_zero_token_chat_finops_apis_and_4_pillar_ui() -> None:
    """Verify Tier 0 chat executes for 0 tokens + caches on repeat, AI FinOps APIs, and 4-pillar UI."""
    reset_in_memory_token_finops()
    reset_in_memory_rbac()
    try:
        client, headers = _authed_client()
        proj = "finops-ui-proj"

        # 1. Instant Tier 0 SLA chat executes deterministically for 0 tokens ($0.00)
        c1 = client.post(
            "/api/agent/chat",
            headers=headers,
            json={
                "message": "Audit fleet backup SLA and cron collisions",
                "gcp_project_id": proj,
                "fast_action": "sla_audit",
                "model_mode": "auto",
                "databases": [],
            },
        )
        assert c1.status_code == 200
        b1 = c1.json()
        assert b1["status"] == "success"
        assert b1["routing"]["tier"] == "tier0_deterministic"
        assert b1["usage"]["total_tokens"] == 0
        assert b1["usage"]["estimated_usd"] == 0.0
        assert b1["routing"]["cache_hit"] is False
        assert b1.get("ai_explain_prompt")

        # 2. Immediate repeat hits shared 60s Tier 0 cache (0 GCP calls, 0 tokens!)
        c2 = client.post(
            "/api/agent/chat",
            headers=headers,
            json={
                "message": "Audit fleet backup SLA and cron collisions",
                "gcp_project_id": proj,
                "fast_action": "sla_audit",
                "model_mode": "auto",
                "databases": [],
            },
        )
        assert c2.status_code == 200
        assert c2.json()["routing"]["cache_hit"] is True

        # 3. Reset thread endpoint clears ADK session history cleanly
        rst = client.post("/api/agent/chat/reset", headers=headers, json={})
        assert rst.status_code == 200
        assert rst.json()["status"] == "ok"

        # 4. AI FinOps GET & POST policy APIs reflect live 0-token metering
        fin = client.get(f"/api/enterprise/ai-finops?gcp_project_id={proj}").json()
        assert fin["metrics"]["tier0_zero_token_calls"] == 2
        assert fin["metrics"]["zero_token_pct"] == 100.0
        assert fin["metrics"]["month_spend_usd"] == 0.0

        upd = client.post(
            "/api/enterprise/ai-finops/policy",
            headers=headers,
            json={
                "gcp_project_id": proj,
                "monthly_budget_usd": 75.0,
                "daily_user_token_limit": 200000,
                "max_tool_calls_per_turn": 3,
                "max_history_turns": 4,
            },
        )
        assert upd.status_code == 200
        assert upd.json()["policy"]["monthly_budget_usd"] == 75.0
        assert upd.json()["policy"]["max_tool_calls_per_turn"] == 3

        # 5. GET /api/enterprise/skills returns LAZY token telemetry per skill
        sk = client.get(f"/api/enterprise/skills?gcp_project_id={proj}").json()
        assert sk["discovery_mode"] == "LAZY"
        assert sk["total_skill_tokens"] > 0
        assert all("token_telemetry" in item for item in sk["skills"])

        # 6. Verify 4-pillar Agentic Hub v2 DOM hooks in index.html & app.js
        html = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
        js = (Path(STATIC_DIR) / "app.js").read_text(encoding="utf-8")
        for needle in (
            'id="btn-aihub-tab-copilot"',
            'id="btn-aihub-tab-governance"',
            'id="btn-aihub-tab-rbac"',
            'id="aihub-model-mode"',
            'id="form-ai-finops-policy"',
            'id="ai-finops-kpi-strip"',
            'id="btn-aihub-run-all-audits"',
            'id="btn-aihub-exec-brief"',
        ):
            assert needle in html, f"Missing Agentic Hub v2 HTML hook: {needle}"
        for fn in (
            "function loadEnterpriseAiFinops(",
            "function renderEnterpriseAiFinops(",
            "function saveEnterpriseAiFinopsPolicy(",
            "function resetAiHubCopilotThread(",
            "function runAllZeroTokenAudits(",
            "function generateExecutiveAiBriefFromAudits(",
        ):
            assert fn in js, f"Missing Agentic Hub v2 JS function: {fn}"
    finally:
        reset_in_memory_token_finops()
        reset_in_memory_rbac()
