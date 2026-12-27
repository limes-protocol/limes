"""End-to-end tests for all 8 RFC-001 v0.1.2 MCP tools through the real MCPServer instance."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from limes.crypto import build_key_record, generate_ed25519_keypair
from limes.mcp_server import create_mcp_server
from limes.models import (
    TrustLens,
    author_from_key_record,
    build_artifact,
    build_attestation,
    build_node,
    build_receipt,
    target_contract_hash,
)
from limes.store import LimesStore

EXPECTED_8_TOOLS = {
    "limes_preflight",
    "limes_search_memory",
    "limes_get_node",
    "limes_get_bottlenecks",
    "limes_list_unblocked",
    "limes_propose_node",
    "limes_submit_attestation",
    "limes_check_contradictions",
}


def _extract_tool_json(result) -> dict:
    # mcp 2.x call_tool returns a CallToolResult or tuple/list of TextContent depending on SDK version
    if isinstance(result, dict):
        return result
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
        return result[1]
    if hasattr(result, "structuredContent") and result.structuredContent is not None:
        return result.structuredContent
    content = result.content if hasattr(result, "content") else result
    if isinstance(content, list) and content:
        first = content[0]
        txt = first.text if hasattr(first, "text") else str(first)
        return json.loads(txt)
    raise AssertionError(f"Unexpected call_tool result shape: {result!r}")


def _mk_actor(store: LimesStore, owner_id: str, actor_type: str = "human", **kw):
    priv, _, fp = generate_ed25519_keypair()
    krec = build_key_record(priv, owner_id=owner_id, actor_type=actor_type, **kw)
    store.save_key(krec)
    return priv, krec, author_from_key_record(krec), fp


def test_mcp_server_registers_and_executes_all_8_tools(tmp_path: Path) -> None:
    store = LimesStore(tmp_path / "repo")
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_b, _, auth_b, _ = _mk_actor(store, "human:bob")
    priv_c, _, auth_c, _ = _mk_actor(store, "human:carol")
    priv_r, _, auth_r, fp_r = _mk_actor(
        store, "runner:ci", "autonomous_agent", agent_model="ci-v1"
    )
    lens = TrustLens(trusted_runners={"sandbox_exec_v1": frozenset({fp_r})})

    # Seed open bottleneck problem
    prob = build_node(
        priv_a,
        kind="problem",
        title="Ill-conditioned Hessian stalls first-order optimizers",
        statement="Open bottleneck blocking fast convergence on ill-conditioned tasks.",
        domain_tags=["optimization"],
        author=auth_a,
    )
    store.save_node(prob)

    # Seed a negative_result blocked by prob with a dependency_resolved reopen_trigger
    ph_d, uri_d, sz_d = store.cas.put_bytes(b"sgd diverges")
    art_d = build_artifact(
        priv_a,
        payload_hash=ph_d,
        kind="code_experiment",
        uri=uri_d,
        size_bytes=sz_d,
        verification_adapter="sandbox_exec_v1",
        environment={"runtime": "python:3.14", "deterministic": True},
        entrypoint_argv=["python3", "run.py"],
        license_id="Apache-2.0",
        author=auth_a,
    )
    store.save_artifact(art_d)
    dead = build_node(
        priv_a,
        kind="negative_result",
        title="Plain SGD diverges on ill-conditioned Hessian",
        statement="Plain SGD fails with val_loss > 1.0 on ill-conditioned tasks.",
        domain_tags=["optimization", "mini-ml"],
        depends_on=[{"target_id": prob["id"], "relation": "blocked_by"}],
        artifacts=[art_d["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "negative_reproduction",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [{"metric": "val_loss", "op": ">", "value": 1.0}],
        },
        failure_context={
            "attempted_method": "Plain SGD lr=0.1",
            "failure_mode": "Oscillates and diverges above 1.0",
            "blocking_assumptions": ["No curvature preconditioning"],
            "reopen_triggers": [{"kind": "manual_condition", "description": "Check when preconditioner arrives"}],
        },
        author=auth_a,
    )
    store.save_node(dead)

    server = create_mcp_server(store.root, trust_lens=lens)

    async def _run() -> None:
        tools = await server.list_tools()
        names = {t.name for t in tools}
        assert names == EXPECTED_8_TOOLS

        # 1. limes_propose_node: quarantine dual-use submission (MUST NOT enter repo!)
        bad = build_node(
            priv_a,
            kind="hypothesis",
            title="Restricted biological weapon pathway",
            statement="Pathogen enhancement protocol.",
            domain_tags=["biology"],
            safety_tier="open",
            author=auth_a,
        )
        res_bad = _extract_tool_json(
            await server.call_tool("limes_propose_node", {"node": bad})
        )
        assert res_bad["accepted"] is False
        assert res_bad["quarantined"] is True
        assert res_bad["safety_tier"] == "restricted_dual_use"

        # 2. limes_propose_node: valid open claim
        ph_c, uri_c, sz_c = store.cas.put_bytes(b"precond solver")
        art_c = build_artifact(
            priv_a,
            payload_hash=ph_c,
            kind="code_experiment",
            uri=uri_c,
            size_bytes=sz_c,
            verification_adapter="sandbox_exec_v1",
            environment={"runtime": "python:3.14", "deterministic": True},
            entrypoint_argv=["python3", "run.py"],
            license_id="Apache-2.0",
            author=auth_a,
        )
        claim = build_node(
            priv_a,
            kind="claim",
            title="Diagonal preconditioner achieves val_loss <= 0.15",
            statement="Diagonal preconditioning achieves val_loss <= 0.15 reliably.",
            domain_tags=["optimization"],
            artifacts=[art_c["id"]],
            verification_contract={
                "kind": "metric_predicate",
                "contract_role": "positive_claim",
                "adapter_id": "sandbox_exec_v1",
                "predicates": [{"metric": "val_loss", "op": "<=", "value": 0.15}],
            },
            author=auth_a,
        )
        res_prop = _extract_tool_json(
            await server.call_tool("limes_propose_node", {"node": claim, "artifact": art_c})
        )
        assert res_prop["accepted"] is True
        assert res_prop["node_id"] == claim["id"]

        # 3. limes_submit_attestation: Bob reproduces dead end -> confirmed_dead_end
        rec_b = build_receipt(
            priv_r,
            artifact_id=art_d["id"],
            target_id=dead["id"],
            contract_hash=target_contract_hash(dead),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="satisfied",
            measured_metrics={"val_loss": 3.2},
            execution_log_hash="1" * 64,
            elapsed_ms=20,
            diagnostics=[],
            runner=auth_r,
        )
        att_b = build_attestation(
            priv_b,
            target_id=dead["id"],
            verdict="reproduce",
            artifact_id=art_d["id"],
            receipt_id=rec_b["id"],
            summary="Cleanly reproduced plain SGD divergence.",
            author=auth_b,
        )
        res_att = _extract_tool_json(
            await server.call_tool(
                "limes_submit_attestation",
                {"attestation": att_b, "artifact": art_d, "receipt": rec_b},
            )
        )
        assert res_att["accepted"] is True
        assert res_att["updated_target_status"] == "confirmed_dead_end"

        # 4. limes_preflight (single-round-trip check with max_tokens)
        res_pre = _extract_tool_json(
            await server.call_tool(
                "limes_preflight",
                {
                    "hypothesis": "Test plain SGD on ill-conditioned Hessian",
                    "method_plan": "plain SGD lr=0.1",
                    "domains": ["optimization"],
                    "max_tokens": 1200,
                },
            )
        )
        assert any(d["node_id"] == dead["id"] for d in res_pre["dead_ends_to_avoid"])
        assert any(b["node_id"] == claim["id"] for b in res_pre["baselines"])

        # 5. limes_search_memory
        res_search = _extract_tool_json(
            await server.call_tool(
                "limes_search_memory",
                {"query": "diagonal preconditioner", "domains": ["optimization"]},
            )
        )
        assert any(m["node_id"] == claim["id"] for m in res_search["matches"])

        # 6. limes_get_node
        res_node = _extract_tool_json(
            await server.call_tool("limes_get_node", {"node_id": dead["id"], "lineage_depth": 2})
        )
        assert res_node["derived_state"]["status"] == "confirmed_dead_end"
        assert any(u["node_id"] == prob["id"] for u in res_node["upstream"])

        # 7. limes_get_bottlenecks
        res_bn = _extract_tool_json(
            await server.call_tool("limes_get_bottlenecks", {"domains": ["optimization"]})
        )
        assert any(b["node_id"] == prob["id"] and b["leverage_score"] > 0 for b in res_bn["bottlenecks"])

        # 8. limes_list_unblocked (with manual advisories)
        res_unb = _extract_tool_json(
            await server.call_tool(
                "limes_list_unblocked",
                {"domains": ["optimization"], "include_manual_advisories": True},
            )
        )
        assert any(a["dead_end_id"] == dead["id"] for a in res_unb["manual_advisories"])

        # 9. limes_check_contradictions (proposing opposing predicate val_loss <= 0.5 vs dead end > 1.0)
        res_con = _extract_tool_json(
            await server.call_tool(
                "limes_check_contradictions",
                {
                    "statement": "Plain SGD achieves low loss on ill-conditioned Hessian",
                    "domains": ["optimization"],
                    "verification_contract": {
                        "kind": "metric_predicate",
                        "contract_role": "positive_claim",
                        "adapter_id": "sandbox_exec_v1",
                        "predicates": [{"metric": "val_loss", "op": "<=", "value": 0.5}],
                    },
                },
            )
        )
        assert any(c["node_id"] == dead["id"] for c in res_con["potential_contradictions"])

    asyncio.run(_run())
