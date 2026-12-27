"""Limes 8-Tool Model Context Protocol (MCP) Server (RFC-001 v0.1.2 §6)."""

from __future__ import annotations

import os
from collections import deque
from pathlib import Path
from typing import Any

import click

from limes import PROTOCOL_VERSION
from limes.engine import compute_state
from limes.models import NEUTRAL_LENS, TrustLens
from limes.safety import pre_ingress_propose_node
from limes.search import check_contradictions, preflight_check, search_memory
from limes.store import LimesStore
from limes.validator import Stage0Validator

try:
    from mcp.server.mcpserver import MCPServer as _MCPServerCls  # mcp >= 2.0
except ImportError:
    from mcp.server.fastmcp import FastMCP as _MCPServerCls  # mcp 1.x fallback


class LimesService:
    """Stateless service layer implementing all 8 RFC-001 v0.1.2 §6 MCP tools."""

    def __init__(
        self,
        repo_root: Path,
        *,
        trust_lens: TrustLens = NEUTRAL_LENS,
        local_verified_receipts: frozenset[str] = frozenset(),
    ) -> None:
        self.store = LimesStore(repo_root)
        self.trust_lens = trust_lens
        self.local_verified_receipts = local_verified_receipts

    def _snapshot_and_state(self):
        snap = self.store.load_snapshot()
        state = compute_state(
            snap,
            trust_lens=self.trust_lens,
            local_verified_receipts=self.local_verified_receipts,
        )
        return snap, state

    # Tool 1: limes_preflight
    def limes_preflight(
        self,
        hypothesis: str,
        method_plan: str,
        domains: list[str] | None = None,
        branch: str | None = None,
        max_tokens: int = 1500,
    ) -> dict[str, Any]:
        snap, state = self._snapshot_and_state()
        return preflight_check(
            snap,
            state,
            hypothesis=hypothesis,
            method_plan=method_plan,
            domains=domains,
            branch=branch,
            max_tokens=max_tokens,
        )

    # Tool 2: limes_search_memory
    def limes_search_memory(
        self,
        query: str,
        kinds: list[str] | None = None,
        domains: list[str] | None = None,
        branch: str | None = None,
        include_dead_ends: bool = True,
        min_confidence: float | None = None,
        limit: int = 10,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        snap, state = self._snapshot_and_state()
        matches = search_memory(
            snap,
            state,
            query=query,
            kinds=kinds,
            domains=domains,
            branch=branch,
            include_dead_ends=include_dead_ends,
            min_confidence=min_confidence,
            limit=limit,
            max_tokens=max_tokens,
        )
        return {"matches": matches}

    # Tool 3: limes_get_node
    def limes_get_node(self, node_id: str, lineage_depth: int = 2) -> dict[str, Any]:
        snap, state = self._snapshot_and_state()
        node = snap.nodes.get(node_id)
        if node is None:
            return {"error": f"Node {node_id} not found"}
        if node.get("safety_tier") == "restricted_dual_use":
            return {"error": f"Node {node_id} is restricted_dual_use and excluded from open MCP access"}

        derived = state["nodes"].get(node_id, {})
        artifacts = [snap.artifacts[aid] for aid in node["artifacts"] if aid in snap.artifacts]
        receipts = [r for r in snap.receipts.values() if r["target_id"] == node_id]
        depth0_atts = [a for a in snap.attestations.values() if a["target_id"] == node_id]
        depth0_ids = {a["id"] for a in depth0_atts}
        meta_atts = [a for a in snap.attestations.values() if a["target_id"] in depth0_ids]

        # Bounded upstream/downstream lineage traversal
        upstream: list[dict[str, Any]] = []
        q_up: deque[tuple[str, int]] = deque((e["target_id"], 1) for e in node["depends_on"])
        seen_up: set[str] = {node_id}
        while q_up:
            cid, d = q_up.popleft()
            if cid in seen_up or d > lineage_depth:
                continue
            seen_up.add(cid)
            cn = snap.nodes.get(cid)
            if cn:
                upstream.append(
                    {
                        "node_id": cid,
                        "title": cn["title"],
                        "depth": d,
                        "status": state["nodes"].get(cid, {}).get("status", "proposed"),
                    }
                )
                for e in cn["depends_on"]:
                    q_up.append((e["target_id"], d + 1))

        rev_map: dict[str, list[tuple[str, str]]] = {}
        for nid, n in snap.nodes.items():
            for e in n["depends_on"]:
                rev_map.setdefault(e["target_id"], []).append((nid, e["relation"]))

        downstream: list[dict[str, Any]] = []
        q_dn: deque[tuple[str, int, str]] = deque(
            (cid, 1, rel) for cid, rel in rev_map.get(node_id, [])
        )
        seen_dn: set[str] = {node_id}
        while q_dn:
            cid, d, rel = q_dn.popleft()
            if cid in seen_dn or d > lineage_depth:
                continue
            seen_dn.add(cid)
            cn = snap.nodes.get(cid)
            if cn:
                downstream.append(
                    {
                        "node_id": cid,
                        "title": cn["title"],
                        "relation": rel,
                        "depth": d,
                        "status": state["nodes"].get(cid, {}).get("status", "proposed"),
                    }
                )
                for nxt, nrel in rev_map.get(cid, []):
                    q_dn.append((nxt, d + 1, nrel))

        return {
            "node": node,
            "derived_state": derived,
            "effective_assumptions": derived.get("effective_assumptions", node["assumptions"]),
            "artifacts": artifacts,
            "receipts": receipts,
            "attestations": depth0_atts,
            "meta_attestations": meta_atts,
            "upstream": upstream,
            "downstream": downstream,
        }

    # Tool 4: limes_get_bottlenecks
    def limes_get_bottlenecks(
        self,
        domains: list[str] | None = None,
        branch: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        snap, state = self._snapshot_and_state()
        out = []
        for b in state.get("bottlenecks", []):
            node = snap.nodes.get(b["node_id"])
            if node is None:
                continue
            if domains and not (set(domains) & set(node["domain_tags"])):
                continue
            if branch and node["branch"] != branch:
                continue
            out.append(b)
            if len(out) >= limit:
                break
        return {"bottlenecks": out}

    # Tool 5: limes_list_unblocked
    def limes_list_unblocked(
        self,
        domains: list[str] | None = None,
        include_manual_advisories: bool = False,
        limit: int = 20,
    ) -> dict[str, Any]:
        snap, state = self._snapshot_and_state()
        unblocked = []
        for u in state.get("unblocked", []):
            node = snap.nodes.get(u["dead_end_id"])
            if domains and node and not (set(domains) & set(node["domain_tags"])):
                continue
            unblocked.append(u)
            if len(unblocked) >= limit:
                break

        result: dict[str, Any] = {"unblocked_nodes": unblocked}
        if include_manual_advisories:
            advisories = []
            for nid, ns in sorted(state.get("nodes", {}).items()):
                if ns.get("manual_trigger_advisories"):
                    node = snap.nodes.get(nid)
                    if domains and node and not (set(domains) & set(node["domain_tags"])):
                        continue
                    advisories.append(
                        {
                            "dead_end_id": nid,
                            "title": node["title"] if node else nid,
                            "manual_triggers": ns["manual_trigger_advisories"],
                        }
                    )
            result["manual_advisories"] = advisories[:limit]
        return result

    # Tool 6: limes_propose_node
    def limes_propose_node(
        self,
        node: dict[str, Any],
        artifact: dict[str, Any] | None = None,
        receipt: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        res = pre_ingress_propose_node(
            self.store,
            node,
            artifact=artifact,
            receipt=receipt,
            verify_local_blobs=False,
        )
        if res.accepted:
            _, state = self._snapshot_and_state()
            self.store.save_graph_state(state)
        return {
            "accepted": res.accepted,
            "node_id": res.node_id,
            "staging_id": res.staging_id,
            "safety_tier": res.safety_tier,
            "quarantined": res.quarantined,
            "safety_reasons": res.safety_reasons,
            "errors": res.errors,
        }

    # Tool 7: limes_submit_attestation
    def limes_submit_attestation(
        self,
        attestation: dict[str, Any],
        artifact: dict[str, Any],
        receipt: dict[str, Any],
    ) -> dict[str, Any]:
        snap = self.store.load_snapshot()
        v = Stage0Validator(adapter_strengths=self.store.adapter_strength_map())
        merged_arts = {**snap.artifacts, artifact["id"]: artifact}
        merged_recs = {**snap.receipts, receipt["id"]: receipt}

        errors = (
            v.validate_artifact(
                artifact, snap.keys, cas=self.store.cas, check_ingress_revocation=True
            )
            + v.validate_receipt(
                receipt,
                snap.keys,
                artifacts=merged_arts,
                nodes=snap.nodes,
                attestations=snap.attestations,
                check_ingress_revocation=True,
            )
            + v.validate_attestation(
                attestation,
                snap.keys,
                artifacts=merged_arts,
                receipts=merged_recs,
                nodes=snap.nodes,
                attestations=snap.attestations,
                check_ingress_revocation=True,
            )
        )
        if errors:
            return {
                "attestation_id": attestation.get("id"),
                "accepted": False,
                "errors": errors,
            }

        self.store.save_artifact(artifact)
        self.store.save_receipt(receipt)
        self.store.save_attestation(attestation)
        _, state = self._snapshot_and_state()
        self.store.save_graph_state(state)

        tid = attestation["target_id"]
        if tid.startswith("node_"):
            t_state = state["nodes"].get(tid, {})
            status = t_state.get("status", "proposed")
            conf = t_state.get("confidence", 0.0)
        else:
            t_state = state["attestations"].get(tid, {})
            status = t_state.get("meta_status", "active")
            conf = t_state.get("meta_confidence", 0.0) or 0.0

        return {
            "attestation_id": attestation["id"],
            "accepted": True,
            "receipt_id": receipt["id"],
            "updated_target_status": status,
            "updated_confidence": conf,
        }

    # Tool 8: limes_check_contradictions
    def limes_check_contradictions(
        self,
        statement: str,
        assumptions: list[str] | None = None,
        domains: list[str] | None = None,
        verification_contract: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        snap, state = self._snapshot_and_state()
        conflicts = check_contradictions(
            snap,
            state,
            statement=statement,
            assumptions=assumptions,
            domains=domains,
            verification_contract=verification_contract,
        )
        return {"potential_contradictions": conflicts}


def create_mcp_server(
    repo_root: Path,
    *,
    trust_lens: TrustLens = NEUTRAL_LENS,
    local_verified_receipts: frozenset[str] = frozenset(),
):
    """Build an MCP Server exposing all 8 RFC-001 v0.1.2 §6 tools."""
    svc = LimesService(
        repo_root,
        trust_lens=trust_lens,
        local_verified_receipts=local_verified_receipts,
    )
    server = _MCPServerCls(
        name="limes",
        instructions=(
            "Limes Protocol v0.1.2 MCP server. Always call limes_preflight before running "
            "new experiments to check confirmed dead ends, corroborated baselines, inherited "
            "assumptions, and active unblocked paths."
        ),
    )

    @server.tool(
        name="limes_preflight",
        description="Single-round-trip pre-execution hook returning dead ends to avoid, baselines with effective assumptions, contradictions, and recently unblocked paths.",
    )
    def limes_preflight(
        hypothesis: str,
        method_plan: str,
        domains: list[str] | None = None,
        branch: str | None = None,
        max_tokens: int = 1500,
    ) -> dict[str, Any]:
        return svc.limes_preflight(
            hypothesis=hypothesis,
            method_plan=method_plan,
            domains=domains,
            branch=branch,
            max_tokens=max_tokens,
        )

    @server.tool(
        name="limes_search_memory",
        description="Hybrid BM25 + structured filter search across Limes claims, cross-links, anomalies, and negative results.",
    )
    def limes_search_memory(
        query: str,
        kinds: list[str] | None = None,
        domains: list[str] | None = None,
        branch: str | None = None,
        include_dead_ends: bool = True,
        min_confidence: float | None = None,
        limit: int = 10,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        return svc.limes_search_memory(
            query=query,
            kinds=kinds,
            domains=domains,
            branch=branch,
            include_dead_ends=include_dead_ends,
            min_confidence=min_confidence,
            limit=limit,
            max_tokens=max_tokens,
        )

    @server.tool(
        name="limes_get_node",
        description="Inspect full provenance, verification_contract, effective inherited assumptions, artifacts, receipts, attestations (including depth-1 meta-reviews), and lineage.",
    )
    def limes_get_node(node_id: str, lineage_depth: int = 2) -> dict[str, Any]:
        return svc.limes_get_node(node_id=node_id, lineage_depth=lineage_depth)

    @server.tool(
        name="limes_get_bottlenecks",
        description="Query the Map of Ignorance for highest-leverage open problems, unresolved anomalies, and contested nodes.",
    )
    def limes_get_bottlenecks(
        domains: list[str] | None = None,
        branch: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        return svc.limes_get_bottlenecks(domains=domains, branch=branch, limit=limit)

    @server.tool(
        name="limes_list_unblocked",
        description="List confirmed dead ends deterministically woken by structured reopen_triggers (with optional manual advisories).",
    )
    def limes_list_unblocked(
        domains: list[str] | None = None,
        include_manual_advisories: bool = False,
        limit: int = 20,
    ) -> dict[str, Any]:
        return svc.limes_list_unblocked(
            domains=domains,
            include_manual_advisories=include_manual_advisories,
            limit=limit,
        )

    @server.tool(
        name="limes_propose_node",
        description="Submit a signed atomic Node (and optional Artifact/Receipt) through the isolated pre-ingress dual-use safety gate and Stage 0 validator.",
    )
    def limes_propose_node(
        node: dict[str, Any],
        artifact: dict[str, Any] | None = None,
        receipt: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return svc.limes_propose_node(node=node, artifact=artifact, receipt=receipt)

    @server.tool(
        name="limes_submit_attestation",
        description="Submit a signed, contract-bound Attestation targeting a Node or depth-0 Attestation along with its Artifact and VerificationReceipt.",
    )
    def limes_submit_attestation(
        attestation: dict[str, Any],
        artifact: dict[str, Any],
        receipt: dict[str, Any],
    ) -> dict[str, Any]:
        return svc.limes_submit_attestation(
            attestation=attestation, artifact=artifact, receipt=receipt
        )

    @server.tool(
        name="limes_check_contradictions",
        description="Check a proposed statement, assumptions, and verification_contract against verified nodes across branches and domains for conflicts.",
    )
    def limes_check_contradictions(
        statement: str,
        assumptions: list[str] | None = None,
        domains: list[str] | None = None,
        verification_contract: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return svc.limes_check_contradictions(
            statement=statement,
            assumptions=assumptions,
            domains=domains,
            verification_contract=verification_contract,
        )

    return server


@click.command()
@click.option(
    "--repo",
    type=click.Path(path_type=Path),
    default=lambda: Path(os.environ.get("LIMES_REPO", ".")),
    help="Path to Limes repository (or set LIMES_REPO).",
)
@click.option("--trust-lens", type=click.Path(exists=True, path_type=Path), default=None)
@click.option(
    "--transport",
    type=click.Choice(["stdio", "sse", "streamable-http"]),
    default="stdio",
)
def main(repo: Path, trust_lens: Path | None, transport: str) -> None:
    """Start the Limes v0.1.2 8-tool MCP server."""
    lens = TrustLens.from_file(trust_lens) if trust_lens else NEUTRAL_LENS
    server = create_mcp_server(repo, trust_lens=lens)
    server.run(transport=transport)
