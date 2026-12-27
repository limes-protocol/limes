"""Hybrid BM25 + structured filter retrieval with token budgeting for CLI & MCP tools."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from limes.store import RepoSnapshot

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _approx_tokens(obj: Any) -> int:
    return max(1, len(json.dumps(obj, ensure_ascii=False)) // 4)


def _node_document(node: dict[str, Any], state: dict[str, Any]) -> list[str]:
    fc = node.get("failure_context") or {}
    parts = [
        node.get("title", ""),
        node.get("statement", ""),
        " ".join(node.get("domain_tags", [])),
        " ".join(state.get("effective_assumptions", node.get("assumptions", []))),
        fc.get("attempted_method", ""),
        fc.get("failure_mode", ""),
        " ".join(fc.get("blocking_assumptions", [])),
    ]
    return _tokenize(" ".join(parts))


def search_memory(
    snapshot: RepoSnapshot,
    graph_state: dict[str, Any],
    *,
    query: str,
    kinds: list[str] | None = None,
    domains: list[str] | None = None,
    branch: str | None = None,
    include_dead_ends: bool = True,
    min_confidence: float | None = None,
    limit: int = 10,
    max_tokens: int | None = None,
) -> list[dict[str, Any]]:
    """Hybrid structured filter + BM25 search with deterministic token budgeting."""
    q_tokens = _tokenize(query)
    node_states = graph_state.get("nodes", {})

    # Pre-filter candidate nodes
    candidates: list[tuple[str, dict[str, Any], dict[str, Any], list[str]]] = []
    for nid in sorted(snapshot.nodes):
        node = snapshot.nodes[nid]
        if node.get("safety_tier") == "restricted_dual_use":
            continue
        st = node_states.get(nid, {"status": "proposed", "confidence": 0.0, "effective_assumptions": node.get("assumptions", [])})
        if kinds and node["kind"] not in kinds:
            continue
        if not include_dead_ends and node["kind"] == "negative_result":
            continue
        if domains and not (set(domains) & set(node.get("domain_tags", []))):
            continue
        if branch and node.get("branch") != branch:
            continue
        if min_confidence is not None and st.get("confidence", 0.0) < min_confidence:
            continue
        candidates.append((nid, node, st, _node_document(node, st)))

    if not candidates:
        return []

    # BM25 scoring
    n_docs = len(candidates)
    avgdl = sum(len(doc) for _, _, _, doc in candidates) / max(1, n_docs)
    df: dict[str, int] = {}
    for _, _, _, doc in candidates:
        for tok in set(doc):
            df[tok] = df.get(tok, 0) + 1

    k1 = 1.5
    b = 0.75
    scored: list[tuple[float, str, dict[str, Any], dict[str, Any]]] = []
    for nid, node, st, doc in candidates:
        if not q_tokens:
            score = float(st.get("confidence", 0.0))
        else:
            tf: dict[str, int] = {}
            for tok in doc:
                tf[tok] = tf.get(tok, 0) + 1
            dl = len(doc)
            bm25 = 0.0
            for qt in q_tokens:
                f = tf.get(qt, 0)
                if f == 0:
                    continue
                n_q = df.get(qt, 0)
                idf = math.log(1.0 + (n_docs - n_q + 0.5) / (n_q + 0.5))
                bm25 += idf * (f * (k1 + 1.0)) / (f + k1 * (1.0 - b + b * dl / max(1.0, avgdl)))
            score = bm25
        if not q_tokens or score > 0.0:
            scored.append((score, nid, node, st))

    scored.sort(key=lambda item: (-item[0], -item[3].get("confidence", 0.0), item[1]))

    results: list[dict[str, Any]] = []
    used_tokens = 0
    for score, nid, node, st in scored[:limit]:
        entry: dict[str, Any] = {
            "node_id": nid,
            "kind": node["kind"],
            "title": node["title"],
            "status": st.get("status", "proposed"),
            "confidence": st.get("confidence", 0.0),
            "branch": node["branch"],
            "domain_tags": node["domain_tags"],
            "effective_assumptions": st.get("effective_assumptions", node.get("assumptions", [])),
            "summary": node["statement"][:280],
            "relevance_score": round(score, 4),
        }
        if node["kind"] == "negative_result" and "failure_context" in node:
            entry["failure_context"] = node["failure_context"]
        cost = _approx_tokens(entry)
        if max_tokens is not None and results and used_tokens + cost > max_tokens:
            break
        results.append(entry)
        used_tokens += cost
    return results


def check_contradictions(
    snapshot: RepoSnapshot,
    graph_state: dict[str, Any],
    *,
    statement: str,
    assumptions: list[str] | None = None,
    domains: list[str] | None = None,
    verification_contract: dict[str, Any] | None = None,
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Detect potential empirical or predicate conflicts against verified nodes."""
    candidates = search_memory(
        snapshot,
        graph_state,
        query=statement + " " + " ".join(assumptions or []),
        domains=domains,
        include_dead_ends=True,
        limit=25,
    )
    prop_preds = (verification_contract or {}).get("predicates") or []
    prop_by_metric = {p["metric"]: p for p in prop_preds}

    conflicts: list[dict[str, Any]] = []
    for item in candidates:
        nid = item["node_id"]
        node = snapshot.nodes[nid]
        reasons: list[str] = []

        # 1. Direct predicate direction opposition on shared metric
        node_preds = (node.get("verification_contract") or {}).get("predicates") or []
        for np in node_preds:
            pp = prop_by_metric.get(np["metric"])
            if pp is None:
                continue
            op_pair = {pp["op"], np["op"]}
            if (
                (pp["op"] == "==" and np["op"] == "==" and pp["value"] != np["value"])
                or (pp["op"] == "==" and np["op"] == "!=" and pp["value"] == np["value"])
                or (op_pair <= {"<", "<=", ">", ">="} and (pp["op"][0] != np["op"][0]))
            ):
                reasons.append(
                    f"Opposing predicate on metric {np['metric']!r}: proposed "
                    f"{pp['op']} {pp['value']!r} vs existing {np['op']} {np['value']!r}"
                )

        # 2. Matching confirmed/unblocked negative_result warns of known failure mode
        if node["kind"] == "negative_result" and item["status"] in {"confirmed_dead_end", "unblocked"}:
            fc = node.get("failure_context") or {}
            reasons.append(
                f"Overlaps with {item['status']} negative_result: {fc.get('failure_mode', '')[:160]}"
            )

        # 3. Lexical polarity cue against corroborated claim
        if not reasons and item["status"] in {"corroborated", "reproducible"} and item["relevance_score"] >= 0.8:
            neg_cues = {"cannot", "fails", "diverges", "impossible", "never", "false", "refutes"}
            q_toks = set(_tokenize(statement))
            n_toks = set(_tokenize(node["statement"]))
            if bool(q_toks & neg_cues) != bool(n_toks & neg_cues):
                reasons.append("Opposite polarity terms against verified high-overlap node")

        if reasons:
            conflicts.append(
                {
                    "node_id": nid,
                    "title": node["title"],
                    "branch": node["branch"],
                    "status": item["status"],
                    "confidence": item["confidence"],
                    "conflict_rationale": "; ".join(reasons),
                }
            )
            if len(conflicts) >= limit:
                break
    return conflicts


def preflight_check(
    snapshot: RepoSnapshot,
    graph_state: dict[str, Any],
    *,
    hypothesis: str,
    method_plan: str,
    domains: list[str] | None = None,
    branch: str | None = None,
    max_tokens: int = 1500,
) -> dict[str, Any]:
    """Single-round-trip 'Before You Run' composite check (RFC-001 §6 Tool 1)."""
    combined_query = f"{hypothesis} {method_plan}".strip()
    dead_budget = int(max_tokens * 0.40)
    base_budget = int(max_tokens * 0.30)

    dead_matches = search_memory(
        snapshot,
        graph_state,
        query=combined_query,
        kinds=["negative_result"],
        domains=domains,
        branch=branch,
        include_dead_ends=True,
        limit=6,
        max_tokens=dead_budget,
    )
    dead_ends_to_avoid = [
        {
            "node_id": m["node_id"],
            "title": m["title"],
            "status": m["status"],
            "failure_mode": (m.get("failure_context") or {}).get("failure_mode", ""),
            "blocking_assumptions": (m.get("failure_context") or {}).get("blocking_assumptions", []),
        }
        for m in dead_matches
    ]

    base_matches = search_memory(
        snapshot,
        graph_state,
        query=combined_query,
        kinds=["claim"],
        domains=domains,
        branch=branch,
        include_dead_ends=False,
        limit=5,
        max_tokens=base_budget,
    )
    receipts_by_node: dict[str, dict[str, Any]] = {}
    for rid in sorted(snapshot.receipts):
        rec = snapshot.receipts[rid]
        if rec["target_id"].startswith("node_") and rec["passed"]:
            receipts_by_node[rec["target_id"]] = rec.get("measured_metrics", {})

    baselines = [
        {
            "node_id": m["node_id"],
            "title": m["title"],
            "status": m["status"],
            "confidence": m["confidence"],
            "effective_assumptions": m["effective_assumptions"],
            "key_metrics": receipts_by_node.get(m["node_id"], {}),
        }
        for m in base_matches
    ]

    contradictions = check_contradictions(
        snapshot,
        graph_state,
        statement=combined_query,
        domains=domains,
        limit=4,
    )

    recently_unblocked = [
        u
        for u in graph_state.get("unblocked", [])
        if not domains
        or (set(domains) & set(snapshot.nodes.get(u["dead_end_id"], {}).get("domain_tags", [])))
    ][:5]

    return {
        "dead_ends_to_avoid": dead_ends_to_avoid,
        "baselines": baselines,
        "potential_contradictions": contradictions,
        "recently_unblocked": recently_unblocked,
        "budget_tokens": max_tokens,
    }
