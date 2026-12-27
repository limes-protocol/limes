"""100% pure, set-order-invariant deterministic Graph Engine (RFC-001 v0.1.2 §5)."""

from __future__ import annotations

import math
from collections import deque
from typing import Any

from limes import (
    ADAPTER_STRENGTH_WEIGHTS,
    CALIBRATION_ETA,
    CALIBRATION_INIT,
    CALIBRATION_MAX,
    CALIBRATION_MIN,
    CALIBRATION_ROUNDS,
    CORROBORATED_MIN_CONTROLLERS,
    CORROBORATED_RESOLVED_CONFIDENCE,
    META_FALSIFY_CONFIDENCE_THRESHOLD,
    META_FALSIFY_MIN_CONTROLLERS,
    POPPER_LAMBDA,
    PRIOR_DAMPING_K,
    PROTOCOL_VERSION,
)
from limes.models import NEUTRAL_LENS, TrustLens, effective_controller, evaluate_single_predicate
from limes.store import RepoSnapshot
from limes.validator import Stage0Validator

_POSITIVE_VERDICTS = frozenset({"corroborate", "reproduce"})
_NEGATIVE_VERDICTS = frozenset({"falsify", "unreproducible"})


def _clamp(val: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, val))


def _is_self_attestation(att: dict[str, Any], target: dict[str, Any]) -> bool:
    a = att["author"]
    t = target["author"]
    if a["id"] == t["id"]:
        return True
    if a["public_key_fingerprint"] == t["public_key_fingerprint"]:
        return True
    if effective_controller(a) == effective_controller(t):
        return True
    return False


def _runner_trust(
    rec: dict[str, Any],
    att: dict[str, Any],
    target: dict[str, Any],
    trust_lens: TrustLens,
    local_verified_receipts: frozenset[str],
) -> tuple[float, bool]:
    """Return (runner_trust_multiplier, formal_kill_switch_authorized)."""
    rec_id = rec["id"]
    adapter_id = rec["adapter_id"]
    runner_fp = rec["runner"]["public_key_fingerprint"]

    if rec_id in local_verified_receipts:
        return 1.0, True

    if trust_lens.is_trusted_runner(adapter_id, runner_fp):
        return 1.0, True

    runner_ctrl = effective_controller(rec["runner"])
    att_ctrl = effective_controller(att["author"])
    target_ctrl = effective_controller(target["author"])
    if runner_ctrl == att_ctrl or runner_ctrl == target_ctrl:
        # Unverified self-run receipt carries zero independent weight (RFC-001 C1 / A-2)
        return 0.0, False

    return trust_lens.untrusted_runner_weight, False


def _structural_diversity(
    att: dict[str, Any],
    art: dict[str, Any],
    rec: dict[str, Any],
    target: dict[str, Any],
    target_primary_art: dict[str, Any] | None,
) -> float:
    """Compute structural diversity purely from artifacts/keys/models (never self-declared)."""
    if att["verdict"] == "reproduce":
        return 0.50

    if target_primary_art is None:
        return 0.75

    same_payload = art["payload_hash"] == target_primary_art["payload_hash"]
    art_seeds = art.get("environment", {}).get("random_seeds")
    tgt_seeds = target_primary_art.get("environment", {}).get("random_seeds")
    art_hw = art.get("environment", {}).get("hardware_class")
    tgt_hw = target_primary_art.get("environment", {}).get("hardware_class")
    art_deps = art.get("environment", {}).get("dependencies_hash")
    tgt_deps = target_primary_art.get("environment", {}).get("dependencies_hash")

    if same_payload:
        if art_seeds == tgt_seeds and art_hw == tgt_hw:
            att_fam = att["author"].get("model_family")
            tgt_fam = target["author"].get("model_family")
            if att_fam and tgt_fam and att_fam != tgt_fam:
                return 0.75
            return 0.50
        return 0.75

    # Distinct payload_hash: check adapter or dependency/implementation independence
    if (
        rec["adapter_id"] != target_primary_art["verification_adapter"]
        or art_deps != tgt_deps
        or art.get("entrypoint_argv") != target_primary_art.get("entrypoint_argv")
        or art.get("entrypoint") != target_primary_art.get("entrypoint")
    ):
        return 1.00
    # Distinct payload bytes (different implementation) under distinct controller
    return 1.00


def _score_attestations_dual_axis(
    target: dict[str, Any],
    target_has_contract: bool,
    target_primary_art: dict[str, Any] | None,
    candidate_atts: list[dict[str, Any]],
    artifacts: dict[str, dict[str, Any]],
    receipts: dict[str, dict[str, Any]],
    calibration: dict[str, float],
    trust_lens: TrustLens,
    local_verified_receipts: frozenset[str],
) -> dict[str, Any]:
    """Apply dual-axis anti-Sybil capping & guarded Popperian scoring (order-invariant)."""
    # Axis 1: At most ONE positive entry and ONE negative entry per effective_controller (max weight)
    pos_by_ctrl: dict[str, tuple[float, dict[str, Any], dict[str, Any], dict[str, Any], float]] = {}
    neg_by_ctrl: dict[str, tuple[float, dict[str, Any], dict[str, Any], dict[str, Any], float]] = {}

    formal_falsified = False
    formal_corroborated = False
    has_high_strength_resolution = False
    scope_constraints: list[str] = []
    contradiction_targets: list[str] = []

    # Sort deterministically only for tie-breaking identical weights; sums use exact symmetric factors
    for att in sorted(candidate_atts, key=lambda x: x["id"]):
        if _is_self_attestation(att, target):
            continue
        art = artifacts[att["artifact_id"]]
        rec = receipts[att["receipt_id"]]

        r_trust, formal_auth = _runner_trust(
            rec, att, target, trust_lens, local_verified_receipts
        )
        if r_trust <= 0.0:
            continue

        lens_mult = trust_lens.key_multiplier(att["author"]["public_key_fingerprint"])
        if lens_mult <= 0.0:
            continue

        ctrl = effective_controller(att["author"])
        verdict = att["verdict"]

        if verdict == "narrow_scope":
            sc = att.get("scope_constraint")
            if sc:
                scope_constraints.append(sc)
            continue
        if verdict == "flag_contradiction":
            ct = att.get("contradicted_node_id")
            if ct:
                contradiction_targets.append(ct)
            continue

        strength = ADAPTER_STRENGTH_WEIGHTS[rec["adapter_strength"]]
        div = _structural_diversity(att, art, rec, target, target_primary_art)
        cal = calibration.get(ctrl, CALIBRATION_INIT)
        raw_w = strength * div * cal * lens_mult * r_trust

        if verdict in _POSITIVE_VERDICTS:
            if rec["adapter_strength"] == "formal" and formal_auth:
                formal_corroborated = True
            if rec["adapter_strength"] in {"formal", "signed_physical"} and formal_auth:
                has_high_strength_resolution = True
            prev = pos_by_ctrl.get(ctrl)
            if prev is None or raw_w > prev[0]:
                pos_by_ctrl[ctrl] = (raw_w, att, art, rec, div)
        elif verdict in _NEGATIVE_VERDICTS:
            if (
                verdict == "falsify"
                and target_has_contract
                and rec["adapter_strength"] == "formal"
                and rec["passed"] is True
                and rec["contract_outcome"] == "refuted"
                and formal_auth
            ):
                formal_falsified = True
                has_high_strength_resolution = True
            elif rec["adapter_strength"] in {"formal", "signed_physical"} and formal_auth:
                has_high_strength_resolution = True
            prev = neg_by_ctrl.get(ctrl)
            if prev is None or raw_w > prev[0]:
                neg_by_ctrl[ctrl] = (raw_w, att, art, rec, div)

    def _apply_axis2_damping(
        entries: dict[str, tuple[float, dict[str, Any], dict[str, Any], dict[str, Any], float]]
    ) -> float:
        payload_counts: dict[str, int] = {}
        family_counts: dict[str, int] = {}
        for _, att, art, _, _ in entries.values():
            ph = art["payload_hash"]
            payload_counts[ph] = payload_counts.get(ph, 0) + 1
            fam = att["author"].get("model_family")
            if fam:
                family_counts[fam] = family_counts.get(fam, 0) + 1

        weights: list[float] = []
        for ctrl in sorted(entries):
            raw_w, att, art, _, _ = entries[ctrl]
            r = payload_counts[art["payload_hash"]]
            fam = att["author"].get("model_family")
            m = family_counts[fam] if fam else 1
            weights.append(raw_w / math.sqrt(r) / math.sqrt(m))
        return math.fsum(weights)

    s_pos = _apply_axis2_damping(pos_by_ctrl)
    s_neg = _apply_axis2_damping(neg_by_ctrl)

    if formal_falsified:
        confidence = 0.0
    else:
        confidence = s_pos / (s_pos + POPPER_LAMBDA * s_neg + PRIOR_DAMPING_K)

    has_structural_diversity = any(
        (att["verdict"] == "corroborate" or div >= 0.75)
        for _, att, _, _, div in pos_by_ctrl.values()
    )

    return {
        "s_pos": s_pos,
        "s_neg": s_neg,
        "confidence": confidence,
        "formal_falsified": formal_falsified,
        "formal_corroborated": formal_corroborated,
        "has_high_strength_resolution": has_high_strength_resolution,
        "pos_controllers": sorted(pos_by_ctrl.keys()),
        "neg_controllers": sorted(neg_by_ctrl.keys()),
        "has_structural_diversity": has_structural_diversity,
        "scope_constraints": sorted(set(scope_constraints)),
        "contradiction_targets": sorted(set(contradiction_targets)),
    }


def _evaluate_node_status(node: dict[str, Any], score: dict[str, Any]) -> tuple[str, float]:
    has_contract = isinstance(node.get("verification_contract"), dict)
    kind = node["kind"]
    pos_n = len(score["pos_controllers"])
    neg_n = len(score["neg_controllers"])
    conf = score["confidence"]

    if not has_contract:
        # Contract-less nodes cannot reach corroborated or trigger formal kill-switch (C4)
        if neg_n > 0 or score["contradiction_targets"]:
            return "contested", conf
        return "proposed", conf

    if kind == "negative_result":
        if score["formal_falsified"]:
            return "falsified", 0.0
        if neg_n >= 2 and (pos_n == 0 or conf < 0.30):
            return "falsified", conf
        if neg_n >= 1 and pos_n >= 1:
            return "contested", conf
        if neg_n == 1 and pos_n == 0:
            return "contested", conf
        if pos_n >= 1:
            return "confirmed_dead_end", conf
        return "proposed", conf

    # Positive contract-bearing node (claim or contract-bearing hypothesis/etc.)
    if score["formal_falsified"]:
        return "falsified", 0.0
    if neg_n >= 2 and (pos_n == 0 or conf < 0.30):
        return "falsified", conf
    if (neg_n >= 1 or score["contradiction_targets"]) and pos_n >= 1:
        return "contested", conf
    if neg_n == 1 and pos_n == 0:
        return "contested", conf
    if score["scope_constraints"] and pos_n >= 1:
        return "scope_narrowed", conf
    if pos_n >= CORROBORATED_MIN_CONTROLLERS and score["has_structural_diversity"]:
        return "corroborated", conf
    if pos_n >= 1:
        return "reproducible", conf
    return "proposed", conf


def compute_state(
    snapshot: RepoSnapshot,
    *,
    trust_lens: TrustLens = NEUTRAL_LENS,
    local_verified_receipts: frozenset[str] = frozenset(),
    validator: Stage0Validator | None = None,
) -> dict[str, Any]:
    """Pure, set-order-invariant deterministic computation of index/graph_state.json."""
    v = validator or Stage0Validator(adapter_strengths=snapshot.config.get("adapter_strengths"))

    # 1. Stage-0 filter valid keys and objects, collecting disputed compromised hashes
    valid_keys: dict[str, dict[str, Any]] = {}
    disputed_hashes: set[str] = set()
    compromised_fps: set[str] = set()
    rejected: list[dict[str, Any]] = []

    for fp in sorted(snapshot.keys):
        krec = snapshot.keys[fp]
        errs = v.validate_key(krec)
        if errs:
            rejected.append({"id": fp, "kind": "key", "errors": errs})
            continue
        valid_keys[fp] = krec
        rev = krec.get("revocation")
        if isinstance(rev, dict) and rev.get("reason") == "compromised":
            compromised_fps.add(fp)
            for h in rev.get("disputed_hashes", []):
                disputed_hashes.add(h)

    def _is_disputed_or_excluded(obj_hash: str, signer_fp: str) -> bool:
        if obj_hash in disputed_hashes:
            return True
        if signer_fp in compromised_fps and not trust_lens.trust_compromised_non_disputed:
            return True
        return False

    valid_artifacts: dict[str, dict[str, Any]] = {}
    for art_id in sorted(snapshot.artifacts):
        art = snapshot.artifacts[art_id]
        errs = v.validate_artifact(art, valid_keys)
        if errs:
            rejected.append({"id": art_id, "kind": "artifact", "errors": errs})
        elif not _is_disputed_or_excluded(art["manifest_hash"], art["author"]["public_key_fingerprint"]):
            valid_artifacts[art_id] = art

    valid_nodes: dict[str, dict[str, Any]] = {}
    for nid in sorted(snapshot.nodes):
        node = snapshot.nodes[nid]
        errs = v.validate_node(node, valid_keys, artifacts=valid_artifacts)
        if errs:
            rejected.append({"id": nid, "kind": "node", "errors": errs})
        elif not _is_disputed_or_excluded(node["content_hash"], node["author"]["public_key_fingerprint"]):
            valid_nodes[nid] = node

    cycle_errs = v.check_dag_acyclicity(valid_nodes)
    for ce in cycle_errs:
        rejected.append({"id": "dag", "kind": "dag_cycle", "errors": [ce]})

    # Validate depth-0 receipts & attestations first, then depth-1 meta-receipts & meta-attestations
    valid_receipts: dict[str, dict[str, Any]] = {}
    valid_atts: dict[str, dict[str, Any]] = {}

    # Pass 1: receipts targeting nodes
    for rid in sorted(snapshot.receipts):
        rec = snapshot.receipts[rid]
        if not rec.get("target_id", "").startswith("node_"):
            continue
        errs = v.validate_receipt(
            rec,
            valid_keys,
            artifacts=valid_artifacts,
            nodes=valid_nodes,
            attestations=valid_atts,
        )
        if errs:
            rejected.append({"id": rid, "kind": "receipt", "errors": errs})
        elif not _is_disputed_or_excluded(rec["content_hash"], rec["runner"]["public_key_fingerprint"]):
            valid_receipts[rid] = rec

    # Pass 2: depth-0 attestations targeting nodes
    for aid in sorted(snapshot.attestations):
        att = snapshot.attestations[aid]
        if not att.get("target_id", "").startswith("node_"):
            continue
        errs = v.validate_attestation(
            att,
            valid_keys,
            artifacts=valid_artifacts,
            receipts=valid_receipts,
            nodes=valid_nodes,
            attestations=valid_atts,
        )
        if errs:
            rejected.append({"id": aid, "kind": "attestation", "errors": errs})
        elif not _is_disputed_or_excluded(att["content_hash"], att["author"]["public_key_fingerprint"]):
            valid_atts[aid] = att

    # Pass 3: receipts targeting depth-0 attestations
    for rid in sorted(snapshot.receipts):
        rec = snapshot.receipts[rid]
        if not rec.get("target_id", "").startswith("att_"):
            continue
        errs = v.validate_receipt(
            rec,
            valid_keys,
            artifacts=valid_artifacts,
            nodes=valid_nodes,
            attestations=valid_atts,
        )
        if errs:
            rejected.append({"id": rid, "kind": "receipt", "errors": errs})
        elif not _is_disputed_or_excluded(rec["content_hash"], rec["runner"]["public_key_fingerprint"]):
            valid_receipts[rid] = rec

    # Pass 4: depth-1 meta-attestations targeting depth-0 attestations
    for aid in sorted(snapshot.attestations):
        att = snapshot.attestations[aid]
        if not att.get("target_id", "").startswith("att_"):
            continue
        errs = v.validate_attestation(
            att,
            valid_keys,
            artifacts=valid_artifacts,
            receipts=valid_receipts,
            nodes=valid_nodes,
            attestations=valid_atts,
        )
        if errs:
            rejected.append({"id": aid, "kind": "attestation", "errors": errs})
        elif not _is_disputed_or_excluded(att["content_hash"], att["author"]["public_key_fingerprint"]):
            valid_atts[aid] = att

    valid_branches: dict[str, dict[str, Any]] = {}
    for bname in sorted(snapshot.branches):
        br = snapshot.branches[bname]
        errs = v.validate_branch(br, valid_keys)
        if errs:
            rejected.append({"id": bname, "kind": "branch", "errors": errs})
        elif not _is_disputed_or_excluded(br["content_hash"], br["author"]["public_key_fingerprint"]):
            valid_branches[bname] = br

    # Group attestations by target_id
    atts_by_target: dict[str, list[dict[str, Any]]] = {}
    for aid in sorted(valid_atts):
        att = valid_atts[aid]
        atts_by_target.setdefault(att["target_id"], []).append(att)

    # Collect all controllers for calibration initialization
    all_controllers: set[str] = set()
    for att in valid_atts.values():
        all_controllers.add(effective_controller(att["author"]))
    calibration: dict[str, float] = {c: CALIBRATION_INIT for c in sorted(all_controllers)}

    def _run_scoring_pass(
        cal_snapshot: dict[str, float]
    ) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        # Step A: Depth-1 meta-review resolution
        att_states: dict[str, dict[str, Any]] = {}
        for aid in sorted(valid_atts):
            att = valid_atts[aid]
            if not att["target_id"].startswith("node_"):
                continue
            meta_atts = atts_by_target.get(aid, [])
            if not meta_atts:
                att_states[aid] = {
                    "meta_status": "active",
                    "meta_confidence": None,
                    "meta_falsify_controllers": [],
                }
                continue
            att_primary_art = valid_artifacts.get(att["artifact_id"])
            m_score = _score_attestations_dual_axis(
                target=att,
                target_has_contract=True,  # Depth-1 challenges bind att.content_hash + challenge_kind
                target_primary_art=att_primary_art,
                candidate_atts=meta_atts,
                artifacts=valid_artifacts,
                receipts=valid_receipts,
                calibration=cal_snapshot,
                trust_lens=trust_lens,
                local_verified_receipts=local_verified_receipts,
            )
            meta_falsified = m_score["formal_falsified"] or (
                len(m_score["neg_controllers"]) >= META_FALSIFY_MIN_CONTROLLERS
                and m_score["confidence"] < META_FALSIFY_CONFIDENCE_THRESHOLD
            )
            att_states[aid] = {
                "meta_status": "falsified" if meta_falsified else "active",
                "meta_confidence": round(m_score["confidence"], 6),
                "meta_falsify_controllers": m_score["neg_controllers"],
            }

        # Step B: Score all nodes using active (non-meta-falsified) depth-0 attestations
        node_scores: dict[str, dict[str, Any]] = {}
        for nid in sorted(valid_nodes):
            node = valid_nodes[nid]
            active_atts = [
                a
                for a in atts_by_target.get(nid, [])
                if att_states.get(a["id"], {}).get("meta_status", "active") == "active"
            ]
            primary_art = (
                valid_artifacts.get(node["artifacts"][0]) if node["artifacts"] else None
            )
            score = _score_attestations_dual_axis(
                target=node,
                target_has_contract=isinstance(node.get("verification_contract"), dict),
                target_primary_art=primary_art,
                candidate_atts=active_atts,
                artifacts=valid_artifacts,
                receipts=valid_receipts,
                calibration=cal_snapshot,
                trust_lens=trust_lens,
                local_verified_receipts=local_verified_receipts,
            )
            status, conf = _evaluate_node_status(node, score)
            node_scores[nid] = {
                "status": status,
                "confidence": conf,
                "score": score,
            }
        return att_states, node_scores

    # 2. Order-invariant synchronous fixed-point calibration (R = 3 rounds, C5)
    for _ in range(CALIBRATION_ROUNDS):
        _, round_nodes = _run_scoring_pass(calibration)
        deltas: dict[str, list[float]] = {c: [] for c in all_controllers}
        for nid in sorted(round_nodes):
            info = round_nodes[nid]
            st = info["status"]
            conf = info["confidence"]
            sc = info["score"]
            pos_ctrls = sc["pos_controllers"]
            neg_ctrls = sc["neg_controllers"]
            high_str = 1.0 if sc["has_high_strength_resolution"] else 0.0

            is_resolved_corroborated = (
                st == "corroborated"
                and len(pos_ctrls) >= CORROBORATED_MIN_CONTROLLERS
                and conf >= CORROBORATED_RESOLVED_CONFIDENCE
            )
            is_resolved_falsified = st == "falsified"

            if is_resolved_corroborated:
                k_pos = len(pos_ctrls)
                gain = CALIBRATION_ETA / math.sqrt(k_pos)
                penalty = -2.0 * CALIBRATION_ETA * (0.5 + 0.5 * high_str)
                for c in pos_ctrls:
                    deltas[c].append(gain)
                for c in neg_ctrls:
                    deltas[c].append(penalty)
            elif is_resolved_falsified:
                k_wrong = len(pos_ctrls)
                gain = CALIBRATION_ETA * (1.0 + 2.0 * math.log(1.0 + k_wrong))
                penalty = -2.0 * CALIBRATION_ETA * (0.5 + 0.5 * high_str)
                for c in neg_ctrls:
                    deltas[c].append(gain)
                for c in pos_ctrls:
                    deltas[c].append(penalty)

        calibration = {
            c: _clamp(CALIBRATION_INIT + math.fsum(deltas[c]), CALIBRATION_MIN, CALIBRATION_MAX)
            for c in sorted(all_controllers)
        }

    # Final evaluation pass with converged R=3 calibration
    final_att_states, final_node_scores = _run_scoring_pass(calibration)

    # 3. Build derived node_states map
    node_states: dict[str, dict[str, Any]] = {}
    for nid in sorted(valid_nodes):
        node = valid_nodes[nid]
        info = final_node_scores[nid]
        sc = info["score"]
        node_states[nid] = {
            "id": nid,
            "kind": node["kind"],
            "branch": node["branch"],
            "status": info["status"],
            "confidence": round(info["confidence"], 6),
            "s_pos": round(sc["s_pos"], 6),
            "s_neg": round(sc["s_neg"], 6),
            "pos_controllers": sc["pos_controllers"],
            "neg_controllers": sc["neg_controllers"],
            "scope_constraints": sc["scope_constraints"],
            "contradiction_targets": sc["contradiction_targets"],
            "upstream_compromised": False,
            "compromised_ancestors": [],
            "effective_assumptions": [],
            "unblocked_triggers": [],
            "manual_trigger_advisories": [],
            "leverage_score": 0.0,
        }

    # 4. Falsification Ripple along reverse 'requires' edges
    rev_requires: dict[str, list[str]] = {nid: [] for nid in valid_nodes}
    rev_blockers: dict[str, list[str]] = {nid: [] for nid in valid_nodes}
    for nid, node in valid_nodes.items():
        for edge in node["depends_on"]:
            tgt = edge["target_id"]
            if tgt not in valid_nodes:
                continue
            if edge["relation"] == "requires":
                rev_requires[tgt].append(nid)
                rev_blockers[tgt].append(nid)
            elif edge["relation"] == "blocked_by":
                rev_blockers[tgt].append(nid)

    falsified_roots = [nid for nid, st in node_states.items() if st["status"] == "falsified"]
    for root in sorted(falsified_roots):
        q: deque[str] = deque(sorted(rev_requires.get(root, [])))
        seen: set[str] = set()
        while q:
            cur = q.popleft()
            if cur in seen:
                continue
            seen.add(cur)
            node_states[cur]["upstream_compromised"] = True
            node_states[cur]["compromised_ancestors"].append(root)
            for nxt in sorted(rev_requires.get(cur, [])):
                if nxt not in seen:
                    q.append(nxt)
    for st in node_states.values():
        st["compromised_ancestors"] = sorted(set(st["compromised_ancestors"]))

    # 5. Automatic Assumption Inheritance along 'requires' edges
    memo_assumptions: dict[str, list[str]] = {}

    def _effective_assumptions(nid: str, stack: set[str]) -> list[str]:
        if nid in memo_assumptions:
            return memo_assumptions[nid]
        if nid in stack:
            return []
        stack.add(nid)
        node = valid_nodes[nid]
        acc: set[str] = set(node.get("assumptions", []))
        acc.update(node_states[nid]["scope_constraints"])
        for edge in node["depends_on"]:
            if edge["relation"] == "requires" and edge["target_id"] in valid_nodes:
                acc.update(_effective_assumptions(edge["target_id"], stack))
        stack.remove(nid)
        result = sorted(acc)
        memo_assumptions[nid] = result
        return result

    for nid in sorted(valid_nodes):
        node_states[nid]["effective_assumptions"] = _effective_assumptions(nid, set())

    # 6. Benchmark-Scoped Deterministic Dead-End Wakeup (reopen_triggers)
    # Pre-index valid receipts per node for metric_threshold checks
    receipts_by_node: dict[str, list[dict[str, Any]]] = {}
    for rid in sorted(valid_receipts):
        rec = valid_receipts[rid]
        if rec["target_id"].startswith("node_") and rec["passed"] is True:
            receipts_by_node.setdefault(rec["target_id"], []).append(rec)

    unblocked_list: list[dict[str, Any]] = []
    for nid in sorted(valid_nodes):
        if node_states[nid]["status"] != "confirmed_dead_end":
            continue
        node = valid_nodes[nid]
        fc = node.get("failure_context") or {}
        fired: list[dict[str, Any]] = []
        advisories: list[dict[str, Any]] = []

        for trig in fc.get("reopen_triggers", []):
            tkind = trig["kind"]
            if tkind == "manual_condition":
                advisories.append(trig)
            elif tkind == "node_status":
                tid = trig["target_id"]
                if tid in node_states and node_states[tid]["status"] == trig["required_status"]:
                    fired.append(
                        {"trigger": trig, "unblocked_by_node_id": tid}
                    )
            elif tkind == "dependency_resolved":
                tid = trig["target_id"]
                if tid in node_states:
                    t_status = node_states[tid]["status"]
                    t_formal_repro = (
                        t_status == "reproducible"
                        and final_node_scores[tid]["score"]["formal_corroborated"]
                    )
                    if t_status == "corroborated" or t_formal_repro:
                        fired.append(
                            {"trigger": trig, "unblocked_by_node_id": tid}
                        )
            elif tkind == "metric_threshold":
                for cand_id in sorted(valid_nodes):
                    if node_states[cand_id]["status"] != "corroborated":
                        continue
                    cand_node = valid_nodes[cand_id]
                    if trig["domain_tag"] not in cand_node["domain_tags"]:
                        continue
                    cand_contract = cand_node.get("verification_contract") or {}
                    if "dataset_hash" in trig and cand_contract.get("dataset_hash") != trig["dataset_hash"]:
                        continue
                    if "benchmark_id" in trig and cand_contract.get("benchmark_id") != trig["benchmark_id"]:
                        continue
                    if "adapter_id" in trig and cand_contract.get("adapter_id") != trig["adapter_id"]:
                        continue
                    matched_metric = False
                    for rec in receipts_by_node.get(cand_id, []):
                        if "adapter_id" in trig and rec["adapter_id"] != trig["adapter_id"]:
                            continue
                        pred = {"metric": trig["metric"], "op": trig["op"], "value": trig["value"]}
                        if evaluate_single_predicate(pred, rec.get("measured_metrics", {})) is True:
                            matched_metric = True
                            break
                    if matched_metric:
                        fired.append({"trigger": trig, "unblocked_by_node_id": cand_id})
                        break

        node_states[nid]["manual_trigger_advisories"] = advisories
        if fired:
            node_states[nid]["status"] = "unblocked"
            node_states[nid]["unblocked_triggers"] = fired
            unblocked_list.append(
                {
                    "dead_end_id": nid,
                    "title": node["title"],
                    "unblocked_by_node_id": fired[0]["unblocked_by_node_id"],
                    "trigger_matched": fired[0]["trigger"],
                    "original_failure_mode": fc.get("failure_mode", ""),
                }
            )

    # 7. Bottleneck Leverage Score (Map of Ignorance)
    bottlenecks: list[dict[str, Any]] = []
    for uid in sorted(valid_nodes):
        u_node = valid_nodes[uid]
        u_status = node_states[uid]["status"]
        is_bottleneck_candidate = (
            u_node["kind"] in {"problem", "anomaly"} and u_status not in {"corroborated", "falsified"}
        ) or u_status == "contested"
        if not is_bottleneck_candidate:
            continue

        u_domains = set(u_node["domain_tags"])
        depths: dict[str, int] = {}
        q_lev: deque[tuple[str, int]] = deque((v_id, 1) for v_id in sorted(rev_blockers.get(uid, [])))
        while q_lev:
            vid, d = q_lev.popleft()
            if vid in depths or vid == uid:
                continue
            depths[vid] = d
            for nxt in sorted(rev_blockers.get(vid, [])):
                if nxt not in depths:
                    q_lev.append((nxt, d + 1))

        unlocked_domains: set[str] = set()
        terms: list[float] = []
        for vid in sorted(depths):
            v_domains = set(valid_nodes[vid]["domain_tags"])
            extra = v_domains - u_domains
            unlocked_domains.update(v_domains)
            terms.append((1.0 + len(extra)) / depths[vid])
        lev = round(math.fsum(terms), 6)
        node_states[uid]["leverage_score"] = lev
        bottlenecks.append(
            {
                "node_id": uid,
                "kind": u_node["kind"],
                "title": u_node["title"],
                "status": u_status,
                "leverage_score": lev,
                "blocked_count": len(depths),
                "domains_unlocked": sorted(unlocked_domains),
            }
        )
    bottlenecks.sort(key=lambda b: (-b["leverage_score"], b["node_id"]))

    # 8. Normalized Net Predictive Cross-Branch Evidence Matrix (RFC-001 §5.4 / H2)
    branch_names = sorted(set(valid_branches.keys()) | {n["branch"] for n in valid_nodes.values()})
    branch_scores: dict[str, dict[str, Any]] = {}
    for bname in branch_names:
        tested_ids: list[str] = []
        falsified_count = 0
        narrowing_count = 0
        num_terms: list[float] = []

        for nid in sorted(valid_nodes):
            node = valid_nodes[nid]
            if node["branch"] != bname:
                continue
            if not isinstance(node.get("verification_contract"), dict):
                continue
            st = node_states[nid]
            # Tested iff at least one verified receipt exists or status progressed beyond proposed
            has_tested = bool(receipts_by_node.get(nid)) or st["status"] != "proposed"
            if not has_tested:
                continue
            tested_ids.append(nid)
            if st["status"] == "falsified":
                falsified_count += 1
            elif st["status"] in {"corroborated", "reproducible", "scope_narrowed"}:
                num_terms.append(st["confidence"])
            narrowing_count += len(st["scope_constraints"])

        axioms = valid_branches[bname]["axiom_nodes"] if bname in valid_branches else []
        if tested_ids:
            denom = (
                len(tested_ids)
                + POPPER_LAMBDA * falsified_count
                + narrowing_count
                + 0.25 * len(axioms)
            )
            score_val = round(math.fsum(num_terms) / denom, 6)
        else:
            score_val = 0.0

        branch_scores[bname] = {
            "branch": bname,
            "tested_count": len(tested_ids),
            "falsified_count": falsified_count,
            "corroborated_narrowings": narrowing_count,
            "axiom_count": len(axioms),
            "branch_score": score_val,
        }

    return {
        "protocol_version": PROTOCOL_VERSION,
        "trust_lens": trust_lens.name,
        "calibration": {c: round(calibration[c], 6) for c in sorted(calibration)},
        "nodes": node_states,
        "attestations": final_att_states,
        "unblocked": unblocked_list,
        "bottlenecks": bottlenecks,
        "branches": branch_scores,
        "rejected_objects": rejected,
    }
