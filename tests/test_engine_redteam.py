"""Executable Red-Team & Pure-Function Test Suite for Limes Graph Engine (RFC-001 v0.1.2)."""

from __future__ import annotations

import random
from pathlib import Path

from limes.crypto import build_key_record, generate_ed25519_keypair
from limes.engine import compute_state
from limes.models import (
    TrustLens,
    author_from_key_record,
    build_artifact,
    build_attestation,
    build_branch,
    build_node,
    build_receipt,
    effective_controller,
    target_contract_hash,
)
from limes.store import LimesStore, RepoSnapshot


def _mk_actor(store: LimesStore, owner_id: str, actor_type: str = "human", **kw):
    priv, _, fp = generate_ed25519_keypair()
    krec = build_key_record(priv, owner_id=owner_id, actor_type=actor_type, **kw)
    store.save_key(krec)
    return priv, krec, author_from_key_record(krec), fp


def _mk_code_artifact(store: LimesStore, priv, author, content: bytes, adapter="sandbox_exec_v1", seeds=None):
    ph, uri, sz = store.cas.put_bytes(content)
    art = build_artifact(
        priv,
        payload_hash=ph,
        kind="code_experiment" if adapter != "formal_checker_v1" else "formal_proof",
        uri=uri,
        size_bytes=sz,
        verification_adapter=adapter,
        environment={"runtime": "python:3.14", "deterministic": True, "random_seeds": seeds or [1]},
        entrypoint_argv=["python3", "run.py"] if adapter != "formal_checker_v1" else None,
        entrypoint="Theorem.main" if adapter == "formal_checker_v1" else None,
        license_id="Apache-2.0",
        author=author,
    )
    store.save_artifact(art)
    return art


def test_c1_forged_self_signed_formal_receipt_cannot_nuke_node(tmp_path: Path) -> None:
    """Red-Team C1: Mallory hand-crafts a formal refuted receipt signed by herself -> MUST NOT kill node."""
    store = LimesStore(tmp_path)
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_b, _, auth_b, _ = _mk_actor(store, "human:bob")
    priv_c, _, auth_c, _ = _mk_actor(store, "human:carol")
    priv_m, _, auth_m, _ = _mk_actor(store, "human:mallory")
    priv_r, _, auth_r, fp_r = _mk_actor(
        store, "runner:ci", "autonomous_agent", agent_model="ci-v1"
    )

    art_a = _mk_code_artifact(store, priv_a, auth_a, b"impl A")
    art_b = _mk_code_artifact(store, priv_b, auth_b, b"impl B")
    art_c = _mk_code_artifact(store, priv_c, auth_c, b"impl C")
    node = build_node(
        priv_a,
        kind="claim",
        title="Corroborated theorem target",
        statement="Claim holds under bounded assumptions.",
        domain_tags=["optimization"],
        artifacts=[art_a["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [{"metric": "loss", "op": "<=", "value": 0.2}],
        },
        author=auth_a,
    )
    store.save_node(node)

    # Bob and Carol corroborate via CI runner
    for priv, auth, art in ((priv_b, auth_b, art_b), (priv_c, auth_c, art_c)):
        rec = build_receipt(
            priv_r,
            artifact_id=art["id"],
            target_id=node["id"],
            contract_hash=target_contract_hash(node),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="satisfied",
            measured_metrics={"loss": 0.1},
            execution_log_hash="1" * 64,
            elapsed_ms=50,
            diagnostics=[],
            runner=auth_r,
        )
        store.save_receipt(rec)
        att = build_attestation(
            priv,
            target_id=node["id"],
            verdict="corroborate",
            artifact_id=art["id"],
            receipt_id=rec["id"],
            summary="Independent implementation confirms loss <= 0.2.",
            author=auth,
        )
        store.save_attestation(att)

    # Mallory self-signs a FAKE formal refuted receipt!
    art_m = _mk_code_artifact(store, priv_m, auth_m, b"fake lean proof", adapter="formal_checker_v1")
    forged_rec = build_receipt(
        priv_m,
        artifact_id=art_m["id"],
        target_id=node["id"],
        contract_hash=target_contract_hash(node),
        adapter_id="formal_checker_v1",
        adapter_version="0.1.0",
        adapter_strength="formal",
        passed=True,
        contract_outcome="refuted",
        measured_metrics={},
        execution_log_hash="2" * 64,
        elapsed_ms=1,
        diagnostics=[],
        runner=auth_m,  # self-signed by Mallory!
    )
    store.save_receipt(forged_rec)
    att_m = build_attestation(
        priv_m,
        target_id=node["id"],
        verdict="falsify",
        artifact_id=art_m["id"],
        receipt_id=forged_rec["id"],
        summary="Mallory tries to nuke node with self-signed fake formal receipt.",
        author=auth_m,
    )
    store.save_attestation(att_m)

    # Under neutral lens (without locally verifying Mallory's receipt), node MUST stay corroborated!
    state = compute_state(store.load_snapshot())
    assert state["nodes"][node["id"]]["status"] == "corroborated"
    assert state["nodes"][node["id"]]["confidence"] > 0.2
    assert state["nodes"][node["id"]]["neg_controllers"] == []

    # Now suppose an ACTUAL trusted formal runner (or local re-verification) confirms a formal refutation!
    priv_fr, _, auth_fr, fp_fr = _mk_actor(
        store, "runner:lean-trusted", "autonomous_agent", agent_model="lean-runner"
    )
    real_formal_rec = build_receipt(
        priv_fr,
        artifact_id=art_m["id"],
        target_id=node["id"],
        contract_hash=target_contract_hash(node),
        adapter_id="formal_checker_v1",
        adapter_version="0.1.0",
        adapter_strength="formal",
        passed=True,
        contract_outcome="refuted",
        measured_metrics={},
        execution_log_hash="3" * 64,
        elapsed_ms=12,
        diagnostics=[],
        runner=auth_fr,
    )
    store.save_receipt(real_formal_rec)
    att_real = build_attestation(
        priv_m,
        target_id=node["id"],
        verdict="falsify",
        artifact_id=art_m["id"],
        receipt_id=real_formal_rec["id"],
        summary="Verified by trusted formal runner.",
        author=auth_m,
    )
    store.save_attestation(att_real)

    # Without trusted_runners or local_verified_receipts, an unaccredited runner STILL cannot trigger formal kill-switch!
    state_untrusted = compute_state(store.load_snapshot())
    assert state_untrusted["nodes"][node["id"]]["status"] != "falsified"

    # With trusted_runners OR local_verified_receipts, guarded formal kill-switch fires cleanly -> 0.0!
    lens_trusted = TrustLens(
        name="lab-lens",
        trusted_runners={"formal_checker_v1": frozenset({fp_fr})},
    )
    state_trusted = compute_state(store.load_snapshot(), trust_lens=lens_trusted)
    assert state_trusted["nodes"][node["id"]]["status"] == "falsified"
    assert state_trusted["nodes"][node["id"]]["confidence"] == 0.0

    state_local = compute_state(
        store.load_snapshot(), local_verified_receipts=frozenset({real_formal_rec["id"]})
    )
    assert state_local["nodes"][node["id"]]["status"] == "falsified"
    assert state_local["nodes"][node["id"]]["confidence"] == 0.0


def test_c2_single_controller_1_byte_comment_stuffing_capped(tmp_path: Path) -> None:
    """Red-Team C2: Same controller (human + steered agents) submitting 20 mutated scripts counts as 1."""
    store = LimesStore(tmp_path)
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_b, _, auth_b, _ = _mk_actor(store, "human:bob")
    priv_r, _, auth_r, fp_r = _mk_actor(
        store, "runner:ci", "autonomous_agent", agent_model="ci-v1"
    )
    art_a = _mk_code_artifact(store, priv_a, auth_a, b"baseline")
    node = build_node(
        priv_a,
        kind="claim",
        title="Test dual-axis controller cap",
        statement="Single controller cannot stuff clusters by mutating 1 byte.",
        domain_tags=["optimization"],
        artifacts=[art_a["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [{"metric": "ok", "op": "==", "value": True}],
        },
        author=auth_a,
    )
    store.save_node(node)

    # Bob submits 15 mutated scripts, plus 5 agents steered by human:bob!
    for i in range(15):
        art_i = _mk_code_artifact(store, priv_b, auth_b, f"script # comment {i}".encode())
        rec_i = build_receipt(
            priv_r,
            artifact_id=art_i["id"],
            target_id=node["id"],
            contract_hash=target_contract_hash(node),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="satisfied",
            measured_metrics={"ok": True},
            execution_log_hash="4" * 64,
            elapsed_ms=10,
            diagnostics=[],
            runner=auth_r,
        )
        store.save_receipt(rec_i)
        att_i = build_attestation(
            priv_b,
            target_id=node["id"],
            verdict="corroborate",
            artifact_id=art_i["id"],
            receipt_id=rec_i["id"],
            summary=f"Stuffing attempt {i} with distinct payload hash.",
            author=auth_b,
        )
        store.save_attestation(att_i)

    # Also 3 agents steered by human:bob (same steering_human_id -> SAME effective_controller!)
    for j in range(3):
        priv_ag, _, auth_ag, _ = _mk_actor(
            store,
            f"agent:bob-bot-{j}",
            actor_type="human_steered_agent",
            steering_human_id="human:bob",
            agent_model="gemini-3-pro",
            model_family="gemini",
        )
        art_j = _mk_code_artifact(store, priv_ag, auth_ag, f"agent script {j}".encode())
        rec_j = build_receipt(
            priv_r,
            artifact_id=art_j["id"],
            target_id=node["id"],
            contract_hash=target_contract_hash(node),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="satisfied",
            measured_metrics={"ok": True},
            execution_log_hash="5" * 64,
            elapsed_ms=10,
            diagnostics=[],
            runner=auth_r,
        )
        store.save_receipt(rec_j)
        att_j = build_attestation(
            priv_ag,
            target_id=node["id"],
            verdict="corroborate",
            artifact_id=art_j["id"],
            receipt_id=rec_j["id"],
            summary=f"Steered sockpuppet {j} under human:bob.",
            author=auth_ag,
        )
        store.save_attestation(att_j)

    lens = TrustLens(trusted_runners={"sandbox_exec_v1": frozenset({fp_r})})
    state = compute_state(store.load_snapshot(), trust_lens=lens)
    ns = state["nodes"][node["id"]]
    # Bob's direct key has effective_controller = fp_bob; all 3 steered agents share effective_controller = "human:bob".
    # Bob's 15 mutated scripts collapse to 1; Bob's 3 steered agents collapse to 1 (total 2 distinct strings only because human:bob != fp_bob).
    # Specifically, Bob's 15 scripts gave ONLY ONE entry for fp_bob, and the 3 steered agents gave ONLY ONE entry for "human:bob"!
    assert len(ns["pos_controllers"]) == 2
    assert ns["s_pos"] < 1.0  # Cannot explode to 18x!


def test_c3_negative_result_polarity_and_reopen_trigger_scoping(tmp_path: Path) -> None:
    """Red-Team C3 & M3: Reproducing failure -> confirmed_dead_end; unrelated dataset doesn't wake; matching benchmark wakes."""
    store = LimesStore(tmp_path)
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_b, _, auth_b, _ = _mk_actor(store, "human:bob")
    priv_c, _, auth_c, _ = _mk_actor(store, "human:carol")
    priv_r, _, auth_r, fp_r = _mk_actor(
        store, "runner:ci", "autonomous_agent", agent_model="ci-v1"
    )
    lens = TrustLens(trusted_runners={"sandbox_exec_v1": frozenset({fp_r})})

    target_ds = "a" * 64
    toy_ds = "f" * 64
    art_dead = _mk_code_artifact(store, priv_a, auth_a, b"clipping diverges")
    dead_node = build_node(
        priv_a,
        kind="negative_result",
        title="Gradient clipping 0.1 diverges on benchmark",
        statement="Clipping at 0.1 yields val_loss > 0.5 and diverges.",
        domain_tags=["optimization"],
        artifacts=[art_dead["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "negative_reproduction",
            "adapter_id": "sandbox_exec_v1",
            "dataset_hash": target_ds,
            "benchmark_id": "opt-v1",
            "predicates": [{"metric": "val_loss", "op": ">", "value": 0.5}],
        },
        failure_context={
            "attempted_method": "Gradient clipping at 0.1",
            "failure_mode": "Diverges past step 40",
            "blocking_assumptions": ["Ill-conditioned curvature"],
            "reopen_triggers": [
                {
                    "kind": "metric_threshold",
                    "domain_tag": "optimization",
                    "dataset_hash": target_ds,
                    "benchmark_id": "opt-v1",
                    "metric": "cond_num",
                    "op": "<",
                    "value": 50.0,
                }
            ],
        },
        author=auth_a,
    )
    store.save_node(dead_node)

    # Bob reproduces failure cleanly -> satisfied -> confirmed_dead_end!
    rec_repro = build_receipt(
        priv_r,
        artifact_id=art_dead["id"],
        target_id=dead_node["id"],
        contract_hash=target_contract_hash(dead_node),
        adapter_id="sandbox_exec_v1",
        adapter_version="0.1.0",
        adapter_strength="deterministic_exec",
        passed=True,
        contract_outcome="satisfied",
        measured_metrics={"val_loss": 2.4},
        execution_log_hash="6" * 64,
        elapsed_ms=30,
        diagnostics=[],
        runner=auth_r,
    )
    store.save_receipt(rec_repro)
    store.save_attestation(
        build_attestation(
            priv_b,
            target_id=dead_node["id"],
            verdict="reproduce",
            artifact_id=art_dead["id"],
            receipt_id=rec_repro["id"],
            summary="Cleanly reproduced divergence without implementation bugs.",
            author=auth_b,
        )
    )

    st1 = compute_state(store.load_snapshot(), trust_lens=lens)
    assert st1["nodes"][dead_node["id"]]["status"] == "confirmed_dead_end"

    # Unrelated toy dataset achieves cond_num=5.0 -> MUST NOT wake dead_node!
    art_toy = _mk_code_artifact(store, priv_a, auth_a, b"toy quad")
    toy_node = build_node(
        priv_a,
        kind="claim",
        title="Toy quadratic has low condition number",
        statement="Toy benchmark reaches cond_num < 50.",
        domain_tags=["optimization"],
        artifacts=[art_toy["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "adapter_id": "sandbox_exec_v1",
            "dataset_hash": toy_ds,
            "benchmark_id": "toy-2d",
            "predicates": [{"metric": "cond_num", "op": "<", "value": 50.0}],
        },
        author=auth_a,
    )
    store.save_node(toy_node)
    for priv, auth, tag in ((priv_b, auth_b, b"tb"), (priv_c, auth_c, b"tc")):
        art_v = _mk_code_artifact(store, priv, auth, tag)
        rec_v = build_receipt(
            priv_r,
            artifact_id=art_v["id"],
            target_id=toy_node["id"],
            contract_hash=target_contract_hash(toy_node),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="satisfied",
            measured_metrics={"cond_num": 5.0},
            execution_log_hash="7" * 64,
            elapsed_ms=20,
            diagnostics=[],
            runner=auth_r,
        )
        store.save_receipt(rec_v)
        store.save_attestation(
            build_attestation(
                priv,
                target_id=toy_node["id"],
                verdict="corroborate",
                artifact_id=art_v["id"],
                receipt_id=rec_v["id"],
                summary="Corroborates toy dataset metric.",
                author=auth,
            )
        )

    st2 = compute_state(store.load_snapshot(), trust_lens=lens)
    assert st2["nodes"][toy_node["id"]]["status"] == "corroborated"
    assert st2["nodes"][dead_node["id"]]["status"] == "confirmed_dead_end"  # NOT falsely woken!

    # Now a corroborated node on the SAME dataset_hash + benchmark_id crosses cond_num < 50 -> WAKES dead_node!
    art_real = _mk_code_artifact(store, priv_a, auth_a, b"real precond")
    real_node = build_node(
        priv_a,
        kind="claim",
        title="Preconditioner reduces condition number on opt-v1",
        statement="New preconditioner yields cond_num < 50 on target dataset.",
        domain_tags=["optimization"],
        artifacts=[art_real["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "adapter_id": "sandbox_exec_v1",
            "dataset_hash": target_ds,
            "benchmark_id": "opt-v1",
            "predicates": [{"metric": "cond_num", "op": "<", "value": 50.0}],
        },
        author=auth_a,
    )
    store.save_node(real_node)
    for priv, auth, tag in ((priv_b, auth_b, b"rb"), (priv_c, auth_c, b"rc")):
        art_v = _mk_code_artifact(store, priv, auth, tag)
        rec_v = build_receipt(
            priv_r,
            artifact_id=art_v["id"],
            target_id=real_node["id"],
            contract_hash=target_contract_hash(real_node),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="satisfied",
            measured_metrics={"cond_num": 18.0},
            execution_log_hash="8" * 64,
            elapsed_ms=20,
            diagnostics=[],
            runner=auth_r,
        )
        store.save_receipt(rec_v)
        store.save_attestation(
            build_attestation(
                priv,
                target_id=real_node["id"],
                verdict="corroborate",
                artifact_id=art_v["id"],
                receipt_id=rec_v["id"],
                summary="Corroborates preconditioner on opt-v1.",
                author=auth,
            )
        )

    st3 = compute_state(store.load_snapshot(), trust_lens=lens)
    assert st3["nodes"][dead_node["id"]]["status"] == "unblocked"
    assert len(st3["unblocked"]) == 1
    assert st3["unblocked"][0]["unblocked_by_node_id"] == real_node["id"]


def test_c4_depth1_meta_review_resolves_contested_to_corroborated(tmp_path: Path) -> None:
    """Red-Team C4: Bad falsification puts node in contested; 2 independent meta-falsifications zero it out -> corroborated."""
    store = LimesStore(tmp_path)
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_b, _, auth_b, _ = _mk_actor(store, "human:bob")
    priv_c, _, auth_c, _ = _mk_actor(store, "human:carol")
    priv_d, _, auth_d, _ = _mk_actor(store, "human:dave")
    priv_r, _, auth_r, fp_r = _mk_actor(
        store, "runner:ci", "autonomous_agent", agent_model="ci-v1"
    )
    lens = TrustLens(trusted_runners={"sandbox_exec_v1": frozenset({fp_r})})

    art_a = _mk_code_artifact(store, priv_a, auth_a, b"claim A")
    node = build_node(
        priv_a,
        kind="claim",
        title="Valid claim attacked by buggy falsifier",
        statement="Valid claim that survives depth-1 meta-review.",
        domain_tags=["optimization"],
        artifacts=[art_a["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [{"metric": "acc", "op": ">=", "value": 0.9}],
        },
        author=auth_a,
    )
    store.save_node(node)

    # Bob and Carol corroborate
    for priv, auth, tag in ((priv_b, auth_b, b"b1"), (priv_c, auth_c, b"c1")):
        art_v = _mk_code_artifact(store, priv, auth, tag)
        rec = build_receipt(
            priv_r,
            artifact_id=art_v["id"],
            target_id=node["id"],
            contract_hash=target_contract_hash(node),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="satisfied",
            measured_metrics={"acc": 0.94},
            execution_log_hash="1" * 64,
            elapsed_ms=25,
            diagnostics=[],
            runner=auth_r,
        )
        store.save_receipt(rec)
        store.save_attestation(
            build_attestation(
                priv,
                target_id=node["id"],
                verdict="corroborate",
                artifact_id=art_v["id"],
                receipt_id=rec["id"],
                summary="Verified acc >= 0.9.",
                author=auth,
            )
        )

    # Dave submits a buggy falsification -> node becomes contested
    art_d = _mk_code_artifact(store, priv_d, auth_d, b"buggy falsify script")
    rec_d = build_receipt(
        priv_r,
        artifact_id=art_d["id"],
        target_id=node["id"],
        contract_hash=target_contract_hash(node),
        adapter_id="sandbox_exec_v1",
        adapter_version="0.1.0",
        adapter_strength="deterministic_exec",
        passed=True,
        contract_outcome="refuted",
        measured_metrics={"acc": 0.1},
        execution_log_hash="2" * 64,
        elapsed_ms=25,
        diagnostics=[],
        runner=auth_r,
    )
    store.save_receipt(rec_d)
    att_bad = build_attestation(
        priv_d,
        target_id=node["id"],
        verdict="falsify",
        artifact_id=art_d["id"],
        receipt_id=rec_d["id"],
        summary="Buggy falsification with inverted labels.",
        author=auth_d,
    )
    store.save_attestation(att_bad)

    st_contested = compute_state(store.load_snapshot(), trust_lens=lens)
    assert st_contested["nodes"][node["id"]]["status"] == "contested"

    # Alice and Bob submit depth-1 meta-falsifications proving artifact_bug in att_bad!
    for priv, auth, tag in ((priv_a, auth_a, b"meta_a"), (priv_b, auth_b, b"meta_b")):
        art_m = _mk_code_artifact(store, priv, auth, tag)
        rec_m = build_receipt(
            priv_r,
            artifact_id=art_m["id"],
            target_id=att_bad["id"],
            contract_hash=target_contract_hash(att_bad),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="refuted",
            measured_metrics={"label_bug_confirmed": True},
            execution_log_hash="3" * 64,
            elapsed_ms=10,
            diagnostics=[],
            runner=auth_r,
        )
        store.save_receipt(rec_m)
        store.save_attestation(
            build_attestation(
                priv,
                target_id=att_bad["id"],
                verdict="falsify",
                challenge_kind="artifact_bug",
                artifact_id=art_m["id"],
                receipt_id=rec_m["id"],
                summary="Demonstrates inverted-label bug in Dave's falsification script.",
                author=auth,
            )
        )

    st_resolved = compute_state(store.load_snapshot(), trust_lens=lens)
    assert st_resolved["attestations"][att_bad["id"]]["meta_status"] == "falsified"
    assert st_resolved["nodes"][node["id"]]["status"] == "corroborated"


def test_c5_order_invariance_assumption_inheritance_and_branch_matrix(tmp_path: Path) -> None:
    """Red-Team C5 & H2: Shuffling object insertion order yields bit-identical state; assumptions inherit; branch penalizes falsifications."""
    store = LimesStore(tmp_path)
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_b, _, auth_b, _ = _mk_actor(store, "human:bob")
    priv_c, _, auth_c, _ = _mk_actor(store, "human:carol")
    priv_r, _, auth_r, fp_r = _mk_actor(
        store, "runner:ci", "autonomous_agent", agent_model="ci-v1"
    )
    lens = TrustLens(trusted_runners={"sandbox_exec_v1": frozenset({fp_r})})

    art_1 = _mk_code_artifact(store, priv_a, auth_a, b"base claim")
    n1 = build_node(
        priv_a,
        kind="claim",
        title="Upstream lemma on convex functions",
        statement="Lemma holds for smooth functions.",
        domain_tags=["optimization"],
        branch="main",
        assumptions=["Objective is L-smooth"],
        artifacts=[art_1["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [{"metric": "ok", "op": "==", "value": True}],
        },
        author=auth_a,
    )
    store.save_node(n1)

    # Narrow scope on n1 -> must inherit automatically to n2!
    art_ns = _mk_code_artifact(store, priv_b, auth_b, b"narrow scope check")
    rec_ns = build_receipt(
        priv_r,
        artifact_id=art_ns["id"],
        target_id=n1["id"],
        contract_hash=target_contract_hash(n1),
        adapter_id="sandbox_exec_v1",
        adapter_version="0.1.0",
        adapter_strength="deterministic_exec",
        passed=True,
        contract_outcome="satisfied",
        measured_metrics={"ok": True},
        execution_log_hash="9" * 64,
        elapsed_ms=10,
        diagnostics=[],
        runner=auth_r,
    )
    store.save_receipt(rec_ns)
    store.save_attestation(
        build_attestation(
            priv_b,
            target_id=n1["id"],
            verdict="narrow_scope",
            scope_constraint="Holds only for step_size < 1/L",
            artifact_id=art_ns["id"],
            receipt_id=rec_ns["id"],
            summary="Restricts lemma to step_size < 1/L.",
            author=auth_b,
        )
    )

    art_2 = _mk_code_artifact(store, priv_a, auth_a, b"downstream claim")
    n2 = build_node(
        priv_a,
        kind="claim",
        title="Downstream claim requiring upstream lemma",
        statement="Follows from n1 under bounded noise.",
        domain_tags=["optimization", "mini-ml"],
        branch="main",
        assumptions=["Bounded gradient variance"],
        depends_on=[{"target_id": n1["id"], "relation": "requires"}],
        artifacts=[art_2["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [{"metric": "ok", "op": "==", "value": True}],
        },
        author=auth_a,
    )
    store.save_node(n2)

    # Competing branch with a falsified claim -> branch_score penalized!
    br = build_branch(
        priv_a,
        branch="alt-branch",
        title="Alternative paradigm branch",
        description="Alternative paradigm with an explicit falsified prediction.",
        axiom_nodes=[n1["id"]],
        parent_branch="main",
        author=auth_a,
    )
    store.save_branch(br)
    art_alt = _mk_code_artifact(store, priv_a, auth_a, b"alt claim")
    n_alt = build_node(
        priv_a,
        kind="claim",
        title="Falsified prediction on alt-branch",
        statement="Predicts zero loss on non-separable data.",
        domain_tags=["optimization"],
        branch="alt-branch",
        artifacts=[art_alt["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [{"metric": "loss", "op": "==", "value": 0.0}],
        },
        author=auth_a,
    )
    store.save_node(n_alt)

    # Corroborate n2 and falsify n_alt
    for priv, auth, tag in ((priv_b, auth_b, b"cb"), (priv_c, auth_c, b"cc")):
        art_c = _mk_code_artifact(store, priv, auth, tag)
        rec_c = build_receipt(
            priv_r,
            artifact_id=art_c["id"],
            target_id=n2["id"],
            contract_hash=target_contract_hash(n2),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="satisfied",
            measured_metrics={"ok": True},
            execution_log_hash="a" * 64,
            elapsed_ms=10,
            diagnostics=[],
            runner=auth_r,
        )
        store.save_receipt(rec_c)
        store.save_attestation(
            build_attestation(
                priv,
                target_id=n2["id"],
                verdict="corroborate",
                artifact_id=art_c["id"],
                receipt_id=rec_c["id"],
                summary="Corroborates n2.",
                author=auth,
            )
        )

        art_f = _mk_code_artifact(store, priv, auth, b"falsify" + tag)
        rec_f = build_receipt(
            priv_r,
            artifact_id=art_f["id"],
            target_id=n_alt["id"],
            contract_hash=target_contract_hash(n_alt),
            adapter_id="sandbox_exec_v1",
            adapter_version="0.1.0",
            adapter_strength="deterministic_exec",
            passed=True,
            contract_outcome="refuted",
            measured_metrics={"loss": 0.8},
            execution_log_hash="b" * 64,
            elapsed_ms=10,
            diagnostics=[],
            runner=auth_r,
        )
        store.save_receipt(rec_f)
        store.save_attestation(
            build_attestation(
                priv,
                target_id=n_alt["id"],
                verdict="falsify",
                artifact_id=art_f["id"],
                receipt_id=rec_f["id"],
                summary="Refutes alt-branch prediction.",
                author=auth,
            )
        )

    snap = store.load_snapshot()
    state_1 = compute_state(snap, trust_lens=lens)
    assert state_1["rejected_objects"] == []

    # Verify automatic assumption inheritance (including upstream narrow_scope!)
    eff_n2 = state_1["nodes"][n2["id"]]["effective_assumptions"]
    assert "Bounded gradient variance" in eff_n2
    assert "Objective is L-smooth" in eff_n2
    assert "Holds only for step_size < 1/L" in eff_n2

    # Verify normalized Cross-Branch Evidence Matrix
    assert 0.0 < state_1["branches"]["main"]["branch_score"] <= 1.0
    assert state_1["branches"]["alt-branch"]["falsified_count"] == 1
    assert state_1["branches"]["alt-branch"]["branch_score"] == 0.0

    # Verify 100% set-order invariance by randomly shuffling every dict in RepoSnapshot!
    rng = random.Random(12345)

    def _shuffle_dict(d):
        items = list(d.items())
        rng.shuffle(items)
        return dict(items)

    shuffled_snap = RepoSnapshot(
        config=snap.config,
        keys=_shuffle_dict(snap.keys),
        nodes=_shuffle_dict(snap.nodes),
        artifacts=_shuffle_dict(snap.artifacts),
        receipts=_shuffle_dict(snap.receipts),
        attestations=_shuffle_dict(snap.attestations),
        branches=_shuffle_dict(snap.branches),
    )
    state_2 = compute_state(shuffled_snap, trust_lens=lens)
    assert state_1 == state_2

    # Calibration reward check: Bob & Carol corroborated n2 AND falsified n_alt -> cal > 0.5!
    assert state_1["calibration"][effective_controller(auth_b)] > 0.5
    assert state_1["calibration"][effective_controller(auth_c)] > 0.5
