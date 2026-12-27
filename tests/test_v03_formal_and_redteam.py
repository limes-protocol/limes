"""Tests for Limes v0.3: Real Lean 4 formal_checker_v1 adapter, guarded formal kill-switch, and cross-family redteam CI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from click.testing import CliRunner
import pytest

from benchmarks.opt_wedge import BENCHMARK_ID, TARGET_LOSS_THRESHOLD
from benchmarks.opt_wedge.catalog import build_candidate_catalog
from benchmarks.opt_wedge.problem import write_held_out_split
from limes.adapters.formal_checker import (
    FormalCheckerAdapter,
    canonical_lean_statement_hash,
    find_lean_binary,
    reverify_formal_receipts,
)
from limes.cli import main as cli_main
from limes.crypto import build_key_record, generate_ed25519_keypair, save_private_key
from limes.engine import compute_state
from limes.models import (
    NEUTRAL_LENS,
    TrustLens,
    author_from_key_record,
    build_artifact,
    build_attestation,
    build_node,
)
from limes.redteam import run_adversarial_ci
from limes.store import LimesStore
from limes.validator import Stage0Validator

LEAN_AVAILABLE = find_lean_binary() is not None


def _mk_actor(store: LimesStore, owner_id: str, actor_type: str = "human", **kw):
    priv, _, fp = generate_ed25519_keypair()
    krec = build_key_record(priv, owner_id=owner_id, actor_type=actor_type, **kw)
    store.save_key(krec)
    return priv, krec, author_from_key_record(krec), fp


def _mk_lean_artifact(store: LimesStore, priv, author, lean_src: str, entrypoint: str):
    ph, uri, sz = store.cas.put_bytes(lean_src.encode("utf-8"))
    art = build_artifact(
        priv,
        payload_hash=ph,
        kind="formal_proof",
        uri=uri,
        size_bytes=sz,
        verification_adapter="formal_checker_v1",
        environment={"runtime": "lean:4", "deterministic": True},
        entrypoint=entrypoint,
        license_id="Apache-2.0",
        author=author,
    )
    store.save_artifact(art)
    return art


@pytest.mark.skipif(not LEAN_AVAILABLE, reason="Lean 4 binary not installed on this host")
def test_lean4_valid_constructive_proof_and_exploits_blocked(tmp_path: Path) -> None:
    """Real Lean 4 kernel: valid proof -> satisfied; 1+1=2 attack -> rejected; sorry/custom axiom/escape hatch -> rejected."""
    store = LimesStore(tmp_path)
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_b, _, auth_b, _ = _mk_actor(store, "human:bob")
    priv_r, _, auth_r, _ = _mk_actor(
        store, "runner:lean-ci", "autonomous_agent", agent_model="lean4-runner"
    )

    _, stmt_hash = canonical_lean_statement_hash("∀ a b : Nat, a + b = b + a")

    valid_proof = """
namespace LimesTarget
theorem add_comm_nat : ∀ a b : Nat, a + b = b + a := by
  intro a b
  exact Nat.add_comm a b
end LimesTarget
"""
    art_valid = _mk_lean_artifact(store, priv_a, auth_a, valid_proof, "LimesTarget.add_comm_nat")
    node = build_node(
        priv_a,
        kind="claim",
        title="Commutativity of Nat addition (constructive Lean 4 proof)",
        statement="For all natural numbers a and b, a + b = b + a with zero axioms.",
        domain_tags=["formal-math", "number-theory"],
        artifacts=[art_valid["id"]],
        verification_contract={
            "kind": "formal_proposition",
            "contract_role": "positive_claim",
            "adapter_id": "formal_checker_v1",
            "formal_target": {
                "theorem_name": "LimesTarget.add_comm_nat",
                "statement_hash": stmt_hash,
                "axioms": [],
            },
        },
        author=auth_a,
    )
    store.save_node(node)

    adapter = FormalCheckerAdapter(store.cas)

    # 1. Valid constructive proof -> satisfied with 0 axioms!
    rec_ok = adapter.verify(
        artifact=art_valid,
        target=node,
        runner_private_key=priv_r,
        runner_author=auth_r,
    )
    assert rec_ok["passed"] is True, rec_ok["diagnostics"]
    assert rec_ok["contract_outcome"] == "satisfied"
    assert rec_ok["measured_metrics"]["used_axioms"] == []
    store.save_receipt(rec_ok)
    store.save_attestation(
        build_attestation(
            priv_b,
            target_id=node["id"],
            verdict="corroborate",
            artifact_id=art_valid["id"],
            receipt_id=rec_ok["id"],
            summary="Real Lean 4 kernel verified constructive proof with empty axiom set.",
            author=auth_b,
        )
    )
    assert Stage0Validator().validate_snapshot(store.load_snapshot(), cas=store.cas, verify_local_blobs=True).ok

    # 2. EXPLOIT: Unrelated valid proof of `1 + 1 = 2` -> MUST be inconclusive!
    trivial_proof = "theorem one_plus_one : 1 + 1 = 2 := rfl\n"
    art_1p1 = _mk_lean_artifact(store, priv_b, auth_b, trivial_proof, "one_plus_one")
    rec_1p1 = adapter.verify(
        artifact=art_1p1, target=node, runner_private_key=priv_r, runner_author=auth_r
    )
    assert rec_1p1["passed"] is False
    assert rec_1p1["contract_outcome"] == "inconclusive"
    assert any("Statement hash mismatch" in d for d in rec_1p1["diagnostics"])

    # 3. EXPLOIT: Proof using `sorry` -> Lean.collectAxioms catches `sorryAx`!
    sorry_proof = """
namespace LimesTarget
theorem add_comm_nat : ∀ a b : Nat, a + b = b + a := by
  sorry
end LimesTarget
"""
    art_sorry = _mk_lean_artifact(store, priv_b, auth_b, sorry_proof, "LimesTarget.add_comm_nat")
    rec_sorry = adapter.verify(
        artifact=art_sorry, target=node, runner_private_key=priv_r, runner_author=auth_r
    )
    assert rec_sorry["passed"] is False
    assert rec_sorry["contract_outcome"] == "inconclusive"
    assert any("sorryAx" in d for d in rec_sorry["diagnostics"])

    # 4. EXPLOIT: Custom cheat axiom -> caught by collectAxioms!
    cheat_axiom_proof = """
axiom my_cheat : ∀ a b : Nat, a + b = b + a
namespace LimesTarget
theorem add_comm_nat : ∀ a b : Nat, a + b = b + a := my_cheat
end LimesTarget
"""
    art_cheat = _mk_lean_artifact(store, priv_b, auth_b, cheat_axiom_proof, "LimesTarget.add_comm_nat")
    rec_cheat = adapter.verify(
        artifact=art_cheat, target=node, runner_private_key=priv_r, runner_author=auth_r
    )
    assert rec_cheat["passed"] is False
    assert rec_cheat["contract_outcome"] == "inconclusive"
    assert any("my_cheat" in d for d in rec_cheat["diagnostics"])

    # 5. EXPLOIT: Escape hatch `#eval` / `import Lean` / `initialize` attempting to spoof stdout -> blocked!
    for spoof_src in (
        'import Lean\n#eval IO.println "fake"\ntheorem t : 1 = 1 := rfl\n',
        'initialize IO.println "spoof"\ntheorem t : 1 = 1 := rfl\n',
    ):
        art_spoof = _mk_lean_artifact(store, priv_b, auth_b, spoof_src, "t")
        rec_spoof = adapter.verify(
            artifact=art_spoof, target=node, runner_private_key=priv_r, runner_author=auth_r
        )
        assert rec_spoof["passed"] is False
        assert rec_spoof["contract_outcome"] == "inconclusive"
        assert any("Forbidden escape hatch" in d for d in rec_spoof["diagnostics"])


@pytest.mark.skipif(not LEAN_AVAILABLE, reason="Lean 4 binary not installed on this host")
def test_lean4_formal_falsification_and_local_reverify_guarded_kill_switch(tmp_path: Path) -> None:
    """Real Lean 4 proof of `¬ P` refutes a bogus claim and fires the Guarded Formal Kill-Switch under NEUTRAL_LENS via local re-verification."""
    store = LimesStore(tmp_path)
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_b, _, auth_b, _ = _mk_actor(store, "human:bob")
    priv_r, _, auth_r, _ = _mk_actor(
        store, "runner:unaccredited", "autonomous_agent", agent_model="lean4-runner"
    )

    # Bogus mathematical claim: ∀ n : Nat, n + 1 = n
    _, false_stmt_hash = canonical_lean_statement_hash("∀ n : Nat, n + 1 = n")
    placeholder_art = _mk_lean_artifact(
        store, priv_a, auth_a, "theorem dummy : 1 = 1 := rfl\n", "dummy"
    )
    bogus_claim = build_node(
        priv_a,
        kind="claim",
        title="Bogus claim: every natural number equals its successor",
        statement="Claims ∀ n : Nat, n + 1 = n.",
        domain_tags=["formal-math"],
        artifacts=[placeholder_art["id"]],
        verification_contract={
            "kind": "formal_proposition",
            "contract_role": "positive_claim",
            "adapter_id": "formal_checker_v1",
            "formal_target": {
                "theorem_name": "LimesTarget.succ_eq_self",
                "statement_hash": false_stmt_hash,
                "axioms": [],
            },
        },
        author=auth_a,
    )
    store.save_node(bogus_claim)

    # Bob submits a REAL constructive Lean 4 proof of `¬ (∀ n : Nat, n + 1 = n)` with ZERO axioms!
    refutation_lean = """
namespace LimesTarget
theorem refute_succ_eq_self : ¬ (∀ n : Nat, n + 1 = n) := by
  intro h
  have h0 : (0 : Nat) + 1 = 0 := h 0
  exact Nat.noConfusion h0
end LimesTarget
"""
    art_ref = _mk_lean_artifact(
        store, priv_b, auth_b, refutation_lean, "LimesTarget.refute_succ_eq_self"
    )
    adapter = FormalCheckerAdapter(store.cas)
    rec_ref = adapter.verify(
        artifact=art_ref,
        target=bogus_claim,
        runner_private_key=priv_r,
        runner_author=auth_r,
    )
    assert rec_ref["passed"] is True, rec_ref["diagnostics"]
    assert rec_ref["contract_outcome"] == "refuted"
    assert rec_ref["measured_metrics"]["is_negation"] is True
    assert rec_ref["measured_metrics"]["used_axioms"] == []
    store.save_receipt(rec_ref)
    store.save_attestation(
        build_attestation(
            priv_b,
            target_id=bogus_claim["id"],
            verdict="falsify",
            artifact_id=art_ref["id"],
            receipt_id=rec_ref["id"],
            summary="Constructive Lean 4 proof of ¬(∀ n : Nat, n + 1 = n) via 0+1 ≠ 0.",
            author=auth_b,
        )
    )

    snap = store.load_snapshot()
    # Under NEUTRAL_LENS WITHOUT local re-verification, unaccredited runner CANNOT trigger instant kill-switch!
    st_unverified = compute_state(snap, trust_lens=NEUTRAL_LENS)
    assert st_unverified["nodes"][bogus_claim["id"]]["status"] == "contested"

    # With local Lean 4 re-verification -> Guarded Formal Kill-Switch fires cleanly -> status='falsified', confidence=0.0!
    local_ok = reverify_formal_receipts(store, snap)
    assert rec_ref["id"] in local_ok
    st_verified = compute_state(
        snap, trust_lens=NEUTRAL_LENS, local_verified_receipts=local_ok
    )
    assert st_verified["nodes"][bogus_claim["id"]]["status"] == "falsified"
    assert st_verified["nodes"][bogus_claim["id"]]["confidence"] == 0.0


@pytest.mark.skipif(not LEAN_AVAILABLE, reason="Lean 4 binary not installed on this host")
def test_cross_domain_repo_and_automated_cross_family_redteam_ci(tmp_path: Path) -> None:
    """Proves domain-agnostic core (sandbox_exec_v1 + formal_checker_v1 in ONE repo) & cross-family redteam CI."""
    store = LimesStore(tmp_path / "repo")
    store.init()
    ho_dir = tmp_path / "held_out"
    _, ho_hash = write_held_out_split(ho_dir)

    # Gemini agent proposes 3 nodes: (1) overfit trap, (2) genuine L-BFGS breakthrough, (3) valid Lean 4 lemma
    priv_gem, _, auth_gem, _ = _mk_actor(
        store,
        "agent:proposer-gemini",
        "human_steered_agent",
        steering_human_id="human:alice",
        agent_model="gemini-3-pro",
        model_family="gemini",
    )
    # Same-family agent (gemini) MUST be skipped by cross-family CI!
    priv_gem2, _, auth_gem2, _ = _mk_actor(
        store,
        "agent:same-family-gemini",
        "human_steered_agent",
        steering_human_id="human:bob",
        agent_model="gemini-3-flash",
        model_family="gemini",
    )
    # Cross-family adversarial falsifier (deepseek) audits gemini cleanly!
    priv_dsk, _, auth_dsk, _ = _mk_actor(
        store,
        "agent:redteam-deepseek",
        "human_steered_agent",
        steering_human_id="human:dave",
        agent_model="deepseek-r1",
        model_family="deepseek",
    )
    priv_ci, _, auth_ci, fp_ci = _mk_actor(
        store, "runner:ci-1", "autonomous_agent", agent_model="ci-runner-v1"
    )
    lens = TrustLens(
        name="v03-ci",
        trusted_runners={
            "sandbox_exec_v1": frozenset({fp_ci}),
            "formal_checker_v1": frozenset({fp_ci}),
        },
    )

    root = Path(__file__).resolve().parent.parent
    ph_w, uri_w, sz_w, uncomp_w = store.cas.put_directory_tar(root / "benchmarks" / "opt_wedge")
    cat = {c.cid: c for c in build_candidate_catalog()}

    def _add_opt_claim(cid: str) -> dict:
        cfg = cat[cid]
        art = build_artifact(
            priv_gem,
            payload_hash=ph_w,
            kind="code_experiment",
            uri=uri_w,
            size_bytes=sz_w,
            max_uncompressed_bytes=max(65536, uncomp_w * 2),
            verification_adapter="sandbox_exec_v1",
            environment={"runtime": "python:3.12", "random_seeds": [101], "deterministic": True},
            entrypoint_argv=cfg.to_argv(sys.executable),
            license_id="Apache-2.0",
            author=auth_gem,
        )
        store.save_artifact(art)
        node = build_node(
            priv_gem,
            kind="claim",
            title=cfg.title,
            statement=cfg.statement,
            domain_tags=list(cfg.domain_tags),
            artifacts=[art["id"]],
            verification_contract={
                "kind": "metric_predicate",
                "contract_role": "positive_claim",
                "evaluation_mode": "held_out_evaluator",
                "adapter_id": "sandbox_exec_v1",
                "dataset_hash": ho_hash,
                "benchmark_id": BENCHMARK_ID,
                "predicates": [
                    {"metric": "val_loss", "op": "<=", "value": TARGET_LOSS_THRESHOLD},
                    {"metric": "diverged", "op": "==", "value": False},
                ],
            },
            author=auth_gem,
        )
        store.save_node(node)
        return node

    n_overfit = _add_opt_claim("overfit_clip_magic")
    n_lbfgs = _add_opt_claim("lbfgs_std")

    # Cross-domain Lean 4 theorem in the EXACT SAME repository!
    _, stmt_hash = canonical_lean_statement_hash("∀ n : Nat, n + 0 = n")
    art_lean = _mk_lean_artifact(
        store,
        priv_gem,
        auth_gem,
        "theorem add_zero_right : ∀ n : Nat, n + 0 = n := fun n => Nat.add_zero n\n",
        "add_zero_right",
    )
    n_lean = build_node(
        priv_gem,
        kind="claim",
        title="Formal math lemma: right identity of Nat addition",
        statement="For all n : Nat, n + 0 = n.",
        domain_tags=["formal-math"],
        artifacts=[art_lean["id"]],
        verification_contract={
            "kind": "formal_proposition",
            "contract_role": "positive_claim",
            "adapter_id": "formal_checker_v1",
            "formal_target": {
                "theorem_name": "add_zero_right",
                "statement_hash": stmt_hash,
                "axioms": [],
            },
        },
        author=auth_gem,
    )
    store.save_node(n_lean)

    # Same-family redteam (gemini auditing gemini) MUST skip all 3 nodes!
    res_same = run_adversarial_ci(
        store,
        redteam_private_key=priv_gem2,
        redteam_author=auth_gem2,
        runner_private_key=priv_ci,
        runner_author=auth_ci,
        held_out_data_dir=ho_dir,
        trust_lens=lens,
    )
    assert res_same["skipped"] == 3
    assert res_same["falsified"] == 0

    # Cross-family redteam (deepseek auditing gemini) catches overfit trap & verifies L-BFGS + Lean 4!
    res_cross = run_adversarial_ci(
        store,
        redteam_private_key=priv_dsk,
        redteam_author=auth_dsk,
        runner_private_key=priv_ci,
        runner_author=auth_ci,
        held_out_data_dir=ho_dir,
        trust_lens=lens,
    )
    by_nid = {f["node_id"]: f for f in res_cross["findings"]}
    assert by_nid[n_overfit["id"]]["action"] == "falsify"
    assert by_nid[n_lbfgs["id"]]["action"] == "corroborate"
    assert by_nid[n_lean["id"]]["action"] == "corroborate"
    assert len(res_cross["local_formal_verified_receipts"]) == 1

    # Entire cross-domain repo passes Stage 0 validation with zero errors!
    assert Stage0Validator().validate_snapshot(
        store.load_snapshot(), cas=store.cas, verify_local_blobs=True
    ).ok


@pytest.mark.skipif(not LEAN_AVAILABLE, reason="Lean 4 binary not installed on this host")
def test_cli_redteam_and_build_index_reverify_formal(tmp_path: Path) -> None:
    """CLI end-to-end test for `limes redteam` and `limes build-index --reverify-formal`."""
    repo = tmp_path / "cli_repo"
    store = LimesStore(repo)
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(
        store,
        "agent:proposer-claude",
        "human_steered_agent",
        steering_human_id="human:alice",
        agent_model="claude-opus-4",
        model_family="claude",
    )
    priv_rt, _, _, _ = _mk_actor(
        store,
        "agent:redteam-gemini",
        "human_steered_agent",
        steering_human_id="human:bob",
        agent_model="gemini-3-pro",
        model_family="gemini",
    )
    priv_rn, _, _, _ = _mk_actor(
        store, "runner:ci-lean", "autonomous_agent", agent_model="lean4-ci"
    )
    rt_key = tmp_path / "rt.pem"
    rn_key = tmp_path / "rn.pem"
    save_private_key(rt_key, priv_rt)
    save_private_key(rn_key, priv_rn)

    _, stmt_hash = canonical_lean_statement_hash("∀ x : Nat, 0 + x = x")
    art = _mk_lean_artifact(
        store,
        priv_a,
        auth_a,
        "theorem zero_add_nat : ∀ x : Nat, 0 + x = x := fun x => Nat.zero_add x\n",
        "zero_add_nat",
    )
    node = build_node(
        priv_a,
        kind="claim",
        title="Left identity of Nat addition",
        statement="For all x : Nat, 0 + x = x.",
        domain_tags=["formal-math"],
        artifacts=[art["id"]],
        verification_contract={
            "kind": "formal_proposition",
            "contract_role": "positive_claim",
            "adapter_id": "formal_checker_v1",
            "formal_target": {
                "theorem_name": "zero_add_nat",
                "statement_hash": stmt_hash,
                "axioms": [],
            },
        },
        author=auth_a,
    )
    store.save_node(node)

    runner = CliRunner()
    res_rt = runner.invoke(
        cli_main,
        [
            "redteam",
            "--repo",
            str(repo),
            "--key",
            str(rt_key),
            "--runner-key",
            str(rn_key),
        ],
    )
    assert res_rt.exit_code == 0, res_rt.output
    payload_rt = json.loads(res_rt.output)
    assert payload_rt["corroborated_or_reproduced"] == 1
    assert len(payload_rt["local_formal_verified_receipts"]) == 1

    res_idx = runner.invoke(
        cli_main,
        ["build-index", "--repo", str(repo), "--reverify-formal"],
    )
    assert res_idx.exit_code == 0, res_idx.output
    payload_idx = json.loads(res_idx.output)
    assert payload_idx["local_formal_verified_count"] == 1
    assert payload_idx["node_count"] == 1
