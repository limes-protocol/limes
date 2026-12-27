"""Stage 0 Validator tests: N-1/N-2/N-3/A-1, author==key spoofing, cycles, depth-2 meta-review, C1 adapter check."""

from __future__ import annotations

from pathlib import Path

from limes.crypto import build_key_record, generate_ed25519_keypair, utc_now_iso
from limes.models import (
    author_from_key_record,
    build_artifact,
    build_attestation,
    build_node,
    build_receipt,
    target_contract_hash,
)
from limes.store import LimesStore
from limes.validator import Stage0Validator


def _setup_repo_with_valid_claim(tmp_path: Path):
    store = LimesStore(tmp_path)
    store.init()

    priv_a, _, _ = generate_ed25519_keypair()
    key_a = build_key_record(priv_a, owner_id="human:alice", actor_type="human")
    store.save_key(key_a)

    priv_b, _, _ = generate_ed25519_keypair()
    key_b = build_key_record(priv_b, owner_id="human:bob", actor_type="human")
    store.save_key(key_b)

    priv_r, _, _ = generate_ed25519_keypair()
    key_r = build_key_record(
        priv_r,
        owner_id="runner:ci-1",
        actor_type="autonomous_agent",
        agent_model="sandbox-runner-v1",
    )
    store.save_key(key_r)

    p_hash, uri, sz = store.cas.put_bytes(b"print('ok')")
    art = build_artifact(
        priv_a,
        payload_hash=p_hash,
        kind="code_experiment",
        uri=uri,
        size_bytes=sz,
        verification_adapter="sandbox_exec_v1",
        environment={"runtime": "python:3.14", "deterministic": True, "random_seeds": [1]},
        entrypoint_argv=["python3", "run.py"],
        license_id="Apache-2.0",
        author=author_from_key_record(key_a),
    )
    store.save_artifact(art)

    contract = {
        "kind": "metric_predicate",
        "contract_role": "positive_claim",
        "adapter_id": "sandbox_exec_v1",
        "predicates": [{"metric": "val_loss", "op": "<=", "value": 0.2}],
    }
    node = build_node(
        priv_a,
        kind="claim",
        title="Baseline achieves loss <= 0.2",
        statement="Method A achieves val_loss <= 0.2 on benchmark.",
        domain_tags=["optimization"],
        artifacts=[art["id"]],
        verification_contract=contract,
        author=author_from_key_record(key_a),
    )
    store.save_node(node)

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
        measured_metrics={"val_loss": 0.14},
        execution_log_hash="c" * 64,
        elapsed_ms=250,
        diagnostics=[],
        runner=author_from_key_record(key_r),
    )
    store.save_receipt(rec)

    att = build_attestation(
        priv_b,
        target_id=node["id"],
        verdict="corroborate",
        artifact_id=art["id"],
        receipt_id=rec["id"],
        summary="Independently verified loss <= 0.2 in sandbox.",
        author=author_from_key_record(key_b),
    )
    store.save_attestation(att)
    return store, (priv_a, key_a), (priv_b, key_b), (priv_r, key_r), art, node, rec, att


def test_valid_snapshot_passes_stage0(tmp_path: Path) -> None:
    store, *_ = _setup_repo_with_valid_claim(tmp_path)
    report = Stage0Validator().validate_snapshot(
        store.load_snapshot(), cas=store.cas, verify_local_blobs=True
    )
    assert report.ok, report.errors


def test_rejects_author_id_spoofing_against_keys(tmp_path: Path) -> None:
    store, (priv_a, key_a), (priv_b, key_b), _, art, *_ = _setup_repo_with_valid_claim(tmp_path)
    spoofed_author = {**author_from_key_record(key_b), "id": "human:alice"}  # signed by Bob, claims Alice!
    spoofed_node = build_node(
        priv_b,
        kind="hypothesis",
        title="Spoofed author identity test",
        statement="Attacker signs with own key while claiming another owner_id.",
        domain_tags=["security"],
        author=spoofed_author,
    )
    errs = Stage0Validator().validate_node(spoofed_node, store.load_snapshot().keys)
    assert any("does not match key owner_id" in e for e in errs)


def test_rejects_canonical_adapter_strength_forgery(tmp_path: Path) -> None:
    store, _, _, (priv_r, key_r), art, node, *_ = _setup_repo_with_valid_claim(tmp_path)
    # Runner claims adapter_strength='formal' for sandbox_exec_v1!
    forged_rec = build_receipt(
        priv_r,
        artifact_id=art["id"],
        target_id=node["id"],
        contract_hash=target_contract_hash(node),
        adapter_id="sandbox_exec_v1",
        adapter_version="0.1.0",
        adapter_strength="formal",
        passed=True,
        contract_outcome="refuted",
        measured_metrics={},
        execution_log_hash="e" * 64,
        elapsed_ms=5,
        diagnostics=[],
        runner=author_from_key_record(key_r),
    )
    snap = store.load_snapshot()
    errs = Stage0Validator().validate_receipt(
        forged_rec,
        snap.keys,
        artifacts=snap.artifacts,
        nodes=snap.nodes,
        attestations=snap.attestations,
    )
    assert any("does not match canonical strength" in e for e in errs)


def test_rejects_contract_hash_mismatch_1_plus_1_exploit(tmp_path: Path) -> None:
    store, _, _, (priv_r, key_r), art, node, *_ = _setup_repo_with_valid_claim(tmp_path)
    unrelated_rec = build_receipt(
        priv_r,
        artifact_id=art["id"],
        target_id=node["id"],
        contract_hash="9" * 64,  # wrong contract_hash!
        adapter_id="sandbox_exec_v1",
        adapter_version="0.1.0",
        adapter_strength="deterministic_exec",
        passed=True,
        contract_outcome="refuted",
        measured_metrics={},
        execution_log_hash="e" * 64,
        elapsed_ms=5,
        diagnostics=[],
        runner=author_from_key_record(key_r),
    )
    snap = store.load_snapshot()
    errs = Stage0Validator().validate_receipt(
        unrelated_rec,
        snap.keys,
        artifacts=snap.artifacts,
        nodes=snap.nodes,
        attestations=snap.attestations,
    )
    assert any("contract_hash mismatch" in e for e in errs)


def test_rejects_depth2_meta_review(tmp_path: Path) -> None:
    store, (priv_a, key_a), (priv_b, key_b), (priv_r, key_r), art, node, _, att_depth0 = (
        _setup_repo_with_valid_claim(tmp_path)
    )
    # Depth-1 meta-attestation targeting att_depth0 (valid)
    rec_meta1 = build_receipt(
        priv_r,
        artifact_id=art["id"],
        target_id=att_depth0["id"],
        contract_hash=target_contract_hash(att_depth0),
        adapter_id="sandbox_exec_v1",
        adapter_version="0.1.0",
        adapter_strength="deterministic_exec",
        passed=True,
        contract_outcome="refuted",
        measured_metrics={"leak": True},
        execution_log_hash="d" * 64,
        elapsed_ms=10,
        diagnostics=[],
        runner=author_from_key_record(key_r),
    )
    store.save_receipt(rec_meta1)
    att_depth1 = build_attestation(
        priv_a,
        target_id=att_depth0["id"],
        verdict="falsify",
        challenge_kind="data_leakage",
        artifact_id=art["id"],
        receipt_id=rec_meta1["id"],
        summary="Depth-1 meta-review flagging data leakage in att_depth0.",
        author=author_from_key_record(key_a),
    )
    store.save_attestation(att_depth1)

    # Depth-2 meta-attestation targeting att_depth1 -> MUST BE REJECTED!
    rec_meta2 = build_receipt(
        priv_r,
        artifact_id=art["id"],
        target_id=att_depth1["id"],
        contract_hash=target_contract_hash(att_depth1),
        adapter_id="sandbox_exec_v1",
        adapter_version="0.1.0",
        adapter_strength="deterministic_exec",
        passed=True,
        contract_outcome="refuted",
        measured_metrics={},
        execution_log_hash="f" * 64,
        elapsed_ms=10,
        diagnostics=[],
        runner=author_from_key_record(key_r),
    )
    att_depth2 = build_attestation(
        priv_b,
        target_id=att_depth1["id"],
        verdict="falsify",
        challenge_kind="artifact_bug",
        artifact_id=art["id"],
        receipt_id=rec_meta2["id"],
        summary="Attempting illegal depth-2 flip-flop meta-review.",
        author=author_from_key_record(key_b),
    )
    snap = store.load_snapshot()
    snap.receipts[rec_meta2["id"]] = rec_meta2
    errs = Stage0Validator().validate_attestation(
        att_depth2,
        snap.keys,
        artifacts=snap.artifacts,
        receipts=snap.receipts,
        nodes=snap.nodes,
        attestations=snap.attestations,
    )
    assert any("meta-review depth > 1 forbidden" in e for e in errs)


def test_rejects_verdict_outcome_mismatch_and_revoked_ingress(tmp_path: Path) -> None:
    store, (priv_a, key_a), (priv_b, key_b), _, art, node, rec_satisfied, _ = (
        _setup_repo_with_valid_claim(tmp_path)
    )
    # Using a 'satisfied' receipt for verdict='falsify' MUST fail A-1!
    bad_att = build_attestation(
        priv_b,
        target_id=node["id"],
        verdict="falsify",
        artifact_id=art["id"],
        receipt_id=rec_satisfied["id"],
        summary="Trying to falsify using a satisfied receipt.",
        author=author_from_key_record(key_b),
    )
    snap = store.load_snapshot()
    errs = Stage0Validator().validate_attestation(
        bad_att,
        snap.keys,
        artifacts=snap.artifacts,
        receipts=snap.receipts,
        nodes=snap.nodes,
        attestations=snap.attestations,
    )
    assert any("requires passed=true and contract_outcome='refuted'" in e for e in errs)

    # Revoked key rejected on new ingress
    revoked_key_b = build_key_record(
        priv_b,
        owner_id="human:bob",
        actor_type="human",
        revocation={"reason": "rotated", "revoked_at": utc_now_iso()},
    )
    snap.keys[revoked_key_b["fingerprint"]] = revoked_key_b
    new_hyp = build_node(
        priv_b,
        kind="hypothesis",
        title="Post-revocation ingress attempt",
        statement="Should be rejected when check_ingress_revocation=True.",
        domain_tags=["security"],
        author=author_from_key_record(revoked_key_b),
    )
    errs_rev = Stage0Validator().validate_node(
        new_hyp, snap.keys, check_ingress_revocation=True
    )
    assert any("revoked (rotated); ingress rejected" in e for e in errs_rev)


def test_dag_cycle_detection(tmp_path: Path) -> None:
    store, (priv_a, key_a), *_ = _setup_repo_with_valid_claim(tmp_path)
    # Synthetically inject a cycle (only possible via forged/tampered IDs; Stage 0 must still catch it)
    n1 = build_node(
        priv_a,
        kind="problem",
        title="Cycle node 1",
        statement="Problem node 1 in artificial cycle test.",
        domain_tags=["math"],
        author=author_from_key_record(key_a),
    )
    n2 = build_node(
        priv_a,
        kind="problem",
        title="Cycle node 2",
        statement="Problem node 2 depending on node 1.",
        domain_tags=["math"],
        depends_on=[{"target_id": n1["id"], "relation": "requires"}],
        author=author_from_key_record(key_a),
    )
    n1_cyclic = {**n1, "depends_on": [{"target_id": n2["id"], "relation": "requires"}]}
    errs = Stage0Validator().check_dag_acyclicity({n1["id"]: n1_cyclic, n2["id"]: n2})
    assert any("DAG cycle detected" in e for e in errs)
