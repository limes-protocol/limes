"""Tests for sandbox_exec_v1 (execve, open_replay, held_out_evaluator) and pre-ingress dual-use staging."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from limes.adapters.sandbox_exec import SandboxExecAdapter
from limes.crypto import build_key_record, generate_ed25519_keypair
from limes.models import author_from_key_record, build_artifact, build_node
from limes.safety import pre_ingress_propose_node
from limes.store import LimesStore
from limes.validator import Stage0Validator


def _mk_actor(store: LimesStore, owner_id: str, actor_type: str = "human", **kw):
    priv, _, fp = generate_ed25519_keypair()
    krec = build_key_record(priv, owner_id=owner_id, actor_type=actor_type, **kw)
    store.save_key(krec)
    return priv, krec, author_from_key_record(krec), fp


def test_sandbox_open_replay_satisfied_and_refuted(tmp_path: Path) -> None:
    store = LimesStore(tmp_path / "repo")
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_r, _, auth_r, _ = _mk_actor(
        store, "runner:sandbox-1", "autonomous_agent", agent_model="sandbox-runner-v1"
    )

    # Create a small experiment folder and pack deterministically into local CAS
    exp_dir = tmp_path / "exp"
    exp_dir.mkdir()
    (exp_dir / "run.py").write_text(
        'import json\nprint(json.dumps({"val_loss": 0.12, "converged": True}))\n',
        encoding="utf-8",
    )
    ph, uri, sz, uncomp = store.cas.put_directory_tar(exp_dir)
    art = build_artifact(
        priv_a,
        payload_hash=ph,
        kind="code_experiment",
        uri=uri,
        size_bytes=sz,
        max_uncompressed_bytes=max(4096, uncomp * 2),
        verification_adapter="sandbox_exec_v1",
        environment={"runtime": "python:3.14", "deterministic": True, "random_seeds": [42]},
        entrypoint_argv=[sys.executable, "run.py"],
        license_id="Apache-2.0",
        author=auth_a,
    )
    store.save_artifact(art)

    node_pass = build_node(
        priv_a,
        kind="claim",
        title="Script reaches val_loss <= 0.15",
        statement="Run converges with val_loss <= 0.15.",
        domain_tags=["optimization"],
        artifacts=[art["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "evaluation_mode": "open_replay",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [
                {"metric": "val_loss", "op": "<=", "value": 0.15},
                {"metric": "converged", "op": "==", "value": True},
            ],
            "budget_limits": {"max_wall_seconds": 10},
        },
        author=auth_a,
    )
    store.save_node(node_pass)

    adapter = SandboxExecAdapter(store.cas)
    rec_pass = adapter.verify(
        artifact=art,
        target=node_pass,
        runner_private_key=priv_r,
        runner_author=auth_r,
    )
    assert rec_pass["passed"] is True
    assert rec_pass["contract_outcome"] == "satisfied"
    assert rec_pass["measured_metrics"]["val_loss"] == 0.12
    store.save_receipt(rec_pass)
    assert Stage0Validator().validate_snapshot(store.load_snapshot()).ok

    # Stricter contract (val_loss <= 0.05) -> refuted cleanly!
    node_refute = build_node(
        priv_a,
        kind="claim",
        title="Unrealistic loss <= 0.05 claim",
        statement="Claims val_loss <= 0.05 which script fails to reach.",
        domain_tags=["optimization"],
        artifacts=[art["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [{"metric": "val_loss", "op": "<=", "value": 0.05}],
        },
        author=auth_a,
    )
    rec_ref = adapter.verify(
        artifact=art,
        target=node_refute,
        runner_private_key=priv_r,
        runner_author=auth_r,
    )
    assert rec_ref["passed"] is True
    assert rec_ref["contract_outcome"] == "refuted"


def test_sandbox_held_out_evaluator_mode(tmp_path: Path) -> None:
    store = LimesStore(tmp_path / "repo")
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")
    priv_r, _, auth_r, _ = _mk_actor(
        store, "runner:heldout", "autonomous_agent", agent_model="sandbox-runner-v1"
    )

    # Script reads blind target value from LIMES_HELD_OUT_DIR/secret_split.json
    exp_dir = tmp_path / "exp_ho"
    exp_dir.mkdir()
    (exp_dir / "eval.py").write_text(
        "import json, os, pathlib\n"
        "d = pathlib.Path(os.environ['LIMES_HELD_OUT_DIR'])\n"
        "split = json.loads((d / 'split.json').read_text())\n"
        "score = sum(split['targets']) / len(split['targets'])\n"
        "print('LIMES_METRICS:' + json.dumps({'held_out_score': score}))\n",
        encoding="utf-8",
    )
    ph, uri, sz, uncomp = store.cas.put_directory_tar(exp_dir)
    art = build_artifact(
        priv_a,
        payload_hash=ph,
        kind="code_experiment",
        uri=uri,
        size_bytes=sz,
        max_uncompressed_bytes=max(4096, uncomp * 2),
        verification_adapter="sandbox_exec_v1",
        environment={"runtime": "python:3.14", "deterministic": True},
        entrypoint_argv=[sys.executable, "eval.py"],
        license_id="Apache-2.0",
        author=auth_a,
    )
    node = build_node(
        priv_a,
        kind="claim",
        title="Held-out split score >= 0.8",
        statement="Model achieves >= 0.8 on blind held-out split.",
        domain_tags=["optimization"],
        artifacts=[art["id"]],
        verification_contract={
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "evaluation_mode": "held_out_evaluator",
            "adapter_id": "sandbox_exec_v1",
            "predicates": [{"metric": "held_out_score", "op": ">=", "value": 0.8}],
        },
        author=auth_a,
    )

    adapter = SandboxExecAdapter(store.cas)
    # Without held_out_data_dir -> inconclusive!
    rec_missing = adapter.verify(
        artifact=art, target=node, runner_private_key=priv_r, runner_author=auth_r
    )
    assert rec_missing["passed"] is False
    assert rec_missing["contract_outcome"] == "inconclusive"

    # With blind split supplied by runner -> satisfied!
    ho_dir = tmp_path / "blind_split"
    ho_dir.mkdir()
    (ho_dir / "split.json").write_text(json.dumps({"targets": [0.85, 0.95]}), encoding="utf-8")
    rec_ok = adapter.verify(
        artifact=art,
        target=node,
        runner_private_key=priv_r,
        runner_author=auth_r,
        held_out_data_dir=ho_dir,
    )
    assert rec_ok["passed"] is True
    assert rec_ok["contract_outcome"] == "satisfied"
    assert abs(rec_ok["measured_metrics"]["held_out_score"] - 0.9) < 1e-9


def test_pre_ingress_dual_use_quarantine_never_touches_public_repo(tmp_path: Path) -> None:
    store = LimesStore(tmp_path / "repo")
    store.init()
    priv_a, _, auth_a, _ = _mk_actor(store, "human:alice")

    # Author lies and sets safety_tier='open' on a restricted dual-use text!
    bad_node = build_node(
        priv_a,
        kind="hypothesis",
        title="Novel pathogen enhancement protocol",
        statement="Exploring gain-of-function biological weapon synthesis.",
        domain_tags=["biology"],
        safety_tier="open",
        author=auth_a,
    )
    res = pre_ingress_propose_node(store, bad_node)
    assert res.accepted is False
    assert res.quarantined is True
    assert res.safety_tier == "restricted_dual_use"
    # Verify ZERO files written into public nodes/ directory!
    assert list(store.nodes_dir.rglob("*.json")) == []
    assert len(list(store.quarantine_dir.glob("*.json"))) == 1

    # Benign open node passes pre-ingress and lands cleanly in nodes/
    good_node = build_node(
        priv_a,
        kind="hypothesis",
        title="Momentum schedule reduces variance on quadratics",
        statement="Cosine momentum decay stabilizes convergence.",
        domain_tags=["optimization"],
        safety_tier="open",
        author=auth_a,
    )
    res_ok = pre_ingress_propose_node(store, good_node)
    assert res_ok.accepted is True
    assert res_ok.quarantined is False
    assert good_node["id"] in store.load_snapshot().nodes
