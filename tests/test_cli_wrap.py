"""End-to-end CLI tests: init, keygen, wrap (claim + auto-inverted negative_result), attest, verify, preflight."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from click.testing import CliRunner

from limes.cli import main


def test_cli_end_to_end_wrap_claim_and_auto_inverted_negative_result(tmp_path: Path) -> None:
    runner = CliRunner()
    repo = tmp_path / "repo"

    # 1. Init repo & generate Alice (author), Bob (verifier), and CI runner keys
    r_init = runner.invoke(main, ["init", "--repo", str(repo)])
    assert r_init.exit_code == 0, r_init.output

    def _keygen(owner: str, actor_type: str = "human", extra: list[str] | None = None):
        args = ["keygen", "--repo", str(repo), "--owner-id", owner, "--actor-type", actor_type] + (extra or [])
        res = runner.invoke(main, args)
        assert res.exit_code == 0, res.output
        return json.loads(res.output)

    k_alice = _keygen("human:alice")
    k_bob = _keygen("human:bob")
    k_runner = _keygen("runner:ci-1", "autonomous_agent", ["--agent-model", "sandbox-runner-v1"])

    # Goal contract: val_loss <= 0.15
    contract_file = tmp_path / "goal_contract.json"
    contract_file.write_text(
        json.dumps(
            {
                "kind": "metric_predicate",
                "contract_role": "positive_claim",
                "adapter_id": "sandbox_exec_v1",
                "predicates": [{"metric": "val_loss", "op": "<=", "value": 0.15}],
            }
        ),
        encoding="utf-8",
    )

    # 2A. Passing experiment -> `limes wrap` creates a `claim`!
    exp_good = tmp_path / "exp_good"
    exp_good.mkdir()
    (exp_good / "train.py").write_text(
        'import json; print(json.dumps({"val_loss": 0.11}))\n', encoding="utf-8"
    )
    r_claim = runner.invoke(
        main,
        [
            "wrap",
            "--repo", str(repo),
            "--contract", str(contract_file),
            "--key", k_alice["private_key_path"],
            "--runner-key", k_runner["private_key_path"],
            "--title", "Adaptive step reaches val_loss <= 0.15",
            "--statement", "Adaptive preconditioning achieves val_loss <= 0.15 on benchmark.",
            "--domain", "optimization",
            "--workdir", str(exp_good),
            "--", sys.executable, "train.py",
        ],
    )
    assert r_claim.exit_code == 0, r_claim.output
    out_claim = json.loads(r_claim.output)
    assert out_claim["kind"] == "claim"
    assert out_claim["contract_role"] == "positive_claim"
    assert out_claim["contract_outcome"] == "satisfied"

    # 2B. Failing experiment -> `limes wrap` AUTO-INVERTS contract and creates `negative_result`!
    exp_bad = tmp_path / "exp_bad"
    exp_bad.mkdir()
    (exp_bad / "train.py").write_text(
        'import json; print(json.dumps({"val_loss": 2.75}))\n', encoding="utf-8"
    )
    r_neg = runner.invoke(
        main,
        [
            "wrap",
            "--repo", str(repo),
            "--contract", str(contract_file),
            "--key", k_alice["private_key_path"],
            "--runner-key", k_runner["private_key_path"],
            "--title", "Naive aggressive clipping diverges above 0.15",
            "--statement", "Aggressive gradient clipping fails to converge below 0.15.",
            "--domain", "optimization",
            "--blocking", "Fixed global step size",
            "--workdir", str(exp_bad),
            "--", sys.executable, "train.py",
        ],
    )
    assert r_neg.exit_code == 0, r_neg.output
    out_neg = json.loads(r_neg.output)
    assert out_neg["kind"] == "negative_result"
    assert out_neg["contract_role"] == "negative_reproduction"
    assert out_neg["contract_outcome"] == "satisfied"  # Failure reproduced cleanly!

    # 3. Bob independently reproduces Alice's negative_result via `limes attest` -> confirmed_dead_end!
    r_att = runner.invoke(
        main,
        [
            "attest",
            "--repo", str(repo),
            "--target", out_neg["node_id"],
            "--verdict", "reproduce",
            "--key", k_bob["private_key_path"],
            "--runner-key", k_runner["private_key_path"],
            "--artifact-id", out_neg["artifact_id"],
            "--summary", "Reproduced aggressive clipping divergence cleanly with zero bugs.",
        ],
    )
    assert r_att.exit_code == 0, r_att.output
    out_att = json.loads(r_att.output)
    assert out_att["updated_target_state"]["status"] == "confirmed_dead_end"

    # 4. Full Stage-0 verification of entire repo passes including CAS blobs!
    r_ver = runner.invoke(main, ["verify", "--repo", str(repo), "--verify-blobs"])
    assert r_ver.exit_code == 0, r_ver.output
    assert json.loads(r_ver.output)["ok"] is True

    # 5. `limes preflight` immediately warns a new agent about the confirmed dead end!
    r_pre = runner.invoke(
        main,
        [
            "preflight",
            "--repo", str(repo),
            "--hypothesis", "Try aggressive gradient clipping for optimization",
            "--method", "aggressive clipping fixed step",
            "--domain", "optimization",
        ],
    )
    assert r_pre.exit_code == 0, r_pre.output
    pre = json.loads(r_pre.output)
    assert any(d["node_id"] == out_neg["node_id"] for d in pre["dead_ends_to_avoid"])
