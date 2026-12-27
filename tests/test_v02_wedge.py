"""Tests for Limes v0.2 Verifiable Optimization Wedge & 3-Arm Empirical A/B Benchmark."""

from __future__ import annotations

from pathlib import Path

from benchmarks.ab_trojan_horse import run_ab_benchmark


def test_ab_trojan_horse_benchmark_proves_compute_savings_and_zero_false_positives(tmp_path: Path) -> None:
    report = run_ab_benchmark(n_sessions=8, max_steps=10, out_dir=tmp_path / "results")

    assert report["arm_b1_limes_audit"]["stage0_ok"] is True
    assert report["arm_b_limes_audit"]["stage0_ok"] is True
    assert (tmp_path / "results" / "ab_report.json").is_file()
    assert (tmp_path / "results" / "ab_report.md").is_file()

    arm_a = report["arm_a_isolated"]
    arm_b1 = report["arm_b1_dead_end_memory_only"]
    arm_b2 = report["arm_b_limes_mcp"]

    # Even WITHOUT winner reuse (Arm B1), shared dead-end memory + adversarial CI cuts waste & catches traps!
    assert arm_b1["total_dead_ends_hit"] < arm_a["total_dead_ends_hit"]
    assert arm_b1["total_experiments_run"] < arm_a["total_experiments_run"]
    assert arm_b1["false_positive_overfit_acceptances"] == 0
    assert arm_b1["genuine_breakthroughs"] >= arm_a["genuine_breakthroughs"]

    # Full Limes (Arm B2) saves even more compute with zero false positives!
    assert arm_b2["total_experiments_run"] <= arm_b1["total_experiments_run"]
    assert arm_b2["false_positive_overfit_acceptances"] == 0
    assert arm_b2["genuine_breakthroughs"] >= arm_a["genuine_breakthroughs"]
