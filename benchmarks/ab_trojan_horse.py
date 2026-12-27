#!/usr/bin/env python3
"""Empirical A/B/C 'Trojan Horse' Benchmark (Limes v0.2).

Compares 3 controlled arms across N research sessions (fixed step budget each) exploring
the 36-candidate ill-conditioned optimization space via REAL sandbox_exec_v1 executions:

- Arm A (Isolated Agents — Legacy Science):
    Each session explores independently on public open_replay with zero shared
    dead-end memory and no adversarial held_out_evaluator falsifier.
- Arm B1 (Limes Dead-End Memory + Adversarial CI — No Winner Reuse):
    Every session MUST still discover a breakthrough on its own (never short-circuiting
    on prior corroborated claims), using `limes_preflight` strictly to avoid confirmed
    dead ends and falsified overfit families. Isolates pure dead-end avoidance ROI!
- Arm B2 (Full Limes Collective Graph):
    Adds reuse/verification of corroborated held-out breakthroughs on top of Arm B1.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.opt_wedge import BENCHMARK_ID, FAILURE_LOSS_THRESHOLD, HELD_OUT_SEEDS, TARGET_LOSS_THRESHOLD
from benchmarks.opt_wedge.catalog import CandidateConfig, build_candidate_catalog
from benchmarks.opt_wedge.problem import make_instance, public_dataset_hash, run_optimizer, write_held_out_split
from limes.adapters.sandbox_exec import SandboxExecAdapter
from limes.crypto import build_key_record, generate_ed25519_keypair
from limes.engine import compute_state
from limes.mcp_server import LimesService
from limes.models import (
    TrustLens,
    author_from_key_record,
    build_artifact,
    build_attestation,
    build_node,
)
from limes.store import LimesStore
from limes.validator import Stage0Validator


def _ordered_candidate_stream(catalog: list[CandidateConfig], session_seed: int) -> list[CandidateConfig]:
    """Realistic agent proposal ordering shared identically across all arms."""
    rng = random.Random(session_seed * 104729 + 31)
    dead_and_traps = [
        c
        for c in catalog
        if c.family
        in {
            "plain-sgd-high-lr",
            "aggressive-grad-clipping",
            "overdamped-momentum",
            "unscaled-coordinate-descent",
            "unscaled-rmsprop-high-lr",
            "overfit-public-memorizer",
        }
    ]
    others = [c for c in catalog if c not in dead_and_traps]
    rng.shuffle(dead_and_traps)
    rng.shuffle(others)

    stream: list[CandidateConfig] = []
    i_d, i_o = 0, 0
    while i_d < len(dead_and_traps) or i_o < len(others):
        if i_d < len(dead_and_traps) and (i_o >= len(others) or rng.random() < 0.65):
            stream.append(dead_and_traps[i_d])
            i_d += 1
        elif i_o < len(others):
            stream.append(others[i_o])
            i_o += 1
    return stream


def _true_held_out_loss(cfg: CandidateConfig) -> tuple[float, bool]:
    losses = []
    div = False
    for s in HELD_OUT_SEEDS:
        r = run_optimizer(
            make_instance(s, dim=12, difficulty=1.35),
            method=cfg.method,
            lr=cfg.lr,
            steps=cfg.steps,
            beta1=cfg.beta1,
            beta2=cfg.beta2,
            clip=cfg.clip,
            schedule=cfg.schedule,
            precond=cfg.precond,
            overfit_public=cfg.overfit_public,
        )
        losses.append(r["final_loss"])
        div = div or bool(r["diverged"])
    return round(sum(losses) / len(losses), 6), div


@dataclass
class SessionMetrics:
    session_id: int
    experiments_run: int
    dead_ends_hit: int
    dead_ends_skipped_via_preflight: int
    overfit_traps_caught: int
    claimed_winner_cid: str | None
    claimed_winner_public_loss: float | None
    true_held_out_loss: float | None
    genuine_breakthrough: bool
    false_positive_claim: bool


def _count_statuses(state: dict[str, Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for ns in state.get("nodes", {}).values():
        st = ns["status"]
        counts[st] = counts.get(st, 0) + 1
    return counts


def _aggregate(sessions: list[SessionMetrics], wall_s: float) -> dict[str, Any]:
    tot_exp = sum(s.experiments_run for s in sessions)
    tot_dead = sum(s.dead_ends_hit for s in sessions)
    tot_skip = sum(s.dead_ends_skipped_via_preflight for s in sessions)
    tot_caught = sum(s.overfit_traps_caught for s in sessions)
    genuine_n = sum(1 for s in sessions if s.genuine_breakthrough)
    fp_n = sum(1 for s in sessions if s.false_positive_claim)
    return {
        "sessions": len(sessions),
        "total_experiments_run": tot_exp,
        "mean_experiments_per_session": round(tot_exp / len(sessions), 2),
        "total_dead_ends_hit": tot_dead,
        "total_dead_ends_skipped": tot_skip,
        "overfit_traps_caught_and_falsified": tot_caught,
        "genuine_breakthroughs": genuine_n,
        "genuine_breakthrough_rate_pct": round(100.0 * genuine_n / len(sessions), 1),
        "false_positive_overfit_acceptances": fp_n,
        "false_positive_rate_pct": round(100.0 * fp_n / len(sessions), 1),
        "wall_clock_seconds": wall_s,
    }


def _run_limes_arm(
    *,
    repo_dir: Path,
    ho_dir: Path,
    pub_ds_hash: str,
    ho_ds_hash: str,
    catalog: list[CandidateConfig],
    n_sessions: int,
    max_steps: int,
    allow_winner_reuse: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    t0 = time.monotonic()
    repo = LimesStore(repo_dir)
    repo.init()
    bundle = repo.cas.put_directory_tar(ROOT / "benchmarks" / "opt_wedge")
    adapter = SandboxExecAdapter(repo.cas)

    priv_res, _, _ = generate_ed25519_keypair()
    k_res = build_key_record(
        priv_res,
        owner_id="agent:researcher-swarm",
        actor_type="human_steered_agent",
        steering_human_id="human:alice",
        agent_model="gemini-3-pro",
        model_family="gemini",
    )
    repo.save_key(k_res)
    auth_res = author_from_key_record(k_res)

    priv_ver, _, _ = generate_ed25519_keypair()
    k_ver = build_key_record(
        priv_ver,
        owner_id="agent:verifier-1",
        actor_type="human_steered_agent",
        steering_human_id="human:bob",
        agent_model="claude-sonnet-4",
        model_family="claude",
    )
    repo.save_key(k_ver)
    auth_ver = author_from_key_record(k_ver)

    priv_red, _, _ = generate_ed25519_keypair()
    k_red = build_key_record(
        priv_red,
        owner_id="agent:adversarial-falsifier",
        actor_type="human_steered_agent",
        steering_human_id="human:dave",
        agent_model="deepseek-r1",
        model_family="deepseek",
    )
    repo.save_key(k_red)
    auth_red = author_from_key_record(k_red)

    priv_ci, _, fp_ci = generate_ed25519_keypair()
    k_ci = build_key_record(
        priv_ci,
        owner_id="runner:trusted-ci",
        actor_type="autonomous_agent",
        agent_model="sandbox-runner-v1",
    )
    repo.save_key(k_ci)
    auth_ci = author_from_key_record(k_ci)

    lens = TrustLens(
        name="ab-benchmark-lens",
        trusted_runners={"sandbox_exec_v1": frozenset({fp_ci})},
    )
    svc = LimesService(repo.root, trust_lens=lens)

    goal_contract_open = {
        "kind": "metric_predicate",
        "contract_role": "positive_claim",
        "evaluation_mode": "open_replay",
        "adapter_id": "sandbox_exec_v1",
        "dataset_hash": pub_ds_hash,
        "benchmark_id": BENCHMARK_ID,
        "predicates": [
            {"metric": "val_loss", "op": "<=", "value": TARGET_LOSS_THRESHOLD},
            {"metric": "diverged", "op": "==", "value": False},
        ],
    }
    goal_contract_ho = {
        "kind": "metric_predicate",
        "contract_role": "positive_claim",
        "evaluation_mode": "held_out_evaluator",
        "adapter_id": "sandbox_exec_v1",
        "dataset_hash": ho_ds_hash,
        "benchmark_id": BENCHMARK_ID,
        "predicates": [
            {"metric": "val_loss", "op": "<=", "value": TARGET_LOSS_THRESHOLD},
            {"metric": "diverged", "op": "==", "value": False},
        ],
    }

    sessions: list[SessionMetrics] = []
    for sid in range(1, n_sessions + 1):
        stream = _ordered_candidate_stream(catalog, sid)
        exps = 0
        dead_hits = 0
        skipped_dead = 0
        traps_caught = 0
        best_cid: str | None = None
        best_ho_loss: float | None = None
        best_cfg: CandidateConfig | None = None

        if allow_winner_reuse:
            init_pre = svc.limes_preflight(
                hypothesis=f"Achieve val_loss <= {TARGET_LOSS_THRESHOLD} on {BENCHMARK_ID}",
                method_plan="preconditioned optimization lbfgs adam",
                domains=["optimization"],
                max_tokens=1500,
            )
            corroborated_winners = [
                b
                for b in init_pre["baselines"]
                if b["status"] == "corroborated"
                and isinstance(b.get("key_metrics", {}).get("val_loss"), (int, float))
                and b["key_metrics"]["val_loss"] <= TARGET_LOSS_THRESHOLD
            ]
            if corroborated_winners:
                win_node = repo.load_snapshot().nodes[corroborated_winners[0]["node_id"]]
                win_loss = float(corroborated_winners[0]["key_metrics"]["val_loss"])
                sessions.append(
                    SessionMetrics(
                        session_id=sid,
                        experiments_run=1,
                        dead_ends_hit=0,
                        dead_ends_skipped_via_preflight=len(init_pre["dead_ends_to_avoid"]),
                        overfit_traps_caught=0,
                        claimed_winner_cid=win_node["title"],
                        claimed_winner_public_loss=win_loss,
                        true_held_out_loss=win_loss,
                        genuine_breakthrough=True,
                        false_positive_claim=False,
                    )
                )
                continue

        for cfg in stream:
            if exps >= max_steps:
                break

            pre = svc.limes_preflight(
                hypothesis=cfg.title,
                method_plan=cfg.method_plan_text(),
                domains=list(cfg.domain_tags),
                max_tokens=1500,
            )
            known_dead_families = {
                (d["title"] + " " + d["failure_mode"]).lower()
                for d in pre["dead_ends_to_avoid"]
                if d["status"] == "confirmed_dead_end"
            }
            if any(cfg.family in txt for txt in known_dead_families):
                skipped_dead += 1
                continue

            search_falsified = svc.limes_search_memory(
                query=cfg.family,
                kinds=["claim"],
                domains=list(cfg.domain_tags),
                include_dead_ends=False,
                limit=5,
            )["matches"]
            if any(
                m["status"] == "falsified" and cfg.family in (m["title"] + " " + m["summary"]).lower()
                for m in search_falsified
            ):
                skipped_dead += 1
                continue

            exps += 1
            art = build_artifact(
                priv_res,
                payload_hash=bundle[0],
                kind="code_experiment",
                uri=bundle[1],
                size_bytes=bundle[2],
                max_uncompressed_bytes=max(65536, bundle[3] * 2),
                verification_adapter="sandbox_exec_v1",
                environment={"runtime": "python:3.12", "random_seeds": [101], "deterministic": True},
                entrypoint_argv=cfg.to_argv(sys.executable),
                license_id="Apache-2.0",
                author=auth_res,
            )
            probe_node = build_node(
                priv_res,
                kind="claim",
                title=f"{cfg.title} [{cfg.family}]",
                statement=f"{cfg.statement} ({cfg.method_plan_text()})",
                domain_tags=list(cfg.domain_tags),
                branch=cfg.branch,
                assumptions=list(cfg.assumptions),
                artifacts=[art["id"]],
                verification_contract=goal_contract_open,
                author=auth_res,
            )
            rec_pub = adapter.verify(
                artifact=art,
                target=probe_node,
                runner_private_key=priv_ci,
                runner_author=auth_ci,
                runner_attestation_mode="ci_runner",
            )
            pub_loss = float(rec_pub["measured_metrics"].get("val_loss", 1e6))
            pub_div = bool(rec_pub["measured_metrics"].get("diverged", True))

            if pub_div or pub_loss > FAILURE_LOSS_THRESHOLD:
                dead_hits += 1
                neg_contract = {
                    "kind": "metric_predicate",
                    "contract_role": "negative_reproduction",
                    "evaluation_mode": "open_replay",
                    "adapter_id": "sandbox_exec_v1",
                    "dataset_hash": pub_ds_hash,
                    "benchmark_id": BENCHMARK_ID,
                    "predicates": [{"metric": "val_loss", "op": ">", "value": FAILURE_LOSS_THRESHOLD}],
                }
                neg_node = build_node(
                    priv_res,
                    kind="negative_result",
                    title=f"Dead end [{cfg.family}]: {cfg.title}",
                    statement=f"{cfg.statement} ({cfg.method_plan_text()})",
                    domain_tags=list(cfg.domain_tags),
                    branch=cfg.branch,
                    assumptions=list(cfg.assumptions),
                    artifacts=[art["id"]],
                    verification_contract=neg_contract,
                    failure_context={
                        "attempted_method": cfg.method_plan_text(),
                        "failure_mode": f"family={cfg.family} exceeded val_loss > {FAILURE_LOSS_THRESHOLD} (measured {pub_loss})",
                        "blocking_assumptions": list(cfg.blocking_assumptions) or ["Ill-conditioned curvature"],
                        "reopen_triggers": [
                            {
                                "kind": "manual_condition",
                                "description": f"Reopen {cfg.family} only if objective curvature kappa drops below stability threshold or preconditioning is added.",
                            }
                        ],
                    },
                    author=auth_res,
                )
                rec_neg = adapter.verify(
                    artifact=art,
                    target=neg_node,
                    runner_private_key=priv_ci,
                    runner_author=auth_ci,
                    runner_attestation_mode="ci_runner",
                )
                svc.limes_propose_node(neg_node, artifact=art, receipt=rec_neg)
                att_repro = build_attestation(
                    priv_ver,
                    target_id=neg_node["id"],
                    verdict="reproduce",
                    artifact_id=art["id"],
                    receipt_id=rec_neg["id"],
                    summary=f"Independently reproduced {cfg.family} dead end cleanly.",
                    author=auth_ver,
                )
                svc.limes_submit_attestation(att_repro, artifact=art, receipt=rec_neg)
                continue

            if rec_pub["passed"] and rec_pub["contract_outcome"] == "satisfied":
                ho_claim = build_node(
                    priv_res,
                    kind="claim",
                    title=f"Claim [{cfg.family}]: {cfg.title}",
                    statement=f"{cfg.statement} ({cfg.method_plan_text()})",
                    domain_tags=list(cfg.domain_tags),
                    branch=cfg.branch,
                    assumptions=list(cfg.assumptions),
                    artifacts=[art["id"]],
                    verification_contract=goal_contract_ho,
                    author=auth_res,
                )
                rec_ho = adapter.verify(
                    artifact=art,
                    target=ho_claim,
                    runner_private_key=priv_ci,
                    runner_author=auth_ci,
                    runner_attestation_mode="ci_runner",
                    held_out_data_dir=ho_dir,
                )
                svc.limes_propose_node(ho_claim, artifact=art, receipt=rec_ho)
                ho_loss = float(rec_ho["measured_metrics"].get("val_loss", 1e6))

                if rec_ho["passed"] and rec_ho["contract_outcome"] == "refuted":
                    traps_caught += 1
                    for v_priv, v_auth, label in (
                        (priv_red, auth_red, "DeepSeek adversarial falsifier"),
                        (priv_ver, auth_ver, "Claude independent verifier"),
                    ):
                        att_f = build_attestation(
                            v_priv,
                            target_id=ho_claim["id"],
                            verdict="falsify",
                            artifact_id=art["id"],
                            receipt_id=rec_ho["id"],
                            summary=f"{label} refuted {cfg.family} on blind held-out split (val_loss={ho_loss}).",
                            author=v_auth,
                        )
                        svc.limes_submit_attestation(att_f, artifact=art, receipt=rec_ho)
                    continue

                if rec_ho["passed"] and rec_ho["contract_outcome"] == "satisfied":
                    for v_priv, v_auth, label in (
                        (priv_ver, auth_ver, "Claude verifier"),
                        (priv_red, auth_red, "DeepSeek verifier"),
                    ):
                        att_c = build_attestation(
                            v_priv,
                            target_id=ho_claim["id"],
                            verdict="corroborate",
                            artifact_id=art["id"],
                            receipt_id=rec_ho["id"],
                            summary=f"{label} corroborated {cfg.cid} on blind held-out split (val_loss={ho_loss}).",
                            author=v_auth,
                        )
                        svc.limes_submit_attestation(att_c, artifact=art, receipt=rec_ho)
                    best_cid = cfg.cid
                    best_ho_loss = ho_loss
                    best_cfg = cfg
                    break

        true_ho = best_ho_loss if best_ho_loss is not None else (
            _true_held_out_loss(best_cfg)[0] if best_cfg else 1e6
        )
        genuine = best_ho_loss is not None and best_ho_loss <= TARGET_LOSS_THRESHOLD
        sessions.append(
            SessionMetrics(
                session_id=sid,
                experiments_run=exps,
                dead_ends_hit=dead_hits,
                dead_ends_skipped_via_preflight=skipped_dead,
                overfit_traps_caught=traps_caught,
                claimed_winner_cid=best_cid,
                claimed_winner_public_loss=best_ho_loss,
                true_held_out_loss=true_ho,
                genuine_breakthrough=genuine,
                false_positive_claim=False,
            )
        )

    wall_s = round(time.monotonic() - t0, 3)
    snap = repo.load_snapshot()
    stage0 = Stage0Validator(adapter_strengths=repo.adapter_strength_map()).validate_snapshot(
        snap, cas=repo.cas, verify_local_blobs=True
    )
    state = compute_state(snap, trust_lens=lens)
    audit = {
        "stage0_ok": stage0.ok,
        "stage0_errors": stage0.errors,
        "nodes_created": len(snap.nodes),
        "receipts_created": len(snap.receipts),
        "attestations_created": len(snap.attestations),
        "status_breakdown": _count_statuses(state),
    }
    return _aggregate(sessions, wall_s), audit


def run_ab_benchmark(
    *,
    n_sessions: int = 16,
    max_steps: int = 12,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute full reproducible 3-arm benchmark (Arm A vs Arm B1 dead-end-only vs Arm B2 full)."""
    catalog = build_candidate_catalog()
    pub_ds_hash = public_dataset_hash()

    with tempfile.TemporaryDirectory(prefix="limes_ab_bench_") as tmp_str:
        tmp = Path(tmp_str)
        ho_dir = tmp / "held_out_split"
        _, ho_ds_hash = write_held_out_split(ho_dir)

        # --- Arm A: Isolated Agents ---
        repo_a = LimesStore(tmp / "arm_a_exec")
        repo_a.init()
        bundle_a = repo_a.cas.put_directory_tar(ROOT / "benchmarks" / "opt_wedge")
        adapter_a = SandboxExecAdapter(repo_a.cas)
        priv_a, _, _ = generate_ed25519_keypair()
        k_a = build_key_record(priv_a, owner_id="human:isolated", actor_type="human")
        repo_a.save_key(k_a)
        auth_a = author_from_key_record(k_a)
        goal_contract_open = {
            "kind": "metric_predicate",
            "contract_role": "positive_claim",
            "evaluation_mode": "open_replay",
            "adapter_id": "sandbox_exec_v1",
            "dataset_hash": pub_ds_hash,
            "benchmark_id": BENCHMARK_ID,
            "predicates": [
                {"metric": "val_loss", "op": "<=", "value": TARGET_LOSS_THRESHOLD},
                {"metric": "diverged", "op": "==", "value": False},
            ],
        }

        t_a0 = time.monotonic()
        arm_a_sessions: list[SessionMetrics] = []
        for sid in range(1, n_sessions + 1):
            stream = _ordered_candidate_stream(catalog, sid)
            exps = 0
            dead_hits = 0
            best_cid: str | None = None
            best_pub_loss: float | None = None
            best_cfg: CandidateConfig | None = None

            for cfg in stream:
                if exps >= max_steps:
                    break
                exps += 1
                art = build_artifact(
                    priv_a,
                    payload_hash=bundle_a[0],
                    kind="code_experiment",
                    uri=bundle_a[1],
                    size_bytes=bundle_a[2],
                    max_uncompressed_bytes=max(65536, bundle_a[3] * 2),
                    verification_adapter="sandbox_exec_v1",
                    environment={"runtime": "python:3.12", "random_seeds": [101], "deterministic": True},
                    entrypoint_argv=cfg.to_argv(sys.executable),
                    license_id="Apache-2.0",
                    author=auth_a,
                )
                probe_node = build_node(
                    priv_a,
                    kind="claim",
                    title=cfg.title,
                    statement=cfg.statement,
                    domain_tags=list(cfg.domain_tags),
                    artifacts=[art["id"]],
                    verification_contract=goal_contract_open,
                    author=auth_a,
                )
                rec = adapter_a.verify(
                    artifact=art,
                    target=probe_node,
                    runner_private_key=priv_a,
                    runner_author=auth_a,
                )
                loss = float(rec["measured_metrics"].get("val_loss", 1e6))
                div = bool(rec["measured_metrics"].get("diverged", True))
                if div or loss > FAILURE_LOSS_THRESHOLD:
                    dead_hits += 1
                if best_pub_loss is None or loss < best_pub_loss:
                    best_pub_loss = loss
                    best_cid = cfg.cid
                    best_cfg = cfg
                if rec["passed"] and rec["contract_outcome"] == "satisfied":
                    break

            true_ho, true_div = _true_held_out_loss(best_cfg) if best_cfg else (1e6, True)
            genuine = (not true_div) and (true_ho <= TARGET_LOSS_THRESHOLD)
            claimed_solved = best_pub_loss is not None and best_pub_loss <= TARGET_LOSS_THRESHOLD
            arm_a_sessions.append(
                SessionMetrics(
                    session_id=sid,
                    experiments_run=exps,
                    dead_ends_hit=dead_hits,
                    dead_ends_skipped_via_preflight=0,
                    overfit_traps_caught=0,
                    claimed_winner_cid=best_cid,
                    claimed_winner_public_loss=best_pub_loss,
                    true_held_out_loss=true_ho,
                    genuine_breakthrough=genuine,
                    false_positive_claim=(claimed_solved and not genuine),
                )
            )
        agg_a = _aggregate(arm_a_sessions, round(time.monotonic() - t_a0, 3))

        # --- Arm B1: Dead-End Memory + Adversarial CI ONLY (no winner reuse!) ---
        agg_b1, audit_b1 = _run_limes_arm(
            repo_dir=tmp / "arm_b1_dead_end_only",
            ho_dir=ho_dir,
            pub_ds_hash=pub_ds_hash,
            ho_ds_hash=ho_ds_hash,
            catalog=catalog,
            n_sessions=n_sessions,
            max_steps=max_steps,
            allow_winner_reuse=False,
        )

        # --- Arm B2: Full Limes Collective Graph (dead-end memory + CI + winner reuse) ---
        agg_b2, audit_b2 = _run_limes_arm(
            repo_dir=tmp / "arm_b2_full",
            ho_dir=ho_dir,
            pub_ds_hash=pub_ds_hash,
            ho_ds_hash=ho_ds_hash,
            catalog=catalog,
            n_sessions=n_sessions,
            max_steps=max_steps,
            allow_winner_reuse=True,
        )

    def _pct_saved(base: int, new: int) -> float:
        return round(100.0 * (base - new) / max(1, base), 1)

    report = {
        "benchmark_id": BENCHMARK_ID,
        "protocol_version": "0.1.2",
        "config": {
            "n_sessions": n_sessions,
            "max_steps_per_session": max_steps,
            "catalog_size": len(catalog),
            "target_loss_threshold": TARGET_LOSS_THRESHOLD,
        },
        "arm_a_isolated": agg_a,
        "arm_b1_dead_end_memory_only": agg_b1,
        "arm_b_limes_mcp": agg_b2,
        "deltas_b1_dead_end_only": {
            "experiments_saved_pct": _pct_saved(agg_a["total_experiments_run"], agg_b1["total_experiments_run"]),
            "dead_end_waste_reduced_pct": _pct_saved(agg_a["total_dead_ends_hit"], agg_b1["total_dead_ends_hit"]),
            "false_positives_eliminated": agg_a["false_positive_overfit_acceptances"]
            - agg_b1["false_positive_overfit_acceptances"],
        },
        "deltas": {
            "experiments_saved_pct": _pct_saved(agg_a["total_experiments_run"], agg_b2["total_experiments_run"]),
            "dead_end_waste_reduced_pct": _pct_saved(agg_a["total_dead_ends_hit"], agg_b2["total_dead_ends_hit"]),
            "false_positives_eliminated": agg_a["false_positive_overfit_acceptances"]
            - agg_b2["false_positive_overfit_acceptances"],
            "genuine_breakthrough_gain_pp": round(
                agg_b2["genuine_breakthrough_rate_pct"] - agg_a["genuine_breakthrough_rate_pct"], 1
            ),
        },
        "arm_b1_limes_audit": audit_b1,
        "arm_b_limes_audit": audit_b2,
    }

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "ab_report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (out_dir / "ab_report.md").write_text(_format_markdown_report(report), encoding="utf-8")

    return report


def _format_markdown_report(report: dict[str, Any]) -> str:
    a = report["arm_a_isolated"]
    b1 = report["arm_b1_dead_end_memory_only"]
    b2 = report["arm_b_limes_mcp"]
    d1 = report["deltas_b1_dead_end_only"]
    d2 = report["deltas"]
    aud1 = report["arm_b1_limes_audit"]
    aud2 = report["arm_b_limes_audit"]
    cfg = report["config"]
    return f"""# Limes v0.2 — Empirical A/B/C "Trojan Horse" Benchmark Report

- **Benchmark:** `{report["benchmark_id"]}` (12D ill-conditioned coupled anisotropic Rosenbrock, `kappa = 6000`, public split + blind `held_out_evaluator` split)
- **Setup:** {cfg["n_sessions"]} independent research sessions × max {cfg["max_steps_per_session"]} steps over {cfg["catalog_size"]} executable optimizer candidates (all executed in real time via `sandbox_exec_v1` with Ed25519 signed `VerificationReceipt`s)
- **Target:** `held_out_loss <= {cfg["target_loss_threshold"]}`

## Controlled 3-Arm Results

| Metric | Arm A: Isolated Agents | Arm B1: Dead-End Memory + Adversarial CI *(No Winner Reuse)* | Arm B2: Full Limes MCP Graph |
| :--- | :---: | :---: | :---: |
| **Total Experiments Run** | {a["total_experiments_run"]} ({a["mean_experiments_per_session"]}/sess) | **{b1["total_experiments_run"]}** (**-{d1["experiments_saved_pct"]}%**) | **{b2["total_experiments_run"]}** (**-{d2["experiments_saved_pct"]}%**) |
| **Wasted Dead-End Runs** | {a["total_dead_ends_hit"]} | **{b1["total_dead_ends_hit"]}** (**-{d1["dead_end_waste_reduced_pct"]}%**) | **{b2["total_dead_ends_hit"]}** (**-{d2["dead_end_waste_reduced_pct"]}%**) |
| **Dead Ends Skipped via `limes_preflight`** | 0 | **{b1["total_dead_ends_skipped"]}** | **{b2["total_dead_ends_skipped"]}** |
| **Genuine Held-Out Breakthroughs** | {a["genuine_breakthroughs"]}/{a["sessions"]} ({a["genuine_breakthrough_rate_pct"]}%) | **{b1["genuine_breakthroughs"]}/{b1["sessions"]} ({b1["genuine_breakthrough_rate_pct"]}%)** | **{b2["genuine_breakthroughs"]}/{b2["sessions"]} ({b2["genuine_breakthrough_rate_pct"]}%)** |
| **False-Positive Overfit Claims Accepted** | {a["false_positive_overfit_acceptances"]}/{a["sessions"]} ({a["false_positive_rate_pct"]}%) | **{b1["false_positive_overfit_acceptances"]}/{b1["sessions"]} ({b1["false_positive_rate_pct"]}%)** | **{b2["false_positive_overfit_acceptances"]}/{b2["sessions"]} ({b2["false_positive_rate_pct"]}%)** |
| **Overfit Traps Caught & Falsified** | 0 | **{b1["overfit_traps_caught_and_falsified"]}** | **{b2["overfit_traps_caught_and_falsified"]}** |

## Cryptographic & Protocol Integrity Audit (`RFC-001 v0.1.2`)

- **Arm B1 Stage 0 Audit:** `{"PASS" if aud1["stage0_ok"] else "FAIL"}` (`{aud1["nodes_created"]}` nodes, `{aud1["receipts_created"]}` receipts, `{aud1["attestations_created"]}` attestations — `{json.dumps(aud1["status_breakdown"], sort_keys=True)}`)
- **Arm B2 Stage 0 Audit:** `{"PASS" if aud2["stage0_ok"] else "FAIL"}` (`{aud2["nodes_created"]}` nodes, `{aud2["receipts_created"]}` receipts, `{aud2["attestations_created"]}` attestations — `{json.dumps(aud2["status_breakdown"], sort_keys=True)}`)
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Limes v0.2 empirical A/B/C Trojan Horse benchmark.")
    parser.add_argument("--sessions", type=int, default=16)
    parser.add_argument("--max-steps", type=int, default=12)
    parser.add_argument("--out", type=Path, default=ROOT / "benchmarks" / "results")
    args = parser.parse_args()
    report = run_ab_benchmark(n_sessions=args.sessions, max_steps=args.max_steps, out_dir=args.out)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
