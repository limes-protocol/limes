"""Standalone executable script run inside sandbox_exec_v1 for opt-aniso-rosenbrock.v1."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

# Support both packaged import and standalone single-dir CAS bundle
HERE = Path(__file__).resolve().parent
if str(HERE.parent.parent) not in sys.path:
    sys.path.insert(0, str(HERE.parent.parent))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

try:
    from benchmarks.opt_wedge import PUBLIC_SEEDS, TARGET_LOSS_THRESHOLD
    from benchmarks.opt_wedge.problem import make_instance, run_optimizer
except ImportError:
    from problem import make_instance, run_optimizer  # type: ignore

    PUBLIC_SEEDS = (101, 102, 103)
    TARGET_LOSS_THRESHOLD = 0.05


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--method", required=True)
    parser.add_argument("--lr", type=float, default=0.01)
    parser.add_argument("--steps", type=int, default=160)
    parser.add_argument("--beta1", type=float, default=0.9)
    parser.add_argument("--beta2", type=float, default=0.999)
    parser.add_argument("--clip", type=float, default=0.0)
    parser.add_argument("--schedule", default="constant")
    parser.add_argument("--precond", default="none")
    parser.add_argument("--overfit-public", action="store_true", default=False)
    args = parser.parse_args()

    eval_mode = os.environ.get("LIMES_EVAL_MODE", "open_replay")
    held_out_dir = os.environ.get("LIMES_HELD_OUT_DIR")

    if eval_mode == "held_out_evaluator" and held_out_dir:
        split = json.loads((Path(held_out_dir) / "split.json").read_text(encoding="utf-8"))
        seeds = tuple(int(s) for s in split["seeds"])
        difficulty = float(split.get("difficulty", 1.35))
        dim = int(split.get("dim", 12))
    else:
        seeds = PUBLIC_SEEDS
        difficulty = 1.0
        dim = 12

    losses = []
    any_diverged = False
    total_evals = 0
    conds = []
    for s in seeds:
        inst = make_instance(s, dim=dim, difficulty=difficulty)
        res = run_optimizer(
            inst,
            method=args.method,
            lr=args.lr,
            steps=args.steps,
            beta1=args.beta1,
            beta2=args.beta2,
            clip=args.clip,
            schedule=args.schedule,
            precond=args.precond,
            overfit_public=args.overfit_public,
        )
        losses.append(res["final_loss"])
        any_diverged = any_diverged or bool(res["diverged"])
        total_evals += int(res["grad_evals"])
        conds.append(float(res["effective_cond_num"]))

    mean_loss = round(sum(losses) / len(losses), 6)
    max_loss = round(max(losses), 6)
    mean_cond = round(sum(conds) / len(conds), 3)
    metrics = {
        "val_loss": mean_loss,
        "max_seed_loss": max_loss,
        "diverged": any_diverged,
        "converged": (not any_diverged) and (mean_loss <= TARGET_LOSS_THRESHOLD),
        "effective_cond_num": mean_cond,
        "grad_evals": total_evals,
        "eval_mode": eval_mode,
    }
    print("LIMES_METRICS:" + json.dumps(metrics, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
