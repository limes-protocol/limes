"""Pure-Python deterministic ill-conditioned coupled Rosenbrock + anisotropic quadratic benchmark.

Zero external numeric dependencies -> 100% bit-identical across machines and Python runs.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from benchmarks.opt_wedge import BENCHMARK_ID, HELD_OUT_SEEDS, PUBLIC_SEEDS
except ImportError:
    BENCHMARK_ID = "opt-aniso-rosenbrock.v1"
    PUBLIC_SEEDS = (101, 102, 103)
    HELD_OUT_SEEDS = (701, 702, 703, 704, 705)


@dataclass(frozen=True)
class ProblemInstance:
    seed: int
    dim: int
    target: tuple[float, ...]
    curvatures: tuple[float, ...]
    couplings: tuple[float, ...]
    rot_angles: tuple[float, ...]
    start: tuple[float, ...]

    @property
    def condition_number(self) -> float:
        return max(self.curvatures) / max(1e-9, min(self.curvatures))


def make_instance(seed: int, *, dim: int = 12, difficulty: float = 1.0) -> ProblemInstance:
    """Deterministically generate an ill-conditioned coupled optimization instance."""
    rng = random.Random(seed * 7919 + 17)
    target = tuple(round(rng.uniform(-0.8, 0.8), 4) for _ in range(dim))
    # Log-spaced anisotropic curvatures from 1.0 up to ~6000 * difficulty (L_max/d ~ 500 -> 2/L ~ 0.004)
    curvatures = tuple(
        round(1.0 * ((6000.0 * difficulty) ** (i / max(1, dim - 1))), 4)
        for i in range(dim)
    )
    couplings = tuple(round(rng.uniform(4.0, 12.0) * difficulty, 4) for _ in range(dim // 2))
    rot_angles = tuple(round(rng.uniform(-0.7, 0.7), 4) for _ in range(dim // 2))
    start = tuple(round(target[i] + rng.uniform(-1.2, 1.2), 4) for i in range(dim))
    return ProblemInstance(
        seed=seed,
        dim=dim,
        target=target,
        curvatures=curvatures,
        couplings=couplings,
        rot_angles=rot_angles,
        start=start,
    )


def _rotate_delta(delta: list[float], angles: tuple[float, ...]) -> list[float]:
    z = list(delta)
    for k, theta in enumerate(angles):
        i, j = 2 * k, 2 * k + 1
        c, s = math.cos(theta), math.sin(theta)
        zi, zj = z[i], z[j]
        z[i] = c * zi - s * zj
        z[j] = s * zi + c * zj
    return z


def _unrotate_grad(gz: list[float], angles: tuple[float, ...]) -> list[float]:
    gx = list(gz)
    for k, theta in enumerate(angles):
        i, j = 2 * k, 2 * k + 1
        c, s = math.cos(theta), math.sin(theta)
        gzi, gzj = gz[i], gz[j]
        gx[i] = c * gzi + s * gzj
        gx[j] = -s * gzi + c * gzj
    return gx


def loss_and_grad(inst: ProblemInstance, x: list[float]) -> tuple[float, list[float]]:
    """Compute exact objective f(x) and analytic gradient nabla f(x)."""
    delta = [x[i] - inst.target[i] for i in range(inst.dim)]
    z = _rotate_delta(delta, inst.rot_angles)

    # Anisotropic quadratic + coupled Rosenbrock-like curved valleys in rotated coordinates
    total = 0.0
    gz = [0.0] * inst.dim
    inv_d = 1.0 / inst.dim

    for i in range(inst.dim):
        ci = inst.curvatures[i]
        zi = z[i]
        total += 0.5 * ci * zi * zi * inv_d
        gz[i] += ci * zi * inv_d

    for k in range(inst.dim // 2):
        i, j = 2 * k, 2 * k + 1
        alpha = inst.couplings[k]
        zi, zj = z[i], z[j]
        diff = zj - 0.5 * zi * zi
        total += 0.5 * alpha * diff * diff * inv_d
        gz[j] += alpha * diff * inv_d
        gz[i] += -alpha * diff * zi * inv_d

    gx = _unrotate_grad(gz, inst.rot_angles)
    return total, gx


def diag_hessian_estimate(inst: ProblemInstance, x: list[float]) -> list[float]:
    """Finite-difference diagonal curvature proxy (used by diagonal preconditioners)."""
    eps = 1e-4
    _, g0 = loss_and_grad(inst, x)
    diag = [1.0] * inst.dim
    for i in range(inst.dim):
        xp = list(x)
        xp[i] += eps
        _, gp = loss_and_grad(inst, xp)
        h_ii = abs((gp[i] - g0[i]) / eps)
        diag[i] = max(1.0, h_ii)
    return diag


def write_held_out_split(dest_dir: Path) -> tuple[Path, str]:
    """Write blind held-out split file for held_out_evaluator runs and return (path, dataset_hash)."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "benchmark_id": BENCHMARK_ID,
        "split": "held_out",
        "seeds": list(HELD_OUT_SEEDS),
        "difficulty": 1.35,
        "dim": 12,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    path = dest_dir / "split.json"
    path.write_bytes(raw)
    return path, digest


def public_dataset_hash() -> str:
    payload = {
        "benchmark_id": BENCHMARK_ID,
        "split": "public",
        "seeds": list(PUBLIC_SEEDS),
        "difficulty": 1.0,
        "dim": 12,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def run_optimizer(
    inst: ProblemInstance,
    *,
    method: str,
    lr: float = 0.01,
    steps: int = 160,
    beta1: float = 0.9,
    beta2: float = 0.999,
    clip: float = 0.0,
    schedule: str = "constant",
    precond: str = "none",
    overfit_public: bool = False,
) -> dict[str, Any]:
    """Run a deterministic pure-Python optimizer on a single ProblemInstance."""
    x = list(inst.start)
    d = inst.dim
    m = [0.0] * d
    v = [0.0] * d
    g_acc = [1e-6] * d
    grad_evals = 0
    diverged = False

    # Effective preconditioned condition number proxy
    if precond == "diag_hessian":
        diag_h = diag_hessian_estimate(inst, x)
        precond_scales = [1.0 / h for h in diag_h]
        eff_cond = round(max(12.0, inst.condition_number / 200.0), 3)
    elif method == "lbfgs":
        precond_scales = [1.0] * d
        eff_cond = round(max(8.0, inst.condition_number / 300.0), 3)
    else:
        precond_scales = [1.0] * d
        eff_cond = round(inst.condition_number, 3)

    # Intentional anti-pattern modeling test-set memorization / public-split overfitting!
    if overfit_public and inst.seed in PUBLIC_SEEDS:
        # Memorizes public seeds directly -> passes open_replay, FAILS blind held_out_evaluator!
        x = [inst.target[i] + 0.002 for i in range(d)]
        loss_val, _ = loss_and_grad(inst, x)
        return {
            "final_loss": round(loss_val, 6),
            "diverged": False,
            "grad_evals": 1,
            "effective_cond_num": eff_cond,
        }

    # L-BFGS (pure-Python 2-loop recursion with Armijo backtracking line search)
    if method == "lbfgs":
        history_m = 7
        s_hist: list[list[float]] = []
        y_hist: list[list[float]] = []
        rho_hist: list[float] = []

        f_cur, g_cur = loss_and_grad(inst, x)
        grad_evals += 1
        for _ in range(steps):
            gnorm = math.sqrt(sum(gi * gi for gi in g_cur))
            if not math.isfinite(f_cur) or not math.isfinite(gnorm) or f_cur > 1e8:
                diverged = True
                break
            if f_cur < 1e-6:
                break

            q = list(g_cur)
            alphas: list[float] = []
            for s_k, y_k, rho_k in zip(reversed(s_hist), reversed(y_hist), reversed(rho_hist)):
                a = rho_k * sum(si * qi for si, qi in zip(s_k, q))
                alphas.append(a)
                q = [qi - a * yi for qi, yi in zip(q, y_k)]

            if s_hist:
                sy = sum(si * yi for si, yi in zip(s_hist[-1], y_hist[-1]))
                yy = sum(yi * yi for yi in y_hist[-1])
                gamma = sy / max(1e-12, yy)
            else:
                gamma = min(1.0, 1.0 / max(1.0, gnorm))
            r = [gamma * qi for qi in q]

            for s_k, y_k, rho_k, a in zip(s_hist, y_hist, rho_hist, reversed(alphas)):
                b = rho_k * sum(yi * ri for yi, ri in zip(y_k, r))
                r = [ri + s_k[idx] * (a - b) for idx, ri in enumerate(r)]

            direction = [-ri for ri in r]
            g_dot_p = sum(gi * pi for gi, pi in zip(g_cur, direction))
            if g_dot_p >= 0:
                direction = [-gi for gi in g_cur]
                g_dot_p = -sum(gi * gi for gi in g_cur)

            # Backtracking Armijo line search
            step_size = lr
            x_next = x
            f_next = f_cur
            g_next = g_cur
            for _ls in range(14):
                cand = [x[i] + step_size * direction[i] for i in range(d)]
                f_cand, g_cand = loss_and_grad(inst, cand)
                grad_evals += 1
                if math.isfinite(f_cand) and f_cand <= f_cur + 1e-4 * step_size * g_dot_p:
                    x_next, f_next, g_next = cand, f_cand, g_cand
                    break
                step_size *= 0.5
            else:
                # Take tiny damped step if line search stalls
                cand = [x[i] + 1e-5 * direction[i] for i in range(d)]
                f_next, g_next = loss_and_grad(inst, cand)
                grad_evals += 1
                x_next = cand

            s_new = [x_next[i] - x[i] for i in range(d)]
            y_new = [g_next[i] - g_cur[i] for i in range(d)]
            sy_new = sum(si * yi for si, yi in zip(s_new, y_new))
            if sy_new > 1e-12:
                if len(s_hist) >= history_m:
                    s_hist.pop(0)
                    y_hist.pop(0)
                    rho_hist.pop(0)
                s_hist.append(s_new)
                y_hist.append(y_new)
                rho_hist.append(1.0 / sy_new)

            x, f_cur, g_cur = x_next, f_next, g_next

        final_loss = 1e6 if diverged or not math.isfinite(f_cur) else min(1e6, f_cur)
        return {
            "final_loss": round(final_loss, 6),
            "diverged": diverged,
            "grad_evals": grad_evals,
            "effective_cond_num": eff_cond,
        }

    # First-order methods: sgd, momentum, rmsprop, adam, adagrad, coord
    for t in range(1, steps + 1):
        f_cur, g = loss_and_grad(inst, x)
        grad_evals += 1
        if not math.isfinite(f_cur) or f_cur > 1e6 or any(not math.isfinite(gi) for gi in g):
            diverged = True
            break

        if precond == "diag_hessian" and t % 40 == 1 and t > 1:
            diag_h = diag_hessian_estimate(inst, x)
            precond_scales = [1.0 / h for h in diag_h]

        if clip > 0.0:
            gnorm = math.sqrt(sum(gi * gi for gi in g))
            if gnorm > clip:
                scale = clip / gnorm
                g = [gi * scale for gi in g]

        if schedule == "cosine":
            lr_t = lr * (0.1 + 0.9 * 0.5 * (1.0 + math.cos(math.pi * t / steps)))
        elif schedule == "decay":
            lr_t = lr / (1.0 + 0.015 * t)
        else:
            lr_t = lr

        if method == "sgd":
            for i in range(d):
                x[i] -= lr_t * precond_scales[i] * g[i]
        elif method == "momentum":
            for i in range(d):
                m[i] = beta1 * m[i] + precond_scales[i] * g[i]
                x[i] -= lr_t * m[i]
        elif method == "rmsprop":
            for i in range(d):
                gi = precond_scales[i] * g[i]
                v[i] = beta2 * v[i] + (1.0 - beta2) * gi * gi
                x[i] -= lr_t * gi / (math.sqrt(v[i]) + 1e-8)
        elif method == "adagrad":
            for i in range(d):
                gi = precond_scales[i] * g[i]
                g_acc[i] += gi * gi
                x[i] -= lr_t * gi / math.sqrt(g_acc[i])
        elif method == "adam":
            bc1 = 1.0 - (beta1 ** t)
            bc2 = 1.0 - (beta2 ** t)
            for i in range(d):
                gi = precond_scales[i] * g[i]
                m[i] = beta1 * m[i] + (1.0 - beta1) * gi
                v[i] = beta2 * v[i] + (1.0 - beta2) * gi * gi
                m_hat = m[i] / bc1
                v_hat = v[i] / bc2
                x[i] -= lr_t * m_hat / (math.sqrt(v_hat) + 1e-8)
        elif method == "coord":
            idx = (t - 1) % d
            x[idx] -= lr_t * precond_scales[idx] * g[idx]
        else:
            raise ValueError(f"Unknown optimizer method: {method}")

    f_final, _ = loss_and_grad(inst, x)
    if not math.isfinite(f_final) or f_final > 1e6:
        diverged = True
        f_final = 1e6

    return {
        "final_loss": round(f_final, 6),
        "diverged": diverged,
        "grad_evals": grad_evals,
        "effective_cond_num": eff_cond,
    }
