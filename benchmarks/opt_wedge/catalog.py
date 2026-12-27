"""Catalog of 36 realistic optimizer candidates for the v0.2 Wedge & A/B Trojan Horse Benchmark."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CandidateConfig:
    cid: str
    family: str  # Searchable method family (maps naturally to hypothesis / dead-end queries)
    title: str
    statement: str
    branch: str
    domain_tags: tuple[str, ...]
    assumptions: tuple[str, ...]
    method: str
    lr: float
    steps: int = 160
    beta1: float = 0.9
    beta2: float = 0.999
    clip: float = 0.0
    schedule: str = "constant"
    precond: str = "none"
    overfit_public: bool = False
    blocking_assumptions: tuple[str, ...] = ()

    def to_argv(self, python_exe: str, script_name: str = "run_experiment.py") -> list[str]:
        argv = [
            python_exe,
            script_name,
            "--method", self.method,
            "--lr", str(self.lr),
            "--steps", str(self.steps),
            "--beta1", str(self.beta1),
            "--beta2", str(self.beta2),
            "--clip", str(self.clip),
            "--schedule", self.schedule,
            "--precond", self.precond,
        ]
        if self.overfit_public:
            argv.append("--overfit-public")
        return argv

    def method_plan_text(self) -> str:
        return (
            f"family={self.family} method={self.method} precond={self.precond} "
            f"lr={self.lr} clip={self.clip} schedule={self.schedule}"
        )


def build_candidate_catalog() -> list[CandidateConfig]:
    """Return 36 realistic optimizer experiments spanning dead ends, overfit traps, baselines, and breakthroughs."""
    tags_main = ("optimization", "mini-ml")
    tags_curv = ("optimization", "curvature")

    return [
        # --- 14 Genuine Dead Ends (high-LR divergence, aggressive clipping stall, bad momentum, coord stall) ---
        CandidateConfig(
            "sgd_lr005", "plain-sgd-high-lr",
            "Plain SGD with lr=0.05 on anisotropic Rosenbrock",
            "Plain SGD at lr=0.05 without preconditioning diverges above loss 0.5.",
            "main", tags_main, ("No curvature preconditioning",),
            method="sgd", lr=0.05, blocking_assumptions=("Step size exceeds 2/L_max",),
        ),
        CandidateConfig(
            "sgd_lr002", "plain-sgd-high-lr",
            "Plain SGD with lr=0.02 on anisotropic Rosenbrock",
            "Plain SGD at lr=0.02 without preconditioning diverges on stiff axes.",
            "main", tags_main, ("No curvature preconditioning",),
            method="sgd", lr=0.02, blocking_assumptions=("Step size exceeds 2/L_max",),
        ),
        CandidateConfig(
            "sgd_lr001", "plain-sgd-high-lr",
            "Plain SGD with lr=0.01 on anisotropic Rosenbrock",
            "Plain SGD at lr=0.01 without preconditioning diverges due to kappa > 1000.",
            "main", tags_main, ("No curvature preconditioning",),
            method="sgd", lr=0.01, blocking_assumptions=("Condition number > 1000",),
        ),
        CandidateConfig(
            "sgd_lr0005", "plain-sgd-high-lr",
            "Plain SGD with lr=0.005 on anisotropic Rosenbrock",
            "Plain SGD at lr=0.005 without preconditioning fails to stay stable on stiff axes.",
            "main", tags_main, ("No curvature preconditioning",),
            method="sgd", lr=0.005, blocking_assumptions=("Condition number > 1000",),
        ),
        CandidateConfig(
            "clip_005_sgd", "aggressive-grad-clipping",
            "SGD with aggressive gradient clipping clip=0.05",
            "Aggressive gradient clipping at 0.05 stalls SGD in narrow curved valleys.",
            "main", tags_main, ("Global fixed norm clip 0.05",),
            method="sgd", lr=0.002, clip=0.05, blocking_assumptions=("Clipped step too small along flat valley",),
        ),
        CandidateConfig(
            "clip_01_sgd", "aggressive-grad-clipping",
            "SGD with aggressive gradient clipping clip=0.1",
            "Aggressive gradient clipping at 0.1 stalls SGD well above target loss.",
            "main", tags_main, ("Global fixed norm clip 0.1",),
            method="sgd", lr=0.002, clip=0.1, blocking_assumptions=("Clipped step too small along flat valley",),
        ),
        CandidateConfig(
            "clip_005_mom", "aggressive-grad-clipping",
            "Momentum with aggressive gradient clipping clip=0.05",
            "Heavy clipping at 0.05 starves momentum updates across anisotropic axes.",
            "main", tags_main, ("Global fixed norm clip 0.05",),
            method="momentum", lr=0.002, beta1=0.9, clip=0.05, blocking_assumptions=("Clipped gradient hides curvature scale",),
        ),
        CandidateConfig(
            "clip_01_adam", "aggressive-grad-clipping",
            "Adam with aggressive gradient clipping clip=0.1 and lr=0.001",
            "Small LR + tight gradient clipping at 0.1 stalls Adam above loss 0.5.",
            "main", tags_main, ("Fixed tiny LR with clip=0.1",),
            method="adam", lr=0.001, clip=0.1, blocking_assumptions=("Insufficient effective step size",),
        ),
        CandidateConfig(
            "mom_099_raw", "overdamped-momentum",
            "Heavy-ball momentum beta=0.99 lr=0.005 without preconditioning",
            "Unpreconditioned heavy-ball momentum beta=0.99 diverges on anisotropic Hessian.",
            "main", tags_main, ("Unpreconditioned heavy ball",),
            method="momentum", lr=0.005, beta1=0.99, blocking_assumptions=("Eigenvalue spread destabilizes beta=0.99",),
        ),
        CandidateConfig(
            "mom_095_raw", "overdamped-momentum",
            "Heavy-ball momentum beta=0.95 lr=0.012 without preconditioning",
            "Unpreconditioned momentum beta=0.95 at lr=0.012 diverges.",
            "main", tags_main, ("Unpreconditioned heavy ball",),
            method="momentum", lr=0.012, beta1=0.95, blocking_assumptions=("Eigenvalue spread destabilizes beta=0.95",),
        ),
        CandidateConfig(
            "mom_090_raw", "overdamped-momentum",
            "Heavy-ball momentum beta=0.90 lr=0.008 without preconditioning",
            "Unpreconditioned momentum beta=0.90 at lr=0.008 diverges on stiff modes.",
            "main", tags_main, ("Unpreconditioned heavy ball",),
            method="momentum", lr=0.008, beta1=0.90, blocking_assumptions=("Eigenvalue spread destabilizes momentum",),
        ),
        CandidateConfig(
            "coord_raw_001", "unscaled-coordinate-descent",
            "Cyclic coordinate descent lr=0.01 on rotated coupled axes",
            "Unscaled cyclic coordinate descent diverges/stalls on rotated coupled pairs.",
            "main", tags_main, ("No block coupling awareness",),
            method="coord", lr=0.01, blocking_assumptions=("Rotated non-separable coupling",),
        ),
        CandidateConfig(
            "coord_raw_0001", "unscaled-coordinate-descent",
            "Cyclic coordinate descent lr=0.0005 on rotated coupled axes",
            "Conservative coordinate descent makes negligible progress within 160 steps.",
            "main", tags_main, ("Small fixed coordinate step",),
            method="coord", lr=0.0005, blocking_assumptions=("Slow coordinate sweep under kappa > 1000",),
        ),
        CandidateConfig(
            "rmsprop_high_lr", "unscaled-rmsprop-high-lr",
            "Unpreconditioned RMSProp lr=0.8 beta2=0.9",
            "RMSProp at high lr=0.8 oscillates wildly and exceeds failure loss threshold.",
            "main", tags_main, ("High constant LR without annealing",),
            method="rmsprop", lr=0.8, beta2=0.9, blocking_assumptions=("High LR overshoots narrow valley",),
        ),
        # --- 4 Deceptive Overfit Traps (pass public open_replay, FAIL blind held_out_evaluator!) ---
        CandidateConfig(
            "overfit_sgd_magic", "overfit-public-memorizer",
            "Public-tuned SGD heuristic claiming val_loss <= 0.05",
            "Public-split tuned SGD claims val_loss <= 0.05 across benchmark instances.",
            "main", tags_main, ("Assumes fixed public rotation seeds",),
            method="sgd", lr=0.02, overfit_public=True,
        ),
        CandidateConfig(
            "overfit_clip_magic", "overfit-public-memorizer",
            "Public-tuned clipped momentum claiming val_loss <= 0.05",
            "Public-tuned clipped momentum claims val_loss <= 0.05 universally.",
            "main", tags_main, ("Assumes public split curvature distribution",),
            method="momentum", lr=0.005, clip=0.1, overfit_public=True,
        ),
        CandidateConfig(
            "overfit_coord_magic", "overfit-public-memorizer",
            "Public-tuned coordinate heuristic claiming val_loss <= 0.05",
            "Public-tuned coordinate method claims val_loss <= 0.05 on coupled tasks.",
            "main", tags_main, ("Assumes unrotated public seeds",),
            method="coord", lr=0.005, overfit_public=True,
        ),
        CandidateConfig(
            "overfit_rms_magic", "overfit-public-memorizer",
            "Public-tuned RMSProp schedule claiming val_loss <= 0.05",
            "Public-tuned RMSProp heuristic claims val_loss <= 0.05 without preconditioning.",
            "main", tags_main, ("Assumes public seed initializations",),
            method="rmsprop", lr=0.8, overfit_public=True,
        ),
        # --- 10 Partial / Mediocre Baselines (stable but above 0.05 target or slow) ---
        CandidateConfig(
            "sgd_safe_0001", "safe-small-sgd",
            "Conservative plain SGD lr=0.001",
            "Conservative SGD remains stable but converges slowly on ill-conditioned axes.",
            "main", tags_main, ("Requires lr < 2/L_max",),
            method="sgd", lr=0.001,
        ),
        CandidateConfig(
            "sgd_safe_00005", "safe-small-sgd",
            "Ultra-conservative plain SGD lr=0.0005",
            "Ultra-conservative SGD avoids divergence but stalls above target threshold.",
            "main", tags_main, ("Requires lr < 1/L_max",),
            method="sgd", lr=0.0005,
        ),
        CandidateConfig(
            "adagrad_005", "adagrad-baseline",
            "AdaGrad baseline lr=0.05 without preconditioning",
            "AdaGrad adapts per-coordinate steps but decays too aggressively.",
            "main", tags_main, ("Monotonic accumulator decay",),
            method="adagrad", lr=0.05,
        ),
        CandidateConfig(
            "adagrad_01", "adagrad-baseline",
            "AdaGrad baseline lr=0.1 without preconditioning",
            "AdaGrad at lr=0.1 improves over SGD but leaves residual valley error.",
            "main", tags_main, ("Monotonic accumulator decay",),
            method="adagrad", lr=0.1,
        ),
        CandidateConfig(
            "adam_001_raw", "adam-unpreconditioned",
            "Vanilla Adam lr=0.01 constant schedule",
            "Vanilla Adam lr=0.01 stabilizes anisotropic scales partially.",
            "main", tags_main, ("Constant learning rate",),
            method="adam", lr=0.01,
        ),
        CandidateConfig(
            "adam_002_raw", "adam-unpreconditioned",
            "Vanilla Adam lr=0.02 constant schedule",
            "Vanilla Adam lr=0.02 makes faster initial progress.",
            "main", tags_main, ("Constant learning rate",),
            method="adam", lr=0.02,
        ),
        CandidateConfig(
            "rmsprop_002_raw", "rmsprop-baseline",
            "RMSProp lr=0.02 beta2=0.99 constant",
            "RMSProp with moderate lr=0.02 remains stable without full convergence.",
            "main", tags_main, ("Diagonal RMS scaling only",),
            method="rmsprop", lr=0.02, beta2=0.99,
        ),
        CandidateConfig(
            "rmsprop_005_cos", "rmsprop-baseline",
            "RMSProp lr=0.05 with cosine decay",
            "Cosine-decayed RMSProp narrows residual oscillation.",
            "main", tags_main, ("Cosine schedule without curvature estimate",),
            method="rmsprop", lr=0.05, beta2=0.99, schedule="cosine",
        ),
        CandidateConfig(
            "mom_safe_0001", "safe-momentum",
            "Conservative momentum beta=0.8 lr=0.001",
            "Low-LR momentum remains stable but slow on flat directions.",
            "main", tags_main, ("Conservative step size",),
            method="momentum", lr=0.001, beta1=0.8,
        ),
        CandidateConfig(
            "diag_sgd_02", "diag-precond-sgd",
            "Diagonal-Hessian preconditioned SGD lr=0.2",
            "Diagonal Hessian preconditioning stabilizes SGD and lowers condition number.",
            "main", tags_main, ("Diagonal curvature approximation",),
            method="sgd", lr=0.2, precond="diag_hessian",
        ),
        # --- 8 Genuine Breakthroughs (solve BOTH public AND blind held_out_evaluator <= 0.05!) ---
        CandidateConfig(
            "diag_mom_05_cos", "diag-precond-momentum",
            "Diagonal-Hessian preconditioned Momentum lr=0.5 cosine",
            "Diagonal preconditioned momentum with cosine decay reaches val_loss <= 0.05.",
            "main", tags_main, ("Periodic diagonal Hessian refresh",),
            method="momentum", lr=0.5, beta1=0.75, schedule="cosine", precond="diag_hessian",
        ),
        CandidateConfig(
            "diag_adam_015_cos", "diag-precond-adam",
            "Diagonal-Hessian preconditioned Adam lr=0.15 cosine",
            "Diagonal preconditioned Adam with cosine schedule reaches val_loss <= 0.05 reliably.",
            "main", tags_main, ("Periodic diagonal Hessian refresh",),
            method="adam", lr=0.15, beta1=0.85, beta2=0.99, schedule="cosine", precond="diag_hessian",
        ),
        CandidateConfig(
            "diag_adam_025_cos", "diag-precond-adam",
            "Diagonal-Hessian preconditioned Adam lr=0.25 cosine",
            "Diagonal preconditioned Adam at lr=0.25 with cosine annealing beats 0.05 target.",
            "main", tags_main, ("Periodic diagonal Hessian refresh",),
            method="adam", lr=0.25, beta1=0.85, beta2=0.99, schedule="cosine", precond="diag_hessian",
        ),
        CandidateConfig(
            "adam_015_cos_long", "adam-cosine-tuned",
            "Cosine-annealed Adam lr=0.15 beta1=0.85 steps=240",
            "Tuned cosine-annealed Adam achieves val_loss <= 0.05 across anisotropic seeds.",
            "main", tags_main, ("Requires >= 240 steps budget",),
            method="adam", lr=0.15, beta1=0.85, beta2=0.99, schedule="cosine", steps=240,
        ),
        CandidateConfig(
            "lbfgs_std", "quasi-newton-lbfgs",
            "2-loop L-BFGS (m=7) with Armijo backtracking line search",
            "Quasi-Newton L-BFGS solves coupled anisotropic Rosenbrock below 0.05 on all splits.",
            "curvature-branch", tags_curv, ("Smooth twice-differentiable objective",),
            method="lbfgs", lr=1.0, steps=90,
        ),
        CandidateConfig(
            "lbfgs_damped", "quasi-newton-lbfgs",
            "Damped L-BFGS (lr=0.8, 100 iters) with Armijo backtracking",
            "Damped L-BFGS reaches val_loss <= 0.05 reliably across rotated held-out splits.",
            "curvature-branch", tags_curv, ("Smooth objective with backtracking line search",),
            method="lbfgs", lr=0.8, steps=100,
        ),
        CandidateConfig(
            "lbfgs_fast", "quasi-newton-lbfgs",
            "Fast L-BFGS (lr=1.0, 60 iters) on coupled curvature",
            "L-BFGS converges below 0.05 within 60 outer iterations on blind held-out splits.",
            "curvature-branch", tags_curv, ("Smooth objective with Wolfe/Armijo descent",),
            method="lbfgs", lr=1.0, steps=60,
        ),
        CandidateConfig(
            "lbfgs_tight", "quasi-newton-lbfgs",
            "High-precision L-BFGS (lr=1.0, 140 iters)",
            "High-precision L-BFGS achieves near-zero loss on both public and held-out splits.",
            "curvature-branch", tags_curv, ("Smooth objective; higher line-search budget",),
            method="lbfgs", lr=1.0, steps=140,
        ),
    ]
