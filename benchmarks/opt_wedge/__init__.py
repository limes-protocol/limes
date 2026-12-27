"""Limes v0.2 First Verifiable Wedge: Ill-Conditioned Anisotropic Optimization Benchmark."""

from __future__ import annotations

BENCHMARK_ID = "opt-aniso-rosenbrock.v1"
PUBLIC_SEEDS = (101, 102, 103)
HELD_OUT_SEEDS = (701, 702, 703, 704, 705)
TARGET_LOSS_THRESHOLD = 0.05
FAILURE_LOSS_THRESHOLD = 0.50

__all__ = [
    "BENCHMARK_ID",
    "PUBLIC_SEEDS",
    "HELD_OUT_SEEDS",
    "TARGET_LOSS_THRESHOLD",
    "FAILURE_LOSS_THRESHOLD",
]
