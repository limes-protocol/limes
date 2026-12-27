# Limes v0.2 — Empirical A/B/C "Trojan Horse" Benchmark Report

- **Benchmark:** `opt-aniso-rosenbrock.v1` (12D ill-conditioned coupled anisotropic Rosenbrock, `kappa = 6000`, public split + blind `held_out_evaluator` split)
- **Setup:** 16 independent research sessions × max 12 steps over 36 executable optimizer candidates (all executed in real time via `sandbox_exec_v1` with Ed25519 signed `VerificationReceipt`s)
- **Target:** `held_out_loss <= 0.05`

## Controlled 3-Arm Results

| Metric | Arm A: Isolated Agents | Arm B1: Dead-End Memory + Adversarial CI *(No Winner Reuse)* | Arm B2: Full Limes MCP Graph |
| :--- | :---: | :---: | :---: |
| **Total Experiments Run** | 36 (2.25/sess) | **24** (**-33.3%**) | **21** (**-41.7%**) |
| **Wasted Dead-End Runs** | 20 | **6** (**-70.0%**) | **4** (**-80.0%**) |
| **Dead Ends Skipped via `limes_preflight`** | 0 | **20** | **31** |
| **Genuine Held-Out Breakthroughs** | 14/16 (87.5%) | **16/16 (100.0%)** | **16/16 (100.0%)** |
| **False-Positive Overfit Claims Accepted** | 2/16 (12.5%) | **0/16 (0.0%)** | **0/16 (0.0%)** |
| **Overfit Traps Caught & Falsified** | 0 | **1** | **1** |

## Cryptographic & Protocol Integrity Audit (`RFC-001 v0.1.2`)

- **Arm B1 Stage 0 Audit:** `PASS` (`23` nodes, `23` receipts, `40` attestations — `{"confirmed_dead_end": 6, "corroborated": 16, "falsified": 1}`)
- **Arm B2 Stage 0 Audit:** `PASS` (`6` nodes, `6` receipts, `8` attestations — `{"confirmed_dead_end": 4, "corroborated": 1, "falsified": 1}`)
