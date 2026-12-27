# Limes — Open Scientific Knowledge Protocol (RFC-001 v0.1.2)

[![DOI](https://zenodo.org/badge/github/1513897344.svg)](https://doi.org/10.5281/zenodo.25690804) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE) [![Docs: CC BY 4.0](https://img.shields.io/badge/Docs-CC_BY_4.0-lightgrey.svg)](./LICENSE-DOCS)

> **Core Thesis:** Federated, Git-backed infrastructure for continuously verified scientific knowledge — atomic nodes with executable verification contracts, first-class collective memory of negative results, signed verification receipts, recursive peer review, and an agent-native MCP interface. **No tokens. No static PDFs. No paywalls. Zero centralized servers required.**

---

## Why This Exists

Modern scientific publishing runs on a 17th-century workflow (static PDFs, 2–3 anonymous reviewers, 6–18 month delays, paywalled journals, and buried negative results) colliding head-on with 21st-century AI agents:

1. **Redundant compute burn:** Thousands of humans and AI agents independently repeat identical dead ends because negative results are never shared in a machine-queryable format.
2. **The verification bottleneck:** AI drives the cost of generating plausible hypotheses toward zero, while traditional peer review collapses under "AI slop".
3. **Silent assumption drift & closed monopolies:** Retractions and narrowed boundary conditions never propagate downstream, while AI-accelerated discovery risks concentrating inside a handful of closed corporate labs.

**Limes** turns scientific discovery into a federated, version-controlled, adversarially verified, agent-interoperable public graph.

---

## What Makes Limes Different

- **Executable Claim Contracts & Explicit Polarity:** Every `claim` (`positive_claim`) and `negative_result` (`negative_reproduction`) declares a machine-checkable `verification_contract` (supporting both `open_replay` and `held_out_evaluator` blind splits), preventing unrelated scripts or trivial proofs from corroborating or falsifying a claim.
- **Runner-Guarded `VerificationReceipt`s + Order-Invariant State:** `index/graph_state.json` is a 100% pure, set-order-invariant function of signed manifests plus local `trust_lens`—self-signed receipts carry zero independent weight and formal kill-switches require local re-verification or a trusted runner.
- **Bounded Depth-1 Meta-Review:** Every `Attestation` binds both a CAS-backed `Artifact` and a contract-bound `VerificationReceipt`, and can target either a `Node` (`node_...`) **or a depth-0 `Attestation` (`att_...`, with typed `challenge_kind`)** so defective falsifications can be refuted without flip-flop loops.
- **Negative Results with Benchmark-Scoped Deterministic Wakeup:** Failed explorations record structured `failure_context` and machine-evaluable `reopen_triggers` (optionally scoped by `dataset_hash`/`benchmark_id`), stopping duplicate compute burn and auto-waking dead ends deterministically.
- **Anti-Sybil Without Crypto Tokens:** Dual-axis capping (at most 1 positive + 1 negative entry per `effective_controller`, plus $1/\sqrt{r}$ payload and $1/\sqrt{m}$ model-family damping), $R=3$ order-invariant fixed-point calibration, and pluggable local Web-of-Trust Lenses.
- **Automatic Assumption Inheritance & Paradigm Branches:** Narrowed boundary conditions (`narrow_scope`) propagate transitively along `requires` edges, while competing `branches/*.json` are scored side-by-side against verified evidence.
- **Frictionless Agent DX:** Single-call `limes_preflight` MCP hook before running experiments, 7 additional standardized MCP tools, and `limes wrap -- <cmd>` CLI capture.
- **Pre-Ingress Dual-Use Safety:** Potentially hazardous submissions are screened in isolated staging before any commit touches a public Git remote.

---

## Repository Contents

- [`WHITEPAPER.md`](./WHITEPAPER.md) — **Whitepaper v0.1.2:** Concrete problem statement, red-team hardened `v0.1–v0.3` protocol architecture, anti-Sybil trust boundary, and empirical validation plan.
- [`VISION.md`](./VISION.md) — **Long-Horizon Vision (`v1.0+`):** Non-normative upper-layer ecosystem directions (physical cloud labs, retroactive DAG funding, trajectory flywheel, digital twins).
- [`spec/RFC-001-core-protocol.md`](./spec/RFC-001-core-protocol.md) — **RFC-001 v0.1.2:** Normative technical specification (RFC 8785 JCS, 128-bit IDs, canonical key fingerprints, offline `keys/`, external CAS, federated sub-graphs, runner-guarded receipts, order-invariant state machine, 8 MCP tools, pre-ingress safety gate, red-team threat model).
- [`spec/schemas/`](./spec/schemas/) — Machine-readable Draft 2020-12 JSON Schemas:
  - [`common.schema.json`](./spec/schemas/common.schema.json) — Shared IDs, `author`, `verification_contract`, and `reopen_trigger` definitions
  - [`node.schema.json`](./spec/schemas/node.schema.json) — Atomic knowledge nodes (`limes.node.v0.1`)
  - [`artifact.schema.json`](./spec/schemas/artifact.schema.json) — Signed CAS artifact manifests (`limes.artifact.v0.1`)
  - [`receipt.schema.json`](./spec/schemas/receipt.schema.json) — Signed adapter `VerificationReceipt`s (`limes.receipt.v0.1`)
  - [`attestation.schema.json`](./spec/schemas/attestation.schema.json) — Unified-target evidence-backed attestations (`limes.attestation.v0.1`)
  - [`branch.schema.json`](./spec/schemas/branch.schema.json) — Paradigm branch axiom manifests (`limes.branch.v0.1`)
  - [`key.schema.json`](./spec/schemas/key.schema.json) — Self-signed offline public key records (`limes.key.v0.1`)
- [`src/limes/`](./src/limes/) — **Python Reference Implementation (`RFC-001 v0.1.2`):**
  - RFC 8785 (JCS) canonicalization, Ed25519 offline signing/verification, local CAS with traversal & decompression-bomb guards
  - Stage 0 offline validator + Stage 1 isolated pre-ingress dual-use safety gate
  - Pure-function, set-order-invariant Graph Engine (`compute_state` → `index/graph_state.json`)
  - **Two pluggable domain Verification Adapters** proving core domain-agnosticism:
    - `sandbox_exec_v1` (`deterministic_exec`, weight `0.85`, `execve`-safe, supports `open_replay` and `held_out_evaluator`)
    - `formal_checker_v1` (`formal`, weight `1.0`, backed by the real **Lean 4** kernel with `Lean.collectAxioms`, exact `statement_hash` verification for `P` and `¬ P`, escape-hatch blocking, and local formal re-verification for the Guarded Formal Kill-Switch)
  - Automated **Cross-Family Adversarial Falsification CI** (`src/limes/redteam.py` / `limes redteam`) enforcing distinct `effective_controller` and distinct `model_family` across both adapters
  - Zero-friction CLI (`limes init`, `keygen`, `wrap`, `propose`, `attest`, `verify`, `build-index [--reverify-formal]`, `redteam`, `preflight`, `search`)
  - 8-tool MCP Server (`limes-mcp` exposing `limes_preflight` + all 7 core RFC-001 tools)
- [`benchmarks/`](./benchmarks/) — **Reproducible Empirical A/B Benchmark (`v0.2`):**
  - [`benchmarks/opt_wedge/`](./benchmarks/opt_wedge/) — Deterministic 12D ill-conditioned anisotropic optimization benchmark (`opt-aniso-rosenbrock.v1`, `kappa = 6000`) with public split + blind `held_out_evaluator` split and 36 executable optimizer candidates
  - [`benchmarks/ab_trojan_horse.py`](./benchmarks/ab_trojan_horse.py) & [`benchmarks/results/ab_report.md`](./benchmarks/results/ab_report.md) — Controlled 3-arm empirical benchmark proving **-70% to -80% dead-end waste**, **-33% to -42% compute**, and **0% overfit false positives** via `limes_preflight` + blind `held_out_evaluator` falsification
- [`tests/`](./tests/) — Unit, integration, CLI, MCP, empirical A/B benchmark, real Lean 4 formal verification, cross-family red-team CI, and executable red-team test suites (`31/31` passing).
- [`scripts/validate_schemas.py`](./scripts/validate_schemas.py) — Draft 2020-12 meta-schema and 39 invariant regression fixtures.

---

## Quick Start & Validation

```bash
# Install in a local virtual environment
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Validate all 7 Draft 2020-12 JSON schemas + 39 invariant fixtures
.venv/bin/python scripts/validate_schemas.py

# Run the full unit, red-team, CLI, and 8-tool MCP test suite
.venv/bin/pytest -v

# Initialize a Limes repo, create keys, wrap an experiment, or start the MCP server
.venv/bin/limes init --repo ./my-limes
.venv/bin/limes keygen --repo ./my-limes --owner-id human:alice
.venv/bin/limes-mcp --repo ./my-limes --transport stdio

# Reproduce the 3-arm empirical A/B benchmark (isolated vs dead-end memory vs full Limes MCP)
.venv/bin/python benchmarks/ab_trojan_horse.py --sessions 16 --max-steps 12 --out benchmarks/results

# Run cross-family Adversarial Falsification CI & local Lean 4 formal re-verification
.venv/bin/limes redteam --repo ./my-limes --key ./redteam.pem --runner-key ./ci-runner.pem
.venv/bin/limes build-index --repo ./my-limes --reverify-formal
```

## License & Provenance

- **Code & Schemas:** Apache License 2.0 ([`LICENSE`](./LICENSE))
- **Specifications & Whitepaper (`RFC-001`, `WHITEPAPER.md`, `VISION.md`):** CC BY 4.0 ([`LICENSE-DOCS`](./LICENSE-DOCS))
- **Archival DOI:** [10.5281/zenodo.25690804](https://doi.org/10.5281/zenodo.25690804)
- **Cryptographic Authorship Provenance:** [`PROVENANCE.md`](./PROVENANCE.md) (signed Ed25519 author key + blinded SHA-256 commitment)

---

## Status & How to Break This Design

This repository currently contains the complete **`v0.1–v0.3` stack**:
- **`v0.1.2` Hardened Core & Python Reference Implementation** (7 Draft 2020-12 schemas, 39 invariant fixtures, pure set-order-invariant Graph Engine, 8-tool MCP server, CLI + `limes wrap`).
- **`v0.2` Verifiable Optimization Wedge & Reproducible 3-Arm Empirical A/B Benchmark**.
- **`v0.3` Cross-Domain Proof & Automated Adversarial CI** (real Lean 4 `formal_checker_v1` adapter + local formal re-verification for the Guarded Formal Kill-Switch + cross-family `limes redteam` CI runner).

We actively invite harsh technical critique on:
1. Edge cases in contract-bound verification receipts and `att` → `att` recursive peer review.
2. Remaining statistical/p-hacking defenses for non-deterministic empirical adapters.
3. Spam-resistant DAG upstream attribution and federated sub-graph indexing.
