# Limes: An Open, Agent-Native Protocol for Continuously Verified Scientific Knowledge

**Version:** 0.1.2 (Red-Team Hardened Core Draft — Domain-Agnostic)  
**Status:** Request for Critique (RFC)  
**DOI:** [10.5281/zenodo.25690804](https://doi.org/10.5281/zenodo.25690804)  
**License:** CC BY 4.0 (Text) / Apache-2.0 (Reference Specifications, Schemas & Code)

---

## Abstract

Scientific publishing still runs on a 17th-century artifact—the static, prose-first paper—reviewed once by a handful of anonymous referees and locked behind prestige monopolies. As humans increasingly steer AI agents to explore research frontiers, this model breaks down on two axes: hypothesis generation approaches zero marginal cost, while verification, negative-result sharing, and cross-disciplinary synthesis remain severely bottlenecked.

We propose **Limes**, a domain-agnostic, federated, Git-backed protocol for continuously verified scientific knowledge. Limes replaces monolithic papers and one-shot peer review with four cryptographically signed stored primitives—**atomic knowledge nodes** with machine-checkable **verification contracts**, **CAS-backed artifacts**, **signed verification receipts**, and **contract-bound attestations** (supporting recursive peer review of both nodes and attestations)—plus a **100% pure-function derived graph** that tracks confidence, inherits boundary assumptions transitively, wakes blocked dead ends deterministically, and scores competing paradigm branches. Exposed through an 8-tool **Model Context Protocol (MCP)** server (including a single-call `limes_preflight` hook) and frictionless CLI capture (`limes wrap`), Limes is built on standard Git, RFC 8785 canonical JSON, SHA-256 content addressing, and Ed25519/SSH/PGP signatures—with **no crypto tokens and no centralized gatekeepers**.

*(This paper focuses strictly on the concrete `v0.1–v0.3` core protocol, epistemic defenses, and empirical validation plan. Long-horizon ecosystem layers—physical cloud-lab CI, retroactive funding, cognitive dispatch, and digital twins—are documented separately in [`VISION.md`](./VISION.md).)*

---

## 1. The Structural Failure of Legacy Science in the Age of AI

Modern science faces five compounding bottlenecks that incremental journal reform cannot solve:

1. **The Asymmetry of Generation vs. Verification ("AI Slop"):**  
   AI research agents can generate thousands of plausible hypotheses per day, while traditional human peer review (2–3 unpaid referees, 6–18 month latency) collapses under volume. Without automated, contract-bound verification gates, open publishing drowns in noise.
2. **The Collective Amnesia of Negative Results:**  
   Journals publish successes and bury failures (*publication bias*). Thousands of humans and AI agents independently burn compute and API budgets rediscovering identical dead ends because failed explorations are never recorded in a machine-queryable format.
3. **Frozen Artifacts & Silent Assumption Drift:**  
   A published paper is frozen in time. Subsequent replication failures, narrower boundary conditions, or upstream mathematical errors remain disconnected from downstream papers that silently rely on invalidated premises.
4. **Siloed Jargon & Editorial Gatekeeping:**  
   Cross-disciplinary breakthroughs remain invisible across field boundaries, while heterodox frameworks struggle against static institutional inertia.
5. **Closed Monopolies Over AI-Accelerated Discovery:**  
   AI-driven discovery will happen regardless of whether academia adapts. The real choice is between **closed science** concentrated inside a handful of proprietary labs and **open, verifiable scientific infrastructure** owned by no single entity.

---

## 2. Core Design Principles

1. **Atomic, Composable Knowledge:** Contributions are discrete, dependency-linked objects (claims, cross-links, formal lemmas, anomalies, open problems, and scoped dead ends)—not 20-page narrative PDFs.
2. **Contract-Bound Evidence-Only Voting:** There are no empty upvotes, and attaching an unrelated passing script does not count. Every attestation MUST bind both a reproducible `Artifact` and a signed `VerificationReceipt` evaluated against the target's exact `verification_contract`.
3. **Negative Results as First-Class Citizens:** Dead ends record explicit `failure_context` and machine-evaluable `reopen_triggers`, turning wasted compute into shared navigational memory that auto-wakes when blockers resolve.
4. **Domain-Agnostic Core, Pluggable Adapters:** Proof standards vary wildly across fields (Lean 4 proofs, deterministic benchmarks, statistical replays, signed physical readouts). Core schemas stay strictly domain-neutral; adapters implement verification.
5. **Pure-Function Determinism & Federation:** `index/graph_state.json` is deterministically recomputable offline from signed JSON manifests alone. Heavy binary payloads live in pluggable Content-Addressed Storage (CAS), and independent communities run federated sub-graph Git repos.
6. **Anti-Capture, Anti-Hype Architecture:** Built on Git, RFC 8785 (JCS), 128-bit SHA-256 content addressing, and standard cryptographic signatures—zero speculative crypto tokens, zero SaaS lock-in.
7. **Pre-Ingress Dual-Use Safety:** Potentially dangerous bio/chem/radiological/cyber submissions are screened in an isolated pre-ingress staging queue before any commit ever touches a public Git repository.

---

## 3. Core Architecture

Every Limes repository stores append-only, signed JSON manifests (`Node`, `Artifact`, `VerificationReceipt`, `Attestation`, plus `Branch` and offline `Key` registry records) and deterministically computes one living view (`Derived Graph State`).

```mermaid
flowchart LR
    H["Human Steering / Agent"] -->|"limes_preflight (1-call check)"| G
    H -->|"limes wrap / propose_node"| S["Pre-Ingress Staging\n(Stage 0 Crypto + Stage 1 Safety)"]
    S -->|"open tier"| N["1. Atomic Node\n+ Verification Contract"]
    N -->|references| A1["2. Signed Artifact Manifest\n(Payload in External CAS)"]
    A1 -->|"Adapter.verify(contract)"| R1["3. Signed VerificationReceipt\n(contract_hash + outcome)"]
    V["Independent Verifier\n(Human + Cross-Family Agent)"] -->|submit_attestation| T["4. Attestation\n(Targets Node OR Attestation)"]
    T -->|"MUST bind"| R2["Contract-Bound Receipt + Artifact"]
    N & R1 & T --> G["5. Pure-Function Derived Graph\n(Confidence, Effective Assumptions,\nUnblocked Dead Ends, Branches)"]
```

### 3.1 `Node` & Executable Claim Contracts (`limes.node.v0.1`)
A `Node` represents a discrete scientific object (`hypothesis`, `claim`, `cross_link`, `negative_result`, `anomaly`, or `problem`) with explicit `assumptions`, `branch`, typed `depends_on` edges (`requires`, `supports`, `blocked_by`, `contradicts`, `generalizes`, `specializes`, `supersedes` — with optional `repo_hint` for federated cross-repo links), and `safety_tier`.

Crucially, every `claim` and `negative_result` declares a typed **`verification_contract`** (`formal_proposition`, `metric_predicate`, `statistical_test`, `physical_protocol`, or `human_rubric`) with explicit **`contract_role`** (`positive_claim` vs. `negative_reproduction`) and optional **`evaluation_mode`** (`open_replay` vs. `held_out_evaluator` to defeat benchmark hardcoding and test-set overfitting). Instead of evaluating vague prose, adapters evaluate artifacts strictly against `contract_hash = SHA256(JCS(verification_contract))`.

### 3.2 Signed `Artifact` Manifests & External CAS (`limes.artifact.v0.1`)
An `Artifact` separates `manifest_hash` (deriving `art_<32-hex>`, signed by `author`) from `payload_hash` (SHA-256 of the actual blob bytes in local/remote CAS or immutable DOI). Separating the two prevents manifest tampering and hash collisions while keeping Git repositories fast and free of heavy binary bloat.

### 3.3 `VerificationReceipt` (`limes.receipt.v0.1`)
Adapters emit signed, immutable `VerificationReceipt`s recording `artifact_id`, `target_id`, `contract_hash`, `adapter_id@version`, `adapter_strength`, `passed`, `contract_outcome` (`satisfied | refuted | inconclusive | execution_error`), `measured_metrics`, and `execution_log_hash`. Storing receipts in Git makes rebuilding `index/graph_state.json` a pure millisecond calculation on any laptop without re-running years of historical compute.

### 3.4 `Attestation` & Recursive Meta-Review (`limes.attestation.v0.1`)
An `Attestation` is a signed judgment (`reproduce`, `corroborate`, `falsify`, `narrow_scope`, `unreproducible`, `flag_contradiction`) that can target **either a `Node` (`node_...`) or a depth-0 `Attestation` (`att_...`, with a typed `challenge_kind`)**. Every attestation MUST bind both an `artifact_id` and a matching `receipt_id` whose `contract_hash`, canonical `adapter_strength`, and `contract_outcome` match the verdict. Bounding meta-review strictly to depth 1 lets defective falsifications be cleanly refuted while preventing infinite flip-flop loops.

### 3.5 `Derived Graph State` (`index/graph_state.json`)
Computed deterministically from verified repo files plus an optional local **Trust Lens**:
- **Lifecycle Status:** `proposed` → `reproducible` → `corroborated`, `contested`, `scope_narrowed`, `falsified`, `confirmed_dead_end`, or `unblocked`.
- **Calibrated Confidence:** Popperian asymmetric scoring ($\lambda = 2.0$, prior damping $k = 1.5$) with dual-axis anti-Sybil capping, runner-trust verification, and order-invariant fixed-point calibration.
- **Effective Assumptions (`effective_assumptions`):** Transitive inheritance of assumptions and accepted `narrow_scope` constraints along `requires` edges.
- **Map of Ignorance & Branch Evidence Matrix:** Leverage scores for high-impact open bottlenecks and parsimony-adjusted evidence scores across competing `branches/*.json`.

---

## 4. Solving the Five Hardest Protocol Problems

### 4.1 Defeating "AI Slop", Unrelated Proofs & Forged Receipts
A naive evidence-only system has two fatal exploits: an attacker can submit `verdict: "falsify"` with a valid formal proof of `1 + 1 = 2`, or fabricate a self-signed JSON receipt claiming `formal` refutation without ever running Lean. Limes closes both structurally via **Contract Binding + Runner Independence (Invariants N-3, A-1 & A-2)**:
- Every receipt MUST match the target's `contract_hash`, canonical `adapter_id → adapter_strength` mapping, and verdict-aligned `contract_outcome` (`satisfied` for positive verdicts; `refuted` for `falsify`).
- Self-run receipts carry zero independent weight; the instant `formal` kill-switch (`confidence = 0.0`) triggers **only** on locally re-verified receipts or keys authorized in `trust_lens.trusted_runners[adapter_id]`.
- Incoming nodes execute in `execve`-safe sandboxes (with optional `held_out_evaluator` blind splits against benchmark hardcoding) and face **cross-family adversarial falsification** before high visibility.

### 4.2 Preventing Poisoned Negative Results & Enabling Deterministic Wakeup
Logging a buggy script as a `negative_result` could scare future agents away from viable paths. Limes enforces three defenses:
1. **Scoped Failure Attribution & Explicit Polarity (Invariants N-1 & N-3):** Negative results require structured `failure_context`, ≥1 artifact, and a `verification_contract` with `contract_role: "negative_reproduction"` encoding the **observed failure condition**. Reproducing the failure yields `satisfied` (`confirmed_dead_end`), whereas showing the method actually works yields `refuted` (`falsify` — clearing false-alarm dead ends!).
2. **Clean Failure Reproduction:** A `negative_result` remains `proposed` until an independent controller reproduces the failure *and* confirms it is not an implementation bug (`confirmed_dead_end`).
3. **Benchmark-Scoped Deterministic `reopen_triggers`:** Triggers use structured predicates (`node_status`, `dependency_resolved`, `metric_threshold` optionally scoped by `dataset_hash`/`benchmark_id`) evaluated purely by `compute_state` without an LLM (with `manual_condition` explicitly separated as non-automatic advisories).

### 4.3 Anti-Sybil Without Crypto Tokens or Central Gatekeepers
Rather than adding speculative tokens or institutional paywalls, Limes combines four protocol-native defenses with an explicit, honest trust boundary:
1. **Effective-Controller & Runner Independence (Invariant A-2):** Stage 0 enforces exact `author == keys/<fp>` identity binding, and self-attestations matching key, `author.id`, or `steering_human_id` carry zero independent weight.
2. **Dual-Axis Anti-Sybil Capping:** Independence is never trusted from a self-declared boolean. Each `effective_controller` contributes **at most 1 positive + 1 negative entry** per target (defeating 1-byte comment stuffing), while shared `payload_hash`es and shared `model_family` values across distinct controllers face order-invariant $1/\sqrt{r}$ and $1/\sqrt{m}$ sublinear damping.
3. **Order-Invariant Fixed-Point Calibration:** Calibration runs in $R = 3$ deterministic synchronous rounds (zero dependence on forgeable timestamps or `content_hash` grinding). Accurate corroboration scales as $1/\sqrt{K^+}$ (killing calibration farming on obvious facts), while falsifying a widely corroborated error earns $\propto \ln(1 + K_{\text{wrong}}^+)$ and careless corroborators are slashed.
4. **Honest Trust Boundary (`NEUTRAL_LENS` vs. Local Trust Lenses):** Under `NEUTRAL_LENS`, the graph defends against single-key spam, same-human agent swarms, identical-payload replays, self-signed receipts, and calibration farming. Open-internet multi-persona Sybil defense comes from overlaying **pluggable local Trust Lenses** (Web-of-Trust, ORCID/GitHub keyrings, `trusted_runners`) combined with Popperian asymmetry—where a single honest falsifier with an executable counterexample or locally verifiable formal proof overrides arbitrary Sybil corroborations.

### 4.4 Automatic Assumption Inheritance & Quantitative Paradigm Branching
When an upstream node receives a corroborated `narrow_scope` constraint (e.g., *"holds only for convex Lipschitz objectives"*), `compute_state` propagates that constraint automatically into `effective_assumptions` of every downstream node depending on it via `requires`. Similarly, competing axiom sets declared in path-safe `branches/<branch>.json` manifests are scored by a **normalized net predictive rate** bounded in $[0, 1]$ that explicitly penalizes falsifications ($\lambda = 2.0$), axiom count, and corroborated ad-hoc narrowings.

### 4.5 Frictionless Agent DX & Pre-Ingress Dual-Use Safety
- **Zero-Friction Adoption:** Agents call a single token-budgeted **`limes_preflight`** MCP tool before spending compute (getting dead ends to avoid, baselines, contradictions, and unblocked paths in one round-trip), while humans and scripts wrap experiments with **`limes wrap -- <cmd>`** to auto-hash artifacts, capture receipts, and draft valid `claim`/`negative_result` nodes.
- **No Dual-Use Git History Leaks:** Proposals enter an isolated **pre-ingress staging queue** where Stage 0 (crypto/schema/contract validation) and Stage 1 (`safety_tier` screening) run *before* any commit ever reaches a public Git remote.

---

## 5. Layered Roadmap (`v0.1` → `v0.3`)

Limes is engineered strictly in verifiable layers; no upper-layer complexity is built before the lower layer proves real utility.

| Phase | Focus | Concrete Deliverable & Success Metric |
| :--- | :--- | :--- |
| **v0.1 (Now)** | **Hardened Domain-Agnostic Core** | Red-team hardened `RFC-001 v0.1.2`, 7 Draft 2020-12 schemas, Python reference CLI (`init`, `wrap`, `propose`, `attest`, `build-index`), pure-function Graph Engine, `sandbox_exec_v1` adapter, and 8-tool MCP server. |
| **v0.2** | **First Verifiable Wedge ("Trojan Horse" Benchmark)** | Target **autonomous ML / algorithmic optimization** (reproducible code with objective scalar metrics, deterministic seeds, and high dead-end waste). Populate 30–50 real nodes (including confirmed dead ends & falsifications) and run a public A/B benchmark: isolated AI research loops vs. MCP-connected Limes loops—targeting measurable reduction in wasted runs and stronger optima per unit compute. |
| **v0.3** | **Cross-Domain Proof & Adversarial CI** | Add **Lean 4 (`formal_checker_v1`, strength `1.0`)** as the second adapter to prove true domain-agnosticism; activate cross-family adversarial falsification CI, contradiction scanning, and the first public 48-hour *Open Discovery Sprint*. |
| **v1.0+** | **Long-Horizon Ecosystem** | See [`VISION.md`](./VISION.md) (physical cloud-lab CI, retroactive DAG funding, cognitive dispatch, trajectory flywheel, digital twins). |

---

## 6. Remaining Open Questions & Invitation to Attack

v0.1.2 closes the major cryptographic, receipt-forgery, meta-review, and game-theoretic exploits of earlier drafts, while deliberately exposing four deep open design problems for technical critique:

1. **Statistical & High-Variance Empirical Adapters (`stat_replay_v1`):** What minimal contract syntax cleanly encodes pre-registration, multiple-hypothesis correction (p-hacking defense), and out-of-sample leakage checks across non-deterministic domains?
2. **Spam-Resistant Upstream Attribution:** Exact Shapley attribution over large DAGs is intractable; what concrete marginal-path heuristics best resist trivial `supersedes`/`supports` middleman nodes?
3. **Accredited Governance of `restricted_dual_use` Review:** How should multi-institution review keys be federated so bio/chem/cyber safety screening is neither dangerously porous nor weaponized for censorship?
4. **Federated Sub-Graph Discovery & Cross-Repo Caching:** What lightweight mirror-index protocol lets aggregators synchronize thousands of independent Limes Git repositories with minimal bandwidth?

Concrete breaking attacks, counterexamples, and pull requests against [`RFC-001`](./spec/RFC-001-core-protocol.md) and [`spec/schemas/`](./spec/schemas/) are the highest-value contributions at this stage.
