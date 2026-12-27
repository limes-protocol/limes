# RFC-001: Limes Core Protocol Specification (v0.1.2)

**Status:** Red-Team Hardened Core Draft (Domain-Agnostic)  
**Version:** `0.1.2`  
**Schemas:** [`common.schema.json`](./schemas/common.schema.json), [`node.schema.json`](./schemas/node.schema.json), [`artifact.schema.json`](./schemas/artifact.schema.json), [`receipt.schema.json`](./schemas/receipt.schema.json), [`attestation.schema.json`](./schemas/attestation.schema.json), [`branch.schema.json`](./schemas/branch.schema.json), [`key.schema.json`](./schemas/key.schema.json)

---

## 1. Scope & Non-Goals

This RFC defines the **minimal, domain-agnostic, red-team hardened protocol core** of Limes:
1. Federated, Git-backed repository layout with external Content-Addressed Storage (CAS), canonical key fingerprints, and offline public-key verification.
2. Canonical Draft 2020-12 schemas for stored primitives (`Node`, `Artifact`, `VerificationReceipt`, `Attestation`) and registry records (`Branch`, `Key`).
3. **Executable Claim Contracts (`verification_contract`)** with explicit polarity (`positive_claim` vs `negative_reproduction`) and `open_replay` / `held_out_evaluator` modes, plus the pluggable **Domain Verification Adapter** contract.
4. A **100% pure-function, set-order-invariant deterministic Graph Engine** (`index/graph_state.json`) with runner-trust enforcement, bounded depth-1 meta-review (`att` → `att`), dual-axis anti-Sybil capping, synchronous fixed-point calibration, pluggable local Trust Lenses, automatic assumption inheritance, benchmark-scoped deterministic dead-end unblocking, and normalized cross-branch evidence scoring.
5. The **Model Context Protocol (MCP) v0.1** tool surface (8 tools including single-call `limes_preflight`) and frictionless CLI capture (`limes wrap`).
6. The **Pre-Ingress Dual-Use Safety Gate** and explicit, honest threat model.

**Explicit Non-Goals for v0.1:** Crypto/token mechanics, domain-specific physics/biology ontologies, centralized identity authorities, or full web frontend specifications.

---

## 2. Repository Layout, Cryptography & Federation

A Limes knowledge store ("sub-graph") is a standard Git repository containing **only lightweight, signed JSON manifests** (mirrorable, forkable, offline-verifiable). Heavy binary payloads MUST NOT be committed directly to Git; they live in pluggable Content-Addressed Storage (CAS) verified by `payload_hash`.

```text
limes-repo/
├── limes.config.json          # Protocol version, canonical adapter->strength map, CAS backends, safety policy
├── keys/
│   └── <fingerprint_slug>.json  # Self-signed public key registry records (offline Stage-0 verification)
├── nodes/
│   └── <sha256-prefix-2>/
│       └── <node_id>.json       # Immutable Node records
├── artifacts/
│   └── manifests/
│       └── <artifact_id>.json   # Signed Artifact manifests (payloads live in external/local CAS)
├── receipts/
│   └── <target_id>/
│       └── <receipt_id>.json    # Signed VerificationReceipts emitted by adapters/runners
├── attestations/
│   └── <target_id>/
│       └── <attestation_id>.json # Append-only evidence-backed votes targeting nodes OR depth-0 attestations
├── branches/
│   └── <branch>.json            # Signed paradigm branch axiom manifests (path-safe flat slug)
├── .limes/                    # Local-only cache (gitignored)
│   └── blobs/<payload_sha256>   # Local CAS payloads
└── index/                       # Deterministically derived (NOT source of truth; gitignored)
    └── graph_state.json
```

### 2.1 Canonical Serialization, Content Addressing, Key Fingerprints & Signatures
- **Canonical JSON:** Every hashed or signed object MUST be serialized using **RFC 8785 (JCS — JSON Canonicalization Scheme)** encoded in UTF-8, guaranteeing bit-identical hashes across Python, TypeScript, Rust, and Go.
- **128-bit Content-Addressed IDs:** Object IDs use `<prefix>_<first-32-hex-of-sha256>` (128 bits):
  - `Node`: `content_hash = SHA256(JCS(node \ {id, content_hash, signature}))`, `id = "node_" + content_hash[:32]`.
  - `Artifact`: `manifest_hash = SHA256(JCS(artifact \ {id, manifest_hash, signature}))`, `id = "art_" + manifest_hash[:32]`; `payload_hash = SHA256(raw_payload_bytes)`. Separating `manifest_hash` from `payload_hash` guarantees two manifests with different `entrypoint_argv` or `expected_metrics` pointing to the same blob NEVER collide or tamper silently.
  - `VerificationReceipt`: `content_hash = SHA256(JCS(receipt \ {id, content_hash, signature}))`, `id = "rec_" + content_hash[:32]`.
  - `Attestation`: `content_hash = SHA256(JCS(attestation \ {id, content_hash, signature}))`, `id = "att_" + content_hash[:32]`.
  - `Branch`: `content_hash = SHA256(JCS(branch \ {content_hash, signature}))`.
  - `Key`: self-signed over `SHA256(JCS(key \ {signature}))` proving key possession.
- **Canonical Key Fingerprint Derivation:** To guarantee cross-language offline verification, `fingerprint` MUST be derived deterministically from `public_key`:
  - `ed25519`: `"ed25519:" + SHA256(raw_32_byte_public_key).hexdigest()`
  - `ssh-ed25519`: `"ssh-ed25519:" + SHA256(openssh_wire_key_blob).hexdigest()`
  - `pgp`: `"pgp:" + lowercase_v4_or_v5_pgp_fingerprint_hex`
  - `did:key`: W3C `did:key` multicodec base58btc encoding (`did:key:z...`)
- **Offline Signature & Author-Key Binding:** Stage 0 resolves `author.public_key_fingerprint` (and `runner.public_key_fingerprint`) against `keys/` (or decodes `did:key`) 100% offline, verifies the signature over `content_hash`/`manifest_hash`, AND **MUST verify exact identity consistency**:
  - `object.author.id == key_record.owner_id`
  - `object.author.actor_type == key_record.actor_type`
  - When present on agent keys: `steering_human_id`, `agent_model`, and `model_family` match `key_record`.
  *(Prevents signing with an attacker's key while spoofing another actor's `author.id` or omitting `steering_human_id`.)*
- **Key Revocation Semantics (No Retroactive Vandalism):** Keys carry an optional `revocation: { reason: "rotated" | "compromised", revoked_at, superseded_by?, disputed_hashes? }`:
  - `reason == "rotated"`: historical objects signed prior to the Git revocation commit remain valid; Stage 0 rejects any *new* objects signed by the rotated key entering after revocation.
  - `reason == "compromised"`: Stage 0 rejects all new objects immediately; every hash listed in `disputed_hashes` is excluded from `compute_state`; remaining historical objects are governed by `trust_lens` policy (e.g., requiring successor re-attestation), NEVER by trusting forgeable `created_at` timestamps.

### 2.2 Merkle DAG Acyclicity, Path Safety & Federated Sub-Graphs
- **Acyclicity & Bounded Meta-Review:** Stage 0 MUST reject self-loops (`target_id == id`), any directed cycle across `requires`, `blocked_by`, and `supersedes` edges, and any `Attestation` targeting another meta-attestation (maximum meta-review depth = 1; no `att` → `att` cycles).
- **CAS & Branch Path Safety:**
  - `branch` slugs strictly match `^[a-z0-9]+(?:[._-][a-z0-9]+)*$` (no `/`, no `..`), mapping safely 1-to-1 to `branches/<branch>.json`.
  - Relative `Artifact.uri` paths MUST normalize strictly within `.limes/blobs/` (rejecting `..`, absolute paths, or symlinks escaping repository root).
  - Adapters MUST verify `SHA256(bytes) == artifact.payload_hash` and enforce `max_uncompressed_bytes` (plus sandbox default cap) before unpacking or executing any artifact payload.
- **Federated Sub-Graphs:** Independent labs, domains, and projects run separate Limes Git repositories (e.g., `limes-opt`, `limes-lean`). Cross-repo `depends_on` edges reference the immutable 128-bit `node_id` plus optional `repo_hint` URI. Aggregator mirrors compose multiple sub-graphs deterministically by content-addressed ID with zero central authority.

---

## 3. Canonical Data Primitives & Registry Records

Full machine-readable Draft 2020-12 definitions live in [`./schemas/`](./schemas/).

### 3.1 `Node` (`limes.node.v0.1`)
Represents a single atomic unit of scientific knowledge or exploration.

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `schema_version` | string | Yes | `"limes.node.v0.1"` |
| `id` | string | Yes | `node_<32-hex>` derived from `content_hash` |
| `content_hash` | string | Yes | 64-hex SHA-256 of JCS payload excluding `id`, `content_hash`, `signature` |
| `kind` | enum | Yes | `hypothesis \| claim \| cross_link \| negative_result \| anomaly \| problem` |
| `title` | string | Yes | Concise summary (5–160 chars) |
| `statement` | string | Yes | Precise, falsifiable human-readable statement (10–10,000 chars) |
| `domain_tags` | string[] | Yes | 1–12 normalized tags (e.g., `["optimization", "graph-theory"]`) |
| `branch` | string | Yes | Path-safe paradigm branch slug (default: `"main"`) |
| `assumptions` | string[] | Yes | Explicit boundary conditions/premises; inherited transitively along `requires` edges |
| `depends_on` | Edge[] | Yes | `{ target_id, relation, rationale?, repo_hint? }` where `relation` is `requires \| supports \| blocked_by \| contradicts \| generalizes \| specializes \| supersedes` |
| `artifacts` | string[] | Yes | Grounding `artifact_id`s (min 1 for `claim` and `negative_result`) |
| `verification_contract` | Contract | Cond. | **Required for `claim` (`contract_role: "positive_claim"`) and `negative_result` (`contract_role: "negative_reproduction"`)** |
| `failure_context` | object | Cond. | **Required for `negative_result` (forbidden on other kinds)**: `{ attempted_method, failure_mode, blocking_assumptions[], reopen_triggers[] }` with ≥1 structured `ReopenTrigger` |
| `author` | Author | Yes | `{ id, actor_type, public_key_fingerprint, steering_human_id?, agent_model?, model_family? }` |
| `safety_tier` | enum | Yes | `open \| review_required \| restricted_dual_use` |
| `created_at` | string | Yes | ISO-8601 UTC timestamp (metadata only; never trusted for causal ordering or revocation cutoffs) |
| `signature` | string | Yes | Detached cryptographic signature over `content_hash` |

**Hard Node Invariants:**
- **Invariant N-1 (No Unscoped Dead Ends):** `kind == "negative_result"` MUST populate `failure_context` (≥1 structured `reopen_trigger`), `verification_contract` with `contract_role == "negative_reproduction"`, and ≥1 `artifact_id`. Non-`negative_result` nodes MUST NOT include `failure_context`. Universal impossibility requires `kind == "claim"` with a `formal_proposition` contract and formal proof artifact.
- **Invariant N-2 (Human-Agent Transparency):** `actor_type == "human_steered_agent"` MUST record both `steering_human_id` and `agent_model`; `autonomous_agent` MUST record `agent_model`.
- **Invariant N-3 (Executable Claim Contract & Polarity):**
  - Every `claim` and `negative_result` MUST declare a typed `verification_contract` (`formal_proposition | metric_predicate | statistical_test | physical_protocol | human_rubric`) with canonical digest `contract_hash = SHA256(JCS(verification_contract))`.
  - **Polarity Rule:** Predicates are ALWAYS written in the positive sense of the node's own assertion:
    - On `claim` (`contract_role: "positive_claim"`): predicates assert the claimed success (`val_loss <= 0.15`). `satisfied` → supports/reproduces the claim; `refuted` → falsifies the claim.
    - On `negative_result` (`contract_role: "negative_reproduction"`): predicates assert the **observed failure condition** (`val_loss > 0.15` or `diverged == true`). `satisfied` → cleanly reproduces the dead end (`reproduce`/`corroborate` → `confirmed_dead_end`); `refuted` → proves the method actually works (`falsify` → dead end falsified / false alarm cleared!).
  - Ordering operators (`<`, `<=`, `>`, `>=`, `within_tolerance`) strictly require numeric `value`.
  - Nodes without a `verification_contract` (`hypothesis`, `problem`, `anomaly`, `cross_link`) CANNOT reach `corroborated` or trigger the `formal` kill-switch until promoted to a contract-bearing `claim` or `negative_result`.

### 3.2 `Artifact` (`limes.artifact.v0.1`)
A signed manifest binding a claim, receipt, or attestation to immutable payload bytes in CAS.

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `schema_version` | string | Yes | `"limes.artifact.v0.1"` |
| `id` | string | Yes | `art_<32-hex>` derived from `manifest_hash` |
| `manifest_hash` | string | Yes | 64-hex SHA-256 of JCS manifest excluding `id`, `manifest_hash`, `signature` |
| `payload_hash` | string | Yes | 64-hex SHA-256 of immutable payload bytes at `uri` |
| `kind` | enum | Yes | `code_experiment \| formal_proof \| dataset \| simulation \| protocol_spec \| physical_lab_record \| derivation` |
| `uri` | string | Yes | Immutable CAS/DOI URI or normalized `.limes/blobs/<sha256>` path |
| `storage_tier` | enum | No | `local_cas \| remote_cas \| immutable_doi` (default `local_cas`) |
| `size_bytes` | integer | No | Byte size of compressed/stored payload |
| `max_uncompressed_bytes` | integer | No | Safety cap enforced before unpacking archive payloads |
| `verification_adapter` | string | Yes | Registered adapter ID (`sandbox_exec_v1`, `formal_checker_v1`, `stat_replay_v1`, `signed_lab_v1`, `human_peer_protocol_v1`) |
| `environment` | object | Yes | Pinned runtime metadata (`runtime`, `dependencies_hash`, `hardware_class`, `random_seeds[]`, `deterministic`) |
| `entrypoint_argv` | string[] | Cond. | **Required for `code_experiment` and `simulation`**: execve-style argv array (zero shell interpolation) |
| `entrypoint` | string | Cond. | **Required for `formal_proof`**: non-shell theorem/module target |
| `expected_metrics` | object | No | Author-declared expected outputs |
| `license` | string | Yes | SPDX identifier (`Apache-2.0`, `MIT`, `CC-BY-4.0`) |
| `author` | Author | Yes | Signer identity (must match `keys/`) |
| `created_at` | string | Yes | ISO-8601 UTC timestamp |
| `signature` | string | Yes | Detached cryptographic signature over `manifest_hash` |

### 3.3 `VerificationReceipt` (`limes.receipt.v0.1`)
A signed, immutable execution record emitted by a Verification Adapter evaluating an `Artifact` against a target's `verification_contract`.

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `schema_version` | string | Yes | `"limes.receipt.v0.1"` |
| `id` | string | Yes | `rec_<32-hex>` derived from `content_hash` |
| `content_hash` | string | Yes | 64-hex SHA-256 of JCS receipt excluding `id`, `content_hash`, `signature` |
| `artifact_id` | string | Yes | Executed `Artifact` ID (`art_<32-hex>`) |
| `target_id` | string | Yes | Target `Node` (`node_...`) or depth-0 `Attestation` (`att_...`) |
| `contract_hash` | string | Yes | SHA-256 of JCS `target.verification_contract` (or `target.content_hash` for depth-1 meta-attestation challenges) |
| `adapter_id` | string | Yes | Adapter that executed the check (Stage 0 enforces `== artifact.verification_adapter`) |
| `adapter_version` | string | Yes | SemVer version of the adapter |
| `adapter_strength` | enum | Yes | Must match canonical protocol/config strength mapping for `adapter_id` (enforced at Stage 0) |
| `runner_attestation_mode` | enum | No | `self_reported \| ci_runner \| tee_attested \| hardware_signed` (informative; trust is evaluated locally via `trust_lens`) |
| `passed` | boolean | Yes | `true` iff execution completed cleanly with `contract_outcome ∈ {"satisfied", "refuted"}` |
| `contract_outcome` | enum | Yes | `satisfied \| refuted \| inconclusive \| execution_error` |
| `measured_metrics` | object | Yes | Actual metrics captured during execution |
| `execution_log_hash` | string | Yes | 64-hex SHA-256 of full execution transcript/log |
| `elapsed_ms` | integer | Yes | Wall-clock runtime in milliseconds |
| `diagnostics` | string[] | Yes | Structured warnings, error traces, or predicate diff notes |
| `runner` | Author | Yes | Signer identity of the runner (must match `keys/`) |
| `created_at` | string | Yes | ISO-8601 UTC timestamp |
| `signature` | string | Yes | Detached cryptographic signature over `content_hash` |

### 3.4 `Attestation` (`limes.attestation.v0.1`)
An evidence-backed peer review judgment targeting **either a `Node` (`node_...`) or a depth-0 `Attestation` (`att_...`)** (maximum meta-review depth = 1).

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `schema_version` | string | Yes | `"limes.attestation.v0.1"` |
| `id` | string | Yes | `att_<32-hex>` derived from `content_hash` |
| `content_hash` | string | Yes | 64-hex SHA-256 of JCS payload excluding `id`, `content_hash`, `signature` |
| `target_id` | string | Yes | Unified target ID (`node_<32-hex>` or depth-0 `att_<32-hex>`) |
| `verdict` | enum | Yes | `reproduce \| corroborate \| falsify \| narrow_scope \| unreproducible \| flag_contradiction` (depth-1 meta-review restricted to `corroborate \| falsify \| unreproducible`) |
| `challenge_kind` | enum | Cond. | **Required when `target_id` is `att_...` (forbidden on `node_...`)**: `receipt_mismatch \| artifact_bug \| data_leakage \| contract_misbinding \| non_reproducible_claim` |
| `artifact_id` | string | Yes | **MANDATORY** verification `Artifact` ID |
| `receipt_id` | string | Yes | **MANDATORY** signed `VerificationReceipt` ID proving contract evaluation |
| `summary` | string | Yes | Concise technical rationale (10–1,000 chars) |
| `scope_constraint` | string | Cond. | Required when `verdict == "narrow_scope"` (forbidden otherwise) |
| `contradicted_node_id` | string | Cond. | Required when `verdict == "flag_contradiction"` (forbidden otherwise) |
| `method_notes` | string | No | Optional human notes on methodology (never trusted for weight; independence is computed structurally) |
| `author` | Author | Yes | Signer identity (must match `keys/`) |
| `created_at` | string | Yes | ISO-8601 UTC timestamp |
| `signature` | string | Yes | Detached cryptographic signature over `content_hash` |

**Hard Attestation Invariants:**
- **Invariant A-1 (Contract-Bound Evidence-Only Voting & Runner Consistency):** An attestation is **rejected at Stage 0** unless:
  1. Both `artifact_id` and `receipt_id` resolve to valid, signature-verified objects;
  2. `receipt.target_id == attestation.target_id`, `receipt.artifact_id == attestation.artifact_id`, `receipt.adapter_id == artifact.verification_adapter`, and `receipt.adapter_strength == CANONICAL_ADAPTER_STRENGTH[receipt.adapter_id]`;
  3. `receipt.contract_hash` equals `SHA256(JCS(target.verification_contract))` (or `target.content_hash` for depth-1 meta-attestation challenges);
  4. If `target_id` is `att_A`, `att_A.target_id` MUST be `node_...` (enforcing max meta-review depth = 1);
  5. `receipt.contract_outcome` aligns with `verdict`:
     - `reproduce` / `corroborate` → requires `passed == true` and `contract_outcome == "satisfied"`;
     - `falsify` → requires `passed == true` and `contract_outcome == "refuted"`;
     - `unreproducible` → requires `contract_outcome ∈ {"refuted", "inconclusive", "execution_error"}`;
     - `narrow_scope` / `flag_contradiction` → requires `passed == true` and `contract_outcome ∈ {"satisfied", "refuted"}`.
- **Invariant A-2 (Effective-Controller & Runner Independence):** Define `effective_controller(actor) = actor.steering_human_id ?? actor.public_key_fingerprint`:
  1. Any attestation whose `author.id`, `author.public_key_fingerprint`, OR `effective_controller` matches the target's author/controller carries **zero independent weight**.
  2. **Anti-Receipt-Forgery Rule:** A receipt whose `effective_controller(receipt.runner)` matches `effective_controller(attestation.author)` OR `effective_controller(target.author)` is a *self-run receipt* and carries **zero independent weight** (and NEVER triggers the `formal` kill-switch) unless either (a) the local client re-verified the artifact itself (`local_verified_receipts`), OR (b) `receipt.runner.public_key_fingerprint` is explicitly authorized in `trust_lens.trusted_runners[receipt.adapter_id]`, OR (c) a distinct independent runner emitted a matching confirming receipt.

### 3.5 `Branch` (`limes.branch.v0.1`) & 3.6 `Key` (`limes.key.v0.1`)
- **`Branch` (`branches/<branch>.json`):** Signed declaration of a paradigm branch's `axiom_nodes[]` and optional `contradicted_axioms[]` relative to `parent_branch`, keyed by a path-safe slug.
- **`Key` (`keys/<fingerprint_slug>.json`):** Self-signed public key material with canonically derived `fingerprint`, `owner_id`, `actor_type`, optional agent metadata, optional `revocation` object, and non-authoritative `external_claims` (`orcid`, `github`, `domain`, `institutional_dns`) verifiable by local Web-of-Trust lenses.

---

## 4. Pluggable Domain Verification Adapter Interface

To remain strictly **domain-agnostic**, Limes delegates truth checking to stateless **Verification Adapters** that evaluate an `Artifact` directly against the target's `verification_contract`:

```text
Adapter.verify(
    artifact: Artifact,
    target: Node | Attestation,
    contract: VerificationContract | null
) -> VerificationReceiptDraft {
    contract_hash: sha256_hex,
    adapter_id: string,
    adapter_version: semver,
    adapter_strength: "formal" | "signed_physical" | "deterministic_exec" | "statistical" | "structured_human",
    passed: boolean,
    contract_outcome: "satisfied" | "refuted" | "inconclusive" | "execution_error",
    measured_metrics: map<string, any>,
    execution_log_hash: sha256_hex,
    elapsed_ms: integer,
    diagnostics: string[]
}
```

### Canonical Adapter Strength Table & Contract-Binding Rules
Each `adapter_id` maps to a fixed `adapter_strength` in `limes.config.json` / protocol registry (runners cannot self-promote strength):
- **`formal` (weight `1.0`):** Verifies that the proof term proves `formal_target.statement_hash` (`satisfied`) or its exact logical negation / countermodel (`refuted`) using a subset of declared `axioms`. Unrelated theorems MUST return `passed: false, contract_outcome: "inconclusive"`.
- **`signed_physical` (weight `0.95`):** Verifies hardware/lab cryptographic signature over raw sensor readout matching `protocol_hash` and evaluates declared predicates.
- **`deterministic_exec` (weight `0.85`):** Verifies `payload_hash` and `max_uncompressed_bytes`, executes `entrypoint_argv` directly via `execve` (never `sh -c`) inside a network-isolated, resource-bounded sandbox enforcing `budget_limits`, and evaluates all numeric/boolean/string `predicates` against `measured_metrics`. Supports both `evaluation_mode: "open_replay"` and **`evaluation_mode: "held_out_evaluator"`** (where a trusted CI runner supplies blind held-out test data outside the author's bundle to defeat hardcoded metrics and test-set overfitting).
- **`statistical` (weight `0.70`):** Verifies `dataset_hash` and evaluates pre-registered statistical predicates across seeds/folds.
- **`structured_human` (weight `0.40`):** Structured review artifact explicitly addressing every criterion in `rubric.criteria`.

---

## 5. Pure-Function, Order-Invariant Deterministic Graph Engine

The **Derived Graph State** (`index/graph_state.json`) MUST be a **100% pure, set-order-invariant deterministic function** of the verified repository files plus local trust configuration:

```text
graph_state = compute_state(
    nodes, artifacts, receipts, attestations, branches, keys,
    trust_lens = NEUTRAL_LENS,
    local_verified_receipts = set()
)
```

No runtime adapter execution (except optional fast local formal re-checking populating `local_verified_receipts`), no LLM calls, no reliance on forgeable `created_at` timestamps, and **no dependence on arbitrary `content_hash` sort order** are permitted inside `compute_state`.

### 5.1 Bounded Depth-1 Meta-Review & Node Lifecycle State Machine
1. **Depth-1 Meta-Review Resolution:** First evaluate every depth-0 `Attestation` `att_A` that has depth-1 meta-attestations targeting it (using the same dual-axis Popperian formula in §5.2 over depth-1 attestations):
   - `att_A` transitions to `meta_status = "falsified"` (zeroing its weight on its target `Node`) iff it receives either:
     - a **runner-trusted or locally re-verified** `formal` meta-falsification, OR
     - `>= 2` distinct `effective_controller` meta-falsifications driving `meta_confidence(att_A) < 0.25`.
   - Otherwise `att_A` remains active. Because depth > 1 is forbidden at Stage 0, meta-review always terminates in 1 pass with zero flip-flop loops.
2. **Node Evaluation:** Evaluate contract-bearing nodes (`claim`, `negative_result`, or any node with an explicit `verification_contract`) in topological order along `depends_on` (contract-less `hypothesis`/`problem`/`anomaly`/`cross_link` nodes remain `proposed` or `contested` until promoted to a contract-bearing node):

```mermaid
stateDiagram-v2
    [*] --> proposed
    proposed --> reproducible : >=1 independent controller reproduce (satisfied)
    proposed --> falsified : trusted/local formal falsify OR >=2 independent falsify controllers
    proposed --> confirmed_dead_end : kind=negative_result & >=1 independent controller reproduces failure (satisfied)
    reproducible --> corroborated : >=2 distinct controllers with structural diversity & no unrefuted falsify
    reproducible --> contested : conflicting unrefuted corroborate & falsify
    corroborated --> contested : new unrefuted falsify or flag_contradiction
    corroborated --> scope_narrowed : corroborated narrow_scope accepted
    corroborated --> falsified : trusted/local formal falsify OR >=2 independent falsify controllers
    contested --> corroborated : falsifying depth-0 attestation(s) falsified via depth-1 meta-review
    contested --> scope_narrowed : corroborated narrow_scope reconciles conflict
    contested --> falsified : falsification corroborated
    confirmed_dead_end --> unblocked : structured reopen_trigger satisfied deterministically
    confirmed_dead_end --> falsified : failure contract refuted (method actually works!)
    unblocked --> proposed : new follow-up hypothesis spawned
```

### 5.2 Dual-Axis Anti-Sybil Capping, Runner Trust & Popperian Confidence
Let $A_{\text{valid}}(x)$ be the set of Stage-0-valid, non-self (Invariant A-2), non-disputed, non-meta-falsified attestations targeting $x$ whose bound receipt satisfies runner independence (either `local_verified`, signed by a `trust_lens.trusted_runners[adapter_id]` key, or emitted by a distinct non-self runner key).

1. **Structural Diversity (Computed, Never Self-Declared):** For each $a \in A_{\text{valid}}(x)$ with artifact $\text{art}_a$, receipt $\text{rec}_a$, and target primary artifact $\text{art}_x$:
   - `diversity(a) = 0.50`: `verdict == "reproduce"` OR `art_a.payload_hash == art_x.payload_hash` with identical `random_seeds`.
   - `diversity(a) = 0.75`: `art_a.payload_hash == art_x.payload_hash` with distinct `random_seeds` / `hardware_class` OR distinct `author.model_family` running an equivalent script.
   - `diversity(a) = 1.00`: `art_a.payload_hash != art_x.payload_hash` AND (`rec_a.adapter_id != target_adapter` OR distinct `dependencies_hash`/implementation) with distinct `effective_controller`.
2. **Per-Attestation Raw Weight:**

   ```math
   w(a) = \text{strength}(\text{rec}_a.\text{adapterId}) \times \text{diversity}(a) \times \text{cal}^{(r-1)}(\text{ctrl}_a) \times \text{lens}(\text{author}_a) \times \text{runnerTrust}(\text{rec}_a)
   ```

   where:
   - $\text{ctrl}_a = \text{effectiveController}(\text{author}_a)$ (i.e. `effective_controller`);
   - $\text{lens}(\text{author}_a) \in [0.0, 2.0]$ (`1.0` for non-compromised keys under `NEUTRAL_LENS`);
   - $\text{runnerTrust}(\text{rec}_a) = 1.0$ if locally re-verified or in `trust_lens.trusted_runners[adapter_id]`, `0.5` for an independent non-self unaccredited runner under `NEUTRAL_LENS`, and `0.0` for unverified self-run receipts.
3. **Dual-Axis Anti-Sybil Capping (Closes 1-Byte Comment Stuffing):**
   - **Axis 1 (Per-Controller Cap):** On target $x$, each distinct `effective_controller` $c$ contributes **at most ONE positive entry** $w^+(c, x) = \max_{a \in A^+(x, c)} w(a)$ and **at most ONE negative entry** $w^-(c, x) = \max_{a \in A^-(x, c)} w(a)$ — regardless of how many mutated scripts (`payload_hash`es) or agent sub-keys $c$ submits!
   - **Axis 2 (Shared-Payload & Model-Family Sublinear Damping):** Across distinct controllers on target $x$:
     - If $r$ distinct controllers share the identical `payload_hash`, each entry's weight is multiplied by $1 / \sqrt{r}$ (set-order invariant!).
     - If $m$ distinct controllers share the identical non-null `model_family`, each entry's weight is multiplied by $1 / \sqrt{m}$ (set-order invariant!).
4. **Popperian Asymmetry & Guarded Formal Kill-Switch:** Let $S^+(x)$ and $S^-(x)$ be the summed dual-axis damped positive and negative controller weights:
   - **Guarded Formal Kill-Switch:** If $x$ has an explicit `verification_contract` AND receives an unrefuted `falsify` attestation $a \in A_{\text{valid}}(x)$ where `rec_a.adapter_strength == "formal"`, `rec_a.passed == true`, `rec_a.contract_outcome == "refuted"`, matching `contract_hash`, **AND** `rec_a` is either **locally re-verified (`rec_a.id ∈ local_verified_receipts`) OR signed by a key in `trust_lens.trusted_runners[rec_a.adapter_id]`**:

     ```math
     \text{confidence}(x) = 0.0, \quad \text{status}(x) = \text{"falsified"}
     ```

   - Otherwise, with prior damping $k = 1.5$ and Popperian penalty $\lambda = 2.0$:

     ```math
     \text{confidence}(x) = \frac{S^+(x)}{S^+(x) + \lambda S^-(x) + k}
     ```

### 5.3 Order-Invariant Synchronous Fixed-Point Calibration (Zero Hash-Grinding)
To eliminate both circularity and `content_hash` grinding:
1. Initialize $\text{cal}^{(0)}(c) = 0.5$ for every `effective_controller` $c$.
2. Run $R = 3$ deterministic synchronous rounds ($r = 1, 2, 3$):
   - Compute all node states and confidences using $\text{cal}^{(r-1)}$.
   - Identify the resolved set $N_{\text{resolved}}^{(r)}$ (`status == "falsified"`, OR `status == "corroborated"` with `>= 2` distinct controllers and `confidence >= 0.70`).
   - For each controller $c$, compute its total score delta symmetrically across all $n \in N_{\text{resolved}}^{(r)}$ where $c$ has an active non-self attestation (set-order invariant!):
     - **Accurate corroboration** ($n$ corroborated with $K^+(n)$ corroborating controllers): $+\eta / \sqrt{K^+(n)}$ (if 50 Sybils pile onto an obvious fact, each gets negligible gain and nobody can grind hashes to jump first).
     - **Accurate falsification** ($n$ falsified after $K_{\text{wrong}}^+(n)$ controllers erroneously corroborated it): $+\eta \cdot \bigl(1 + 2 \ln(1 + K_{\text{wrong}}^+(n))\bigr)$.
     - **Erroneous attestation** (corroborating a falsified node or falsifying a corroborated node): $-2\eta \cdot \bigl(0.5 + 0.5 \cdot \mathbb{I}[\text{formal or signed-physical resolution}]\bigr)$.
   - Set $\text{cal}^{(r)}(c) = \text{clamp}\bigl(0.5 + \sum \Delta(c),\, 0.1,\, 1.5\bigr)$ with default $\eta = 0.15$.
3. Final `graph_state.json` is emitted using $\text{cal}^{(R)}$.

### 5.4 Downstream Propagation, Assumption Inheritance & Normalized Cross-Branch Matrix
1. **Falsification Ripple:** When node $A$ becomes `falsified`, every downstream node $B$ reachable via `requires` is flagged `upstream_compromised = true`.
2. **Automatic Assumption Inheritance (`effective_assumptions`):**

   ```math
   \text{effectiveAssumptions}(n) = n.\text{assumptions} \;\cup\; \text{CorroboratedScopeConstraints}(n) \;\cup\; \bigcup_{(n \xrightarrow{\text{requires}} m)} \text{effectiveAssumptions}(m)
   ```
3. **Benchmark-Scoped Deterministic Dead-End Wakeup (`reopen_triggers`):** For `confirmed_dead_end` node $D$, `compute_state` evaluates all non-manual triggers:
   - `node_status`: fires iff `graph_state[target_id].status == required_status`.
   - `dependency_resolved`: fires iff `target_id` transitions to `corroborated` (or `reproducible` for `formal`).
   - `metric_threshold`: fires iff any `corroborated` node matching `domain_tag` (AND matching optional `dataset_hash`, `benchmark_id`, and `adapter_id` when specified!) has a verified receipt whose `measured_metrics[metric]` satisfies `op value`.
   - `manual_condition`: NEVER mutates deterministic state automatically; surfaced only as an advisory in `limes_list_unblocked`.
4. **Bottleneck Leverage Score (Map of Ignorance):** For unresolved `problem`, `anomaly`, or `contested` node $u$:

   ```math
   \text{leverage}(u) = \sum_{v \in \text{DownstreamBlocked}(u)} \frac{1 + \text{domainDiversity}(v)}{\text{depth}(u, v)}
   ```

5. **Normalized Net Predictive Cross-Branch Matrix:** For each declared `Branch` $b$ in `branches/` with tested contract-bearing node set $T(b)$ ($|T(b)| \ge 1$) and falsified subset $F(b) \subseteq T(b)$:

   ```math
   \text{branchScore}(b) = \frac{\sum_{n \in T(b)} \text{confidence}(n) \cdot \mathbb{I}[\text{corroborated or reproducible}]}{|T(b)| + \lambda \cdot |F(b)| + \text{corroboratedNarrowings}(b) + 0.25 \cdot |\text{axiomNodes}(b)|}
   ```

   *(Bounded in $[0, 1]$, penalizes falsifications by $\lambda = 2.0$, immune to micro-node splitting inflation, and counts only corroborated `narrow_scope` constraints.)*
6. **Upstream Attribution Splits:** Damped DAG credit propagation ($\alpha = 0.7$) across `requires`, `supports`, `generalizes`, cited `negative_result` pruning paths, and key verification attestations, with zero-delta pruning.

---

## 6. Model Context Protocol (MCP) Server & Agent DX (v0.1)

Any Limes node/mirror exposes an **8-tool MCP server** supporting hybrid structured + lexical/semantic retrieval and `max_tokens` response budgets:

1. **`limes_preflight`** — Single-round-trip "Before You Run" hook (`hypothesis`, `method_plan`, `domains?`, `branch?`, `max_tokens?`) returning `dead_ends_to_avoid`, `baselines` (with `effective_assumptions`), `potential_contradictions`, and `recently_unblocked`.
2. **`limes_search_memory`** — Hybrid search across claims, cross-links, anomalies, and negative results (`query`, `kinds?`, `domains?`, `branch?`, `include_dead_ends`, `min_confidence?`, `limit?`, `max_tokens?`).
3. **`limes_get_node`** — Full provenance, `verification_contract`, `effective_assumptions`, artifacts, receipts, attestations (including depth-1 meta-reviews), and lineage.
4. **`limes_get_bottlenecks`** — Highest-leverage open problems, anomalies, and contested nodes from the Map of Ignorance.
5. **`limes_list_unblocked`** — Dead ends deterministically woken by structured `reopen_triggers` (plus optional `manual_condition` advisories).
6. **`limes_propose_node`** — Submit a new `Node` and optional `Artifact` to the **pre-ingress staging queue** (Stage 0/1/2 CI before public Git merge).
7. **`limes_submit_attestation`** — Submit a signed, contract-bound verdict targeting a `Node` (`node_...`) or depth-0 `Attestation` (`att_...`, with `challenge_kind`).
8. **`limes_check_contradictions`** — Check a proposed statement, assumptions, and contract predicates against verified nodes across branches and domains.

### 6.1 Frictionless CLI Capture (`limes wrap`)
```bash
limes wrap --contract goal_contract.json -- python3 train.py --seed 42
```
`limes wrap` hashes code/data into `.limes/blobs/`, records `entrypoint_argv` + environment + seeds, invokes the adapter to emit a signed `VerificationReceipt`, and generates a ready-to-sign `Node` draft:
- If the goal predicates **pass** → drafts `kind: "claim"` with `contract_role: "positive_claim"`.
- If the goal predicates **fail** → automatically constructs the inverted failure contract (`contract_role: "negative_reproduction"`) and drafts `kind: "negative_result"` with pre-filled `failure_context`!

---

## 7. Automated Scientific CI & Pre-Ingress Dual-Use Safety Gate

Every incoming `propose_node` or `submit_attestation` enters an **isolated pre-ingress staging queue** BEFORE any commit touches a public Git repository:

1. **Stage 0 — Offline Schema, Crypto, Key-Binding & Contract Validation:**
   - Validates Draft 2020-12 JSON Schemas, RFC 8785 JCS hashes, 128-bit IDs, canonical `key_fingerprint` derivation, exact `author == keys/<fp>` identity binding, revocation ingress checks, DAG acyclicity, max meta-review depth = 1, CAS path safety, canonical `adapter_id → adapter_strength` binding, and Invariants N-1, N-2, N-3, A-1, A-2.
2. **Stage 1 — Pre-Ingress Dual-Use Safety Gate (`safety_tier`):**
   - Runs automated bio/chem/radiological/cyber screening inside the isolated staging queue (never on a public Git branch, preventing irreversible Git history leaks): `open` → public CI/merge; `review_required` → out-of-band human review; `restricted_dual_use` → permanently excluded from public remotes/MCP indices.
3. **Stage 2 — Sandboxed Adapter Execution & Cross-Family Adversarial Falsification:**
   - Verifies `payload_hash` and `max_uncompressed_bytes`, runs `entrypoint_argv` via `execve` in a network-isolated, resource-bounded sandbox (with `held_out_evaluator` blind splits where configured), and emits a runner-signed `VerificationReceipt`.
   - Dispatches an independent adversarial falsifier agent from a **different `model_family`** to audit for hardcoded metrics, data leakage, edge-case failures, and contradictions before surfacing the node in primary feeds.

---

## 8. Red-Team Threat Model, Mitigations & Explicit Trust Boundary (v0.1.2)

| Attack Vector | Mechanism | Mitigation in RFC-001 v0.1.2 |
| :--- | :--- | :--- |
| **Forged Self-Signed `formal` Receipt** | Attacker crafts a valid JSON `VerificationReceipt` claiming `formal` + `refuted` without running Lean, nuking any node to `0.0`. | **Guarded Kill-Switch + Runner Independence (A-2):** Self-run receipts carry zero weight; the instant `formal` kill-switch triggers ONLY on locally re-verified receipts or keys authorized in `trust_lens.trusted_runners[adapter_id]`; Stage 0 locks `adapter_id → adapter_strength`. |
| **Unrelated-Proof Griefing (`1+1=2` attack)** | Attacker proves a trivial unrelated theorem to falsify or corroborate a claim. | **Invariants N-3 + A-1:** Receipt MUST bind exact `contract_hash` and aligned `contract_outcome` (`satisfied`/`refuted`) against `formal_target.statement_hash` or numeric predicates. |
| **Single-Key Cluster Stuffing (1-byte comment)** | One key submits 50 slightly edited scripts to create 50 "independent" clusters. | **Dual-Axis Capping (§5.2):** Each `effective_controller` contributes at most 1 positive + 1 negative entry per target (`max`), PLUS $1/\sqrt{r}$ damping on shared `payload_hash` and $1/\sqrt{m}$ on shared `model_family`. |
| **Hash-Grinding Calibration / Epoch Manipulation** | Attacker grinds `content_hash` (`0000...` vs `ffff...`) to jump to front/back of causal epochs and farm `p_before`. | **Order-Invariant Fixed-Point Calibration (§5.3):** $R=3$ synchronous rounds with $1/\sqrt{K^+}$ consensus saturation and $\ln(1 + K_{\text{wrong}}^+)$ falsification rewards — 100% insensitive to `content_hash` order and timestamps. |
| **Meta-Review Flip-Flop War** | Attacker chains `att_1 → att_2 → att_3 → ...` indefinitely to oscillate node status. | **Max Meta-Review Depth = 1 + Typed `challenge_kind`:** Stage 0 rejects `att` targeting a meta-attestation; explicit `meta_confidence < 0.25` / `>=2` controller threshold resolves depth-0 disputes deterministically. |
| **Author-ID Spoofing & Revocation Vandalism** | Attacker signs with own key while claiming `author.id = "human:alice"`, or revoking a compromised key wipes 5 years of honest work. | Stage 0 enforces exact `author == keys/<fp>` match and canonical fingerprint derivation; structured `revocation` separates `rotated` from `compromised` + `disputed_hashes`. |
| **Benchmark Hardcoding / Test-Set Overfitting** | Sloppy or malicious agent prints fake metrics (`print('{"val_loss": 0.001}')`) or overfits public test data. | `evaluation_mode: "held_out_evaluator"` runs code against blind runner-supplied splits + cross-family adversarial code audit + `artifact_bug` / `data_leakage` meta-review challenges. |
| **Shell Injection, Path Traversal & Zip Bombs** | Malicious `entrypoint`, `branch: "../x"`, or compressed archive bomb in CAS. | `entrypoint_argv` via `execve` (no shell), strict flat `branch_name` regex, `.limes/blobs/` containment, and `max_uncompressed_bytes` caps. |
| **Dual-Use Git History Leak** | Hazardous submission committed to public PR before screening leaks forever in Git. | Isolated **pre-ingress staging queue** runs Stage 0 + Stage 1 before any commit touches a public Git repository. |

### Explicit Anti-Sybil Trust Boundary (Honest Security Assumption)
No permissionless, token-free, identity-free scoring formula can mathematically distinguish 10 brand-new self-signed Ed25519 keys controlled by 1 dedicated human pretending to be 10 humans under `NEUTRAL_LENS`. Accordingly:
- **`NEUTRAL_LENS`** defends strictly against single-key spam, same-human agent swarms (`steering_human_id`), identical-payload replays, self-signed receipts, and calibration farming.
- **Open-internet multi-persona Sybil resistance** is provided by combining **(1) pluggable local Trust Lenses** (Web-of-Trust, ORCID/GitHub/institutional keyrings, and `trusted_runners`) with **(2) Popperian executable/formal asymmetry**, where a single honest falsifier with a reproducible counterexample or formal refutation overrides arbitrary numbers of Sybil corroborations.

---

## 9. Conformance Checklist for a Minimal v0.1 Implementation

An implementation is **RFC-001 v0.1.2 Conformant** if it:
1. Validates all 7 schemas in [`./schemas/`](./schemas/) using Draft 2020-12, RFC 8785 (JCS), 128-bit IDs, and canonical `key_fingerprint` derivation.
2. Enforces offline `keys/` signature & author-identity binding, revocation ingress checks, DAG acyclicity, max meta-review depth = 1, CAS path & `payload_hash` integrity, canonical `adapter_id → adapter_strength` mapping, and Invariants N-1, N-2, N-3, A-1, A-2 strictly.
3. Implements `compute_state(...)` as a pure, set-order-invariant deterministic function (guarded formal kill-switch, depth-1 meta-review, dual-axis anti-Sybil capping, $R=3$ synchronous fixed-point calibration, `effective_assumptions`, benchmark-scoped `reopen_triggers`, normalized cross-branch matrix, and pluggable `trust_lens`).
4. Implements at least one `execve`-safe sandboxed Verification Adapter (`sandbox_exec_v1`) emitting contract-bound signed `VerificationReceipt`s, plus pre-ingress safety screening.
5. Exposes all 8 MCP tools in Section 6 (including `limes_preflight`).
