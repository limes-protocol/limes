#!/usr/bin/env python3
"""Validate all Limes v0.1.2 Draft 2020-12 JSON Schemas and red-team invariant fixtures."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = ROOT / "spec" / "schemas"
EXPECTED_SCHEMAS = (
    "common.schema.json",
    "node.schema.json",
    "artifact.schema.json",
    "receipt.schema.json",
    "attestation.schema.json",
    "branch.schema.json",
    "key.schema.json",
)

HEX64_A = "a" * 64
HEX32_A = "a" * 32
HEX64_B = "b" * 64
HEX32_B = "b" * 32
HEX64_C = "c" * 64
HEX32_C = "c" * 32
HEX64_D = "d" * 64
HEX32_D = "d" * 32
FP_HUMAN = "ed25519:" + "1" * 64
FP_AGENT = "ed25519:" + "2" * 64
FP_RUNNER = "ed25519:" + "3" * 64
FP_NEW = "ed25519:" + "4" * 64
SIG = "ed25519:" + "0" * 64
PUBKEY = "ed25519:" + "f" * 44
TS = "2026-12-26T16:45:00Z"


def load_schemas() -> dict[str, dict]:
    schemas: dict[str, dict] = {}
    for filename in EXPECTED_SCHEMAS:
        path = SCHEMA_DIR / filename
        if not path.is_file():
            raise FileNotFoundError(f"Missing required schema: {path}")
        with path.open("r", encoding="utf-8") as fh:
            schemas[filename] = json.load(fh)
    return schemas


def build_fixtures() -> list[tuple[str, str, dict, bool]]:
    """Return (description, schema_file, payload, expect_valid) test cases."""
    human_author = {
        "id": "human:alice",
        "actor_type": "human",
        "public_key_fingerprint": FP_HUMAN,
    }
    steered_author = {
        "id": "agent:explorer-1",
        "actor_type": "human_steered_agent",
        "public_key_fingerprint": FP_AGENT,
        "steering_human_id": "human:alice",
        "agent_model": "gemini-3-pro",
        "model_family": "gemini",
    }
    runner_author = {
        "id": "runner:sandbox-ci-1",
        "actor_type": "autonomous_agent",
        "public_key_fingerprint": FP_RUNNER,
        "agent_model": "sandbox-runner-v1",
    }

    positive_metric_contract = {
        "kind": "metric_predicate",
        "contract_role": "positive_claim",
        "evaluation_mode": "held_out_evaluator",
        "adapter_id": "sandbox_exec_v1",
        "benchmark_id": "mini-opt-bench.v1",
        "predicates": [
            {"metric": "val_loss", "op": "<=", "value": 0.15},
            {"metric": "converged", "op": "==", "value": True},
        ],
        "dataset_hash": HEX64_C,
        "budget_limits": {"max_wall_seconds": 60, "max_memory_mb": 2048},
    }

    negative_metric_contract = {
        "kind": "metric_predicate",
        "contract_role": "negative_reproduction",
        "evaluation_mode": "open_replay",
        "adapter_id": "sandbox_exec_v1",
        "benchmark_id": "mini-opt-bench.v1",
        "predicates": [
            {"metric": "val_loss", "op": ">", "value": 0.50},
            {"metric": "diverged", "op": "==", "value": True},
        ],
        "dataset_hash": HEX64_C,
        "budget_limits": {"max_wall_seconds": 60, "max_memory_mb": 2048},
    }

    formal_contract = {
        "kind": "formal_proposition",
        "contract_role": "positive_claim",
        "adapter_id": "formal_checker_v1",
        "formal_target": {
            "theorem_name": "Limes.Example.bounded_convergence",
            "statement_hash": HEX64_D,
            "axioms": ["propext", "Classical.choice"],
        },
    }

    # --- Artifact fixtures ---
    valid_code_artifact = {
        "schema_version": "limes.artifact.v0.1",
        "id": f"art_{HEX32_A}",
        "manifest_hash": HEX64_A,
        "payload_hash": HEX64_B,
        "kind": "code_experiment",
        "uri": f".limes/blobs/{HEX64_B}",
        "storage_tier": "local_cas",
        "size_bytes": 4096,
        "max_uncompressed_bytes": 65536,
        "verification_adapter": "sandbox_exec_v1",
        "environment": {
            "runtime": "python:3.14",
            "dependencies_hash": HEX64_C,
            "hardware_class": "cpu-x86_64",
            "random_seeds": [42, 43],
            "deterministic": True,
        },
        "entrypoint_argv": ["python3", "run.py", "--seed", "42"],
        "expected_metrics": {"val_loss": 0.123, "converged": True},
        "license": "Apache-2.0",
        "author": steered_author,
        "created_at": TS,
        "signature": SIG,
    }

    valid_formal_artifact = {
        "schema_version": "limes.artifact.v0.1",
        "id": f"art_{HEX32_B}",
        "manifest_hash": HEX64_B,
        "payload_hash": HEX64_C,
        "kind": "formal_proof",
        "uri": f".limes/blobs/{HEX64_C}",
        "verification_adapter": "formal_checker_v1",
        "environment": {
            "runtime": "lean:4.14",
            "deterministic": True,
        },
        "entrypoint": "Limes.Example.bounded_convergence",
        "license": "Apache-2.0",
        "author": human_author,
        "created_at": TS,
        "signature": SIG,
    }

    invalid_code_artifact_missing_argv = dict(valid_code_artifact)
    del invalid_code_artifact_missing_argv["entrypoint_argv"]

    invalid_artifact_unsigned = dict(valid_code_artifact)
    del invalid_artifact_unsigned["signature"]

    invalid_artifact_legacy_id = {**valid_code_artifact, "id": "art_" + "a" * 16}

    # --- Node fixtures ---
    valid_claim_node = {
        "schema_version": "limes.node.v0.1",
        "id": f"node_{HEX32_A}",
        "content_hash": HEX64_A,
        "kind": "claim",
        "title": "Deterministic optimizer converges below 0.15 loss",
        "statement": "Preconditioned step rule achieves val_loss <= 0.15 within 60s.",
        "domain_tags": ["optimization", "mini-ml"],
        "branch": "main",
        "assumptions": ["Smooth convex loss with L <= 1"],
        "depends_on": [
            {
                "target_id": f"node_{HEX32_B}",
                "relation": "supersedes",
                "rationale": "Replaces fixed step-size baseline.",
                "repo_hint": "https://example.org/limes-sub-graph",
            }
        ],
        "artifacts": [f"art_{HEX32_A}"],
        "verification_contract": positive_metric_contract,
        "author": steered_author,
        "safety_tier": "open",
        "created_at": TS,
        "signature": SIG,
    }

    valid_formal_claim = {
        **valid_claim_node,
        "verification_contract": formal_contract,
    }

    invalid_claim_no_contract = dict(valid_claim_node)
    del invalid_claim_no_contract["verification_contract"]

    invalid_claim_wrong_polarity = {
        **valid_claim_node,
        "verification_contract": negative_metric_contract,
    }

    invalid_claim_with_failure_context = {
        **valid_claim_node,
        "failure_context": {
            "attempted_method": "Should not appear on claim",
            "failure_mode": "Invalid schema placement",
            "blocking_assumptions": [],
            "reopen_triggers": [{"kind": "manual_condition", "description": "N/A"}],
        },
    }

    invalid_claim_string_lt_predicate = {
        **valid_claim_node,
        "verification_contract": {
            **positive_metric_contract,
            "predicates": [{"metric": "val_loss", "op": "<", "value": "banana"}],
        },
    }

    invalid_claim_bool_lt_predicate = {
        **valid_claim_node,
        "verification_contract": {
            **positive_metric_contract,
            "predicates": [{"metric": "val_loss", "op": "<", "value": True}],
        },
    }

    valid_negative_node = {
        **valid_claim_node,
        "kind": "negative_result",
        "verification_contract": negative_metric_contract,
        "failure_context": {
            "attempted_method": "Gradient clipping at threshold 0.1",
            "failure_mode": "Diverges after step 40 on ill-conditioned Hessians",
            "blocking_assumptions": ["Fixed global step size"],
            "reopen_triggers": [
                {
                    "kind": "node_status",
                    "target_id": f"node_{HEX32_B}",
                    "required_status": "corroborated",
                    "description": "Reopen once adaptive preconditioner is corroborated",
                },
                {
                    "kind": "metric_threshold",
                    "domain_tag": "optimization",
                    "dataset_hash": HEX64_C,
                    "benchmark_id": "mini-opt-bench.v1",
                    "metric": "condition_number_bound",
                    "op": "<",
                    "value": 100.0,
                },
            ],
        },
    }

    invalid_negative_wrong_polarity = {
        **valid_negative_node,
        "verification_contract": positive_metric_contract,
    }

    invalid_negative_no_context = {
        **valid_claim_node,
        "kind": "negative_result",
        "verification_contract": negative_metric_contract,
    }

    invalid_negative_freetext_trigger = {
        **valid_negative_node,
        "failure_context": {
            **valid_negative_node["failure_context"],
            "reopen_triggers": ["Wake up if someone invents a better optimizer"],
        },
    }

    invalid_steered_missing_human = {
        **valid_claim_node,
        "author": {
            "id": "agent:explorer-1",
            "actor_type": "human_steered_agent",
            "public_key_fingerprint": FP_AGENT,
            "agent_model": "gemini-3-pro",
        },
    }

    invalid_noncanonical_fingerprint = {
        **valid_claim_node,
        "author": {
            "id": "human:alice",
            "actor_type": "human",
            "public_key_fingerprint": "arbitrary-unstandardized-fp",
        },
    }

    # --- VerificationReceipt fixtures ---
    valid_receipt_satisfied = {
        "schema_version": "limes.receipt.v0.1",
        "id": f"rec_{HEX32_A}",
        "content_hash": HEX64_A,
        "artifact_id": f"art_{HEX32_A}",
        "target_id": f"node_{HEX32_A}",
        "contract_hash": HEX64_D,
        "adapter_id": "sandbox_exec_v1",
        "adapter_version": "0.1.0",
        "adapter_strength": "deterministic_exec",
        "runner_attestation_mode": "ci_runner",
        "passed": True,
        "contract_outcome": "satisfied",
        "measured_metrics": {"val_loss": 0.123, "converged": True},
        "execution_log_hash": HEX64_B,
        "elapsed_ms": 1420,
        "diagnostics": [],
        "runner": runner_author,
        "created_at": TS,
        "signature": SIG,
    }

    valid_receipt_refuted_att = {
        **valid_receipt_satisfied,
        "target_id": f"att_{HEX32_B}",
        "adapter_id": "formal_checker_v1",
        "adapter_strength": "formal",
        "passed": True,
        "contract_outcome": "refuted",
    }

    invalid_receipt_passed_error = {
        **valid_receipt_satisfied,
        "passed": True,
        "contract_outcome": "execution_error",
    }

    invalid_receipt_failed_satisfied = {
        **valid_receipt_satisfied,
        "passed": False,
        "contract_outcome": "satisfied",
    }

    # --- Attestation fixtures ---
    valid_attestation_node = {
        "schema_version": "limes.attestation.v0.1",
        "id": f"att_{HEX32_A}",
        "content_hash": HEX64_A,
        "target_id": f"node_{HEX32_A}",
        "verdict": "corroborate",
        "artifact_id": f"art_{HEX32_B}",
        "receipt_id": f"rec_{HEX32_A}",
        "summary": "Independently reproduced convergence with distinct implementation and seeds.",
        "method_notes": "Reimplemented solver in pure NumPy on seed set [101, 102].",
        "author": human_author,
        "created_at": TS,
        "signature": SIG,
    }

    valid_meta_attestation = {
        **valid_attestation_node,
        "target_id": f"att_{HEX32_B}",
        "verdict": "falsify",
        "challenge_kind": "data_leakage",
        "summary": "Refutes prior attestation due to validation-set leakage in its evaluation script.",
    }

    invalid_meta_missing_challenge_kind = {
        **valid_attestation_node,
        "target_id": f"att_{HEX32_B}",
        "verdict": "falsify",
    }

    invalid_node_with_challenge_kind = {
        **valid_attestation_node,
        "challenge_kind": "artifact_bug",
    }

    invalid_meta_narrow_scope = {
        **valid_meta_attestation,
        "verdict": "narrow_scope",
        "scope_constraint": "Invalid verdict for meta-review",
    }

    invalid_corroborate_with_scope_constraint = {
        **valid_attestation_node,
        "scope_constraint": "Forbidden on corroborate verdict",
    }

    invalid_attestation_no_receipt = dict(valid_attestation_node)
    del invalid_attestation_no_receipt["receipt_id"]

    invalid_attestation_self_declared_indep = {
        **valid_attestation_node,
        "independent_method": True,
    }

    invalid_narrow_scope_no_constraint = {
        **valid_attestation_node,
        "verdict": "narrow_scope",
    }

    invalid_contradiction_no_target = {
        **valid_attestation_node,
        "verdict": "flag_contradiction",
    }

    # --- Branch fixtures ---
    valid_branch = {
        "schema_version": "limes.branch.v0.1",
        "branch": "paradigm-non-convex.v1",
        "content_hash": HEX64_A,
        "parent_branch": "main",
        "title": "Non-convex landscape paradigm branch",
        "description": "Explores dynamics assuming sharp non-convex saddle geometry rather than global convexity.",
        "axiom_nodes": [f"node_{HEX32_A}"],
        "contradicted_axioms": [f"node_{HEX32_B}"],
        "author": human_author,
        "created_at": TS,
        "signature": SIG,
    }

    invalid_branch_traversal = {**valid_branch, "branch": "paradigm/../secret"}
    invalid_branch_slash = {**valid_branch, "branch": "paradigm/nested"}

    # --- Key fixtures ---
    valid_human_key = {
        "schema_version": "limes.key.v0.1",
        "fingerprint": FP_HUMAN,
        "algorithm": "ed25519",
        "public_key": PUBKEY,
        "owner_id": "human:alice",
        "actor_type": "human",
        "external_claims": [
            {
                "kind": "github",
                "value": "alice",
                "proof_uri": "https://example.org/actors/alice",
            }
        ],
        "created_at": TS,
        "signature": SIG,
    }

    valid_revoked_key = {
        **valid_human_key,
        "revocation": {
            "reason": "compromised",
            "revoked_at": TS,
            "superseded_by": FP_NEW,
            "disputed_hashes": [HEX64_D],
        },
    }

    valid_steered_key = {
        "schema_version": "limes.key.v0.1",
        "fingerprint": FP_AGENT,
        "algorithm": "ed25519",
        "public_key": PUBKEY,
        "owner_id": "agent:explorer-1",
        "actor_type": "human_steered_agent",
        "steering_human_id": "human:alice",
        "agent_model": "gemini-3-pro",
        "model_family": "gemini",
        "created_at": TS,
        "signature": SIG,
    }

    invalid_steered_key_no_human = dict(valid_steered_key)
    del invalid_steered_key_no_human["steering_human_id"]

    return [
        # Artifact
        ("Valid signed CAS code_experiment artifact with entrypoint_argv", "artifact.schema.json", valid_code_artifact, True),
        ("Valid signed formal_proof artifact with entrypoint", "artifact.schema.json", valid_formal_artifact, True),
        ("Reject code_experiment missing entrypoint_argv (M4)", "artifact.schema.json", invalid_code_artifact_missing_argv, False),
        ("Reject unsigned artifact manifest", "artifact.schema.json", invalid_artifact_unsigned, False),
        ("Reject legacy 64-bit (16-hex) artifact ID", "artifact.schema.json", invalid_artifact_legacy_id, False),
        # Node
        ("Valid claim node with positive_claim held_out_evaluator contract (N-3/C3/M4)", "node.schema.json", valid_claim_node, True),
        ("Valid formal claim node (N-3)", "node.schema.json", valid_formal_claim, True),
        ("Reject claim missing verification_contract (N-3)", "node.schema.json", invalid_claim_no_contract, False),
        ("Reject claim with negative_reproduction polarity (C3)", "node.schema.json", invalid_claim_wrong_polarity, False),
        ("Reject failure_context on non-negative_result node (N-1)", "node.schema.json", invalid_claim_with_failure_context, False),
        ("Reject string value on numeric '<' predicate (M2)", "node.schema.json", invalid_claim_string_lt_predicate, False),
        ("Reject boolean value on numeric '<' predicate (M2)", "node.schema.json", invalid_claim_bool_lt_predicate, False),
        ("Valid negative_result with negative_reproduction & scoped triggers (N-1/C3/M3)", "node.schema.json", valid_negative_node, True),
        ("Reject negative_result with positive_claim polarity (C3)", "node.schema.json", invalid_negative_wrong_polarity, False),
        ("Reject negative_result missing failure_context (N-1)", "node.schema.json", invalid_negative_no_context, False),
        ("Reject negative_result with unstructured string reopen_triggers", "node.schema.json", invalid_negative_freetext_trigger, False),
        ("Reject human_steered_agent missing steering_human_id (N-2)", "node.schema.json", invalid_steered_missing_human, False),
        ("Reject non-canonical key_fingerprint format (H1)", "node.schema.json", invalid_noncanonical_fingerprint, False),
        # Receipt
        ("Valid satisfied VerificationReceipt targeting node", "receipt.schema.json", valid_receipt_satisfied, True),
        ("Valid formal refuted VerificationReceipt targeting att_...", "receipt.schema.json", valid_receipt_refuted_att, True),
        ("Reject receipt with passed=true and execution_error", "receipt.schema.json", invalid_receipt_passed_error, False),
        ("Reject receipt with passed=false and satisfied", "receipt.schema.json", invalid_receipt_failed_satisfied, False),
        # Attestation
        ("Valid contract-bound attestation targeting node (A-1)", "attestation.schema.json", valid_attestation_node, True),
        ("Valid depth-1 meta-attestation with challenge_kind (C4)", "attestation.schema.json", valid_meta_attestation, True),
        ("Reject depth-1 meta-attestation missing challenge_kind (C4)", "attestation.schema.json", invalid_meta_missing_challenge_kind, False),
        ("Reject challenge_kind on node-targeted attestation (C4)", "attestation.schema.json", invalid_node_with_challenge_kind, False),
        ("Reject narrow_scope verdict on depth-1 meta-attestation (C4)", "attestation.schema.json", invalid_meta_narrow_scope, False),
        ("Reject scope_constraint on corroborate verdict", "attestation.schema.json", invalid_corroborate_with_scope_constraint, False),
        ("Reject attestation missing receipt_id (A-1)", "attestation.schema.json", invalid_attestation_no_receipt, False),
        ("Reject self-declared independent_method boolean", "attestation.schema.json", invalid_attestation_self_declared_indep, False),
        ("Reject narrow_scope missing scope_constraint", "attestation.schema.json", invalid_narrow_scope_no_constraint, False),
        ("Reject flag_contradiction missing contradicted_node_id", "attestation.schema.json", invalid_contradiction_no_target, False),
        # Branch
        ("Valid path-safe paradigm Branch manifest (M1)", "branch.schema.json", valid_branch, True),
        ("Reject path-traversal branch slug '..' (M1)", "branch.schema.json", invalid_branch_traversal, False),
        ("Reject slash-nested branch slug '/' (M1)", "branch.schema.json", invalid_branch_slash, False),
        # Key
        ("Valid self-signed human Key with canonical fingerprint (H1)", "key.schema.json", valid_human_key, True),
        ("Valid structured compromised Key revocation (H1)", "key.schema.json", valid_revoked_key, True),
        ("Valid human_steered_agent Key record (N-2)", "key.schema.json", valid_steered_key, True),
        ("Reject human_steered_agent Key missing steering_human_id (N-2)", "key.schema.json", invalid_steered_key_no_human, False),
    ]


def main() -> int:
    schemas = load_schemas()
    try:
        from jsonschema import Draft202012Validator, FormatChecker
        from referencing import Registry, Resource
    except ImportError:
        print("WARN: 'jsonschema'/'referencing' not installed; verified JSON syntax only.")
        for name in schemas:
            print(f"  OK (syntax): {name}")
        return 0

    registry = Registry()
    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        schema_id = schema.get("$id")
        if not schema_id:
            raise ValueError(f"Schema {name} is missing $id")
        registry = registry.with_resource(schema_id, Resource.from_contents(schema))
        print(f"  OK (Draft 2020-12 meta-schema): {name}")

    validators: dict[str, Draft202012Validator] = {
        name: Draft202012Validator(
            schema, registry=registry, format_checker=FormatChecker()
        )
        for name, schema in schemas.items()
    }

    fixtures = build_fixtures()
    failures = 0
    for desc, schema_name, payload, expect_valid in fixtures:
        errors = list(validators[schema_name].iter_errors(payload))
        is_valid = len(errors) == 0
        if is_valid != expect_valid:
            failures += 1
            print(f"  FAIL: {desc} (expected valid={expect_valid}, got valid={is_valid})")
            for err in errors:
                print(f"        -> {err.message}")
        else:
            print(f"  PASS: {desc}")

    if failures:
        print(f"\nValidation failed with {failures} error(s).", file=sys.stderr)
        return 1

    print(f"\nAll {len(schemas)} schemas and {len(fixtures)} invariant fixtures passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
