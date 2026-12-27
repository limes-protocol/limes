"""Canonical object builders, contract hashing, TrustLens, and polarity helpers."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from limes import (
    SCHEMA_VERSION_ARTIFACT,
    SCHEMA_VERSION_ATTESTATION,
    SCHEMA_VERSION_BRANCH,
    SCHEMA_VERSION_NODE,
    SCHEMA_VERSION_RECEIPT,
)
from limes.crypto import sign_digest, utc_now_iso
from limes.jcs import canonical_object_hash, derive_object_id, jcs_sha256


def effective_controller(actor: dict[str, Any]) -> str:
    """RFC-001 §3.4 Invariant A-2: steering_human_id ?? public_key_fingerprint."""
    steering = actor.get("steering_human_id")
    if isinstance(steering, str) and steering:
        return steering
    return str(actor["public_key_fingerprint"])


def author_from_key_record(key_record: dict[str, Any]) -> dict[str, Any]:
    """Construct an exact Author dict matching a registered Key record."""
    author: dict[str, Any] = {
        "id": key_record["owner_id"],
        "actor_type": key_record["actor_type"],
        "public_key_fingerprint": key_record["fingerprint"],
    }
    for opt in ("steering_human_id", "agent_model", "model_family"):
        if opt in key_record:
            author[opt] = key_record[opt]
    return author


def compute_contract_hash(contract: dict[str, Any]) -> str:
    """Compute SHA-256 of RFC 8785 JCS verification_contract."""
    return jcs_sha256(contract)


def target_contract_hash(target: dict[str, Any]) -> str:
    """Return expected receipt.contract_hash for a Node or depth-0 Attestation."""
    contract = target.get("verification_contract")
    if isinstance(contract, dict):
        return compute_contract_hash(contract)
    return str(target["content_hash"])


_OP_NEGATION = {
    "==": "!=",
    "!=": "==",
    "<": ">=",
    "<=": ">",
    ">": "<=",
    ">=": "<",
}


def invert_contract_for_negative_result(
    goal_contract: dict[str, Any],
    measured_metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert a failed positive_claim contract into a negative_reproduction contract.

    Each failed numeric/boolean predicate is negated so reproducing the failure satisfies
    the negative_result contract, while proving the original goal succeeds refutes it.
    """
    neg = json.loads(json.dumps(goal_contract))
    neg["contract_role"] = "negative_reproduction"

    if neg.get("kind") in {"metric_predicate", "statistical_test"} and "predicates" in neg:
        inverted_preds: list[dict[str, Any]] = []
        for pred in neg["predicates"]:
            op = pred["op"]
            metric = pred["metric"]
            val = pred["value"]
            if op in _OP_NEGATION:
                # If we have measured_metrics, keep only predicates that actually failed
                # (or invert all if metrics unavailable / none clearly isolated).
                inverted_preds.append(
                    {"metric": metric, "op": _OP_NEGATION[op], "value": val}
                )
            elif op == "within_tolerance":
                tol = float(pred["tolerance"])
                measured = (measured_metrics or {}).get(metric)
                if isinstance(measured, (int, float)) and not isinstance(measured, bool):
                    if measured > val + tol:
                        inverted_preds.append({"metric": metric, "op": ">", "value": val + tol})
                    else:
                        inverted_preds.append({"metric": metric, "op": "<", "value": val - tol})
                else:
                    inverted_preds.append({"metric": metric, "op": "!=", "value": val})
        if measured_metrics:
            failed_only = [
                p for p in inverted_preds if evaluate_single_predicate(p, measured_metrics) is True
            ]
            if failed_only:
                inverted_preds = failed_only
        neg["predicates"] = inverted_preds
    return neg


def evaluate_single_predicate(
    predicate: dict[str, Any], measured_metrics: dict[str, Any]
) -> bool | None:
    """Evaluate one metric_predicate against measured_metrics.

    Returns True (satisfied), False (violated), or None (metric missing / type mismatch).
    """
    metric = predicate["metric"]
    if metric not in measured_metrics:
        return None
    actual = measured_metrics[metric]
    op = predicate["op"]
    expected = predicate["value"]

    if op == "==":
        if isinstance(actual, bool) != isinstance(expected, bool):
            return False
        return bool(actual == expected)
    if op == "!=":
        if isinstance(actual, bool) != isinstance(expected, bool):
            return True
        return bool(actual != expected)

    # Ordering and tolerance ops strictly require numeric (non-bool) values
    if isinstance(actual, bool) or not isinstance(actual, (int, float)):
        return None
    if isinstance(expected, bool) or not isinstance(expected, (int, float)):
        return None

    if op == "<":
        return actual < expected
    if op == "<=":
        return actual <= expected
    if op == ">":
        return actual > expected
    if op == ">=":
        return actual >= expected
    if op == "within_tolerance":
        tol = float(predicate["tolerance"])
        return abs(actual - expected) <= tol
    return None


def build_node(
    private_key: Ed25519PrivateKey,
    *,
    kind: str,
    title: str,
    statement: str,
    domain_tags: list[str],
    author: dict[str, Any],
    branch: str = "main",
    assumptions: list[str] | None = None,
    depends_on: list[dict[str, Any]] | None = None,
    artifacts: list[str] | None = None,
    verification_contract: dict[str, Any] | None = None,
    failure_context: dict[str, Any] | None = None,
    safety_tier: str = "open",
    created_at: str | None = None,
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_NODE,
        "kind": kind,
        "title": title,
        "statement": statement,
        "domain_tags": domain_tags,
        "branch": branch,
        "assumptions": assumptions if assumptions is not None else [],
        "depends_on": depends_on if depends_on is not None else [],
        "artifacts": artifacts if artifacts is not None else [],
        "author": author,
        "safety_tier": safety_tier,
        "created_at": created_at or utc_now_iso(),
    }
    if verification_contract is not None:
        obj["verification_contract"] = verification_contract
    if failure_context is not None:
        obj["failure_context"] = failure_context

    digest = canonical_object_hash(obj, exclude_keys=("id", "content_hash", "signature"))
    obj["content_hash"] = digest
    obj["id"] = derive_object_id("node", digest)
    obj["signature"] = sign_digest(private_key, digest)
    return obj


def build_artifact(
    private_key: Ed25519PrivateKey,
    *,
    payload_hash: str,
    kind: str,
    uri: str,
    verification_adapter: str,
    environment: dict[str, Any],
    license_id: str,
    author: dict[str, Any],
    entrypoint_argv: list[str] | None = None,
    entrypoint: str | None = None,
    expected_metrics: dict[str, Any] | None = None,
    storage_tier: str = "local_cas",
    size_bytes: int | None = None,
    max_uncompressed_bytes: int | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_ARTIFACT,
        "payload_hash": payload_hash,
        "kind": kind,
        "uri": uri,
        "storage_tier": storage_tier,
        "verification_adapter": verification_adapter,
        "environment": environment,
        "license": license_id,
        "author": author,
        "created_at": created_at or utc_now_iso(),
    }
    if size_bytes is not None:
        obj["size_bytes"] = size_bytes
    if max_uncompressed_bytes is not None:
        obj["max_uncompressed_bytes"] = max_uncompressed_bytes
    if entrypoint_argv is not None:
        obj["entrypoint_argv"] = entrypoint_argv
    if entrypoint is not None:
        obj["entrypoint"] = entrypoint
    if expected_metrics is not None:
        obj["expected_metrics"] = expected_metrics

    digest = canonical_object_hash(obj, exclude_keys=("id", "manifest_hash", "signature"))
    obj["manifest_hash"] = digest
    obj["id"] = derive_object_id("art", digest)
    obj["signature"] = sign_digest(private_key, digest)
    return obj


def build_receipt(
    runner_private_key: Ed25519PrivateKey,
    *,
    artifact_id: str,
    target_id: str,
    contract_hash: str,
    adapter_id: str,
    adapter_version: str,
    adapter_strength: str,
    passed: bool,
    contract_outcome: str,
    measured_metrics: dict[str, Any],
    execution_log_hash: str,
    elapsed_ms: int,
    diagnostics: list[str],
    runner: dict[str, Any],
    runner_attestation_mode: str = "self_reported",
    created_at: str | None = None,
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_RECEIPT,
        "artifact_id": artifact_id,
        "target_id": target_id,
        "contract_hash": contract_hash,
        "adapter_id": adapter_id,
        "adapter_version": adapter_version,
        "adapter_strength": adapter_strength,
        "runner_attestation_mode": runner_attestation_mode,
        "passed": passed,
        "contract_outcome": contract_outcome,
        "measured_metrics": measured_metrics,
        "execution_log_hash": execution_log_hash,
        "elapsed_ms": elapsed_ms,
        "diagnostics": diagnostics,
        "runner": runner,
        "created_at": created_at or utc_now_iso(),
    }
    digest = canonical_object_hash(obj, exclude_keys=("id", "content_hash", "signature"))
    obj["content_hash"] = digest
    obj["id"] = derive_object_id("rec", digest)
    obj["signature"] = sign_digest(runner_private_key, digest)
    return obj


def build_attestation(
    private_key: Ed25519PrivateKey,
    *,
    target_id: str,
    verdict: str,
    artifact_id: str,
    receipt_id: str,
    summary: str,
    author: dict[str, Any],
    challenge_kind: str | None = None,
    scope_constraint: str | None = None,
    contradicted_node_id: str | None = None,
    method_notes: str | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_ATTESTATION,
        "target_id": target_id,
        "verdict": verdict,
        "artifact_id": artifact_id,
        "receipt_id": receipt_id,
        "summary": summary,
        "author": author,
        "created_at": created_at or utc_now_iso(),
    }
    if challenge_kind is not None:
        obj["challenge_kind"] = challenge_kind
    if scope_constraint is not None:
        obj["scope_constraint"] = scope_constraint
    if contradicted_node_id is not None:
        obj["contradicted_node_id"] = contradicted_node_id
    if method_notes is not None:
        obj["method_notes"] = method_notes

    digest = canonical_object_hash(obj, exclude_keys=("id", "content_hash", "signature"))
    obj["content_hash"] = digest
    obj["id"] = derive_object_id("att", digest)
    obj["signature"] = sign_digest(private_key, digest)
    return obj


def build_branch(
    private_key: Ed25519PrivateKey,
    *,
    branch: str,
    title: str,
    description: str,
    axiom_nodes: list[str],
    author: dict[str, Any],
    parent_branch: str | None = None,
    contradicted_axioms: list[str] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_BRANCH,
        "branch": branch,
        "title": title,
        "description": description,
        "axiom_nodes": axiom_nodes,
        "author": author,
        "created_at": created_at or utc_now_iso(),
    }
    if parent_branch is not None:
        obj["parent_branch"] = parent_branch
    if contradicted_axioms is not None:
        obj["contradicted_axioms"] = contradicted_axioms

    digest = canonical_object_hash(obj, exclude_keys=("content_hash", "signature"))
    obj["content_hash"] = digest
    obj["signature"] = sign_digest(private_key, digest)
    return obj


@dataclass(frozen=True)
class TrustLens:
    """Local subjective trust configuration (never mutates shared Git repository)."""

    name: str = "neutral"
    default_key_weight: float = 1.0
    key_weights: dict[str, float] = field(default_factory=dict)
    trusted_runners: dict[str, frozenset[str]] = field(default_factory=dict)
    untrusted_runner_weight: float = 0.5
    trust_compromised_non_disputed: bool = False

    def key_multiplier(self, fingerprint: str) -> float:
        raw = self.key_weights.get(fingerprint, self.default_key_weight)
        return max(0.0, min(2.0, float(raw)))

    def is_trusted_runner(self, adapter_id: str, runner_fingerprint: str) -> bool:
        allowed = self.trusted_runners.get(adapter_id)
        if allowed and runner_fingerprint in allowed:
            return True
        wildcard = self.trusted_runners.get("*")
        return bool(wildcard and runner_fingerprint in wildcard)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TrustLens:
        raw_runners = data.get("trusted_runners", {})
        parsed_runners = {
            str(k): frozenset(str(fp) for fp in v) for k, v in raw_runners.items()
        }
        return cls(
            name=str(data.get("name", "custom")),
            default_key_weight=float(data.get("default_key_weight", 1.0)),
            key_weights={str(k): float(v) for k, v in data.get("key_weights", {}).items()},
            trusted_runners=parsed_runners,
            untrusted_runner_weight=float(data.get("untrusted_runner_weight", 0.5)),
            trust_compromised_non_disputed=bool(
                data.get("trust_compromised_non_disputed", False)
            ),
        )

    @classmethod
    def from_file(cls, path: Path) -> TrustLens:
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))


NEUTRAL_LENS = TrustLens()
