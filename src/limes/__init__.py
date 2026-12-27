"""Limes Protocol v0.1.2 Reference Implementation."""

from __future__ import annotations

PROTOCOL_VERSION = "0.1.2"

SCHEMA_VERSION_NODE = "limes.node.v0.1"
SCHEMA_VERSION_ARTIFACT = "limes.artifact.v0.1"
SCHEMA_VERSION_RECEIPT = "limes.receipt.v0.1"
SCHEMA_VERSION_ATTESTATION = "limes.attestation.v0.1"
SCHEMA_VERSION_BRANCH = "limes.branch.v0.1"
SCHEMA_VERSION_KEY = "limes.key.v0.1"

DEFAULT_ADAPTER_STRENGTH: dict[str, str] = {
    "formal_checker_v1": "formal",
    "signed_lab_v1": "signed_physical",
    "sandbox_exec_v1": "deterministic_exec",
    "stat_replay_v1": "statistical",
    "human_peer_protocol_v1": "structured_human",
}

ADAPTER_STRENGTH_WEIGHTS: dict[str, float] = {
    "formal": 1.0,
    "signed_physical": 0.95,
    "deterministic_exec": 0.85,
    "statistical": 0.70,
    "structured_human": 0.40,
}

POPPER_LAMBDA = 2.0
PRIOR_DAMPING_K = 1.5
CALIBRATION_ROUNDS = 3
CALIBRATION_INIT = 0.5
CALIBRATION_MIN = 0.1
CALIBRATION_MAX = 1.5
CALIBRATION_ETA = 0.15
META_FALSIFY_CONFIDENCE_THRESHOLD = 0.25
META_FALSIFY_MIN_CONTROLLERS = 2
CORROBORATED_MIN_CONTROLLERS = 2
CORROBORATED_RESOLVED_CONFIDENCE = 0.70
UPSTREAM_DECAY_ALPHA = 0.7

__all__ = [
    "PROTOCOL_VERSION",
    "SCHEMA_VERSION_NODE",
    "SCHEMA_VERSION_ARTIFACT",
    "SCHEMA_VERSION_RECEIPT",
    "SCHEMA_VERSION_ATTESTATION",
    "SCHEMA_VERSION_BRANCH",
    "SCHEMA_VERSION_KEY",
    "DEFAULT_ADAPTER_STRENGTH",
    "ADAPTER_STRENGTH_WEIGHTS",
    "POPPER_LAMBDA",
    "PRIOR_DAMPING_K",
    "CALIBRATION_ROUNDS",
    "CALIBRATION_INIT",
    "CALIBRATION_MIN",
    "CALIBRATION_MAX",
    "CALIBRATION_ETA",
    "META_FALSIFY_CONFIDENCE_THRESHOLD",
    "META_FALSIFY_MIN_CONTROLLERS",
    "CORROBORATED_MIN_CONTROLLERS",
    "CORROBORATED_RESOLVED_CONFIDENCE",
    "UPSTREAM_DECAY_ALPHA",
]
