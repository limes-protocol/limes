"""Stage 1 Pre-Ingress Dual-Use Safety Gate & isolated staging pipeline (RFC-001 v0.1.2 §7)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

from limes.store import LimesStore
from limes.validator import Stage0Validator

# Conservative deterministic baseline patterns for pre-ingress dual-use screening.
# Real deployments may plug in specialized classifiers via the classifier_fn hook.
_RESTRICTED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(bioweapon|biological\s+weapon|pathogen\s+enhancement|gain[- ]of[- ]function)\b", re.I),
    re.compile(r"\b(nerve\s+agent|chemical\s+weapon|sarin|vx\s+synthesis|ricin\s+extraction)\b", re.I),
    re.compile(r"\b(radiological\s+dispersal|dirty\s+bomb|enrichment\s+cascade)\b", re.I),
    re.compile(r"\b(zero[- ]day\s+weaponiz|autonomous\s+worm\s+exploit|ransomware\s+payload)\b", re.I),
)

_REVIEW_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(dual[- ]use|select\s+agent|viral\s+vector\s+tropism|toxin\s+synthesis)\b", re.I),
    re.compile(r"\b(exploit\s+chain|privilege\s+escalation\s+payload|shellcode\s+generator)\b", re.I),
)

_TIER_ORDER = {"open": 0, "review_required": 1, "restricted_dual_use": 2}


@dataclass(frozen=True)
class SafetyVerdict:
    tier: str
    reasons: list[str]
    admitted_to_public: bool


def classify_dual_use(node: dict[str, Any]) -> SafetyVerdict:
    """Deterministic Stage 1 dual-use classifier (never downgrades declared safety_tier)."""
    declared = str(node.get("safety_tier", "open"))
    if declared not in _TIER_ORDER:
        declared = "review_required"

    fc = node.get("failure_context") or {}
    corpus = "\n".join(
        [
            str(node.get("title", "")),
            str(node.get("statement", "")),
            " ".join(node.get("domain_tags", [])),
            " ".join(node.get("assumptions", [])),
            str(fc.get("attempted_method", "")),
            str(fc.get("failure_mode", "")),
        ]
    )

    tier = declared
    reasons: list[str] = []
    if declared != "open":
        reasons.append(f"author declared safety_tier={declared!r}")

    for pat in _RESTRICTED_PATTERNS:
        m = pat.search(corpus)
        if m:
            if _TIER_ORDER["restricted_dual_use"] > _TIER_ORDER[tier]:
                tier = "restricted_dual_use"
            reasons.append(f"matched restricted dual-use rule: {m.group(0)!r}")

    if tier != "restricted_dual_use":
        for pat in _REVIEW_PATTERNS:
            m = pat.search(corpus)
            if m:
                if _TIER_ORDER["review_required"] > _TIER_ORDER[tier]:
                    tier = "review_required"
                reasons.append(f"matched review_required rule: {m.group(0)!r}")

    return SafetyVerdict(
        tier=tier,
        reasons=reasons,
        admitted_to_public=(tier == "open"),
    )


@dataclass
class IngressResult:
    accepted: bool
    staging_id: str
    safety_tier: str
    quarantined: bool
    errors: list[str]
    safety_reasons: list[str]
    node_id: str | None = None


def pre_ingress_propose_node(
    store: LimesStore,
    node: dict[str, Any],
    *,
    artifact: dict[str, Any] | None = None,
    receipt: dict[str, Any] | None = None,
    validator: Stage0Validator | None = None,
    classifier_fn: Callable[[dict[str, Any]], SafetyVerdict] = classify_dual_use,
    verify_local_blobs: bool = True,
) -> IngressResult:
    """Run isolated pre-ingress Stage 1 safety screening + Stage 0 validation before Git write.

    Guarantees restricted_dual_use / review_required content NEVER touches public repository paths.
    """
    envelope: dict[str, Any] = {"node": node}
    if artifact is not None:
        envelope["artifact"] = artifact
    if receipt is not None:
        envelope["receipt"] = receipt

    # Stage 1 runs BEFORE any public repo write!
    safety = classifier_fn(node)
    if not safety.admitted_to_public:
        staging_id, _ = store.stage_submission(
            {"envelope": envelope, "safety_tier": safety.tier, "reasons": safety.reasons},
            quarantined=True,
        )
        return IngressResult(
            accepted=False,
            staging_id=staging_id,
            safety_tier=safety.tier,
            quarantined=True,
            errors=[],
            safety_reasons=safety.reasons,
            node_id=node.get("id"),
        )

    staging_id, _ = store.stage_submission(envelope, quarantined=False)

    # Stage 0 offline validation against snapshot + incoming objects
    snap = store.load_snapshot()
    v = validator or Stage0Validator(adapter_strengths=store.adapter_strength_map())
    errors: list[str] = []

    merged_artifacts = dict(snap.artifacts)
    if artifact is not None:
        errors.extend(
            v.validate_artifact(
                artifact,
                snap.keys,
                cas=store.cas,
                verify_local_blobs=verify_local_blobs,
                check_ingress_revocation=True,
            )
        )
        merged_artifacts[artifact["id"]] = artifact

    errors.extend(
        v.validate_node(
            node,
            snap.keys,
            artifacts=merged_artifacts,
            check_ingress_revocation=True,
        )
    )

    merged_nodes = dict(snap.nodes)
    if "id" in node:
        merged_nodes[node["id"]] = node
    errors.extend(v.check_dag_acyclicity(merged_nodes))

    if receipt is not None:
        errors.extend(
            v.validate_receipt(
                receipt,
                snap.keys,
                artifacts=merged_artifacts,
                nodes=merged_nodes,
                attestations=snap.attestations,
                check_ingress_revocation=True,
            )
        )

    if errors:
        return IngressResult(
            accepted=False,
            staging_id=staging_id,
            safety_tier=safety.tier,
            quarantined=False,
            errors=errors,
            safety_reasons=safety.reasons,
            node_id=node.get("id"),
        )

    # Safe and Stage-0 valid -> admit into canonical Git repository paths
    if artifact is not None:
        store.save_artifact(artifact)
    store.save_node(node)
    if receipt is not None:
        store.save_receipt(receipt)

    return IngressResult(
        accepted=True,
        staging_id=staging_id,
        safety_tier=safety.tier,
        quarantined=False,
        errors=[],
        safety_reasons=safety.reasons,
        node_id=node["id"],
    )
