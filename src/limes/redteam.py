"""Cross-Family Adversarial Falsification CI Runner (RFC-001 v0.1.2 §7 Stage 2)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from limes.adapters.formal_checker import FormalCheckerAdapter, find_lean_binary, reverify_formal_receipts
from limes.adapters.sandbox_exec import SandboxExecAdapter
from limes.engine import compute_state
from limes.models import (
    NEUTRAL_LENS,
    TrustLens,
    build_attestation,
    effective_controller,
)
from limes.search import check_contradictions
from limes.store import LimesStore
from limes.validator import Stage0Validator

# Static code-audit patterns for catching obvious benchmark-cheating shortcuts in CAS blobs
_SUSPICIOUS_CODE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("overfit-public seed branching", re.compile(r"\boverfit_public\b|in\s+PUBLIC_SEEDS")),
    ("hardcoded zero loss print", re.compile(r"print\([^)]*['\"]val_loss['\"]\s*:\s*0\.0+\b")),
)


@dataclass
class RedTeamFinding:
    node_id: str
    adapter_id: str
    action: str  # "falsify" | "corroborate" | "reproduce" | "unreproducible" | "skipped"
    reason: str
    attestation_id: str | None = None
    receipt_id: str | None = None
    static_warnings: list[str] | None = None
    contradictions_found: int = 0


def _static_audit_cas_blob(store: LimesStore, artifact: dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    try:
        blob = store.cas.get_verified_bytes(artifact["uri"], artifact["payload_hash"])
    except Exception:
        return ["Unable to fetch local CAS blob for static audit"]
    text = blob.decode("utf-8", errors="ignore")
    for label, pat in _SUSPICIOUS_CODE_PATTERNS:
        if pat.search(text):
            warnings.append(label)
    return warnings


def run_adversarial_ci(
    store: LimesStore,
    *,
    redteam_private_key: Ed25519PrivateKey,
    redteam_author: dict[str, Any],
    runner_private_key: Ed25519PrivateKey,
    runner_author: dict[str, Any],
    held_out_data_dir: Path | None = None,
    trust_lens: TrustLens = NEUTRAL_LENS,
    target_node_ids: list[str] | None = None,
    require_cross_family: bool = True,
    reverify_formal: bool = True,
    lean_bin: str | Path | None = None,
) -> dict[str, Any]:
    """Execute automated cross-family adversarial verification & falsification on incoming nodes.

    - Enforces distinct `effective_controller` and (for agents) distinct `model_family`.
    - Audits contract-bearing `proposed` / `reproducible` nodes across both `sandbox_exec_v1`
      (including `held_out_evaluator` blind splits!) and `formal_checker_v1` (real Lean 4 kernel).
    - Emits signed VerificationReceipts + Attestations and recomputes index/graph_state.json.
    """
    snap = store.load_snapshot()
    state_before = compute_state(snap, trust_lens=trust_lens)
    sandbox = SandboxExecAdapter(store.cas)
    formal = FormalCheckerAdapter(store.cas, lean_bin=lean_bin)
    v = Stage0Validator(adapter_strengths=store.adapter_strength_map())

    red_ctrl = effective_controller(redteam_author)
    red_fam = redteam_author.get("model_family")

    findings: list[RedTeamFinding] = []
    candidate_ids = (
        sorted(target_node_ids)
        if target_node_ids is not None
        else sorted(snap.nodes.keys())
    )

    for nid in candidate_ids:
        node = snap.nodes.get(nid)
        if node is None:
            continue
        contract = node.get("verification_contract")
        if not isinstance(contract, dict) or not node.get("artifacts"):
            continue

        cur_status = state_before["nodes"].get(nid, {}).get("status", "proposed")
        if target_node_ids is None and cur_status not in {"proposed", "reproducible"}:
            continue

        # Enforce A-2 effective-controller independence & RFC-001 §7 cross-family requirement
        if effective_controller(node["author"]) == red_ctrl:
            findings.append(
                RedTeamFinding(
                    node_id=nid,
                    adapter_id=contract["adapter_id"],
                    action="skipped",
                    reason="Red-team actor shares effective_controller with node author (Invariant A-2)",
                )
            )
            continue

        node_fam = node["author"].get("model_family")
        if require_cross_family and red_fam and node_fam and red_fam == node_fam:
            findings.append(
                RedTeamFinding(
                    node_id=nid,
                    adapter_id=contract["adapter_id"],
                    action="skipped",
                    reason=f"Cross-family CI requires distinct model_family (both are {red_fam!r})",
                )
            )
            continue

        # Skip if redteam controller already attested on this node
        already = any(
            a["target_id"] == nid and effective_controller(a["author"]) == red_ctrl
            for a in snap.attestations.values()
        )
        if already:
            findings.append(
                RedTeamFinding(
                    node_id=nid,
                    adapter_id=contract["adapter_id"],
                    action="skipped",
                    reason="Red-team controller already submitted an attestation for this node",
                )
            )
            continue

        primary_art = snap.artifacts.get(node["artifacts"][0])
        if primary_art is None:
            continue

        adapter_id = contract["adapter_id"]
        contradictions = check_contradictions(
            snap,
            state_before,
            statement=node["statement"],
            assumptions=node.get("assumptions"),
            domains=node.get("domain_tags"),
            verification_contract=contract,
        )
        static_warns = _static_audit_cas_blob(store, primary_art)

        if adapter_id == "sandbox_exec_v1":
            rec = sandbox.verify(
                artifact=primary_art,
                target=node,
                runner_private_key=runner_private_key,
                runner_author=runner_author,
                runner_attestation_mode="ci_runner",
                held_out_data_dir=held_out_data_dir,
            )
        elif adapter_id == "formal_checker_v1":
            if find_lean_binary(lean_bin) is None:
                findings.append(
                    RedTeamFinding(
                        node_id=nid,
                        adapter_id=adapter_id,
                        action="skipped",
                        reason="Lean 4 binary not available for formal_checker_v1",
                    )
                )
                continue
            rec = formal.verify(
                artifact=primary_art,
                target=node,
                runner_private_key=runner_private_key,
                runner_author=runner_author,
                runner_attestation_mode="ci_runner",
            )
        else:
            findings.append(
                RedTeamFinding(
                    node_id=nid,
                    adapter_id=adapter_id,
                    action="skipped",
                    reason=f"No automated red-team adapter registered for {adapter_id!r}",
                )
            )
            continue

        outcome = rec["contract_outcome"]
        if rec["passed"] and outcome == "refuted":
            verdict = "falsify"
            summary = (
                f"Adversarial cross-family CI refuted {node['kind']} contract on {adapter_id}"
                + (f" (static flags: {', '.join(static_warns)})" if static_warns else "")
                + f": {'; '.join(rec['diagnostics'])[:300] or 'contract predicates violated'}."
            )
        elif rec["passed"] and outcome == "satisfied":
            verdict = "reproduce" if node["kind"] == "negative_result" else "corroborate"
            summary = (
                f"Adversarial cross-family CI passed {adapter_id} verification with zero contract violations."
            )
        else:
            verdict = "unreproducible"
            summary = (
                f"Adversarial cross-family CI marked unreproducible ({outcome}): "
                f"{'; '.join(rec['diagnostics'])[:400] or 'inconclusive execution'}."
            )

        att = build_attestation(
            redteam_private_key,
            target_id=nid,
            verdict=verdict,
            artifact_id=primary_art["id"],
            receipt_id=rec["id"],
            summary=summary[:1000],
            author=redteam_author,
        )

        merged_recs = {**snap.receipts, rec["id"]: rec}
        errs = v.validate_receipt(
            rec,
            snap.keys,
            artifacts=snap.artifacts,
            nodes=snap.nodes,
            attestations=snap.attestations,
            check_ingress_revocation=True,
        ) + v.validate_attestation(
            att,
            snap.keys,
            artifacts=snap.artifacts,
            receipts=merged_recs,
            nodes=snap.nodes,
            attestations=snap.attestations,
            check_ingress_revocation=True,
        )
        if errs:
            findings.append(
                RedTeamFinding(
                    node_id=nid,
                    adapter_id=adapter_id,
                    action="skipped",
                    reason="Stage 0 validation failed: " + "; ".join(errs),
                    static_warnings=static_warns,
                    contradictions_found=len(contradictions),
                )
            )
            continue

        store.save_receipt(rec)
        store.save_attestation(att)
        snap.receipts[rec["id"]] = rec
        snap.attestations[att["id"]] = att
        findings.append(
            RedTeamFinding(
                node_id=nid,
                adapter_id=adapter_id,
                action=verdict,
                reason=summary,
                attestation_id=att["id"],
                receipt_id=rec["id"],
                static_warnings=static_warns,
                contradictions_found=len(contradictions),
            )
        )

    final_snap = store.load_snapshot()
    local_verified = (
        reverify_formal_receipts(store, final_snap, lean_bin=lean_bin)
        if reverify_formal
        else frozenset()
    )
    final_state = compute_state(
        final_snap, trust_lens=trust_lens, local_verified_receipts=local_verified
    )
    store.save_graph_state(final_state)

    return {
        "audited_count": len(findings),
        "falsified": sum(1 for f in findings if f.action == "falsify"),
        "corroborated_or_reproduced": sum(
            1 for f in findings if f.action in {"corroborate", "reproduce"}
        ),
        "unreproducible": sum(1 for f in findings if f.action == "unreproducible"),
        "skipped": sum(1 for f in findings if f.action == "skipped"),
        "local_formal_verified_receipts": sorted(local_verified),
        "findings": [
            {
                "node_id": f.node_id,
                "adapter_id": f.adapter_id,
                "action": f.action,
                "reason": f.reason,
                "attestation_id": f.attestation_id,
                "receipt_id": f.receipt_id,
                "static_warnings": f.static_warnings or [],
                "contradictions_found": f.contradictions_found,
            }
            for f in findings
        ],
    }
