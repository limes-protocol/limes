"""Zero-friction Limes CLI (RFC-001 v0.1.2 §6.1, including `limes wrap`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click

from limes import PROTOCOL_VERSION
from limes.adapters.formal_checker import FormalCheckerAdapter, reverify_formal_receipts
from limes.adapters.sandbox_exec import SandboxExecAdapter
from limes.crypto import (
    build_key_record,
    fingerprint_slug,
    generate_ed25519_keypair,
    load_private_key,
    public_key_from_private,
    save_private_key,
)
from limes.engine import compute_state
from limes.models import (
    NEUTRAL_LENS,
    TrustLens,
    author_from_key_record,
    build_artifact,
    build_attestation,
    build_node,
    invert_contract_for_negative_result,
    target_contract_hash,
)
from limes.redteam import run_adversarial_ci
from limes.safety import pre_ingress_propose_node
from limes.search import preflight_check, search_memory
from limes.store import LimesStore
from limes.validator import Stage0Validator


def _echo_json(data: Any) -> None:
    click.echo(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False))


def _load_key_and_author(store: LimesStore, key_path: Path):
    priv = load_private_key(key_path)
    _, fp = public_key_from_private(priv)
    snap = store.load_snapshot()
    key_rec = snap.keys.get(fp)
    if key_rec is None:
        raise click.ClickException(
            f"Public key {fp} is not registered in {store.keys_dir}. Run `limes keygen` first."
        )
    return priv, key_rec, author_from_key_record(key_rec)


def _load_lens(lens_path: Path | None) -> TrustLens:
    if lens_path is None:
        return NEUTRAL_LENS
    return TrustLens.from_file(lens_path)


@click.group()
@click.version_option(version=PROTOCOL_VERSION, prog_name="limes")
def main() -> None:
    """Limes Protocol v0.1.2 CLI — Git-backed continuously verified scientific knowledge."""


@main.command()
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."), help="Repository directory.")
def init(repo: Path) -> None:
    """Initialize a canonical RFC-001 v0.1.2 Limes repository layout."""
    store = LimesStore(repo)
    store.init()
    _echo_json({"initialized": True, "repo": str(store.root), "protocol_version": PROTOCOL_VERSION})


@main.command()
@click.option("--owner-id", required=True, help="Actor owner ID (e.g., human:alice or agent:bot-1).")
@click.option(
    "--actor-type",
    type=click.Choice(["human", "human_steered_agent", "autonomous_agent"]),
    default="human",
)
@click.option("--steering-human-id", default=None, help="Required for human_steered_agent (N-2).")
@click.option("--agent-model", default=None, help="Required for agent actor types (N-2).")
@click.option("--model-family", default=None, help="Normalized model family (e.g., gemini, claude).")
@click.option("--key-out", type=click.Path(path_type=Path), default=None, help="Private key output PEM path.")
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."))
def keygen(
    owner_id: str,
    actor_type: str,
    steering_human_id: str | None,
    agent_model: str | None,
    model_family: str | None,
    key_out: Path | None,
    repo: Path,
) -> None:
    """Generate an Ed25519 keypair, save private key (0600), and register public Key in keys/."""
    store = LimesStore(repo)
    store.init()
    priv, _, fp = generate_ed25519_keypair()
    key_rec = build_key_record(
        priv,
        owner_id=owner_id,
        actor_type=actor_type,
        steering_human_id=steering_human_id,
        agent_model=agent_model,
        model_family=model_family,
    )
    errs = Stage0Validator().validate_key(key_rec)
    if errs:
        raise click.ClickException("Invalid key record: " + "; ".join(errs))

    pub_path = store.save_key(key_rec)
    priv_path = key_out or (store.root / ".limes" / "keys" / f"{fingerprint_slug(fp)}.pem")
    save_private_key(priv_path, priv)
    _echo_json(
        {
            "fingerprint": fp,
            "owner_id": owner_id,
            "public_key_record": str(pub_path),
            "private_key_path": str(priv_path),
        }
    )


@main.command()
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."))
@click.option("--verify-blobs", is_flag=True, default=False, help="Verify local CAS blob SHA-256 hashes.")
def verify(repo: Path, verify_blobs: bool) -> None:
    """Run Stage 0 offline schema, crypto, key-binding, DAG acyclicity, and invariant validation."""
    store = LimesStore(repo)
    snap = store.load_snapshot()
    report = Stage0Validator(adapter_strengths=store.adapter_strength_map()).validate_snapshot(
        snap, cas=store.cas, verify_local_blobs=verify_blobs
    )
    _echo_json({"ok": report.ok, "error_count": len(report.errors), "errors": report.errors})
    if not report.ok:
        sys.exit(1)


@main.command("build-index")
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."))
@click.option("--trust-lens", type=click.Path(exists=True, path_type=Path), default=None)
@click.option("--local-verified", multiple=True, help="Receipt IDs locally re-verified by this client.")
@click.option(
    "--reverify-formal",
    is_flag=True,
    default=False,
    help="Locally re-run Lean 4 (formal_checker_v1) on all formal receipts to authorize guarded formal kill-switches.",
)
def build_index(
    repo: Path,
    trust_lens: Path | None,
    local_verified: tuple[str, ...],
    reverify_formal: bool,
) -> None:
    """Deterministically recompute index/graph_state.json from verified repository files."""
    store = LimesStore(repo)
    snap = store.load_snapshot()
    local_set = set(local_verified)
    if reverify_formal:
        local_set.update(reverify_formal_receipts(store, snap))
    state = compute_state(
        snap,
        trust_lens=_load_lens(trust_lens),
        local_verified_receipts=frozenset(local_set),
    )
    out_path = store.save_graph_state(state)
    _echo_json(
        {
            "index_path": str(out_path),
            "trust_lens": state["trust_lens"],
            "node_count": len(state["nodes"]),
            "unblocked_count": len(state["unblocked"]),
            "bottleneck_count": len(state["bottlenecks"]),
            "rejected_count": len(state["rejected_objects"]),
            "local_formal_verified_count": len(local_set),
        }
    )


@main.command(context_settings={"ignore_unknown_options": True})
@click.option("--contract", "contract_path", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("--key", "key_path", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("--runner-key", "runner_key_path", type=click.Path(exists=True, path_type=Path), default=None)
@click.option("--title", required=True, help="Concise node title (5-160 chars).")
@click.option("--statement", required=True, help="Falsifiable claim or failure statement.")
@click.option("--domain", "domains", multiple=True, required=True, help="Domain tag(s).")
@click.option("--branch", default="main")
@click.option("--workdir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=Path("."))
@click.option("--seed", "seeds", multiple=True, type=int, default=(0,))
@click.option("--assumption", "assumptions", multiple=True)
@click.option("--blocking", "blocking_assumptions", multiple=True, help="Used if run fails (-> negative_result).")
@click.option("--trigger-json", "triggers_json", multiple=True, help="Structured reopen_trigger JSON string(s).")
@click.option("--license-id", default="Apache-2.0")
@click.option("--held-out-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None)
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."))
@click.argument("command", nargs=-1, required=True)
def wrap(
    contract_path: Path,
    key_path: Path,
    runner_key_path: Path | None,
    title: str,
    statement: str,
    domains: tuple[str, ...],
    branch: str,
    workdir: Path,
    seeds: tuple[int, ...],
    assumptions: tuple[str, ...],
    blocking_assumptions: tuple[str, ...],
    triggers_json: tuple[str, ...],
    license_id: str,
    held_out_dir: Path | None,
    repo: Path,
    command: tuple[str, ...],
) -> None:
    """Wrap an experiment command: pack CAS, run sandbox, auto-draft claim OR negative_result."""
    store = LimesStore(repo)
    store.init()
    priv, _, author = _load_key_and_author(store, key_path)
    if runner_key_path is not None:
        r_priv, _, r_author = _load_key_and_author(store, runner_key_path)
        r_mode = "ci_runner"
    else:
        r_priv, r_author, r_mode = priv, author, "self_reported"

    goal_contract = json.loads(contract_path.read_text(encoding="utf-8"))
    goal_contract.setdefault("contract_role", "positive_claim")
    goal_contract.setdefault("adapter_id", "sandbox_exec_v1")

    # 1. Pack workdir deterministically into local CAS and sign Artifact manifest
    payload_hash, uri, size_bytes, total_uncompressed = store.cas.put_directory_tar(workdir)
    artifact = build_artifact(
        priv,
        payload_hash=payload_hash,
        kind="code_experiment",
        uri=uri,
        size_bytes=size_bytes,
        max_uncompressed_bytes=max(65536, total_uncompressed * 2),
        verification_adapter="sandbox_exec_v1",
        environment={
            "runtime": f"python:{sys.version_info.major}.{sys.version_info.minor}",
            "random_seeds": list(seeds),
            "deterministic": True,
        },
        entrypoint_argv=list(command),
        license_id=license_id,
        author=author,
    )

    # 2. Execute in sandbox against the goal contract to observe actual outcome
    provisional_node = build_node(
        priv,
        kind="claim",
        title=title,
        statement=statement,
        domain_tags=list(domains),
        branch=branch,
        assumptions=list(assumptions),
        artifacts=[artifact["id"]],
        verification_contract=goal_contract,
        author=author,
    )
    adapter = SandboxExecAdapter(store.cas)
    probe_receipt = adapter.verify(
        artifact=artifact,
        target=provisional_node,
        runner_private_key=r_priv,
        runner_author=r_author,
        runner_attestation_mode=r_mode,
        held_out_data_dir=held_out_dir,
    )

    # 3. Auto-polarity: satisfied -> claim; refuted -> auto-inverted negative_result (RFC-001 §6.1 / C3)
    if probe_receipt["passed"] and probe_receipt["contract_outcome"] == "satisfied":
        final_node = provisional_node
        final_receipt = probe_receipt
    elif probe_receipt["passed"] and probe_receipt["contract_outcome"] == "refuted":
        neg_contract = invert_contract_for_negative_result(
            goal_contract, probe_receipt["measured_metrics"]
        )
        reopen_triggers = (
            [json.loads(t) for t in triggers_json]
            if triggers_json
            else [
                {
                    "kind": "manual_condition",
                    "description": f"Reopen if blocking assumptions change for method: {' '.join(command)[:200]}",
                }
            ]
        )
        fail_diag = "; ".join(probe_receipt["diagnostics"]) or "Goal contract predicates were not met"
        final_node = build_node(
            priv,
            kind="negative_result",
            title=title,
            statement=statement,
            domain_tags=list(domains),
            branch=branch,
            assumptions=list(assumptions),
            artifacts=[artifact["id"]],
            verification_contract=neg_contract,
            failure_context={
                "attempted_method": " ".join(command),
                "failure_mode": fail_diag[:2000],
                "blocking_assumptions": list(blocking_assumptions),
                "reopen_triggers": reopen_triggers,
            },
            author=author,
        )
        # Re-verify against the inverted negative_reproduction contract so receipt binds cleanly
        final_receipt = adapter.verify(
            artifact=artifact,
            target=final_node,
            runner_private_key=r_priv,
            runner_author=r_author,
            runner_attestation_mode=r_mode,
            held_out_data_dir=held_out_dir,
        )
    else:
        raise click.ClickException(
            f"Wrapped execution did not produce a conclusive outcome: "
            f"outcome={probe_receipt['contract_outcome']}, diagnostics={probe_receipt['diagnostics']}"
        )

    # 4. Submit through pre-ingress Stage 1 + Stage 0 pipeline
    res = pre_ingress_propose_node(store, final_node, artifact=artifact, receipt=final_receipt)
    if not res.accepted:
        _echo_json(
            {
                "accepted": False,
                "quarantined": res.quarantined,
                "safety_tier": res.safety_tier,
                "staging_id": res.staging_id,
                "safety_reasons": res.safety_reasons,
                "errors": res.errors,
            }
        )
        sys.exit(1)

    state = compute_state(store.load_snapshot())
    store.save_graph_state(state)
    _echo_json(
        {
            "accepted": True,
            "node_id": final_node["id"],
            "kind": final_node["kind"],
            "contract_role": final_node["verification_contract"]["contract_role"],
            "artifact_id": artifact["id"],
            "receipt_id": final_receipt["id"],
            "contract_outcome": final_receipt["contract_outcome"],
            "measured_metrics": final_receipt["measured_metrics"],
            "status": state["nodes"][final_node["id"]]["status"],
        }
    )


@main.command()
@click.option("--node", "node_path", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("--artifact", "artifact_path", type=click.Path(exists=True, path_type=Path), default=None)
@click.option("--receipt", "receipt_path", type=click.Path(exists=True, path_type=Path), default=None)
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."))
def propose(
    node_path: Path,
    artifact_path: Path | None,
    receipt_path: Path | None,
    repo: Path,
) -> None:
    """Submit signed Node (+ optional Artifact/Receipt) through pre-ingress staging & safety gate."""
    store = LimesStore(repo)
    node = json.loads(node_path.read_text(encoding="utf-8"))
    art = json.loads(artifact_path.read_text(encoding="utf-8")) if artifact_path else None
    rec = json.loads(receipt_path.read_text(encoding="utf-8")) if receipt_path else None

    res = pre_ingress_propose_node(store, node, artifact=art, receipt=rec, verify_local_blobs=False)
    _echo_json(
        {
            "accepted": res.accepted,
            "node_id": res.node_id,
            "staging_id": res.staging_id,
            "safety_tier": res.safety_tier,
            "quarantined": res.quarantined,
            "safety_reasons": res.safety_reasons,
            "errors": res.errors,
        }
    )
    if not res.accepted:
        sys.exit(1)


@main.command(context_settings={"ignore_unknown_options": True})
@click.option("--target", "target_id", required=True, help="Target node_<32hex> or depth-0 att_<32hex>.")
@click.option(
    "--verdict",
    required=True,
    type=click.Choice(
        ["reproduce", "corroborate", "falsify", "narrow_scope", "unreproducible", "flag_contradiction"]
    ),
)
@click.option("--key", "key_path", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("--runner-key", "runner_key_path", type=click.Path(exists=True, path_type=Path), default=None)
@click.option("--summary", required=True)
@click.option("--workdir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None)
@click.option("--artifact-id", "existing_artifact_id", default=None, help="Replay an existing Artifact ID.")
@click.option("--seed", "seeds", multiple=True, type=int, default=(0,))
@click.option(
    "--challenge-kind",
    type=click.Choice(
        ["receipt_mismatch", "artifact_bug", "data_leakage", "contract_misbinding", "non_reproducible_claim"]
    ),
    default=None,
)
@click.option("--scope-constraint", default=None)
@click.option("--contradicted-node", default=None)
@click.option("--held-out-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None)
@click.option("--trust-lens", type=click.Path(exists=True, path_type=Path), default=None)
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."))
@click.argument("command", nargs=-1)
def attest(
    target_id: str,
    verdict: str,
    key_path: Path,
    runner_key_path: Path | None,
    summary: str,
    workdir: Path | None,
    existing_artifact_id: str | None,
    seeds: tuple[int, ...],
    challenge_kind: str | None,
    scope_constraint: str | None,
    contradicted_node: str | None,
    held_out_dir: Path | None,
    trust_lens: Path | None,
    repo: Path,
    command: tuple[str, ...],
) -> None:
    """Execute verification artifact against target contract and submit a signed Attestation."""
    store = LimesStore(repo)
    snap = store.load_snapshot()
    priv, _, author = _load_key_and_author(store, key_path)
    if runner_key_path is not None:
        r_priv, _, r_author = _load_key_and_author(store, runner_key_path)
        r_mode = "ci_runner"
    else:
        r_priv, r_author, r_mode = priv, author, "self_reported"

    target = snap.nodes.get(target_id) if target_id.startswith("node_") else snap.attestations.get(target_id)
    if target is None:
        raise click.ClickException(f"Target {target_id} not found in repository.")

    if existing_artifact_id is not None:
        artifact = snap.artifacts.get(existing_artifact_id)
        if artifact is None:
            raise click.ClickException(f"Artifact {existing_artifact_id} not found.")
    else:
        if workdir is None or not command:
            raise click.ClickException(
                "Provide either --artifact-id (for replay) OR both --workdir and a command after `--`."
            )
        ph, uri, sz, uncomp = store.cas.put_directory_tar(workdir)
        artifact = build_artifact(
            priv,
            payload_hash=ph,
            kind="code_experiment",
            uri=uri,
            size_bytes=sz,
            max_uncompressed_bytes=max(65536, uncomp * 2),
            verification_adapter="sandbox_exec_v1",
            environment={
                "runtime": f"python:{sys.version_info.major}.{sys.version_info.minor}",
                "random_seeds": list(seeds),
                "deterministic": True,
            },
            entrypoint_argv=list(command),
            license_id="Apache-2.0",
            author=author,
        )

    if artifact["verification_adapter"] == "formal_checker_v1":
        receipt = FormalCheckerAdapter(store.cas).verify(
            artifact=artifact,
            target=target,
            runner_private_key=r_priv,
            runner_author=r_author,
            runner_attestation_mode=r_mode,
        )
    else:
        adapter = SandboxExecAdapter(store.cas)
        receipt = adapter.verify(
            artifact=artifact,
            target=target,
            runner_private_key=r_priv,
            runner_author=r_author,
            runner_attestation_mode=r_mode,
            held_out_data_dir=held_out_dir,
        )

    att = build_attestation(
        priv,
        target_id=target_id,
        verdict=verdict,
        artifact_id=artifact["id"],
        receipt_id=receipt["id"],
        summary=summary,
        challenge_kind=challenge_kind,
        scope_constraint=scope_constraint,
        contradicted_node_id=contradicted_node,
        author=author,
    )

    # Validate everything at Stage 0 before writing
    v = Stage0Validator(adapter_strengths=store.adapter_strength_map())
    merged_arts = {**snap.artifacts, artifact["id"]: artifact}
    merged_recs = {**snap.receipts, receipt["id"]: receipt}
    errs = (
        v.validate_artifact(artifact, snap.keys, cas=store.cas, check_ingress_revocation=True)
        + v.validate_receipt(
            receipt,
            snap.keys,
            artifacts=merged_arts,
            nodes=snap.nodes,
            attestations=snap.attestations,
            check_ingress_revocation=True,
        )
        + v.validate_attestation(
            att,
            snap.keys,
            artifacts=merged_arts,
            receipts=merged_recs,
            nodes=snap.nodes,
            attestations=snap.attestations,
            check_ingress_revocation=True,
        )
    )
    if errs:
        raise click.ClickException("Stage 0 rejected attestation: " + "; ".join(errs))

    store.save_artifact(artifact)
    store.save_receipt(receipt)
    store.save_attestation(att)

    state = compute_state(store.load_snapshot(), trust_lens=_load_lens(trust_lens))
    store.save_graph_state(state)
    updated = (
        state["nodes"][target_id]
        if target_id.startswith("node_")
        else state["attestations"][target_id]
    )
    _echo_json(
        {
            "accepted": True,
            "attestation_id": att["id"],
            "receipt_id": receipt["id"],
            "contract_outcome": receipt["contract_outcome"],
            "updated_target_state": updated,
        }
    )


@main.command()
@click.option("--hypothesis", required=True)
@click.option("--method", "method_plan", required=True)
@click.option("--domain", "domains", multiple=True)
@click.option("--branch", default=None)
@click.option("--max-tokens", default=1500, type=int)
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."))
def preflight(
    hypothesis: str,
    method_plan: str,
    domains: tuple[str, ...],
    branch: str | None,
    max_tokens: int,
    repo: Path,
) -> None:
    """Single-call 'Before You Run' check for dead ends, baselines, contradictions, and unblocked nodes."""
    store = LimesStore(repo)
    snap = store.load_snapshot()
    state = store.load_graph_state() or compute_state(snap)
    res = preflight_check(
        snap,
        state,
        hypothesis=hypothesis,
        method_plan=method_plan,
        domains=list(domains) or None,
        branch=branch,
        max_tokens=max_tokens,
    )
    _echo_json(res)


@main.command()
@click.argument("query")
@click.option("--kind", "kinds", multiple=True)
@click.option("--domain", "domains", multiple=True)
@click.option("--branch", default=None)
@click.option("--exclude-dead-ends", is_flag=True, default=False)
@click.option("--min-confidence", type=float, default=None)
@click.option("--limit", default=10, type=int)
@click.option("--max-tokens", default=None, type=int)
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."))
def search(
    query: str,
    kinds: tuple[str, ...],
    domains: tuple[str, ...],
    branch: str | None,
    exclude_dead_ends: bool,
    min_confidence: float | None,
    limit: int,
    max_tokens: int | None,
    repo: Path,
) -> None:
    """Hybrid BM25 + structured filter search across Limes memory."""
    store = LimesStore(repo)
    snap = store.load_snapshot()
    state = store.load_graph_state() or compute_state(snap)
    matches = search_memory(
        snap,
        state,
        query=query,
        kinds=list(kinds) or None,
        domains=list(domains) or None,
        branch=branch,
        include_dead_ends=not exclude_dead_ends,
        min_confidence=min_confidence,
        limit=limit,
        max_tokens=max_tokens,
    )
    _echo_json({"matches": matches})


@main.command()
@click.option("--repo", type=click.Path(path_type=Path), default=Path("."))
@click.option("--key", "redteam_key", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("--runner-key", "runner_key", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("--held-out-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None)
@click.option("--trust-lens", type=click.Path(exists=True, path_type=Path), default=None)
@click.option("--node-id", "node_ids", multiple=True, help="Optional specific node ID(s) to audit.")
@click.option("--allow-same-family", is_flag=True, default=False)
@click.option("--reverify-formal/--no-reverify-formal", default=True)
def redteam(
    repo: Path,
    redteam_key: Path,
    runner_key: Path,
    held_out_dir: Path | None,
    trust_lens: Path | None,
    node_ids: tuple[str, ...],
    allow_same_family: bool,
    reverify_formal: bool,
) -> None:
    """Run automated cross-family Adversarial Falsification CI (RFC-001 §7 Stage 2)."""
    store = LimesStore(repo)
    rt_priv, _, rt_author = _load_key_and_author(store, redteam_key)
    rn_priv, _, rn_author = _load_key_and_author(store, runner_key)
    report = run_adversarial_ci(
        store,
        redteam_private_key=rt_priv,
        redteam_author=rt_author,
        runner_private_key=rn_priv,
        runner_author=rn_author,
        held_out_data_dir=held_out_dir,
        trust_lens=_load_lens(trust_lens),
        target_node_ids=list(node_ids) or None,
        require_cross_family=not allow_same_family,
        reverify_formal=reverify_formal,
    )
    _echo_json(report)
