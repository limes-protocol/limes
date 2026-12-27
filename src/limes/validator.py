"""Stage 0 offline schema, crypto, author-key binding, DAG acyclicity, and invariant validator."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from limes import DEFAULT_ADAPTER_STRENGTH
from limes.cas import CASIntegrityError, CASSecurityError, LocalCAS
from limes.crypto import verify_digest_signature, verify_key_record
from limes.jcs import canonical_object_hash, derive_object_id
from limes.models import target_contract_hash
from limes.store import RepoSnapshot

_SCHEMA_FILES = (
    "common.schema.json",
    "node.schema.json",
    "artifact.schema.json",
    "receipt.schema.json",
    "attestation.schema.json",
    "branch.schema.json",
    "key.schema.json",
)

_ACYCLIC_RELATIONS = frozenset({"requires", "blocked_by", "supersedes"})


@dataclass
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0

    def add_error(self, msg: str) -> None:
        self.errors.append(msg)

    def add_warning(self, msg: str) -> None:
        self.warnings.append(msg)


def _locate_schema_dir(schema_dir: Path | None = None) -> Path:
    if schema_dir is not None:
        return schema_dir
    # Walk upward from package source to workspace root/spec/schemas
    here = Path(__file__).resolve()
    for parent in (here.parent.parent.parent, Path.cwd()):
        cand = parent / "spec" / "schemas"
        if (cand / "common.schema.json").is_file():
            return cand
    raise FileNotFoundError("Could not locate spec/schemas directory")


class SchemaValidatorRegistry:
    """Offline Draft 2020-12 JSON Schema validator cache with local referencing.Registry."""

    def __init__(self, schema_dir: Path | None = None) -> None:
        sdir = _locate_schema_dir(schema_dir)
        registry = Registry()
        loaded: dict[str, dict[str, Any]] = {}
        for name in _SCHEMA_FILES:
            schema = json.loads((sdir / name).read_text(encoding="utf-8"))
            registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
            loaded[name] = schema
        self._validators = {
            name: Draft202012Validator(
                schema, registry=registry, format_checker=FormatChecker()
            )
            for name, schema in loaded.items()
        }

    def validate_schema(self, schema_name: str, payload: dict[str, Any]) -> list[str]:
        validator = self._validators[schema_name]
        return [
            f"{schema_name}: {err.message} (at {'/'.join(str(p) for p in err.absolute_path) or '<root>'})"
            for err in validator.iter_errors(payload)
        ]


class Stage0Validator:
    """Enforces all RFC-001 v0.1.2 Stage 0 invariants offline."""

    def __init__(
        self,
        *,
        schema_dir: Path | None = None,
        adapter_strengths: dict[str, str] | None = None,
    ) -> None:
        self.schemas = SchemaValidatorRegistry(schema_dir)
        self.adapter_strengths = dict(DEFAULT_ADAPTER_STRENGTH)
        if adapter_strengths:
            self.adapter_strengths.update(adapter_strengths)

    def _verify_actor_and_signature(
        self,
        obj_label: str,
        actor: dict[str, Any],
        canonical_digest: str,
        signature: str,
        keys: dict[str, dict[str, Any]],
        *,
        check_ingress_revocation: bool = False,
    ) -> list[str]:
        errors: list[str] = []
        fp = actor["public_key_fingerprint"]
        key_rec = keys.get(fp)
        if key_rec is None:
            return [f"{obj_label}: signer key {fp} not found in keys/"]

        if check_ingress_revocation and "revocation" in key_rec:
            reason = key_rec["revocation"].get("reason", "revoked")
            errors.append(f"{obj_label}: signer key {fp} is revoked ({reason}); ingress rejected")

        # Exact author == key identity binding (RFC-001 v0.1.2 §2.1, closes H1 spoofing)
        if actor["id"] != key_rec["owner_id"]:
            errors.append(
                f"{obj_label}: actor.id {actor['id']!r} does not match key owner_id {key_rec['owner_id']!r}"
            )
        if actor["actor_type"] != key_rec["actor_type"]:
            errors.append(
                f"{obj_label}: actor.actor_type {actor['actor_type']!r} does not match key actor_type {key_rec['actor_type']!r}"
            )
        for opt in ("steering_human_id", "agent_model", "model_family"):
            if actor.get(opt) != key_rec.get(opt):
                errors.append(
                    f"{obj_label}: actor.{opt} ({actor.get(opt)!r}) does not match registered key ({key_rec.get(opt)!r})"
                )

        if not verify_digest_signature(
            key_rec["public_key"], key_rec["algorithm"], canonical_digest, signature
        ):
            errors.append(f"{obj_label}: invalid cryptographic signature for key {fp}")
        return errors

    def validate_key(self, key_rec: dict[str, Any]) -> list[str]:
        errors = self.schemas.validate_schema("key.schema.json", key_rec)
        if errors:
            return errors
        ok, key_errs = verify_key_record(key_rec)
        if not ok:
            errors.extend(key_errs)
        return errors

    def validate_artifact(
        self,
        artifact: dict[str, Any],
        keys: dict[str, dict[str, Any]],
        *,
        cas: LocalCAS | None = None,
        verify_local_blobs: bool = False,
        check_ingress_revocation: bool = False,
    ) -> list[str]:
        errors = self.schemas.validate_schema("artifact.schema.json", artifact)
        if errors:
            return errors

        expected_hash = canonical_object_hash(
            artifact, exclude_keys=("id", "manifest_hash", "signature")
        )
        if artifact["manifest_hash"] != expected_hash:
            errors.append(
                f"Artifact {artifact['id']}: manifest_hash mismatch (expected {expected_hash})"
            )
        expected_id = derive_object_id("art", expected_hash)
        if artifact["id"] != expected_id:
            errors.append(f"Artifact {artifact['id']}: id does not match manifest_hash ({expected_id})")

        errors.extend(
            self._verify_actor_and_signature(
                f"Artifact {artifact['id']}",
                artifact["author"],
                artifact["manifest_hash"],
                artifact["signature"],
                keys,
                check_ingress_revocation=check_ingress_revocation,
            )
        )

        uri = artifact["uri"]
        if artifact.get("storage_tier", "local_cas") == "local_cas" or uri.startswith("."):
            if cas is not None:
                try:
                    cas.resolve_safe_local_uri(uri)
                    if verify_local_blobs:
                        cas.get_verified_bytes(uri, artifact["payload_hash"])
                except (CASSecurityError, CASIntegrityError, FileNotFoundError) as exc:
                    errors.append(f"Artifact {artifact['id']}: CAS check failed: {exc}")
        return errors

    def validate_node(
        self,
        node: dict[str, Any],
        keys: dict[str, dict[str, Any]],
        *,
        artifacts: dict[str, dict[str, Any]] | None = None,
        check_ingress_revocation: bool = False,
    ) -> list[str]:
        errors = self.schemas.validate_schema("node.schema.json", node)
        if errors:
            return errors

        expected_hash = canonical_object_hash(
            node, exclude_keys=("id", "content_hash", "signature")
        )
        if node["content_hash"] != expected_hash:
            errors.append(f"Node {node['id']}: content_hash mismatch (expected {expected_hash})")
        expected_id = derive_object_id("node", expected_hash)
        if node["id"] != expected_id:
            errors.append(f"Node {node['id']}: id does not match content_hash ({expected_id})")

        errors.extend(
            self._verify_actor_and_signature(
                f"Node {node['id']}",
                node["author"],
                node["content_hash"],
                node["signature"],
                keys,
                check_ingress_revocation=check_ingress_revocation,
            )
        )

        # Reject self-loops
        for edge in node["depends_on"]:
            if edge["target_id"] == node["id"]:
                errors.append(f"Node {node['id']}: self-loop edge forbidden")

        if artifacts is not None:
            for art_id in node["artifacts"]:
                if art_id not in artifacts:
                    errors.append(f"Node {node['id']}: missing referenced artifact {art_id}")

        return errors

    def validate_receipt(
        self,
        receipt: dict[str, Any],
        keys: dict[str, dict[str, Any]],
        *,
        artifacts: dict[str, dict[str, Any]],
        nodes: dict[str, dict[str, Any]],
        attestations: dict[str, dict[str, Any]],
        check_ingress_revocation: bool = False,
    ) -> list[str]:
        errors = self.schemas.validate_schema("receipt.schema.json", receipt)
        if errors:
            return errors

        expected_hash = canonical_object_hash(
            receipt, exclude_keys=("id", "content_hash", "signature")
        )
        if receipt["content_hash"] != expected_hash:
            errors.append(f"Receipt {receipt['id']}: content_hash mismatch (expected {expected_hash})")
        expected_id = derive_object_id("rec", expected_hash)
        if receipt["id"] != expected_id:
            errors.append(f"Receipt {receipt['id']}: id does not match content_hash ({expected_id})")

        errors.extend(
            self._verify_actor_and_signature(
                f"Receipt {receipt['id']}",
                receipt["runner"],
                receipt["content_hash"],
                receipt["signature"],
                keys,
                check_ingress_revocation=check_ingress_revocation,
            )
        )

        # Adapter consistency and canonical adapter_id -> adapter_strength enforcement (C1)
        adapter_id = receipt["adapter_id"]
        canonical_strength = self.adapter_strengths.get(adapter_id)
        if canonical_strength is None:
            errors.append(f"Receipt {receipt['id']}: unknown/unregistered adapter_id {adapter_id!r}")
        elif receipt["adapter_strength"] != canonical_strength:
            errors.append(
                f"Receipt {receipt['id']}: adapter_strength {receipt['adapter_strength']!r} "
                f"does not match canonical strength {canonical_strength!r} for {adapter_id!r}"
            )

        art = artifacts.get(receipt["artifact_id"])
        if art is None:
            errors.append(f"Receipt {receipt['id']}: missing artifact {receipt['artifact_id']}")
        elif art["verification_adapter"] != adapter_id:
            errors.append(
                f"Receipt {receipt['id']}: adapter_id {adapter_id!r} != artifact.verification_adapter "
                f"{art['verification_adapter']!r}"
            )

        target_id = receipt["target_id"]
        target = nodes.get(target_id) if target_id.startswith("node_") else attestations.get(target_id)
        if target is None:
            errors.append(f"Receipt {receipt['id']}: target {target_id} not found")
        else:
            expected_ch = target_contract_hash(target)
            if receipt["contract_hash"] != expected_ch:
                errors.append(
                    f"Receipt {receipt['id']}: contract_hash mismatch for {target_id} "
                    f"(expected {expected_ch}, got {receipt['contract_hash']})"
                )
        return errors

    def validate_attestation(
        self,
        att: dict[str, Any],
        keys: dict[str, dict[str, Any]],
        *,
        artifacts: dict[str, dict[str, Any]],
        receipts: dict[str, dict[str, Any]],
        nodes: dict[str, dict[str, Any]],
        attestations: dict[str, dict[str, Any]],
        check_ingress_revocation: bool = False,
    ) -> list[str]:
        errors = self.schemas.validate_schema("attestation.schema.json", att)
        if errors:
            return errors

        expected_hash = canonical_object_hash(
            att, exclude_keys=("id", "content_hash", "signature")
        )
        if att["content_hash"] != expected_hash:
            errors.append(f"Attestation {att['id']}: content_hash mismatch (expected {expected_hash})")
        expected_id = derive_object_id("att", expected_hash)
        if att["id"] != expected_id:
            errors.append(f"Attestation {att['id']}: id does not match content_hash ({expected_id})")

        errors.extend(
            self._verify_actor_and_signature(
                f"Attestation {att['id']}",
                att["author"],
                att["content_hash"],
                att["signature"],
                keys,
                check_ingress_revocation=check_ingress_revocation,
            )
        )

        target_id = att["target_id"]
        if target_id == att["id"]:
            errors.append(f"Attestation {att['id']}: self-targeting forbidden")

        # Resolve target and enforce max meta-review depth = 1 (C4)
        if target_id.startswith("node_"):
            target = nodes.get(target_id)
            if target is None:
                errors.append(f"Attestation {att['id']}: target node {target_id} not found")
        else:
            target = attestations.get(target_id)
            if target is None:
                errors.append(f"Attestation {att['id']}: target attestation {target_id} not found")
            elif not target["target_id"].startswith("node_"):
                errors.append(
                    f"Attestation {att['id']}: meta-review depth > 1 forbidden "
                    f"(target {target_id} already targets {target['target_id']})"
                )

        # Invariant A-1: mandatory artifact_id + receipt_id binding and outcome alignment
        if att["artifact_id"] not in artifacts:
            errors.append(f"Attestation {att['id']}: missing artifact {att['artifact_id']}")

        rec = receipts.get(att["receipt_id"])
        if rec is None:
            errors.append(f"Attestation {att['id']}: missing receipt {att['receipt_id']}")
        else:
            if rec["target_id"] != target_id:
                errors.append(
                    f"Attestation {att['id']}: receipt target_id {rec['target_id']} != {target_id}"
                )
            if rec["artifact_id"] != att["artifact_id"]:
                errors.append(
                    f"Attestation {att['id']}: receipt artifact_id {rec['artifact_id']} != {att['artifact_id']}"
                )
            verdict = att["verdict"]
            passed = rec["passed"]
            outcome = rec["contract_outcome"]
            if verdict in {"reproduce", "corroborate"}:
                if not (passed is True and outcome == "satisfied"):
                    errors.append(
                        f"Attestation {att['id']}: verdict {verdict!r} requires passed=true and "
                        f"contract_outcome='satisfied' (got passed={passed}, outcome={outcome!r})"
                    )
            elif verdict == "falsify":
                if not (passed is True and outcome == "refuted"):
                    errors.append(
                        f"Attestation {att['id']}: verdict 'falsify' requires passed=true and "
                        f"contract_outcome='refuted' (got passed={passed}, outcome={outcome!r})"
                    )
            elif verdict == "unreproducible":
                if outcome not in {"refuted", "inconclusive", "execution_error"}:
                    errors.append(
                        f"Attestation {att['id']}: verdict 'unreproducible' incompatible with "
                        f"contract_outcome={outcome!r}"
                    )
            elif verdict in {"narrow_scope", "flag_contradiction"}:
                if not (passed is True and outcome in {"satisfied", "refuted"}):
                    errors.append(
                        f"Attestation {att['id']}: verdict {verdict!r} requires conclusive receipt "
                        f"(got passed={passed}, outcome={outcome!r})"
                    )

        return errors

    def validate_branch(
        self,
        branch: dict[str, Any],
        keys: dict[str, dict[str, Any]],
        *,
        check_ingress_revocation: bool = False,
    ) -> list[str]:
        errors = self.schemas.validate_schema("branch.schema.json", branch)
        if errors:
            return errors

        expected_hash = canonical_object_hash(branch, exclude_keys=("content_hash", "signature"))
        if branch["content_hash"] != expected_hash:
            errors.append(f"Branch {branch['branch']}: content_hash mismatch (expected {expected_hash})")

        errors.extend(
            self._verify_actor_and_signature(
                f"Branch {branch['branch']}",
                branch["author"],
                branch["content_hash"],
                branch["signature"],
                keys,
                check_ingress_revocation=check_ingress_revocation,
            )
        )
        return errors

    def check_dag_acyclicity(self, nodes: dict[str, dict[str, Any]]) -> list[str]:
        """Detect any directed cycle across requires/blocked_by/supersedes edges."""
        adj: dict[str, list[str]] = {nid: [] for nid in nodes}
        for nid, node in nodes.items():
            for edge in node.get("depends_on", []):
                if edge["relation"] in _ACYCLIC_RELATIONS and edge["target_id"] in nodes:
                    adj[nid].append(edge["target_id"])

        color: dict[str, int] = {nid: 0 for nid in nodes}  # 0=unvisited, 1=visiting, 2=done
        errors: list[str] = []

        def dfs(u: str, path: list[str]) -> None:
            color[u] = 1
            for v in adj[u]:
                if color[v] == 1:
                    cycle_start = path.index(v)
                    cycle = " -> ".join(path[cycle_start:] + [v])
                    errors.append(f"DAG cycle detected across requires/blocked_by/supersedes: {cycle}")
                elif color[v] == 0:
                    dfs(v, path + [v])
            color[u] = 2

        for nid in sorted(nodes):
            if color[nid] == 0:
                dfs(nid, [nid])
        return errors

    def validate_snapshot(
        self,
        snapshot: RepoSnapshot,
        *,
        cas: LocalCAS | None = None,
        verify_local_blobs: bool = False,
    ) -> ValidationReport:
        """Run full Stage 0 validation across an entire repository snapshot."""
        report = ValidationReport()
        # Synchronize canonical adapter strengths from snapshot config
        merged_strengths = dict(self.adapter_strengths)
        merged_strengths.update(snapshot.config.get("adapter_strengths", {}))
        saved = self.adapter_strengths
        self.adapter_strengths = merged_strengths
        try:
            valid_keys: dict[str, dict[str, Any]] = {}
            for fp, key_rec in sorted(snapshot.keys.items()):
                errs = self.validate_key(key_rec)
                if errs:
                    report.errors.extend(errs)
                else:
                    valid_keys[fp] = key_rec

            for art in snapshot.artifacts.values():
                report.errors.extend(
                    self.validate_artifact(
                        art, valid_keys, cas=cas, verify_local_blobs=verify_local_blobs
                    )
                )

            for node in snapshot.nodes.values():
                report.errors.extend(
                    self.validate_node(node, valid_keys, artifacts=snapshot.artifacts)
                )

            report.errors.extend(self.check_dag_acyclicity(snapshot.nodes))

            for rec in snapshot.receipts.values():
                report.errors.extend(
                    self.validate_receipt(
                        rec,
                        valid_keys,
                        artifacts=snapshot.artifacts,
                        nodes=snapshot.nodes,
                        attestations=snapshot.attestations,
                    )
                )

            for att in snapshot.attestations.values():
                report.errors.extend(
                    self.validate_attestation(
                        att,
                        valid_keys,
                        artifacts=snapshot.artifacts,
                        receipts=snapshot.receipts,
                        nodes=snapshot.nodes,
                        attestations=snapshot.attestations,
                    )
                )

            for br in snapshot.branches.values():
                report.errors.extend(self.validate_branch(br, valid_keys))
        finally:
            self.adapter_strengths = saved
        return report
