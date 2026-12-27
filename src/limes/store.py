"""Git-backed Limes repository layout, object I/O, and isolated pre-ingress staging."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from limes import DEFAULT_ADAPTER_STRENGTH, PROTOCOL_VERSION
from limes.cas import LocalCAS
from limes.crypto import fingerprint_slug, utc_now_iso


@dataclass
class RepoSnapshot:
    """In-memory snapshot of all signed JSON manifests in a Limes repository."""

    config: dict[str, Any]
    keys: dict[str, dict[str, Any]]  # fingerprint -> Key
    nodes: dict[str, dict[str, Any]]  # node_id -> Node
    artifacts: dict[str, dict[str, Any]]  # art_id -> Artifact
    receipts: dict[str, dict[str, Any]]  # rec_id -> VerificationReceipt
    attestations: dict[str, dict[str, Any]]  # att_id -> Attestation
    branches: dict[str, dict[str, Any]]  # branch_name -> Branch


def default_config() -> dict[str, Any]:
    return {
        "protocol_version": PROTOCOL_VERSION,
        "adapter_strengths": dict(DEFAULT_ADAPTER_STRENGTH),
        "cas_backend": "local_cas",
        "safety_policy": {
            "require_pre_ingress_screening": True,
            "quarantine_review_required": True,
            "block_restricted_dual_use": True,
        },
    }


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


class LimesStore:
    """File-system interface to a Limes sub-graph Git repository."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.cas = LocalCAS(self.root)

    @property
    def config_path(self) -> Path:
        return self.root / "limes.config.json"

    @property
    def keys_dir(self) -> Path:
        return self.root / "keys"

    @property
    def nodes_dir(self) -> Path:
        return self.root / "nodes"

    @property
    def artifacts_manifests_dir(self) -> Path:
        return self.root / "artifacts" / "manifests"

    @property
    def receipts_dir(self) -> Path:
        return self.root / "receipts"

    @property
    def attestations_dir(self) -> Path:
        return self.root / "attestations"

    @property
    def branches_dir(self) -> Path:
        return self.root / "branches"

    @property
    def index_path(self) -> Path:
        return self.root / "index" / "graph_state.json"

    @property
    def staging_dir(self) -> Path:
        """Isolated local pre-ingress staging queue (never committed to public Git)."""
        return self.root / ".limes" / "staging"

    @property
    def quarantine_dir(self) -> Path:
        """Out-of-band safety quarantine (never committed to public Git)."""
        return self.root / ".limes" / "quarantine"

    def init(self) -> None:
        """Initialize canonical RFC-001 v0.1.2 directory layout."""
        for d in (
            self.keys_dir,
            self.nodes_dir,
            self.artifacts_manifests_dir,
            self.receipts_dir,
            self.attestations_dir,
            self.branches_dir,
            self.staging_dir,
            self.quarantine_dir,
            self.root / "index",
        ):
            d.mkdir(parents=True, exist_ok=True)
        self.cas.ensure_dir()
        if not self.config_path.exists():
            _write_json(self.config_path, default_config())

    def load_config(self) -> dict[str, Any]:
        if self.config_path.is_file():
            return _read_json(self.config_path)
        return default_config()

    def adapter_strength_map(self) -> dict[str, str]:
        cfg = self.load_config()
        merged = dict(DEFAULT_ADAPTER_STRENGTH)
        merged.update(cfg.get("adapter_strengths", {}))
        return merged

    def save_key(self, key_record: dict[str, Any]) -> Path:
        slug = fingerprint_slug(key_record["fingerprint"])
        path = self.keys_dir / f"{slug}.json"
        _write_json(path, key_record)
        return path

    def save_node(self, node: dict[str, Any]) -> Path:
        prefix = node["content_hash"][:2]
        path = self.nodes_dir / prefix / f"{node['id']}.json"
        _write_json(path, node)
        return path

    def save_artifact(self, artifact: dict[str, Any]) -> Path:
        path = self.artifacts_manifests_dir / f"{artifact['id']}.json"
        _write_json(path, artifact)
        return path

    def save_receipt(self, receipt: dict[str, Any]) -> Path:
        path = self.receipts_dir / receipt["target_id"] / f"{receipt['id']}.json"
        _write_json(path, receipt)
        return path

    def save_attestation(self, attestation: dict[str, Any]) -> Path:
        path = self.attestations_dir / attestation["target_id"] / f"{attestation['id']}.json"
        _write_json(path, attestation)
        return path

    def save_branch(self, branch: dict[str, Any]) -> Path:
        path = self.branches_dir / f"{branch['branch']}.json"
        _write_json(path, branch)
        return path

    def save_graph_state(self, graph_state: dict[str, Any]) -> Path:
        _write_json(self.index_path, graph_state)
        return self.index_path

    def load_graph_state(self) -> dict[str, Any] | None:
        if not self.index_path.is_file():
            return None
        return _read_json(self.index_path)

    def stage_submission(self, payload: dict[str, Any], *, quarantined: bool = False) -> tuple[str, Path]:
        """Write an incoming submission to isolated pre-ingress staging or quarantine."""
        staging_id = f"stg_{uuid.uuid4().hex[:16]}"
        base = self.quarantine_dir if quarantined else self.staging_dir
        path = base / f"{staging_id}.json"
        envelope = {
            "staging_id": staging_id,
            "staged_at": utc_now_iso(),
            "quarantined": quarantined,
            "payload": payload,
        }
        _write_json(path, envelope)
        return staging_id, path

    def load_snapshot(self) -> RepoSnapshot:
        """Load all JSON records from the repository."""
        config = self.load_config()
        keys: dict[str, dict[str, Any]] = {}
        nodes: dict[str, dict[str, Any]] = {}
        artifacts: dict[str, dict[str, Any]] = {}
        receipts: dict[str, dict[str, Any]] = {}
        attestations: dict[str, dict[str, Any]] = {}
        branches: dict[str, dict[str, Any]] = {}

        if self.keys_dir.is_dir():
            for p in sorted(self.keys_dir.glob("*.json")):
                obj = _read_json(p)
                keys[obj["fingerprint"]] = obj

        if self.nodes_dir.is_dir():
            for p in sorted(self.nodes_dir.rglob("*.json")):
                obj = _read_json(p)
                nodes[obj["id"]] = obj

        if self.artifacts_manifests_dir.is_dir():
            for p in sorted(self.artifacts_manifests_dir.glob("*.json")):
                obj = _read_json(p)
                artifacts[obj["id"]] = obj

        if self.receipts_dir.is_dir():
            for p in sorted(self.receipts_dir.rglob("*.json")):
                obj = _read_json(p)
                receipts[obj["id"]] = obj

        if self.attestations_dir.is_dir():
            for p in sorted(self.attestations_dir.rglob("*.json")):
                obj = _read_json(p)
                attestations[obj["id"]] = obj

        if self.branches_dir.is_dir():
            for p in sorted(self.branches_dir.glob("*.json")):
                obj = _read_json(p)
                branches[obj["branch"]] = obj

        return RepoSnapshot(
            config=config,
            keys=keys,
            nodes=nodes,
            artifacts=artifacts,
            receipts=receipts,
            attestations=attestations,
            branches=branches,
        )
