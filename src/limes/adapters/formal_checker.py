"""formal_checker_v1: Real Lean 4 kernel-verified Verification Adapter (RFC-001 v0.1.2 §4).

Verifies formal proofs and refutations using the actual Lean 4 compiler & kernel:
- Compiles the user's proof module in isolation via execve (no shell).
- Rejects metaprogramming/IO/unsafe escape hatches in user proof files.
- Uses Lean 4 kernel Environment + Lean.collectAxioms to verify:
  1. Constant exists as a verified theorem/definition (never a bare axiom).
  2. Its kernel-elaborated proposition type matches formal_target.statement_hash
     (-> 'satisfied'), OR its type is `Not P` / `P -> False` where `P` matches
     formal_target.statement_hash (-> 'refuted').
  3. All transitive axioms (via Lean.collectAxioms) are a subset of formal_target.axioms
     (automatically catching `sorryAx` and custom axioms!).
- Uses a secret per-run 128-bit nonce in the kernel inspection marker so user code
  cannot spoof adapter output.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from limes.cas import CASIntegrityError, CASSecurityError, LocalCAS
from limes.models import build_receipt, target_contract_hash
from limes.store import LimesStore, RepoSnapshot

DEFAULT_LEAN_TIMEOUT_SECONDS = 45.0

# Escape hatches forbidden inside untrusted user proof files
_FORBIDDEN_USER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("import Lean", re.compile(r"^\s*import\s+Lean\b", re.M)),
    ("unsafe keyword", re.compile(r"\bunsafe\b")),
    ("@[extern]", re.compile(r"@\[[^\]]*\bextern\b")),
    ("@[implemented_by]", re.compile(r"@\[[^\]]*\bimplemented_by\b")),
    ("#eval command", re.compile(r"^\s*#eval\b", re.M)),
    ("initialize hook", re.compile(r"^\s*(builtin_)?initialize\b", re.M)),
    ("run_cmd / elab_rules", re.compile(r"\b(run_cmd|elab_rules|run_meta)\b")),
)

_LEAN_INSPECTOR_TEMPLATE = """import Lean
import UserProof

open Lean Meta

private def _limesCheck : MetaM Unit := do
  let env ← getEnv
  let declName : Name := `{decl_name}
  match env.find? declName with
  | none =>
    let j := Json.mkObj [("found", Json.bool false)]
    IO.println ("{marker}" ++ j.compress)
  | some cinfo =>
    let kindStr := match cinfo with
      | .thmInfo _ => "theorem"
      | .defnInfo _ => "def"
      | .axiomInfo _ => "axiom"
      | .opaqueInfo _ => "opaque"
      | _ => "other"
    let ty := cinfo.type
    let isPropVal ← isProp ty
    let ppOpts := Options.empty
      |>.setBool `pp.universes false
      |>.setBool `pp.explicit false
    let fmtFull ← withOptions (fun _ => ppOpts) (ppExpr ty)
    let typeStr := fmtFull.pretty
    let mut isNeg := false
    let mut innerStr := ""
    match ty with
    | .app (.const ``Not _) inner =>
      isNeg := true
      let fmtInner ← withOptions (fun _ => ppOpts) (ppExpr inner)
      innerStr := fmtInner.pretty
    | .forallE _ dom (.const ``False _) _ =>
      if !dom.hasLooseBVars then
        isNeg := true
        let fmtInner ← withOptions (fun _ => ppOpts) (ppExpr dom)
        innerStr := fmtInner.pretty
    | _ => pure ()
    let axioms ← collectAxioms declName
    let j := Json.mkObj [
      ("found", Json.bool true),
      ("decl_kind", Json.str kindStr),
      ("is_prop", Json.bool isPropVal),
      ("type_str", Json.str typeStr),
      ("is_negation", Json.bool isNeg),
      ("negated_inner_str", Json.str innerStr),
      ("axioms", Json.arr (axioms.map (fun a => Json.str a.toString)))
    ]
    IO.println ("{marker}" ++ j.compress)

#eval _limesCheck.run'
"""

_LEAN_CANONICALIZE_TEMPLATE = """import Lean

open Lean Meta

private def _limesCanon : MetaM Unit := do
  let env ← getEnv
  let some cinfo := env.find? `_LimesCanonTarget
    | throwError "missing target"
  let ppOpts := Options.empty
    |>.setBool `pp.universes false
    |>.setBool `pp.explicit false
  let fmt ← withOptions (fun _ => ppOpts) (ppExpr cinfo.type)
  IO.println ("{marker}" ++ fmt.pretty)

axiom _LimesCanonTarget : {prop_expr}
#eval _limesCanon.run'
"""


def _resolve_lean_toolchain(lean_path: Path) -> tuple[Path, Path | None]:
    """Resolve elan shim to real (toolchain_lean_bin, stdlib_dir) so HOME can stay scrubbed."""
    try:
        proc = subprocess.run(
            [str(lean_path), "--print-prefix"],
            shell=False,
            capture_output=True,
            timeout=10.0,
            check=False,
        )
        if proc.returncode == 0:
            prefix = Path(proc.stdout.decode("utf-8", errors="replace").strip())
            real_bin = prefix / "bin" / "lean"
            lib_dir = prefix / "lib" / "lean"
            if real_bin.is_file():
                return real_bin, (lib_dir if lib_dir.is_dir() else None)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return lean_path, None


def find_lean_binary(explicit_path: str | Path | None = None) -> Path | None:
    """Locate the Lean 4 `lean` executable (PATH or ~/.elan/bin/lean)."""
    if explicit_path is not None:
        p = Path(explicit_path)
        return p if p.is_file() else None
    found = shutil.which("lean")
    if found:
        return Path(found)
    elan_lean = Path.home() / ".elan" / "bin" / "lean"
    if elan_lean.is_file():
        return elan_lean
    return None


def normalize_lean_type_str(type_str: str) -> str:
    """Normalize whitespace in a Lean 4 kernel pretty-printed proposition string."""
    return " ".join(type_str.split())


def hash_lean_type_str(type_str: str) -> str:
    """Compute canonical SHA-256 statement_hash for a normalized Lean 4 proposition string."""
    norm = normalize_lean_type_str(type_str)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def canonical_lean_statement_hash(
    prop_expr: str,
    *,
    lean_bin: str | Path | None = None,
    timeout_seconds: float = 20.0,
) -> tuple[str, str]:
    """Elaborate a Lean 4 Prop expression in the real kernel and return (normalized_type, sha256_hex)."""
    lean = find_lean_binary(lean_bin)
    if lean is None:
        raise FileNotFoundError("Lean 4 `lean` binary not found in PATH or ~/.elan/bin/lean")

    nonce = secrets.token_hex(12)
    marker = f"LIMES_CANON_{nonce}:"
    src = _LEAN_CANONICALIZE_TEMPLATE.format(marker=marker, prop_expr=prop_expr)
    with tempfile.TemporaryDirectory(prefix="limes_lean_canon_") as td:
        f = Path(td) / "Canon.lean"
        f.write_text(src, encoding="utf-8")
        proc = subprocess.run(
            [str(lean), str(f)],
            cwd=td,
            shell=False,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            err = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
            raise ValueError(f"Lean 4 failed to elaborate proposition {prop_expr!r}: {err}")
        stdout = proc.stdout.decode("utf-8", errors="replace")
        for line in stdout.splitlines():
            if line.startswith(marker):
                norm = normalize_lean_type_str(line[len(marker) :])
                return norm, hash_lean_type_str(norm)
        raise ValueError(f"Lean 4 canonicalizer did not emit marker for {prop_expr!r}")


def _is_tar_archive(data: bytes) -> bool:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            _ = tf.getmembers()
        return True
    except tarfile.TarError:
        return False


def _validate_decl_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", name))


class FormalCheckerAdapter:
    """RFC-001 v0.1.2 `formal_checker_v1` adapter backed by the real Lean 4 kernel."""

    adapter_id = "formal_checker_v1"
    adapter_version = "0.1.2"
    adapter_strength = "formal"

    def __init__(
        self,
        cas: LocalCAS,
        *,
        lean_bin: str | Path | None = None,
        default_timeout_seconds: float = DEFAULT_LEAN_TIMEOUT_SECONDS,
    ) -> None:
        self.cas = cas
        self.lean_bin = lean_bin
        self.default_timeout_seconds = default_timeout_seconds

    def verify(
        self,
        *,
        artifact: dict[str, Any],
        target: dict[str, Any],
        runner_private_key: Ed25519PrivateKey,
        runner_author: dict[str, Any],
        runner_attestation_mode: str = "ci_runner",
    ) -> dict[str, Any]:
        """Compile and kernel-check a Lean 4 proof artifact against target.verification_contract."""
        t0 = time.monotonic()
        contract = target.get("verification_contract")
        c_hash = target_contract_hash(target)
        diagnostics: list[str] = []
        measured_metrics: dict[str, Any] = {}
        log_bytes = b""

        def _finish(passed: bool, outcome: str) -> dict[str, Any]:
            elapsed_ms = max(0, int((time.monotonic() - t0) * 1000))
            log_hash = hashlib.sha256(log_bytes).hexdigest()
            return build_receipt(
                runner_private_key,
                artifact_id=artifact["id"],
                target_id=target["id"],
                contract_hash=c_hash,
                adapter_id=self.adapter_id,
                adapter_version=self.adapter_version,
                adapter_strength=self.adapter_strength,
                runner_attestation_mode=runner_attestation_mode,
                passed=passed,
                contract_outcome=outcome,
                measured_metrics=measured_metrics,
                execution_log_hash=log_hash,
                elapsed_ms=elapsed_ms,
                diagnostics=diagnostics,
                runner=runner_author,
            )

        if artifact.get("verification_adapter") != self.adapter_id:
            diagnostics.append(
                f"Artifact adapter {artifact.get('verification_adapter')!r} != {self.adapter_id!r}"
            )
            return _finish(False, "execution_error")

        if not isinstance(contract, dict) or contract.get("kind") != "formal_proposition":
            diagnostics.append("Target lacks a 'formal_proposition' verification_contract")
            return _finish(False, "inconclusive")

        formal_target = contract.get("formal_target") or {}
        expected_hash = formal_target.get("statement_hash")
        allowed_axioms = set(formal_target.get("axioms") or [])
        decl_name = artifact.get("entrypoint") or formal_target.get("theorem_name")
        if not isinstance(decl_name, str) or not _validate_decl_name(decl_name):
            diagnostics.append(f"Invalid Lean declaration name: {decl_name!r}")
            return _finish(False, "execution_error")

        lean = find_lean_binary(self.lean_bin)
        if lean is None:
            diagnostics.append("Lean 4 `lean` binary not installed on runner")
            return _finish(False, "execution_error")

        try:
            blob = self.cas.get_verified_bytes(artifact["uri"], artifact["payload_hash"])
        except (CASIntegrityError, CASSecurityError, FileNotFoundError) as exc:
            diagnostics.append(f"CAS fetch failed: {exc}")
            return _finish(False, "execution_error")

        timeout_s = float(
            (contract.get("budget_limits") or {}).get(
                "max_wall_seconds", self.default_timeout_seconds
            )
        )

        with tempfile.TemporaryDirectory(prefix="limes_lean_sandbox_") as tmp_str:
            workdir = Path(tmp_str)
            user_lean = workdir / "UserProof.lean"

            try:
                if _is_tar_archive(blob):
                    self.cas.safe_extract_tar_bytes(
                        blob,
                        workdir,
                        max_uncompressed_bytes=artifact.get("max_uncompressed_bytes"),
                    )
                    if not user_lean.is_file():
                        lean_files = sorted(workdir.glob("*.lean"))
                        if not lean_files:
                            diagnostics.append("No .lean file found inside artifact archive")
                            return _finish(False, "execution_error")
                        user_lean.write_text(lean_files[0].read_text(encoding="utf-8"), encoding="utf-8")
                else:
                    user_lean.write_bytes(blob)
            except CASSecurityError as exc:
                diagnostics.append(f"Sandbox unpack rejected: {exc}")
                return _finish(False, "execution_error")

            user_src = user_lean.read_text(encoding="utf-8", errors="replace")
            for label, pat in _FORBIDDEN_USER_PATTERNS:
                if pat.search(user_src):
                    diagnostics.append(f"Forbidden escape hatch in Lean proof file: {label}")
                    return _finish(False, "inconclusive")

            real_lean, stdlib_dir = _resolve_lean_toolchain(lean)
            lean_path_val = f"{workdir}:{stdlib_dir}" if stdlib_dir is not None else str(workdir)
            env = {
                "PATH": f"{real_lean.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "HOME": str(workdir),
                "TMPDIR": str(workdir),
                "LEAN_PATH": lean_path_val,
            }

            # Step 1: Compile UserProof.lean -> UserProof.olean via Lean 4 kernel
            try:
                proc_compile = subprocess.run(
                    [str(real_lean), "-o", str(workdir / "UserProof.olean"), str(user_lean)],
                    cwd=workdir,
                    env=env,
                    shell=False,
                    capture_output=True,
                    timeout=timeout_s,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                diagnostics.append(f"Lean compilation timed out after {timeout_s}s")
                return _finish(False, "execution_error")

            log_bytes += b"=== COMPILE ===\n" + proc_compile.stdout + b"\n" + proc_compile.stderr
            if proc_compile.returncode != 0:
                err_snip = (proc_compile.stdout + proc_compile.stderr).decode("utf-8", errors="replace").strip()[:400]
                diagnostics.append(f"Lean 4 compilation failed: {err_snip}")
                return _finish(False, "execution_error")

            # Step 2: Run isolated kernel inspector with per-run secret 128-bit nonce
            nonce = secrets.token_hex(16)
            marker = f"LIMES_KERNEL_{nonce}:"
            inspector_lean = workdir / "_LimesCheck.lean"
            inspector_lean.write_text(
                _LEAN_INSPECTOR_TEMPLATE.format(decl_name=decl_name, marker=marker),
                encoding="utf-8",
            )
            try:
                proc_check = subprocess.run(
                    [str(real_lean), str(inspector_lean)],
                    cwd=workdir,
                    env=env,
                    shell=False,
                    capture_output=True,
                    timeout=timeout_s,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                diagnostics.append(f"Lean kernel inspection timed out after {timeout_s}s")
                return _finish(False, "execution_error")

            log_bytes += b"\n=== INSPECT ===\n" + proc_check.stdout + b"\n" + proc_check.stderr
            if proc_check.returncode != 0:
                err_snip = (proc_check.stdout + proc_check.stderr).decode("utf-8", errors="replace").strip()[:400]
                diagnostics.append(f"Lean 4 kernel inspection failed: {err_snip}")
                return _finish(False, "execution_error")

            stdout = proc_check.stdout.decode("utf-8", errors="replace")
            info: dict[str, Any] | None = None
            for line in stdout.splitlines():
                if line.startswith(marker):
                    info = json.loads(line[len(marker) :])
                    break

            if info is None or not info.get("found"):
                diagnostics.append(f"Declaration {decl_name!r} not found in compiled Lean environment")
                return _finish(False, "inconclusive")

            decl_kind = info.get("decl_kind")
            used_axioms = list(info.get("axioms") or [])
            type_norm = normalize_lean_type_str(str(info.get("type_str", "")))
            actual_hash = hash_lean_type_str(type_norm)
            is_neg = bool(info.get("is_negation"))
            inner_norm = normalize_lean_type_str(str(info.get("negated_inner_str", "")))
            inner_hash = hash_lean_type_str(inner_norm) if is_neg and inner_norm else None

            measured_metrics = {
                "decl_name": decl_name,
                "decl_kind": decl_kind,
                "is_prop": bool(info.get("is_prop")),
                "type_str": type_norm,
                "actual_statement_hash": actual_hash,
                "is_negation": is_neg,
                "negated_inner_hash": inner_hash,
                "used_axioms": sorted(used_axioms),
            }

            if decl_kind not in {"theorem", "def"}:
                diagnostics.append(f"Declaration {decl_name!r} has non-proof kind {decl_kind!r} (axioms/opaques rejected)")
                return _finish(False, "inconclusive")

            if not info.get("is_prop"):
                diagnostics.append(f"Declaration {decl_name!r} is not a Prop")
                return _finish(False, "inconclusive")

            disallowed = sorted(set(used_axioms) - allowed_axioms)
            if disallowed:
                diagnostics.append(f"Disallowed axioms used (includes sorryAx/custom axioms): {disallowed}")
                return _finish(False, "inconclusive")

            if actual_hash == expected_hash:
                return _finish(True, "satisfied")

            if is_neg and inner_hash == expected_hash:
                return _finish(True, "refuted")

            diagnostics.append(
                f"Statement hash mismatch (closes unrelated-proof / 1+1=2 attack): "
                f"expected {expected_hash}, got type_hash={actual_hash}, negated_inner_hash={inner_hash}"
            )
            return _finish(False, "inconclusive")


def reverify_formal_receipts(
    store: LimesStore,
    snapshot: RepoSnapshot,
    *,
    lean_bin: str | Path | None = None,
) -> frozenset[str]:
    """Locally re-verify every formal_checker_v1 receipt in the repo using the real Lean 4 kernel.

    Returns receipt IDs whose re-executed (passed, contract_outcome, contract_hash)
    match the stored receipt — safely populating `local_verified_receipts` for `compute_state`
    so the Guarded Formal Kill-Switch works even under NEUTRAL_LENS without trusting remote runners.
    """
    if find_lean_binary(lean_bin) is None:
        return frozenset()

    from limes.crypto import generate_ed25519_keypair

    tmp_priv, _, tmp_fp = generate_ed25519_keypair()
    local_runner = {
        "id": "runner:local-formal-reverify",
        "actor_type": "autonomous_agent",
        "public_key_fingerprint": tmp_fp,
        "agent_model": "local-lean4-reverifier",
    }
    adapter = FormalCheckerAdapter(store.cas, lean_bin=lean_bin)
    confirmed: set[str] = set()

    for rid, rec in sorted(snapshot.receipts.items()):
        if rec.get("adapter_id") != adapter.adapter_id:
            continue
        art = snapshot.artifacts.get(rec["artifact_id"])
        tid = rec["target_id"]
        target = snapshot.nodes.get(tid) if tid.startswith("node_") else snapshot.attestations.get(tid)
        if art is None or target is None:
            continue
        re_rec = adapter.verify(
            artifact=art,
            target=target,
            runner_private_key=tmp_priv,
            runner_author=local_runner,
            runner_attestation_mode="self_reported",
        )
        if (
            re_rec["passed"] == rec["passed"]
            and re_rec["contract_outcome"] == rec["contract_outcome"]
            and re_rec["contract_hash"] == rec["contract_hash"]
            and re_rec["passed"] is True
        ):
            confirmed.add(rid)
    return frozenset(confirmed)
