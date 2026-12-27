"""sandbox_exec_v1: execve-safe, resource-bounded Verification Adapter (RFC-001 v0.1.2 §4)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import resource
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from limes.cas import CASIntegrityError, CASSecurityError, LocalCAS
from limes.models import (
    build_receipt,
    evaluate_single_predicate,
    target_contract_hash,
)

METRICS_FILENAME = "limes_metrics.json"
METRICS_PREFIX = "LIMES_METRICS:"
DEFAULT_TIMEOUT_SECONDS = 30.0


def _extract_metrics(workdir: Path, stdout_text: str) -> dict[str, Any] | None:
    """Extract measured metrics from limes_metrics.json or stdout JSON lines."""
    mfile = workdir / METRICS_FILENAME
    if mfile.is_file():
        data = json.loads(mfile.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data

    # Scan stdout lines in reverse for explicit prefix or standalone JSON object
    for raw_line in reversed(stdout_text.splitlines()):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(METRICS_PREFIX):
            candidate = line[len(METRICS_PREFIX) :].strip()
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
    return None


def _is_tar_archive(data: bytes) -> bool:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            _ = tf.getmembers()
        return True
    except tarfile.TarError:
        return False


def _make_preexec_limits(max_memory_mb: int | None):
    def _apply() -> None:
        if max_memory_mb is not None and max_memory_mb > 0:
            limit_bytes = max_memory_mb * 1024 * 1024
            try:
                soft, hard = resource.getrlimit(resource.RLIMIT_AS)
                if hard == resource.RLIM_INFINITY or limit_bytes <= hard:
                    resource.setrlimit(resource.RLIMIT_AS, (limit_bytes, hard))
            except (ValueError, OSError):
                pass

    return _apply


class SandboxExecAdapter:
    """Deterministic execve-only sandbox adapter emitting signed VerificationReceipts."""

    adapter_id = "sandbox_exec_v1"
    adapter_version = "0.1.2"
    adapter_strength = "deterministic_exec"

    def __init__(
        self,
        cas: LocalCAS,
        *,
        default_timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self.cas = cas
        self.default_timeout_seconds = default_timeout_seconds

    def verify(
        self,
        *,
        artifact: dict[str, Any],
        target: dict[str, Any],
        runner_private_key: Ed25519PrivateKey,
        runner_author: dict[str, Any],
        runner_attestation_mode: str = "ci_runner",
        held_out_data_dir: Path | None = None,
    ) -> dict[str, Any]:
        """Execute artifact in an isolated temp sandbox via execve and emit a signed receipt."""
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

        argv = artifact.get("entrypoint_argv")
        if not isinstance(argv, list) or not argv:
            diagnostics.append("Missing execve entrypoint_argv on artifact")
            return _finish(False, "execution_error")

        # Check held_out_evaluator requirement
        eval_mode = (contract or {}).get("evaluation_mode", "open_replay")
        if eval_mode == "held_out_evaluator":
            if held_out_data_dir is None or not held_out_data_dir.is_dir():
                diagnostics.append(
                    "Contract requires evaluation_mode='held_out_evaluator' but no held_out_data_dir was supplied by runner"
                )
                return _finish(False, "inconclusive")

        # Fetch and verify CAS blob integrity
        try:
            blob = self.cas.get_verified_bytes(artifact["uri"], artifact["payload_hash"])
        except (CASIntegrityError, CASSecurityError, FileNotFoundError) as exc:
            diagnostics.append(f"CAS fetch failed: {exc}")
            return _finish(False, "execution_error")

        budget = (contract or {}).get("budget_limits") or {}
        timeout_s = float(budget.get("max_wall_seconds", self.default_timeout_seconds))
        max_mem_mb = budget.get("max_memory_mb")

        with tempfile.TemporaryDirectory(prefix="limes_sandbox_") as tmp_str:
            workdir = Path(tmp_str)
            try:
                if _is_tar_archive(blob):
                    self.cas.safe_extract_tar_bytes(
                        blob,
                        workdir,
                        max_uncompressed_bytes=artifact.get("max_uncompressed_bytes"),
                    )
                else:
                    # Single-file script fallback: infer filename from argv if relative script
                    target_name = "run.py"
                    for arg in argv[1:]:
                        if not arg.startswith("-") and "/" not in arg and ".." not in arg:
                            target_name = arg
                            break
                    (workdir / target_name).write_bytes(blob)
            except CASSecurityError as exc:
                diagnostics.append(f"Sandbox unpack rejected: {exc}")
                return _finish(False, "execution_error")

            # Minimal scrubbed environment (no parent secrets / tokens)
            env: dict[str, str] = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(workdir),
                "TMPDIR": str(workdir),
                "PYTHONHASHSEED": str(
                    (artifact.get("environment", {}).get("random_seeds") or [0])[0]
                ),
                "LIMES_EVAL_MODE": eval_mode,
            }
            if eval_mode == "held_out_evaluator" and held_out_data_dir is not None:
                env["LIMES_HELD_OUT_DIR"] = str(held_out_data_dir.resolve())

            try:
                proc = subprocess.run(
                    argv,
                    cwd=workdir,
                    env=env,
                    shell=False,  # Strictly execve, zero shell interpolation (M4)
                    capture_output=True,
                    timeout=timeout_s,
                    preexec_fn=_make_preexec_limits(max_mem_mb),
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                out = (exc.stdout or b"") + b"\n" + (exc.stderr or b"")
                log_bytes = out
                diagnostics.append(f"Execution timed out after {timeout_s}s")
                return _finish(False, "execution_error")
            except OSError as exc:
                diagnostics.append(f"execve failed: {exc}")
                return _finish(False, "execution_error")

            log_bytes = (
                b"=== STDOUT ===\n"
                + proc.stdout
                + b"\n=== STDERR ===\n"
                + proc.stderr
            )

            if proc.returncode != 0:
                diagnostics.append(f"Process exited with non-zero code {proc.returncode}")
                return _finish(False, "execution_error")

            stdout_text = proc.stdout.decode("utf-8", errors="replace")
            extracted = _extract_metrics(workdir, stdout_text)
            if extracted is None:
                diagnostics.append("No JSON metrics found in limes_metrics.json or stdout")
                return _finish(False, "inconclusive")
            measured_metrics = extracted

            # Evaluate contract predicates (if target has a metric_predicate / statistical_test contract)
            predicates = (contract or {}).get("predicates")
            if not predicates:
                # Depth-1 meta-attestation challenge or rubric without metric predicates
                if "challenge_confirmed" in measured_metrics:
                    confirmed = bool(measured_metrics["challenge_confirmed"])
                    return _finish(True, "refuted" if confirmed else "satisfied")
                return _finish(True, "satisfied")

            all_ok = True
            for pred in predicates:
                res = evaluate_single_predicate(pred, measured_metrics)
                if res is None:
                    diagnostics.append(
                        f"Missing or incompatible metric {pred['metric']!r} for operator {pred['op']!r}"
                    )
                    return _finish(False, "inconclusive")
                if res is False:
                    all_ok = False
                    diagnostics.append(
                        f"Predicate failed: {pred['metric']} {pred['op']} {pred['value']} "
                        f"(measured {measured_metrics.get(pred['metric'])!r})"
                    )

            return _finish(True, "satisfied" if all_ok else "refuted")
