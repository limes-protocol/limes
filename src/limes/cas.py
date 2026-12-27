"""Local Content-Addressed Storage (.limes/blobs/) with strict path & decompression guards."""

from __future__ import annotations

import hashlib
import io
import os
import tarfile
from pathlib import Path


class CASSecurityError(ValueError):
    """Raised on path traversal, symlink escape, or decompression bomb detection."""


class CASIntegrityError(ValueError):
    """Raised when fetched payload bytes do not match declared payload_hash."""


DEFAULT_MAX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MiB default safety cap


class LocalCAS:
    """Content-addressed blob storage rooted strictly at <repo_root>/.limes/blobs."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root.resolve()
        self.blobs_dir = (self.repo_root / ".limes" / "blobs").resolve()

    def ensure_dir(self) -> None:
        self.blobs_dir.mkdir(parents=True, exist_ok=True)

    def put_bytes(self, data: bytes) -> tuple[str, str, int]:
        """Store raw bytes in local CAS and return (payload_hash, relative_uri, size_bytes)."""
        self.ensure_dir()
        digest = hashlib.sha256(data).hexdigest()
        target = self.blobs_dir / digest
        if not target.exists():
            tmp = self.blobs_dir / f".tmp_{digest}_{os.getpid()}"
            tmp.write_bytes(data)
            tmp.replace(target)
        return digest, f".limes/blobs/{digest}", len(data)

    def put_directory_tar(self, source_dir: Path) -> tuple[str, str, int, int]:
        """Deterministically archive a directory as uncompressed tar and store in CAS.

        Returns (payload_hash, relative_uri, archive_size_bytes, total_uncompressed_bytes).
        """
        src = source_dir.resolve()
        if not src.is_dir():
            raise FileNotFoundError(f"Not a directory: {source_dir}")

        buf = io.BytesIO()
        total_uncompressed = 0
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for path in sorted(src.rglob("*")):
                rel = path.relative_to(src)
                # Skip VCS/cache artifacts when bundling code experiments
                if any(part in {".git", ".limes", "__pycache__", ".venv"} for part in rel.parts):
                    continue
                if path.is_symlink():
                    raise CASSecurityError(f"Symlinks are disallowed in CAS artifact bundles: {rel}")
                if path.is_file():
                    data = path.read_bytes()
                    total_uncompressed += len(data)
                    info = tarfile.TarInfo(name=rel.as_posix())
                    info.size = len(data)
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mode = 0o755 if os.access(path, os.X_OK) else 0o644
                    tf.addfile(info, io.BytesIO(data))

        archive_bytes = buf.getvalue()
        digest, uri, size_bytes = self.put_bytes(archive_bytes)
        return digest, uri, size_bytes, total_uncompressed

    def resolve_safe_local_uri(self, uri: str) -> Path:
        """Validate and resolve a relative local CAS URI strictly inside .limes/blobs/."""
        if not uri.startswith(".limes/blobs/"):
            raise CASSecurityError(f"Local CAS URI must start with '.limes/blobs/': {uri!r}")
        if ".." in Path(uri).parts or uri.startswith("/"):
            raise CASSecurityError(f"Path traversal rejected in CAS URI: {uri!r}")

        candidate = self.repo_root / uri
        if candidate.is_symlink():
            raise CASSecurityError(f"Symlink rejected in local CAS: {uri!r}")

        resolved = candidate.resolve()
        try:
            resolved.relative_to(self.blobs_dir)
        except ValueError as exc:
            raise CASSecurityError(f"CAS URI escapes .limes/blobs/: {uri!r}") from exc

        if resolved == self.blobs_dir:
            raise CASSecurityError("CAS URI cannot point to blobs directory itself")
        return resolved

    def get_verified_bytes(self, uri: str, expected_payload_hash: str) -> bytes:
        """Fetch bytes from local CAS and verify SHA-256 == expected_payload_hash."""
        path = self.resolve_safe_local_uri(uri)
        if not path.is_file():
            raise FileNotFoundError(f"Missing CAS blob for URI {uri}")
        data = path.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected_payload_hash:
            raise CASIntegrityError(
                f"CAS payload_hash mismatch for {uri}: expected {expected_payload_hash}, got {actual}"
            )
        return data

    def safe_extract_tar_bytes(
        self,
        archive_bytes: bytes,
        dest_dir: Path,
        max_uncompressed_bytes: int | None = None,
    ) -> int:
        """Safely extract tar/tar.gz bytes into dest_dir with traversal & zip-bomb guards."""
        cap = (
            DEFAULT_MAX_UNCOMPRESSED_BYTES
            if max_uncompressed_bytes is None
            else min(max_uncompressed_bytes, DEFAULT_MAX_UNCOMPRESSED_BYTES)
        )
        dest_resolved = dest_dir.resolve()
        dest_resolved.mkdir(parents=True, exist_ok=True)

        total_written = 0
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or member.isdev():
                    raise CASSecurityError(f"Disallowed tar entry type: {member.name!r}")
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise CASSecurityError(f"Tar path traversal rejected: {member.name!r}")

                out_path = (dest_resolved / member.name).resolve()
                try:
                    out_path.relative_to(dest_resolved)
                except ValueError as exc:
                    raise CASSecurityError(f"Tar entry escapes sandbox dir: {member.name!r}") from exc

                if member.isdir():
                    out_path.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue

                if member.size < 0 or total_written + member.size > cap:
                    raise CASSecurityError(
                        f"Archive exceeds max_uncompressed_bytes limit ({cap} bytes)"
                    )

                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with out_path.open("wb") as fh:
                    while True:
                        chunk = extracted.read(65536)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > cap:
                            raise CASSecurityError(
                                f"Archive stream exceeded max_uncompressed_bytes limit ({cap} bytes)"
                            )
                        fh.write(chunk)
                if member.mode & 0o111:
                    out_path.chmod(0o755)
        return total_written
