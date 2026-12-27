"""Tests for RFC 8785 (JCS), Ed25519 keys, canonical fingerprints, and LocalCAS security."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from limes.cas import CASIntegrityError, CASSecurityError, LocalCAS
from limes.crypto import (
    build_key_record,
    generate_ed25519_keypair,
    sign_digest,
    verify_digest_signature,
    verify_key_record,
)
from limes.jcs import jcs_dumps, jcs_sha256


class TestRFC8785JCS:
    def test_official_rfc8785_number_vectors(self) -> None:
        # RFC 8785 §3.2.2.3 & Appendix B edge cases
        assert jcs_dumps(0.0) == "0"
        assert jcs_dumps(-0.0) == "0"
        assert jcs_dumps(1.0) == "1"
        assert jcs_dumps(1e20) == "100000000000000000000"
        assert jcs_dumps(1e21) == "1e+21"
        assert jcs_dumps(1e-6) == "0.000001"
        assert jcs_dumps(1e-7) == "1e-7"
        assert jcs_dumps(0.000001) == "0.000001"
        assert jcs_dumps(333333333.33333329) == "333333333.3333333"
        assert jcs_dumps(1e30) == "1e+30"
        assert jcs_dumps(4.50) == "4.5"

    def test_rejects_nan_and_infinity(self) -> None:
        with pytest.raises(ValueError):
            jcs_dumps(float("nan"))
        with pytest.raises(ValueError):
            jcs_dumps(float("inf"))
        with pytest.raises(ValueError):
            jcs_dumps(float("-inf"))

    def test_utf16_key_sorting_rfc8785_section_3_2_3(self) -> None:
        # RFC 8785 §3.2.3 sorting test: UTF-16 code units put U+1F600 (0xD83D 0xDE00)
        # BEFORE U+FB33 (0xFB33), unlike UTF-8/code-point order!
        sample = {
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "1": "One",
            "\u0080": "Control",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
            "\U0001f600": "Emoji: Grinning Face",
            "\u00f6": "Latin Small Letter O With Diaeresis",
        }
        canonical = jcs_dumps(sample)
        expected_order = ["\r", "1", "\u0080", "\u00f6", "\u20ac", "\U0001f600", "\ufb33"]
        positions = [canonical.index(jcs_dumps(k)) for k in expected_order]
        assert positions == sorted(positions)

    def test_string_escaping_and_unicode_passthrough(self) -> None:
        assert jcs_dumps("café/path") == '"café/path"'
        assert jcs_dumps("\x00\x08\x0c\n\r\t\"\\") == '"\\u0000\\b\\f\\n\\r\\t\\"\\\\"'

    def test_hash_determinism_across_key_insertion_order(self) -> None:
        a = {"b": 1.0, "a": [True, None, {"y": 2, "x": -0.0}]}
        b = {"a": [True, None, {"x": 0, "y": 2.0}], "b": 1}
        assert jcs_dumps(a) == jcs_dumps(b)
        assert jcs_sha256(a) == jcs_sha256(b)


class TestCryptoAndKeys:
    def test_keygen_sign_verify_and_key_record(self) -> None:
        priv, pub, fp = generate_ed25519_keypair()
        assert fp.startswith("ed25519:") and len(fp) == len("ed25519:") + 64

        digest = jcs_sha256({"hello": "limes"})
        sig = sign_digest(priv, digest)
        assert verify_digest_signature(pub, "ed25519", digest, sig)
        assert not verify_digest_signature(pub, "ed25519", "0" * 64, sig)

        rec = build_key_record(priv, owner_id="human:alice", actor_type="human")
        ok, errs = verify_key_record(rec)
        assert ok and errs == []

        # Tampering with owner_id invalidates self-signature
        tampered = {**rec, "owner_id": "human:mallory"}
        ok2, errs2 = verify_key_record(tampered)
        assert not ok2 and errs2


class TestLocalCASSecurity:
    def test_put_get_and_integrity_check(self, tmp_path: Path) -> None:
        cas = LocalCAS(tmp_path)
        digest, uri, size = cas.put_bytes(b"deterministic payload")
        assert uri == f".limes/blobs/{digest}"
        assert size == len(b"deterministic payload")
        assert cas.get_verified_bytes(uri, digest) == b"deterministic payload"

        with pytest.raises(CASIntegrityError):
            cas.get_verified_bytes(uri, "0" * 64)

    def test_rejects_path_traversal_and_symlinks(self, tmp_path: Path) -> None:
        cas = LocalCAS(tmp_path)
        cas.ensure_dir()
        secret = tmp_path / "secret.txt"
        secret.write_text("top-secret", encoding="utf-8")

        with pytest.raises(CASSecurityError):
            cas.resolve_safe_local_uri(".limes/blobs/../../secret.txt")
        with pytest.raises(CASSecurityError):
            cas.resolve_safe_local_uri("/etc/passwd")

        link = cas.blobs_dir / ("a" * 64)
        link.symlink_to(secret)
        with pytest.raises(CASSecurityError):
            cas.resolve_safe_local_uri(f".limes/blobs/{'a' * 64}")

    def test_rejects_tar_traversal_and_decompression_bomb(self, tmp_path: Path) -> None:
        cas = LocalCAS(tmp_path)

        # 1. Path traversal tar member
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo(name="../escape.txt")
            data = b"pwned"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        with pytest.raises(CASSecurityError):
            cas.safe_extract_tar_bytes(buf.getvalue(), tmp_path / "sandbox")

        # 2. Exceeding max_uncompressed_bytes (decompression bomb)
        buf2 = io.BytesIO()
        with tarfile.open(fileobj=buf2, mode="w:gz") as tf:
            info = tarfile.TarInfo(name="big.bin")
            data = b"\x00" * 100_000
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        with pytest.raises(CASSecurityError):
            cas.safe_extract_tar_bytes(buf2.getvalue(), tmp_path / "sandbox2", max_uncompressed_bytes=4096)
