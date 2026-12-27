"""RFC 8785 (JCS — JSON Canonicalization Scheme) serializer and SHA-256 helpers."""

from __future__ import annotations

import hashlib
import math
from typing import Any, Iterable

_SIMPLE_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def _escape_string(s: str) -> str:
    out: list[str] = ['"']
    for ch in s:
        esc = _SIMPLE_ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        else:
            code = ord(ch)
            if code < 0x20:
                out.append(f"\\u{code:04x}")
            else:
                out.append(ch)
    out.append('"')
    return "".join(out)


def _format_number(value: int | float) -> str:
    """Format an IEEE 754 number per ECMAScript Number::toString (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise TypeError("bool must be serialized as JSON boolean, not number")
    if isinstance(value, int):
        # Exact integers within IEEE 754 double precision or arbitrary ints
        if -9007199254740991 <= value <= 9007199254740991:
            return str(value)
        # Convert large ints through float semantics only if outside safe range?
        # RFC 8785 targets I-JSON (IEEE 754 double); keep exact int literal if integer.
        return str(value)

    if math.isnan(value) or math.isinf(value):
        raise ValueError(f"Non-finite float is not permitted in RFC 8785 JCS: {value!r}")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0 else ""
    abs_val = abs(value)

    # Python's repr(float) uses David Gay's shortest round-trip decimal representation,
    # matching ECMAScript Number::toString digits. We normalize exponent boundaries to ES rules:
    # fixed notation for 1e-6 <= abs_val < 1e21, exponential otherwise.
    raw = repr(abs_val)
    if "e" in raw or "E" in raw:
        mantissa_str, exp_str = raw.lower().split("e")
        exp = int(exp_str)
    else:
        mantissa_str = raw
        exp = 0

    if "." in mantissa_str:
        int_part, frac_part = mantissa_str.split(".")
        digits = (int_part + frac_part).lstrip("0")
        # Position of decimal point relative to first significant digit
        if int_part.lstrip("0"):
            n = len(int_part.lstrip("0")) + exp
        else:
            leading_frac_zeros = len(frac_part) - len(frac_part.lstrip("0"))
            n = -leading_frac_zeros + exp
    else:
        digits = mantissa_str.lstrip("0")
        n = len(digits) + exp

    digits = digits.rstrip("0") or "0"
    k = len(digits)

    # ECMAScript Number::toString formatting rules (ECMA-262 §7.1.12.1)
    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"
    if k == 1:
        exp_sign = "+" if (n - 1) >= 0 else "-"
        return f"{sign}{digits}e{exp_sign}{abs(n - 1)}"
    exp_sign = "+" if (n - 1) >= 0 else "-"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(n - 1)}"


def _serialize(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_number(value)
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 §3.2.3: sort property names by UTF-16 code units
        sorted_keys = sorted(value.keys(), key=lambda k: _ensure_str_key(k).encode("utf-16-be"))
        parts = [f"{_escape_string(k)}:{_serialize(value[k])}" for k in sorted_keys]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS serialization: {type(value).__name__}")


def _ensure_str_key(key: Any) -> str:
    if not isinstance(key, str):
        raise TypeError(f"JSON object keys must be str, got {type(key).__name__}")
    return key


def jcs_dumps(obj: Any) -> str:
    """Serialize any JSON-compatible value to an RFC 8785 canonical JSON string."""
    return _serialize(obj)


def jcs_bytes(obj: Any) -> bytes:
    """Serialize any JSON-compatible value to UTF-8 RFC 8785 canonical JSON bytes."""
    return jcs_dumps(obj).encode("utf-8")


def jcs_sha256(obj: Any) -> str:
    """Return lowercase 64-hex SHA-256 digest of RFC 8785 canonical JSON."""
    return hashlib.sha256(jcs_bytes(obj)).hexdigest()


def canonical_object_hash(obj: dict[str, Any], exclude_keys: Iterable[str]) -> str:
    """Compute RFC 8785 JCS SHA-256 hash of an object excluding the given top-level keys."""
    excluded = set(exclude_keys)
    filtered = {k: v for k, v in obj.items() if k not in excluded}
    return jcs_sha256(filtered)


def derive_object_id(prefix: str, sha256_hex: str) -> str:
    """Derive a 128-bit (32-hex) Limes content-addressed ID from a 64-hex digest."""
    if len(sha256_hex) != 64:
        raise ValueError("Expected 64-hex SHA-256 digest")
    return f"{prefix}_{sha256_hex[:32]}"
