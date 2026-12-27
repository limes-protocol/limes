# Authorship & Cryptographic Provenance

The Limes Protocol (`https://github.com/limes-protocol/limes`) is published pseudonymously under **Limes Contributors** so the specification, reference implementation, and empirical results are evaluated strictly on technical merit.

To allow verifiable proof of original authorship at a future date—without revealing any identity information today—this repository publishes:

1. A **dedicated Ed25519 author public key** (used solely for Limes authorship provenance).
2. A **blinded SHA-256 identity commitment** (`SHA-256(canonical_identity_preimage_with_256bit_salt)`), signed by the author key below.

---

## Signed Public Provenance Record

```text
limes-authorship-v1
repository: https://github.com/limes-protocol/limes
author_public_key_ed25519_base64: dD1ht1FiJ+h4BHK85qbmdEPuB3amcw759RQTRqInAUg=
author_key_fingerprint: ed25519:ad5565983e60590f4d60d524f23842943077d7f324e10104ac6c07e76ec510e0
blinded_identity_commitment_sha256: f64dcddf9726a3cbc044d9ad95e8947b9f7cfc76664a719f58c5ed159a76beb0
committed_utc: 2026-12-27T15:23:00Z
```

**Ed25519 Signature (base64 over the exact 6-line block above, including trailing newline):**

```text
oZVEsMa3zuCjEIuNXyvwQUoVDEA3AzggyvTuKLkxXfUf3oTQ+6MRgUTClXAzgb4ulfS5y/3E9YJk6qL1qwVIDA==
```

**Public Key (PEM / SubjectPublicKeyInfo):**

```pem
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAdD1ht1FiJ+h4BHK85qbmdEPuB3amcw759RQTRqInAUg=
-----END PUBLIC KEY-----
```

---

## How to Verify This Record Today

Anyone can verify that the signature above was produced by the published Ed25519 public key:

```python
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

pub = Ed25519PublicKey.from_public_bytes(base64.b64decode("dD1ht1FiJ+h4BHK85qbmdEPuB3amcw759RQTRqInAUg="))
msg = (
    "limes-authorship-v1\n"
    "repository: https://github.com/limes-protocol/limes\n"
    "author_public_key_ed25519_base64: dD1ht1FiJ+h4BHK85qbmdEPuB3amcw759RQTRqInAUg=\n"
    "author_key_fingerprint: ed25519:ad5565983e60590f4d60d524f23842943077d7f324e10104ac6c07e76ec510e0\n"
    "blinded_identity_commitment_sha256: f64dcddf9726a3cbc044d9ad95e8947b9f7cfc76664a719f58c5ed159a76beb0\n"
    "committed_utc: 2026-12-27T15:23:00Z\n"
).encode("utf-8")
pub.verify(base64.b64decode("oZVEsMa3zuCjEIuNXyvwQUoVDEA3AzggyvTuKLkxXfUf3oTQ+6MRgUTClXAzgb4ulfS5y/3E9YJk6qL1qwVIDA=="), msg)
print("Signature VALID")
```

## How Original Authorship Can Be Proven Later

If the original author ever chooses to disclose their identity, two independent checks will both succeed:

1. **Preimage Reveal (proves identity was fixed on 2026-12-27):** Revealing the exact UTF-8 preimage string such that `sha256sum` equals `f64dcddf9726a3cbc044d9ad95e8947b9f7cfc76664a719f58c5ed159a76beb0`.
2. **Live Key Control (proves possession of the original Day-1 key):** Producing a fresh Ed25519 signature over a public challenge statement verifiable with `ed25519:ad5565983e60590f4d60d524f23842943077d7f324e10104ac6c07e76ec510e0`.
