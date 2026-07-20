# 🔐 Double Ratchet — with Media & a Post-Quantum Triple Ratchet (SPQR)

A **readable, test-covered, from-scratch implementation** of the [Signal Double
Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/) in
Python — extended two ways that real messengers care about:

1. **All-media-types extension** — send images, audio, video, or any file
   end-to-end encrypted, using the same attachment model Signal uses.
2. **A post-quantum "triple ratchet" (SPQR-style)** — every ratchet step mixes
   a classical X25519 secret with a fresh **ML-KEM (Kyber)** shared secret, so
   traffic captured today stays secret even against a future quantum computer.

> The goal is **legibility**: every file reads top-to-bottom, every primitive
> maps to a line in the Signal spec, and every claim is backed by a runnable
> example and a test. It is a learning artifact, **not** audited production
> crypto — see [Security & scope](#-security--scope).

```
28 passing tests · 4 runnable examples · classical + post-quantum · media streaming
```

---

## Why this exists

The Double Ratchet is the core of modern end-to-end encryption (Signal,
WhatsApp, Messenger, Matrix/Olm). Most explanations are either a dense spec or a
hand-wave. This repo sits in the middle: the **cryptographic core is ~120 lines**
you can actually read, wrapped in docs that explain *why* each step is there,
plus two forward-looking extensions that show where the technology is going.

| Property | Mechanism | Guarantee |
|---|---|---|
| **Forward secrecy** | symmetric-key (KDF) ratchet — a new key per message | stealing today's keys can't decrypt yesterday's messages |
| **Break-in recovery** | Diffie-Hellman ratchet — reseeds on every reply | a one-time key compromise self-heals after a round trip |
| **Out-of-order delivery** | stashed skipped message keys | late/reordered/dropped packets still decrypt |
| **Any media type** | random per-file key + chunked AEAD, key sent over the ratchet | images/video/files get the same guarantees as text |
| **Post-quantum** | hybrid X25519 + ML-KEM-768 KEM ratchet | resistant to "harvest now, decrypt later" |

---

## Quickstart

```bash
git clone https://github.com/aabhimittal/double-ratchet-algorithm
cd double-ratchet-algorithm
pip install -e ".[dev]"       # installs cryptography + kyber-py + pytest

pytest -q                     # 28 passing tests
python examples/01_text_conversation.py
python examples/04_post_quantum.py
```

Minimal usage:

```python
import os
from doubleratchet import DoubleRatchet
from doubleratchet.crypto import generate_dh

shared_secret = os.urandom(32)          # in practice: output of an X3DH handshake
bob_key = generate_dh()                 # Bob's published ratchet key

alice = DoubleRatchet.init_alice(shared_secret, bob_key.public_key())
bob   = DoubleRatchet.init_bob(shared_secret, bob_key)

header, ciphertext = alice.encrypt(b"hello bob")
assert bob.decrypt(header, ciphertext) == b"hello bob"
```

---

## How it works (the 30-second version)

Two ratchets turn together. The **symmetric ratchet** clicks once per message
(forward secrecy); the **DH ratchet** clicks once per change of direction
(break-in recovery).

```mermaid
flowchart TD
    subgraph Root["Root chain (DH ratchet)"]
      RK0["root key"] -->|"KDF_RK(rk, DH(a,b))"| RK1["root key'"]
      RK1 -->|"KDF_RK(rk', DH(a',b))"| RK2["root key''"]
    end
    RK0 -->|seeds| CKs["sending chain key"]
    RK1 -->|seeds| CKr["receiving chain key"]
    CKs -->|"KDF_CK"| MK0["msg key #0"]
    CKs -->|"KDF_CK"| MK1["msg key #1"]
    MK0 --> AEAD["AES-256-GCM"]
```

- **`KDF_RK`** (HKDF): root key + a fresh DH secret → next root key + a new chain key.
- **`KDF_CK`** (HMAC): chain key → next chain key + a single-use message key.
- **AEAD** (AES-256-GCM): message key → the actual encryption, with the header
  bound in as associated data.

Full walkthrough with worked byte-level examples → **[docs/double-ratchet.md](docs/double-ratchet.md)**.

---

## The three parts

### 1 · Core Double Ratchet — [`doubleratchet/ratchet.py`](doubleratchet/ratchet.py)
The state machine: `init_alice` / `init_bob`, `encrypt`, `decrypt`, the DH
ratchet step, and bounded skipped-key handling for out-of-order messages.
Primitives live in [`crypto.py`](doubleratchet/crypto.py) (X25519, HKDF, HMAC,
AES-GCM) and the wire header in [`header.py`](doubleratchet/header.py).

### 2 · All-media-types extension — [`doubleratchet/media.py`](doubleratchet/media.py)
Encrypt a blob **once** with a random media key using a **chunked AEAD** (so it
streams, range-fetches, and fails loudly on a single corrupt chunk), upload the
opaque ciphertext to any dumb CDN, and send only the tiny `MediaManifest`
(which carries the key + a whole-file digest) through the ratchet.
Details → **[docs/media-extension.md](docs/media-extension.md)**.

### 3 · Post-quantum triple ratchet — [`doubleratchet/pq/`](doubleratchet/pq/)
A pluggable **KEM** interface (`X25519KEM`, `MLKEM768KEM`, and a `HybridKEM`
that's secure if *either* component is) drives a
[`TripleRatchet`](doubleratchet/pq/triple_ratchet.py) whose root KDF mixes the
classical DH output with a post-quantum shared secret on **every** step.
This mirrors Signal's 2025 **SPQR** (Sparse Post-Quantum Ratchet) design.
Details → **[docs/spqr.md](docs/spqr.md)**.

---

## Examples

| Script | Shows |
|---|---|
| [`01_text_conversation.py`](examples/01_text_conversation.py) | A/B conversation; watch the DH key rotate on each reply |
| [`02_out_of_order.py`](examples/02_out_of_order.py) | reordered + dropped packets still decrypt |
| [`03_media_transfer.py`](examples/03_media_transfer.py) | send a 1.5 MB "photo" end-to-end |
| [`04_post_quantum.py`](examples/04_post_quantum.py) | hybrid X25519 + ML-KEM ratchet |

---

## Project layout

```
doubleratchet/
├── crypto.py            # KDF_RK, KDF_CK, AEAD, X25519  (the 4 spec primitives)
├── header.py            # message header + serialization
├── ratchet.py           # the Double Ratchet state machine
├── media.py             # all-media-types extension (chunked AEAD + manifest)
└── pq/
    ├── kem.py           # X25519 / ML-KEM-768 / Hybrid KEMs
    └── triple_ratchet.py# SPQR-style hybrid post-quantum ratchet
docs/      double-ratchet.md · media-extension.md · spqr.md
examples/  01..04 runnable scripts
tests/     28 tests (text, out-of-order, media, PQ)
```

---

## 🛡 Security & scope

This is an **educational** implementation written for clarity.

- It uses vetted primitives from [`pyca/cryptography`](https://cryptography.io)
  and [`kyber-py`](https://github.com/GiacomoPope/kyber-py), but the ratchet
  composition itself is **not** audited and has no constant-time or
  secure-erase guarantees.
- It omits the surrounding protocol (X3DH/PQXDH key agreement, identity keys,
  session management). The initial `shared_secret` is assumed to come from a
  real handshake.
- The `TripleRatchet` implements SPQR's *cryptographic idea* (continuous
  hybrid KEM entropy) but not its wire-level erasure-coding of KEM ciphertexts.

**Do not use it to protect real secrets.** For that, use the
[libsignal](https://github.com/signalapp/libsignal) library.

## References

- [The Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/) — Signal spec
- [The X3DH Key Agreement Protocol](https://signal.org/docs/specifications/x3dh/)
- [The PQXDH Key Agreement Protocol](https://signal.org/docs/specifications/pqxdh/)
- [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- Signal, *"SPQR: The Sparse Post-Quantum Ratchet"* (2025)

## License

[MIT](LICENSE)
