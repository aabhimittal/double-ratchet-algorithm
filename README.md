# 🔐 Double Ratchet — with Media & a Post-Quantum Triple Ratchet (SPQR)

A **readable, test-covered, from-scratch implementation** of the [Signal Double
Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/) in
Python — plus the full protocol around it that real messengers use:

1. **X3DH / PQXDH handshake** — start a session with an *offline* peer from a
   published prekey bundle, deriving the shared secret the ratchet needs (no
   magic pre-shared key). PQXDH makes the handshake post-quantum too.
2. **All-media-types extension** — send images, audio, video, or any file
   end-to-end encrypted, using the same attachment model Signal uses.
3. **A post-quantum "triple ratchet" (SPQR-style)** — every ratchet step mixes
   a classical X25519 secret with a fresh **ML-KEM (Kyber)** shared secret, so
   traffic captured today stays secret even against a future quantum computer —
   with a **Reed-Solomon erasure-coding transport** for the big KEM ciphertexts.
4. **`dr-chat` CLI** — a tiny end-to-end-encrypted chat app tying it all
   together, over a real socket or as a narrated demo.

> The goal is **legibility**: every file reads top-to-bottom, every primitive
> maps to a line in the Signal spec, and every claim is backed by a runnable
> example and a test. It is a learning artifact, **not** audited production
> crypto — see [Security & scope](#-security--scope).

```
57 passing tests · 8 runnable examples · CLI · X3DH/PQXDH · classical + post-quantum · media · erasure coding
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
| **Async session setup** | X3DH / PQXDH over published prekeys | message an offline peer; identities are authenticated |
| **Post-quantum** | hybrid X25519 + ML-KEM-768 KEM ratchet + PQXDH | resistant to "harvest now, decrypt later" |
| **Loss-resilient PQ transport** | Reed-Solomon (any *k* of *k+m* shards) | a dropped packet never stalls the ratchet |

---

## Quickstart

```bash
git clone https://github.com/aabhimittal/double-ratchet-algorithm
cd double-ratchet-algorithm
pip install -e ".[dev]"       # installs cryptography + kyber-py + pytest

pytest -q                     # 57 passing tests
dr-chat demo                  # narrated walkthrough of the whole stack
python examples/08_full_session.py
```

Chat between two terminals (add `--pq` on both ends for post-quantum):

```bash
dr-chat serve      # terminal 1 (Bob)
dr-chat connect    # terminal 2 (Alice) — then just type
```

Minimal usage — the full protocol via the `Session` API (handshake included):

```python
from doubleratchet import Session, new_identity, publish_prekeys

alice_id, bob_id = new_identity(), new_identity()
bob_rec, bob_bundle = publish_prekeys(bob_id, post_quantum=True)   # Bob, offline

alice, hello = Session.initiator(alice_id, bob_bundle, post_quantum=True)
bob          = Session.responder(bob_id, bob_rec, hello, post_quantum=True)

assert bob.decrypt(alice.encrypt(b"hello bob")) == b"hello bob"
```

Or drive the ratchet directly with a pre-shared secret:

```python
import os
from doubleratchet import DoubleRatchet
from doubleratchet.crypto import generate_dh

shared_secret = os.urandom(32)          # in practice: output of an X3DH handshake
bob_key = generate_dh()
alice = DoubleRatchet.init_alice(shared_secret, bob_key.public_key())
bob   = DoubleRatchet.init_bob(shared_secret, bob_key)
header, ct = alice.encrypt(b"hello bob")
assert bob.decrypt(header, ct) == b"hello bob"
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

## The layers

### 1 · Handshake: X3DH / PQXDH — [`doubleratchet/handshake/`](doubleratchet/handshake/)
Derive the ratchet's initial shared secret by agreeing keys with an **offline**
peer from a published prekey bundle, authenticating both identities. **PQXDH**
adds a signed ML-KEM prekey so even session setup is post-quantum.
Details → **[docs/handshake.md](docs/handshake.md)**.

### 2 · Core Double Ratchet — [`doubleratchet/ratchet.py`](doubleratchet/ratchet.py)
The state machine: `init_alice` / `init_bob`, `encrypt`, `decrypt`, the DH
ratchet step, and bounded skipped-key handling for out-of-order messages.
Primitives live in [`crypto.py`](doubleratchet/crypto.py) (X25519, HKDF, HMAC,
AES-GCM) and the wire header in [`header.py`](doubleratchet/header.py).
Details → **[docs/double-ratchet.md](docs/double-ratchet.md)**.

### 3 · All-media-types extension — [`doubleratchet/media.py`](doubleratchet/media.py)
Encrypt a blob **once** with a random media key using a **chunked AEAD** (so it
streams, range-fetches, and fails loudly on a single corrupt chunk), upload the
opaque ciphertext to any dumb CDN, and send only the tiny `MediaManifest`
(which carries the key + a whole-file digest) through the ratchet.
Details → **[docs/media-extension.md](docs/media-extension.md)**.

### 4 · Post-quantum triple ratchet + erasure transport — [`doubleratchet/pq/`](doubleratchet/pq/)
A pluggable **KEM** interface (`X25519KEM`, `MLKEM768KEM`, and a `HybridKEM`
that's secure if *either* component is) drives a
[`TripleRatchet`](doubleratchet/pq/triple_ratchet.py) whose root KDF mixes the
classical DH output with a post-quantum shared secret on **every** step
(Signal's 2025 **SPQR**). A **Reed-Solomon** code over GF(256)
([`erasure.py`](doubleratchet/pq/erasure.py)) shards the big KEM ciphertexts so
any *k* of *k+m* packets reconstruct them.
Details → **[docs/spqr.md](docs/spqr.md)** · **[docs/erasure-coding.md](docs/erasure-coding.md)**.

### 5 · `dr-chat` CLI — [`doubleratchet/cli.py`](doubleratchet/cli.py)
The [`Session`](doubleratchet/chat.py) API (handshake → ratchet → media) behind
a socket chat and a narrated `demo`. Details → **[docs/cli.md](docs/cli.md)**.

---

## Examples

| Script | Shows |
|---|---|
| [`01_text_conversation.py`](examples/01_text_conversation.py) | A/B conversation; watch the DH key rotate on each reply |
| [`02_out_of_order.py`](examples/02_out_of_order.py) | reordered + dropped packets still decrypt |
| [`03_media_transfer.py`](examples/03_media_transfer.py) | send a 1.5 MB "photo" end-to-end |
| [`04_post_quantum.py`](examples/04_post_quantum.py) | hybrid X25519 + ML-KEM ratchet |
| [`05_x3dh_handshake.py`](examples/05_x3dh_handshake.py) | start a session with an offline peer (X3DH) |
| [`06_pqxdh_handshake.py`](examples/06_pqxdh_handshake.py) | post-quantum handshake (PQXDH) |
| [`07_erasure_transport.py`](examples/07_erasure_transport.py) | shard a KEM ciphertext, lose packets, rebuild it |
| [`08_full_session.py`](examples/08_full_session.py) | the whole stack via the `Session` API |

---

## Project layout

```
doubleratchet/
├── crypto.py            # KDF_RK, KDF_CK, AEAD, X25519  (the 4 spec primitives)
├── header.py            # message header + serialization
├── ratchet.py           # the Double Ratchet state machine
├── media.py             # all-media-types extension (chunked AEAD + manifest)
├── chat.py              # Session: handshake + ratchet + media, one API
├── cli.py               # dr-chat: socket chat + narrated demo
├── handshake/
│   ├── keys.py          # identities, prekey bundles, signatures
│   ├── x3dh.py          # X3DH key agreement
│   └── pqxdh.py         # PQXDH (X3DH + ML-KEM)
└── pq/
    ├── kem.py           # X25519 / ML-KEM-768 / Hybrid KEMs
    ├── triple_ratchet.py# SPQR-style hybrid post-quantum ratchet
    ├── gf256.py         # GF(2^8) arithmetic
    └── erasure.py       # Reed-Solomon sharding for KEM ciphertexts
docs/      double-ratchet.md · handshake.md · media-extension.md · spqr.md · erasure-coding.md · cli.md
examples/  01..08 runnable scripts
tests/     57 tests (ratchet, handshake, media, PQ, erasure, chat, CLI)
```

---

## 🛡 Security & scope

This is an **educational** implementation written for clarity.

- It uses vetted primitives from [`pyca/cryptography`](https://cryptography.io)
  and [`kyber-py`](https://github.com/GiacomoPope/kyber-py), but the ratchet
  composition itself is **not** audited and has no constant-time or
  secure-erase guarantees.
- The X3DH/PQXDH handshake follows the specs' cryptographic core but is
  simplified for teaching: two-key identities instead of XEdDSA, no server /
  registration / prekey replenishment, and the PQ prekey is reused between the
  handshake and the ratchet's first KEM step. See [docs/handshake.md](docs/handshake.md).
- The `TripleRatchet` implements SPQR's continuous hybrid-KEM idea, and
  [`erasure.py`](doubleratchet/pq/erasure.py) implements the Reed-Solomon
  coding that makes KEM ciphertexts loss-resilient — but the two aren't wired
  into a single shard-scheduling transport. See [docs/erasure-coding.md](docs/erasure-coding.md).
- `dr-chat`'s socket transport is a demo (no auth on the listening socket, no
  persistence), not a hardened server.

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
