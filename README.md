# 🔐 Double Ratchet — with Media & a Post-Quantum Triple Ratchet (SPQR)

A **readable, test-covered, from-scratch implementation** of the [Signal Double
Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/) in
Python — plus the full protocol around it that real messengers use:

1. **X3DH / PQXDH handshake** — start a session with an *offline* peer from a
   published prekey bundle, deriving the shared secret the ratchet needs (no
   magic pre-shared key). Identities are a single key via **XEdDSA** (one key
   that does DH *and* signs). PQXDH makes the handshake post-quantum too.
2. **All-media-types extension** — send images, audio, video, or any file
   end-to-end encrypted, using the same attachment model Signal uses.
3. **A post-quantum ratchet (SPQR)** — mix a classical X25519 secret with a
   fresh **ML-KEM (Kyber)** shared secret so traffic captured today stays secret
   against a future quantum computer — in a **sparse, shard-scheduling transport**
   that Reed-Solomon–erasure-codes the big KEM ciphertexts across messages so a
   dropped packet never stalls the ratchet.
4. **Key server + `dr-chat` CLI** — a name directory + store-and-forward inbox
   so peers find each other offline, and a chat app tying it all together over a
   socket, a key server, or a narrated demo.

> The goal is **legibility**: every file reads top-to-bottom, every primitive
> maps to a line in the Signal spec, and every claim is backed by a runnable
> example and a test. It is a learning artifact, **not** audited production
> crypto — see [Security & scope](#-security--scope).

```
91 passing tests · 11 runnable examples · CLI + key server · X3DH/PQXDH · XEdDSA · sparse post-quantum ratchet · media
```

---

## Why this exists

The Double Ratchet is the core of modern end-to-end encryption (Signal,
WhatsApp, Messenger, Matrix/Olm). Most explanations are either a dense spec or a
hand-wave. This repo sits in the middle: the **cryptographic core is ~120 lines**
you can actually read, wrapped in docs that explain *why* each step is there,
plus the full protocol around it — handshake, media, post-quantum, discovery.

| Property | Mechanism | Guarantee |
|---|---|---|
| **Forward secrecy** | symmetric-key (KDF) ratchet — a new key per message | stealing today's keys can't decrypt yesterday's messages |
| **Break-in recovery** | Diffie-Hellman ratchet — reseeds on every reply | a one-time key compromise self-heals after a round trip |
| **Out-of-order delivery** | stashed skipped message keys | late/reordered/dropped packets still decrypt |
| **Any media type** | random per-file key + chunked AEAD, key sent over the ratchet | images/video/files get the same guarantees as text |
| **Async session setup** | X3DH / PQXDH over published prekeys | message an offline peer; identities are authenticated |
| **One-key identity** | XEdDSA (one X25519 key DHs *and* signs) | an identity is a single 32-byte public key |
| **Post-quantum** | hybrid X25519 + ML-KEM-768 KEM ratchet + PQXDH | resistant to "harvest now, decrypt later" |
| **Loss-resilient PQ transport** | sparse KEM ratchet + Reed-Solomon shards (any *k* of *k+m*) | a dropped packet never stalls the ratchet |
| **Peer discovery** | key-server directory + store-and-forward inbox | find peers by name; deliver while they're offline |

---

## Quickstart

```bash
git clone https://github.com/aabhimittal/double-ratchet-algorithm
cd double-ratchet-algorithm
pip install -e ".[dev]"       # installs cryptography + kyber-py + pytest

pytest -q                     # 91 passing tests
dr-chat demo                  # narrated walkthrough of the whole stack
dr-chat directory-demo        # name-based discovery + offline delivery
python examples/08_full_session.py
```

Chat between two terminals (add `--pq` on both ends for post-quantum):

```bash
dr-chat serve      # terminal 1 (Bob)
dr-chat connect    # terminal 2 (Alice) — then just type
```

Or message an offline peer through the key server:

```bash
dr-chat keyserver                                  # the directory + inbox
dr-chat register --name bob --keyfile bob.json     # Bob publishes his bundle
dr-chat send --to bob --message "hi bob"           # anyone, Bob offline
dr-chat receive --name bob --keyfile bob.json      # Bob collects it later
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
peer from a published prekey bundle, authenticating both identities. Each
identity is a single X25519 key that both DHs and signs via **XEdDSA**
([`xeddsa.py`](doubleratchet/xeddsa.py), from-scratch Ed25519). **PQXDH** adds a
signed ML-KEM prekey so even session setup is post-quantum.
Details → **[docs/handshake.md](docs/handshake.md)** · **[docs/xeddsa.md](docs/xeddsa.md)**.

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

### 4 · Post-quantum ratchet + sparse transport — [`doubleratchet/pq/`](doubleratchet/pq/)
A pluggable **KEM** interface (`X25519KEM`, `MLKEM768KEM`, and a `HybridKEM`
that's secure if *either* component is). The **dense**
[`TripleRatchet`](doubleratchet/pq/triple_ratchet.py) mixes a PQ secret into the
root on every step; the **sparse**
[`SparsePQTransport`](doubleratchet/pq/sparse.py) (true SPQR) runs the KEM
ratchet occasionally and spreads each ciphertext across messages using a
**Reed-Solomon** code over GF(256) ([`erasure.py`](doubleratchet/pq/erasure.py)),
so any *k* of *k+m* shards rebuild it and a lost packet never stalls the ratchet.
Details → **[docs/spqr.md](docs/spqr.md)** · **[docs/erasure-coding.md](docs/erasure-coding.md)**.

### 5 · Key server + `dr-chat` CLI — [`keyserver.py`](doubleratchet/keyserver.py) · [`cli.py`](doubleratchet/cli.py)
A tiny directory + store-and-forward inbox lets peers find each other **by name**
and message each other **offline**. The [`Session`](doubleratchet/chat.py) API
(handshake → ratchet → media) sits behind a socket chat, the key server, and a
narrated `demo`. Details → **[docs/keyserver.md](docs/keyserver.md)** · **[docs/cli.md](docs/cli.md)**.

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
| [`09_xeddsa_identity.py`](examples/09_xeddsa_identity.py) | one identity key that both DHs and signs (XEdDSA) |
| [`10_key_server.py`](examples/10_key_server.py) | discover a peer by name and message them offline |
| [`11_sparse_spqr.py`](examples/11_sparse_spqr.py) | sparse SPQR transport surviving packet loss |

---

## Project layout

```
doubleratchet/
├── crypto.py            # KDF_RK, KDF_CK, AEAD, X25519  (the 4 spec primitives)
├── header.py            # message header + serialization
├── ratchet.py           # the Double Ratchet state machine
├── media.py             # all-media-types extension (chunked AEAD + manifest)
├── xeddsa.py            # from-scratch Ed25519 + XEdDSA (one key DHs and signs)
├── chat.py              # Session: handshake + ratchet + media, one API
├── cli.py               # dr-chat: socket chat, key-server client, demos
├── keyserver.py         # directory + store-and-forward inbox (HTTP)
├── keystore.py          # persist identity + prekeys across CLI runs
├── handshake/
│   ├── keys.py          # identities, prekey bundles, XEdDSA-signed prekeys
│   ├── x3dh.py          # X3DH key agreement
│   └── pqxdh.py         # PQXDH (X3DH + ML-KEM)
└── pq/
    ├── kem.py           # X25519 / ML-KEM-768 / Hybrid KEMs
    ├── triple_ratchet.py# dense SPQR: PQ secret mixed on every step
    ├── sparse.py        # sparse SPQR: shard-scheduling transport
    ├── gf256.py         # GF(2^8) arithmetic
    └── erasure.py       # Reed-Solomon sharding for KEM ciphertexts
docs/      double-ratchet · handshake · xeddsa · media-extension · spqr · erasure-coding · keyserver · cli
examples/  01..11 runnable scripts
tests/     91 tests (ratchet, handshake, xeddsa, media, PQ, erasure, sparse, keyserver, chat, CLI)
```

---

## 🛡 Security & scope

This is an **educational** implementation written for clarity.

- It uses vetted primitives from [`pyca/cryptography`](https://cryptography.io)
  and [`kyber-py`](https://github.com/GiacomoPope/kyber-py), but the ratchet
  composition itself is **not** audited and has no constant-time or
  secure-erase guarantees.
- The X3DH/PQXDH handshake follows the specs' cryptographic core but is
  simplified for teaching. Identities use XEdDSA (one key), but the `xeddsa.py`
  implementation is **not constant-time**; there's no real registration/auth,
  and the PQ prekey is reused between the handshake and the ratchet's first KEM
  step. See [docs/handshake.md](docs/handshake.md) · [docs/xeddsa.md](docs/xeddsa.md).
- The sparse [`SparsePQTransport`](doubleratchet/pq/sparse.py) wires the KEM
  ratchet and Reed-Solomon coder into one shard-scheduling transport, but keeps
  each party's KEM key pair fixed per session (only the encapsulation randomness
  rotates); full SPQR also rotates the key pairs. See [docs/spqr.md](docs/spqr.md).
- The [key server](docs/keyserver.md) and `dr-chat`'s socket transport are demos
  (no auth, no TLS, no persistence beyond a plaintext keyfile), not hardened
  servers.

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
