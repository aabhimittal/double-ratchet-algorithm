# `dr-chat`: the demo chat app

A tiny CLI that ties the whole library together — handshake, ratchet, media,
post-quantum, erasure coding — behind the single
[`Session`](../doubleratchet/chat.py) API. Code:
[`doubleratchet/cli.py`](../doubleratchet/cli.py).

Installing the package (`pip install -e .`) puts a `dr-chat` command on your
PATH.

---

## The `Session` API

Everything the CLI does is available programmatically:

```python
from doubleratchet import Session, new_identity, publish_prekeys

alice_id, bob_id = new_identity(), new_identity()
bob_rec, bob_bundle = publish_prekeys(bob_id, post_quantum=True)

alice, hello = Session.initiator(alice_id, bob_bundle, post_quantum=True)
bob          = Session.responder(bob_id, bob_rec, hello, post_quantum=True)

wire = alice.encrypt(b"hi bob")          # handshake already done
assert bob.decrypt(wire) == b"hi bob"

ctrl, blob = alice.send_media(png_bytes, mime="image/png")
manifest, data = bob.receive_media(ctrl, blob)
```

`post_quantum=False` selects X3DH + Double Ratchet; `True` selects PQXDH +
Triple Ratchet. The choice is invisible to the rest of your code.

## `dr-chat demo`

A narrated, deterministic walkthrough — the fastest way to see the stack work:

```bash
dr-chat demo              # PQXDH + triple ratchet + erasure-coding step
dr-chat demo --classical  # X3DH + double ratchet
```

It prints each stage: bundle publication, handshake, a short conversation,
a 500 KB media transfer, and (in PQ mode) sharding a KEM ciphertext and
rebuilding it after packet loss.

## `dr-chat serve` / `connect` — a real two-terminal chat

Terminal 1 (Bob):

```bash
dr-chat serve --pq
# listening on 127.0.0.1:9999 (pq=True); waiting for a peer…
```

Terminal 2 (Alice):

```bash
dr-chat connect --pq
# connected to 127.0.0.1:9999 (pq=True)
alice> hello over an encrypted socket
```

Every line you type is encrypted with a fresh message key and sent as a
length-prefixed frame; the peer decrypts and prints it. Drop `--pq` on **both**
ends for the classical stack.

### The wire protocol

Deliberately minimal — 4-byte length-prefixed frames:

```
server → client:  PreKeyBundle.to_bytes()          (offer prekeys)
client → server:  Session.initiator handshake       (X3DH / PQXDH)
both ways:        Session.encrypt(line)              (ratchet messages)
```

All cryptography lives in the library; `cli.py` is only sockets, threads, and
`argparse`. It is a demo transport, not a hardened server — no auth on the
listening socket, no reconnection, no persistence.
