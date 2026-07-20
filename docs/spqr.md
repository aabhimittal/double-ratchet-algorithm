# The post-quantum triple ratchet (SPQR)

Why the Double Ratchet needs a third ratchet to survive quantum computers, and
how the hybrid design in [`doubleratchet/pq/`](../doubleratchet/pq) works.

---

## 1. The threat: "harvest now, decrypt later"

The Double Ratchet's break-in recovery rests entirely on **Diffie-Hellman**.
X25519 is secure against classical computers — but a sufficiently large quantum
computer running **Shor's algorithm** breaks elliptic-curve DH outright.

That turns into a concrete attack *today*:

> An adversary records your encrypted traffic now and stores it. Years later,
> once quantum computers exist, they recover every DH secret and decrypt the
> whole archive retroactively.

Because the ciphertext is already captured, "we'll upgrade later" doesn't help.
The post-quantum protection has to be in the traffic **now**.

## 2. KEMs: post-quantum's answer to DH

Post-quantum cryptography doesn't have a drop-in DH. Instead it has
**KEMs** (Key Encapsulation Mechanisms). Where DH combines two public keys, a
KEM works one-directionally:

```
ek, dk   = KEM.keygen()        # receiver publishes ek (encapsulation key)
ss, ct   = KEM.encaps(ek)      # sender makes a shared secret + ciphertext
ss       = KEM.decaps(dk, ct)  # receiver recovers the same secret
```

**ML-KEM** (FIPS-203, formerly Kyber) is NIST's standardized lattice-based KEM.
ML-KEM-768 gives ~AES-192 security with a 1184-byte public key and 1088-byte
ciphertext. This repo uses [`kyber-py`](https://github.com/GiacomoPope/kyber-py).

The [`kem.py`](../doubleratchet/pq/kem.py) module wraps three interchangeable
backends behind one interface:

| Backend | Security | Notes |
|---|---|---|
| `X25519KEM` | classical only | DH dressed as a KEM (encaps = ephemeral DH) |
| `MLKEM768KEM` | post-quantum | FIPS-203 |
| `HybridKEM(a, b, …)` | secure if **any** component is | `ss = HKDF(ss_a ‖ ss_b)` |

## 3. Why *hybrid*, and why *continuous*

**Hybrid** (classical + PQ): post-quantum schemes are young; a lattice break
would be catastrophic if we bet everything on them. Combining X25519 **and**
ML-KEM means the session is safe unless *both* fall — you strictly add
protection, never subtract it. This is exactly what Signal's PQXDH and TLS's
hybrid key exchange do.

**Continuous**: bolting one KEM onto the initial handshake (like PQXDH) protects
*session setup*, but if that single PQ secret leaks, break-in recovery is back to
being classical-only. Signal's **SPQR — Sparse Post-Quantum Ratchet** (2025)
fixes this by making the KEM **ratchet continuously**, alongside the DH ratchet.
Together the DH ratchet + symmetric ratchet + KEM ratchet are the **"triple
ratchet."**

## 4. The design implemented here

[`TripleRatchet`](../doubleratchet/pq/triple_ratchet.py) makes **every DH ratchet
step also a KEM step**. Each party now rotates *two* key pairs — an X25519 pair
**and** a KEM pair — and the root KDF mixes both secrets:

```python
# kdf_rk_hybrid: new root key depends on BOTH secrets
out = HKDF(salt=root_key, info=b"...").derive(dh_out + kem_secret)
```

The header carries the extra post-quantum material:

| Field | Size (hybrid) | Role |
|---|---|---|
| `dh` | 32 B | X25519 ratchet public key (as before) |
| `kem_ek` | ~1224 B | sender's **new** KEM encapsulation key |
| `kem_ct` | ~1128 B | KEM ciphertext encapsulated to the receiver's current `ek` |
| `pn`, `n` | 8 B | chain counters (as before) |

The choreography of one step ([`_dh_ratchet`](../doubleratchet/pq/triple_ratchet.py)):

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    Note over A,B: each holds an X25519 pair AND a KEM pair
    A->>B: dh=A_pub, kem_ek=A_ek, kem_ct=Encaps(B_ek)
    Note over B: decaps(B_dk, kem_ct) → ss_recv<br/>root ← DH(...) ‖ ss_recv
    Note over B: rotate B's DH+KEM keys<br/>ss_send, ct = Encaps(A_ek)
    B->>A: dh=B_pub', kem_ek=B_ek', kem_ct=ct
    Note over A: decaps → ss ; root ← DH ‖ ss ; rotate ; encaps to B_ek' ...
```

1. On receiving a step, decapsulate the peer's `kem_ct` (sent to *our* old `ek`)
   → `ss_recv`; mix `DH ‖ ss_recv` into the root → receiving chain.
2. Rotate **both** our key pairs; encapsulate fresh entropy to the peer's **new**
   `ek` → `(ss_send, ct)`; mix `DH ‖ ss_send` → sending chain; advertise `ct`
   and our new `ek` in outgoing headers.

So a *new, independent* post-quantum secret enters the root on **every** round
trip — not just at setup. Verify it end-to-end:

```
$ python examples/04_post_quantum.py
KEM in use: X25519+ML-KEM-768
Alice: Post-quantum hello!
        header size ≈ 2,404 bytes (KEM ek 1224 + ct 1128)
...
```

## 5. Cost, and what "sparse" means

Post-quantum keys are big: ~2.3 KB of header per ratchet step vs. 40 bytes
classically. The real **SPQR** softens this by (a) only running the KEM ratchet
*sparsely* rather than on literally every message, and (b) **erasure-coding**
each large KEM ciphertext across several packets so one lost packet doesn't stall
the ratchet, and so no single packet is huge.

This implementation keeps the **cryptographic core** — continuous hybrid KEM
entropy braided into the root — and deliberately omits the erasure-coding
transport layer to stay readable. That's the one gap between this and a
production SPQR; everything else (hybrid combiner, continuous rotation, mixed
root KDF) is faithful.

## 6. Guarantees

- ✅ **Harvest-now-decrypt-later resistance** — recorded traffic stays secret
  unless *both* X25519 and ML-KEM are broken.
- ✅ **Post-quantum break-in recovery** — healing entropy is post-quantum, so a
  compromise heals even against a quantum adversary.
- ✅ **No downgrade risk** — hybrid is strictly ≥ classical security.
- ⚠️ Same educational caveats as the rest of the repo — see the README's
  [Security & scope](../README.md#-security--scope).
