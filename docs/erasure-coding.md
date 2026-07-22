# SPQR's erasure-coding transport

The post-quantum ratchet's one real cost is **size**: an ML-KEM ciphertext is
~1 KB, versus ~40 bytes for a classical DH header. Putting all of it in one
packet is both bulky and fragile — drop that packet and the ratchet stalls.
SPQR's answer is to **spread each KEM payload across many small packets with
redundancy**, so any sufficient subset rebuilds it. Code:
[`doubleratchet/pq/erasure.py`](../doubleratchet/pq/erasure.py) and
[`gf256.py`](../doubleratchet/pq/gf256.py).

---

## 1. Erasure coding vs. error correction

We know *which* packets are missing (they never arrived) — we just need to
reconstruct them. That's an **erasure** channel, and the optimal tool is a
**Maximum Distance Separable** code: split data into `k` shards, add `m` parity
shards, and recover from *any* `k` of the `k + m`. **Reed-Solomon** is the
classic MDS code, and that's what we implement.

```
                       ┌── data 0 ──┐
   payload  ──split──▶ │   ...      │──┐
                       └── data k-1 ┘  ├─▶ any k of these k+m ──▶ payload
                       ┌── parity 0 ┐  │
                       │   ...      │──┘
                       └─ parity m-1┘
```

## 2. GF(256): the arithmetic ([`gf256.py`](../doubleratchet/pq/gf256.py))

Reed-Solomon does linear algebra over a finite field. We use **GF(2⁸)** — one
byte per element — the same field as AES, with primitive polynomial `0x11d`.
Addition is XOR; multiplication and inverse are `exp`/`log` table lookups. On
top of that we implement matrix multiply and Gauss-Jordan **inversion**, which
is what decoding needs.

## 3. Systematic Reed-Solomon ([`erasure.py`](../doubleratchet/pq/erasure.py))

We build a `(k+m) × k` coding matrix whose **top `k` rows are the identity**
(so the first `k` shards are just the original data split up — "systematic")
and whose bottom `m` rows come from a Vandermonde matrix (the parity):

```python
vander   = _vandermonde(k + m, k)
top_inv  = mat_invert(vander[:k])
matrix   = mat_mul(vander, top_inv)   # top k rows == identity
```

- **Encode:** `parity = matrix[k:] · data`.
- **Decode:** take any `k` received shards, invert the `k × k` sub-matrix of
  *their* rows, and multiply — recovering the original data shards. Because the
  code is systematic, the no-loss case is just concatenation; the linear algebra
  only runs when something is actually missing.

The MDS property (any `k` suffice) falls out of every `k × k` sub-matrix of a
Vandermonde-derived matrix being invertible.

## 4. Self-describing shards

`shard(payload, k, m)` fragments a payload and tags each shard so it can be
reassembled from a bare subset — no side channel needed:

| field | why |
|---|---|
| `msg_id` | group shards belonging to the same payload |
| `index` | which row of the coding matrix produced it |
| `k`, `n` | rebuild the *exact* coding matrix (so a lost high-index parity shard doesn't change the geometry) |
| `total_len` | strip the zero-padding after reassembly |

```python
shards    = shard(kem_ct, k=6, m=4)     # 10 packets, need any 6
survivors = [s for s in shards if s.index not in dropped]
assert reassemble(survivors) == kem_ct
```

Run it: [`examples/07_erasure_transport.py`](../examples/07_erasure_transport.py).

## 5. Tunable resilience

`(k, m)` trades overhead for loss tolerance. Overhead is `m/k`; you survive up
to `m` lost shards.

| `k` | `m` | overhead | tolerates |
|---|---|---|---|
| 6 | 2 | 33% | 2 lost of 8 |
| 6 | 4 | 67% | 4 lost of 10 |
| 10 | 10 | 100% | 10 lost of 20 |

## 6. How it plugs into the ratchet — and what's simplified

In full SPQR the KEM ciphertext for one ratchet step is sharded across the
*next several* ratchet messages, and the step completes once `k` shards arrive —
so a lost packet never stalls the ratchet and no single message carries the
whole ciphertext. This module implements that **coding + fragmentation
mechanism** and verifies it against random loss
([`tests/test_erasure.py`](../tests/test_erasure.py)).

What it deliberately omits is the **scheduling** layer that decides how many
shards ride each message and re-synchronises the two peers' ratchet clocks —
that changes the ratchet's timing model and is where the real complexity lives.
The [`TripleRatchet`](../doubleratchet/pq/triple_ratchet.py) here still sends
each KEM payload in a single header; this transport shows how SPQR makes that
payload loss-resilient. See the README's
[Security & scope](../README.md#-security--scope).
