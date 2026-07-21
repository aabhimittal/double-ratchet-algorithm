# The Double Ratchet, in depth

This is the long-form companion to the code in
[`doubleratchet/`](../doubleratchet). It explains **what problem each part
solves**, maps every step to the [Signal spec](https://signal.org/docs/specifications/doubleratchet/),
and walks through concrete examples you can reproduce.

---

## 1. The problem

Two people share a secret key `SK` (from a handshake like X3DH). They want to
exchange a long, asynchronous stream of messages such that:

- **Confidentiality/integrity** — obvious baseline.
- **Forward secrecy (FS)** — if an attacker steals a device *today*, they must
  not be able to decrypt messages sent *yesterday*.
- **Post-compromise / break-in recovery (PCS)** — if an attacker steals keys
  *once* (e.g. copies RAM), the session should **heal**: after a round trip,
  the attacker is locked out again.
- **Robustness** — messages arrive out of order, get dropped, or get delayed
  for days (the recipient was offline).

A single static key fails FS (one key decrypts everything) and PCS (a leak is
permanent). The Double Ratchet solves all four by **continuously deriving new
keys** from two independent "ratchets."

---

## 2. Primitives ([`crypto.py`](../doubleratchet/crypto.py))

Everything is built from four functions. Each is a few lines.

| Spec name | Here | Built from | Purpose |
|---|---|---|---|
| `GENERATE_DH` / `DH` | `generate_dh` / `dh` | X25519 | the DH ratchet's group |
| `KDF_RK` | `kdf_rk` | HKDF-SHA256 | advance the **root** chain |
| `KDF_CK` | `kdf_ck` | HMAC-SHA256 | advance a **message** chain |
| `ENCRYPT`/`DECRYPT` | `encrypt`/`decrypt` | AES-256-GCM | AEAD per message |

**`KDF_RK(rk, dh_out)`** — HKDF keyed by the current root key (as salt), fed the
new DH output. Produces 64 bytes → `(new_root_key, new_chain_key)`.

```python
out = HKDF(SHA256, length=64, salt=root_key, info=b"...").derive(dh_out)
return out[:32], out[32:]
```

**`KDF_CK(ck)`** — two HMACs under the chain key with distinct constants:

```python
next_ck = HMAC(ck, 0x02)     # the chain key ratchets forward
mk      = HMAC(ck, 0x01)     # a single-use message key falls out
```

Because HMAC/HKDF are one-way, knowing `mk` or `next_ck` tells you **nothing**
about the previous `ck`. That one-wayness *is* forward secrecy.

**AEAD** — the message key is expanded (HKDF) into an AES-256 key + 96-bit
nonce; the header is passed as **associated data** so it's authenticated but not
encrypted. Tampering with the header (or ciphertext) makes decryption throw.

---

## 3. The symmetric-key ratchet (forward secrecy)

Within one "sending run," each message gets its own key by clicking `KDF_CK`:

```
CK_0 ──HMAC──▶ CK_1 ──HMAC──▶ CK_2 ──▶ ...
  │              │              │
 MK_0           MK_1           MK_2       (each used once, then discarded)
```

Delete `MK_i` after use and you cannot recompute it (you'd need the *earlier*
`CK`, which was already overwritten). So a later compromise can't decrypt
earlier messages. This is the **symmetric ratchet** in `encrypt`/`decrypt`:

```python
self.cks, mk = crypto.kdf_ck(self.cks)   # advance, get a fresh message key
```

---

## 4. The Diffie-Hellman ratchet (break-in recovery)

Forward secrecy alone doesn't heal a compromise — if the attacker has the chain
key, they can compute *all future* message keys in that chain. To recover, we
must inject **new, unpredictable entropy** that the attacker never saw.

That entropy is a fresh Diffie-Hellman. Each party carries a **ratchet key
pair** and advertises its public half in every header. When you receive a
header with a *new* ratchet public key, you perform a **DH ratchet step**
([`_dh_ratchet`](../doubleratchet/ratchet.py)):

```python
self.rk, self.ckr = kdf_rk(self.rk, dh(self.dhs, self.dhr))   # receiving chain
self.dhs = generate_dh()                                      # roll our key
self.rk, self.cks = kdf_rk(self.rk, dh(self.dhs, self.dhr))   # sending chain
```

Every change of direction ⇒ a new DH ⇒ a new root key ⇒ brand-new chains. An
attacker who stole your state before the step cannot predict the new DH private
key, so **after one round trip they're locked out.** That's post-compromise
security.

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    Note over A,B: share SK; Bob's ratchet pub known
    A->>B: header(A_pub1) + msg   [DH ratchet: new root+chains]
    A->>B: header(A_pub1) + msg   [same chain, symmetric click]
    B->>A: header(B_pub2) + msg   [Bob DH-ratchets: fresh entropy]
    A->>B: header(A_pub3) + msg   [Alice DH-ratchets again]
```

---

## 5. Out-of-order & dropped messages

The header carries two counters: `n` (position in the current sending chain) and
`pn` (length of the *previous* chain). If a message arrives with `n` ahead of
what we expect, we click `KDF_CK` forward and **stash** the intermediate message
keys instead of throwing them away:

```python
while self.nr < until:
    self.ckr, mk = crypto.kdf_ck(self.ckr)
    self.skipped[(remote_pub, self.nr)] = mk   # keep for the late packet
    self.nr += 1
```

A late/reordered packet then finds its key in `skipped` and decrypts. `pn` lets
us do the same across a DH ratchet boundary. Storage is bounded by `MAX_SKIP`
(default 1000) to stop a malicious `n = 2**32` from exhausting memory — try it
and `decrypt` raises `"too many skipped messages"`.

**Reproduce** ([`examples/02_out_of_order.py`](../examples/02_out_of_order.py)):

```
Alice sent packets 0..5; network delivers [0, 3, 1, 5, 4] and drops #2
deliver #0: 'packet #0'   (stashed skipped keys: 0)
deliver #3: 'packet #3'   (stashed skipped keys: 2)   # keys for #1,#2 stashed
deliver #1: 'packet #1'   (stashed skipped keys: 1)   # #1 pulled from stash
...
```

---

## 6. Putting it together

`init_alice` (sends first) immediately DH-ratchets against Bob's published key
to get a sending chain. `init_bob` starts with only the root key and derives his
receiving chain lazily when Alice's first header arrives. From there the two
symmetric ratchets and the shared DH ratchet keep clicking.

Read the whole state machine in ~120 lines:
[`ratchet.py`](../doubleratchet/ratchet.py). Then see the two extensions:
[media](media-extension.md) and [post-quantum](spqr.md).
