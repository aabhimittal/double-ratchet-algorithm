# X3DH & PQXDH: where the shared secret comes from

The Double Ratchet starts from a 32-byte shared secret `SK`. The earlier
version of this repo assumed `SK` fell from the sky. It doesn't — it's the
output of an **asynchronous key agreement** that lets Alice message Bob while
Bob is offline, and authenticates both identities. That's **X3DH**, and its
post-quantum upgrade **PQXDH**. Code: [`doubleratchet/handshake/`](../doubleratchet/handshake).

---

## 1. Why "asynchronous" is the hard part

Plain Diffie-Hellman needs both parties online at once. Messengers can't assume
that — you text someone whose phone is off. Signal's fix: everyone uploads a
bundle of **prekeys** to the server in advance. To start a session, Alice
downloads Bob's bundle and does *all* the DH work herself; Bob reconstructs the
same secret later, from a few public values Alice attaches to her first message.

## 2. The keys ([`keys.py`](../doubleratchet/handshake/keys.py))

Each identity is a **single** long-term X25519 key, `ik`. It does DH in the
ladder *and* signs prekeys, using **XEdDSA** — see
[docs/xeddsa.md](xeddsa.md). (Earlier versions carried a separate Ed25519
signing key; XEdDSA folds the two into one, exactly as Signal does.)

Bob's uploaded **prekey bundle**:

- **signed prekey** `SPK` (X25519) + an XEdDSA signature under `ik` —
  medium-lived, rotated periodically. It doubles as Bob's **first ratchet key**.
- **one-time prekeys** `OPK` (X25519) — a batch, each used at most once, for an
  extra dose of forward secrecy on the very first message.
- **(PQXDH only)** a signed **post-quantum prekey** `PQSPK` (an ML-KEM key).

Signing is what stops a malicious server from swapping in its own prekeys:
`verify_signature(ik_sig, spk, spk_sig)` runs before Alice trusts anything.

## 3. X3DH: the DH ladder ([`x3dh.py`](../doubleratchet/handshake/x3dh.py))

Alice computes up to four DH values and hashes them into `SK`:

```
DH1 = DH(IK_A, SPK_B)     # my identity  ↔ your signed prekey
DH2 = DH(EK_A, IK_B)      # my ephemeral ↔ your identity
DH3 = DH(EK_A, SPK_B)     # my ephemeral ↔ your signed prekey
DH4 = DH(EK_A, OPK_B)     # my ephemeral ↔ your one-time prekey (if present)
SK  = HKDF(F ‖ DH1 ‖ DH2 ‖ DH3 ‖ DH4)
```

- **DH1** binds Alice's *long-term* identity in (authentication).
- **DH2** binds Bob's *long-term* identity in (authentication).
- **DH3** is the core exchange between two fresh-ish keys (forward secrecy).
- **DH4** mixes in a truly one-time key so even compromise of `SPK_B` later
  can't recover this session (extra forward secrecy).
- `F` is a 32-byte `0xFF` prefix for domain separation (X3DH spec §2.2).

Bob recomputes the identical products with the roles swapped
(`DH(SPK_B, IK_A)` etc.), popping and destroying the one-time prekey so it's
never reused. The resulting **associated data** `AD = IK_A ‖ IK_B` is fed into
every ratchet message's AEAD, cryptographically pinning the conversation to
these two identities.

Run it: [`examples/05_x3dh_handshake.py`](../examples/05_x3dh_handshake.py).

## 4. PQXDH: one more secret ([`pqxdh.py`](../doubleratchet/handshake/pqxdh.py))

X3DH is entirely elliptic-curve, so a quantum computer that records the
handshake can later recover `SK`. PQXDH adds a post-quantum KEM to the mix:

```
(SS_pq, CT) = KEM.encaps(PQSPK_B)          # Alice encapsulates to Bob's PQ prekey
SK          = HKDF(F ‖ DH1 ‖ DH2 ‖ DH3 ‖ DH4 ‖ SS_pq)
```

Alice ships `CT` in her initial message; Bob decapsulates with his PQ prekey's
private half to recover `SS_pq`. Now `SK` is safe unless **both** X25519 and
ML-KEM are broken — a strict upgrade, never a downgrade. This is exactly the
change Signal shipped as [PQXDH](https://signal.org/docs/specifications/pqxdh/).

Run it: [`examples/06_pqxdh_handshake.py`](../examples/06_pqxdh_handshake.py).

## 5. Handing off to the ratchet

The [`Session`](../doubleratchet/chat.py) class wires the handshake straight
into the ratchet:

- **X3DH** → `DoubleRatchet`, using Bob's `SPK` as his initial ratchet key.
- **PQXDH** → `TripleRatchet`, additionally reusing Bob's PQ prekey as the
  ratchet's initial KEM key, and threading `AD` into every message.

```python
alice, hello = Session.initiator(alice_id, bob_bundle, post_quantum=True)
bob          = Session.responder(bob_id, bob_record, hello, post_quantum=True)
bob.decrypt(alice.encrypt(b"hi"))   # == b"hi"
```

## 6. Scope

Faithful to the specs' *cryptographic core*, simplified for teaching: identities
now use XEdDSA (one key) but the primitive isn't constant-time; there's a
[key server](keyserver.md) but no real registration/authentication; and the PQ
prekey is reused between the handshake and the ratchet's first KEM step
(independent encapsulations, but the same key pair). See the README's
[Security & scope](../README.md#-security--scope).
