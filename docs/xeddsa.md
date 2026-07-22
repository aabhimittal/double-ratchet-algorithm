# XEdDSA: one identity key that DHs *and* signs

The handshake needs an identity key to do two different things: **Diffie-Hellman**
(mix into the shared secret) and **signatures** (authenticate prekeys). X25519
does DH; Ed25519 does signatures. They live on the same underlying curve
(Curve25519) but use different coordinate systems, so the obvious approach is
to carry *two* keys per identity — which is what earlier versions of this repo
did. **XEdDSA** removes the second key. Code:
[`doubleratchet/xeddsa.py`](../doubleratchet/xeddsa.py).

---

## 1. Why it's possible

Curve25519 has two standard forms related by a **birational map**:

- **Montgomery** form (`u`, `v`) — fast DH; this is X25519.
- **twisted Edwards** form (`x`, `y`) — clean signatures; this is Ed25519.

The map between them touches only the `y ↔ u` coordinates:

```
y = (u - 1) / (u + 1)          u = (1 + y) / (1 - y)
```

So a single secret scalar defines a point that has *both* a Montgomery
`u`-coordinate (its X25519 public key) and an Edwards point (an Ed25519 public
key). XEdDSA signs with the Edwards view of the key you already use for DH.

## 2. Signing ([`sign`](../doubleratchet/xeddsa.py))

Given the X25519 private scalar `k` (the clamped private key):

```
A, a = calculate_key_pair(k)        # Edwards public point, sign bit forced to 0
r     = hash₁(a ‖ M ‖ Z)  mod L     # nonce (Z = 64 random bytes)
R     = r·B
h     = SHA512(R ‖ A ‖ M) mod L
s     = (r + h·a) mod L
return R ‖ s                        # 64-byte signature
```

`calculate_key_pair` forces the Edwards public key's sign bit to 0 (negating the
scalar if needed) so the verifier can reconstruct `A` from just the Montgomery
`u`-coordinate — which carries no sign bit. `hash₁` is `SHA512` with a domain
prefix that separates it from the plain-`SHA512` challenge hash.

## 3. Verifying ([`verify`](../doubleratchet/xeddsa.py))

The verifier is handed the signer's **X25519 public key** (the same bytes used
for DH):

```
A = mont_pub_to_ed_point(u)         # y = (u-1)/(u+1), sign bit 0
check s·B == R + h·A                # standard Ed25519 equation
```

## 4. From-scratch Ed25519, and how it's validated

`cryptography` doesn't expose the curve internals XEdDSA needs (building an
Ed25519 key from an arbitrary scalar, the Montgomery↔Edwards map), so
`xeddsa.py` implements the group arithmetic directly: field ops mod `2²⁵⁵−19`,
point add/double in **extended coordinates** (one field inversion per scalar
multiply), and point encoding.

Two independent checks pin it down in [`tests/test_xeddsa.py`](../tests/test_xeddsa.py):

1. **Against a reference** — deriving an Ed25519 public key from a random seed
   (clamp → scalar → `a·B` → encode) is checked to match `pyca/cryptography`'s
   Ed25519 exactly. This validates the field, base point, scalar multiply, and
   encoding.
2. **Cross-checked with X25519** — sign with an X25519 private key, verify with
   that key's X25519 **public** bytes. This only passes if the Montgomery↔Edwards
   map and the DH public key genuinely line up, i.e. it really is *one* key.

## 5. The payoff

An identity is now a single 32-byte public key
([`IdentityKeyPair`](../doubleratchet/handshake/keys.py)); prekey bundles carry
one `ik` instead of a DH key plus a signing key; and the handshake's associated
data is `ik_A ‖ ik_B`. See [`examples/09_xeddsa_identity.py`](../examples/09_xeddsa_identity.py).

> Caveat: this implementation is for clarity, not production. It is **not**
> constant-time — real XEdDSA must be, to avoid leaking the scalar by timing.
