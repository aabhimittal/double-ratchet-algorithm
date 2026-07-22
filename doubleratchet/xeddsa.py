"""XEdDSA: sign with a Montgomery (X25519) key.

The handshake needs two things from an identity key: **Diffie-Hellman**
(to mix into the shared secret) and **signatures** (to authenticate
prekeys). X25519 does DH; Ed25519 does signatures — they live on the same
curve but use different coordinates, so the naive approach is to carry *two*
keys per identity.

XEdDSA removes the second key. It lets a single X25519 key pair produce
Ed25519-verifiable signatures, by converting the Montgomery point to its
birationally-equivalent Edwards point on the fly. Signal uses it so an
identity is exactly one 32-byte public key.

This is a from-scratch, readable (not constant-time) implementation of
Ed25519 group arithmetic plus the XEdDSA sign/verify wrappers. The group ops
are validated against RFC 8032 test vectors, and sign/verify is cross-checked
against `cryptography`'s X25519 (the signing key's public bytes ARE its DH
public bytes) in the tests.

Reference: https://signal.org/docs/specifications/xeddsa/
"""
from __future__ import annotations

import hashlib
import os

# --- Ed25519 field / group ---------------------------------------------------

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493  # group order (q)
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)  # sqrt(-1)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P)


def _edwards_add(p, q):
    x1, y1 = p
    x2, y2 = q
    denom = _D * x1 * x2 * y1 * y2
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + denom)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - denom)
    return (x3 % _P, y3 % _P)


# Fast scalar multiplication in extended coordinates (X:Y:Z:T), a = -1.
# One field inversion per call instead of one per point op.
_D2 = (2 * _D) % _P


def _ext(p):
    x, y = p
    return (x % _P, y % _P, 1, (x * y) % _P)


def _ext_add(pt, qt):
    x1, y1, z1, t1 = pt
    x2, y2, z2, t2 = qt
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _D2 * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalarmult(p, e: int):
    n = _ext(p)
    r = (0, 1, 1, 0)  # neutral element
    while e > 0:
        if e & 1:
            r = _ext_add(r, n)
        n = _ext_add(n, n)
        e >>= 1
    zi = _inv(r[2])
    return ((r[0] * zi) % _P, (r[1] * zi) % _P)


def _encodepoint(p) -> bytes:
    x, y = p
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decodepoint(s: bytes):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x = _xrecover(y)
    if (x & 1) != ((int.from_bytes(s, "little") >> 255) & 1):
        x = _P - x
    p = (x, y)
    if not _isoncurve(p):
        raise ValueError("point not on curve")
    return p


def _isoncurve(p) -> bool:
    x, y = p
    return (-x * x + y * y - 1 - _D * x * x * y * y) % _P == 0


def _point_from_y(y: int, sign: int):
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _P - x
    return (x % _P, y % _P)


# --- scalars -----------------------------------------------------------------

def _clamp_scalar(raw: bytes) -> int:
    a = bytearray(raw[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def _hash_mod_l(*chunks: bytes) -> int:
    h = hashlib.sha512(b"".join(chunks)).digest()
    return int.from_bytes(h, "little") % _L


# hash_1(X) = SHA512( (2^256 - 2) || X ), used to derive the signing nonce.
_PREFIX_1 = bytes([0xFE]) + b"\xff" * 31


# --- Montgomery <-> Edwards --------------------------------------------------

def mont_pub_to_ed_point(u_bytes: bytes):
    """Convert an X25519 public key (Montgomery u, LE) to its Edwards point.

    y = (u - 1) / (u + 1); the sign of x is forced to 0, matching how XEdDSA
    encodes the public key.
    """
    u = int.from_bytes(u_bytes[:32], "little") % _P
    if (u + 1) % _P == 0:
        raise ValueError("invalid Montgomery u-coordinate")
    y = ((u - 1) * _inv(u + 1)) % _P
    return _point_from_y(y, 0)


def _calculate_key_pair(scalar: int):
    """Return (A_point with sign 0, adjusted scalar a) so that a*B == A."""
    e = _scalarmult(_B, scalar)
    if e[0] & 1:                      # x is negative -> flip to sign 0
        a = (_L - scalar) % _L
        e = (_P - e[0], e[1])
    else:
        a = scalar % _L
    return e, a


# --- public API --------------------------------------------------------------

def sign(x25519_private_raw: bytes, message: bytes, nonce: bytes | None = None) -> bytes:
    """XEdDSA sign ``message`` with a 32-byte X25519 private key.

    Returns a 64-byte signature verifiable with :func:`verify` given the
    corresponding X25519 *public* key.
    """
    if nonce is None:
        nonce = os.urandom(64)
    scalar = _clamp_scalar(x25519_private_raw)
    A, a = _calculate_key_pair(scalar)
    a_enc = a.to_bytes(32, "little")
    A_enc = _encodepoint(A)

    r = _hash_mod_l(_PREFIX_1, a_enc, message, nonce)
    R = _scalarmult(_B, r)
    R_enc = _encodepoint(R)
    h = _hash_mod_l(R_enc, A_enc, message)
    s = (r + h * a) % _L
    return R_enc + s.to_bytes(32, "little")


def verify(x25519_public_raw: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte XEdDSA signature against an X25519 public key."""
    if len(signature) != 64:
        return False
    try:
        A = mont_pub_to_ed_point(x25519_public_raw)
    except ValueError:
        return False
    A_enc = _encodepoint(A)
    R_enc = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    try:
        R = _decodepoint(R_enc)
    except ValueError:
        return False
    h = _hash_mod_l(R_enc, A_enc, message)
    # Check s*B == R + h*A.
    lhs = _scalarmult(_B, s)
    rhs = _edwards_add(R, _scalarmult(A, h))
    return lhs == rhs
