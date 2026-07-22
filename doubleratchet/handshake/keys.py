"""Key material for the X3DH / PQXDH handshakes.

A party's long-term **identity** is two keys:

* an X25519 key used for Diffie-Hellman (``ik_dh``), and
* an Ed25519 key used to *sign* prekeys (``ik_sig``).

Real Signal ties these together into a single key via XEdDSA (one key that
can both DH and sign).  We keep them as two keys because it is much easier to
read, and note the simplification here.

To start sessions while offline, a party uploads a **prekey bundle** to the
server ahead of time:

* one **signed prekey** (``spk``, X25519) with a signature under ``ik_sig`` --
  medium-lived, also reused as the responder's first ratchet key;
* a batch of **one-time prekeys** (``opk``, X25519) -- each used at most once;
* (PQXDH only) one **signed post-quantum prekey** (``pqspk``, a KEM key) with
  a signature, giving the handshake post-quantum protection.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from ..pq.kem import KEM, default_hybrid_kem


def _x25519_pub(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _ed_pub(priv: ed25519.Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


@dataclass
class IdentityKeyPair:
    """A party's long-term identity (private halves kept locally)."""

    ik_dh: X25519PrivateKey
    ik_sig: ed25519.Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "IdentityKeyPair":
        return cls(X25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate())

    @property
    def dh_public(self) -> bytes:
        return _x25519_pub(self.ik_dh)

    @property
    def sig_public(self) -> bytes:
        return _ed_pub(self.ik_sig)

    def sign(self, message: bytes) -> bytes:
        return self.ik_sig.sign(message)


@dataclass
class PreKeyRecord:
    """The private halves of the prekeys a responder keeps to answer with."""

    spk: X25519PrivateKey                       # signed prekey
    opks: dict = field(default_factory=dict)    # id -> X25519PrivateKey
    pqspk: tuple[bytes, bytes] | None = None    # (ek, dk) KEM keypair
    kem: KEM | None = None

    @property
    def spk_public(self) -> bytes:
        return _x25519_pub(self.spk)


@dataclass(frozen=True)
class PreKeyBundle:
    """The public bundle an initiator fetches to start a session."""

    ik_dh: bytes
    ik_sig: bytes
    spk: bytes
    spk_sig: bytes
    opk_id: int | None = None
    opk: bytes | None = None
    # PQXDH additions:
    pqspk: bytes | None = None       # KEM encapsulation (public) key
    pqspk_sig: bytes | None = None

    def to_bytes(self) -> bytes:
        import struct

        def field(b: bytes | None) -> bytes:
            b = b or b""
            return struct.pack(">I", len(b)) + b

        opk_id = 0xFFFFFFFF if self.opk_id is None else self.opk_id
        return (
            field(self.ik_dh) + field(self.ik_sig) + field(self.spk) + field(self.spk_sig)
            + struct.pack(">I", opk_id) + field(self.opk)
            + field(self.pqspk) + field(self.pqspk_sig)
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "PreKeyBundle":
        import struct

        off = 0

        def field() -> bytes:
            nonlocal off
            (n,) = struct.unpack(">I", raw[off : off + 4])
            off += 4
            v = raw[off : off + n]
            off += n
            return v

        ik_dh, ik_sig, spk, spk_sig = field(), field(), field(), field()
        (opk_id,) = struct.unpack(">I", raw[off : off + 4])
        off += 4
        opk = field()
        pqspk = field()
        pqspk_sig = field()
        return cls(
            ik_dh=ik_dh, ik_sig=ik_sig, spk=spk, spk_sig=spk_sig,
            opk_id=None if opk_id == 0xFFFFFFFF else opk_id,
            opk=opk or None, pqspk=pqspk or None, pqspk_sig=pqspk_sig or None,
        )


def new_identity() -> IdentityKeyPair:
    return IdentityKeyPair.generate()


def publish_prekeys(
    identity: IdentityKeyPair, *, num_one_time: int = 4, post_quantum: bool = False,
    kem: KEM | None = None,
) -> tuple[PreKeyRecord, PreKeyBundle]:
    """Generate a prekey bundle to publish, plus the private record to keep.

    The signed prekey (and, for PQXDH, the post-quantum prekey) are signed
    with the identity's Ed25519 key so an initiator can verify they really
    belong to this identity.
    """
    spk = X25519PrivateKey.generate()
    spk_pub = _x25519_pub(spk)
    spk_sig = identity.sign(spk_pub)

    opks_priv, opk_id, opk_pub = {}, None, None
    for i in range(num_one_time):
        p = X25519PrivateKey.generate()
        opks_priv[i] = p
    if opks_priv:
        opk_id = 0
        opk_pub = _x25519_pub(opks_priv[0])

    record = PreKeyRecord(spk=spk, opks=opks_priv)
    pqspk_pub = pqspk_sig = None
    if post_quantum:
        kem = kem or default_hybrid_kem()
        ek, dk = kem.keygen()
        record.pqspk = (ek, dk)
        record.kem = kem
        pqspk_pub = ek
        pqspk_sig = identity.sign(ek)

    bundle = PreKeyBundle(
        ik_dh=identity.dh_public, ik_sig=identity.sig_public,
        spk=spk_pub, spk_sig=spk_sig,
        opk_id=opk_id, opk=opk_pub,
        pqspk=pqspk_pub, pqspk_sig=pqspk_sig,
    )
    return record, bundle


# small helpers used by both handshakes ------------------------------------

def load_x25519_pub(raw: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(raw)


def verify_signature(sig_pub: bytes, message: bytes, signature: bytes) -> None:
    """Raise if ``signature`` isn't a valid Ed25519 signature over ``message``."""
    ed25519.Ed25519PublicKey.from_public_bytes(sig_pub).verify(signature, message)


def random_ephemeral() -> X25519PrivateKey:
    return X25519PrivateKey.generate()
