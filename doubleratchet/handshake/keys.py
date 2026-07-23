"""Key material for the X3DH / PQXDH handshakes.

A party's long-term **identity** is a single X25519 key pair. Thanks to
XEdDSA (:mod:`doubleratchet.xeddsa`) that one key does double duty: it
performs Diffie-Hellman *and* signs prekeys. This mirrors real Signal, where
an identity is exactly one 32-byte public key.

To start sessions while offline, a party uploads a **prekey bundle** to the
server ahead of time:

* one **signed prekey** (``spk``, X25519) with an XEdDSA signature under the
  identity key -- medium-lived, also reused as the responder's first ratchet
  key;
* a batch of **one-time prekeys** (``opk``, X25519) -- each used at most once;
* (PQXDH only) one **signed post-quantum prekey** (``pqspk``, a KEM key) with
  a signature, giving the handshake post-quantum protection.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from .. import xeddsa
from ..pq.kem import KEM, default_hybrid_kem


def _pub(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes_raw()


@dataclass
class IdentityKeyPair:
    """A party's long-term identity: one X25519 key that DHs and signs."""

    ik: X25519PrivateKey

    @classmethod
    def generate(cls) -> "IdentityKeyPair":
        return cls(X25519PrivateKey.generate())

    @property
    def public(self) -> bytes:
        return _pub(self.ik)

    def sign(self, message: bytes) -> bytes:
        """XEdDSA signature over ``message`` using the identity key."""
        return xeddsa.sign(self.ik.private_bytes_raw(), message)


@dataclass
class PreKeyRecord:
    """The private halves of the prekeys a responder keeps to answer with."""

    spk: X25519PrivateKey                       # signed prekey
    opks: dict = field(default_factory=dict)    # id -> X25519PrivateKey
    pqspk: tuple[bytes, bytes] | None = None    # (ek, dk) KEM keypair
    kem: KEM | None = None

    @property
    def spk_public(self) -> bytes:
        return _pub(self.spk)

    def opk_publics(self) -> dict:
        return {i: _pub(p) for i, p in self.opks.items()}


@dataclass(frozen=True)
class PreKeyBundle:
    """The public bundle an initiator fetches to start a session."""

    ik: bytes            # identity public key (DH + signature verification)
    spk: bytes
    spk_sig: bytes
    opk_id: int | None = None
    opk: bytes | None = None
    # PQXDH additions:
    pqspk: bytes | None = None       # KEM encapsulation (public) key
    pqspk_sig: bytes | None = None

    def to_bytes(self) -> bytes:
        import struct

        def fld(b: bytes | None) -> bytes:
            b = b or b""
            return struct.pack(">I", len(b)) + b

        opk_id = 0xFFFFFFFF if self.opk_id is None else self.opk_id
        return (
            fld(self.ik) + fld(self.spk) + fld(self.spk_sig)
            + struct.pack(">I", opk_id) + fld(self.opk)
            + fld(self.pqspk) + fld(self.pqspk_sig)
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "PreKeyBundle":
        import struct

        off = 0

        def fld() -> bytes:
            nonlocal off
            (n,) = struct.unpack(">I", raw[off : off + 4])
            off += 4
            v = raw[off : off + n]
            off += n
            return v

        ik, spk, spk_sig = fld(), fld(), fld()
        (opk_id,) = struct.unpack(">I", raw[off : off + 4])
        off += 4
        opk, pqspk, pqspk_sig = fld(), fld(), fld()
        return cls(
            ik=ik, spk=spk, spk_sig=spk_sig,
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
    with the identity's XEdDSA signature so an initiator can verify they
    really belong to this identity.
    """
    spk = X25519PrivateKey.generate()
    spk_pub = _pub(spk)
    spk_sig = identity.sign(spk_pub)

    opks_priv, opk_id, opk_pub = {}, None, None
    for i in range(num_one_time):
        opks_priv[i] = X25519PrivateKey.generate()
    if opks_priv:
        opk_id = 0
        opk_pub = _pub(opks_priv[0])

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
        ik=identity.public, spk=spk_pub, spk_sig=spk_sig,
        opk_id=opk_id, opk=opk_pub, pqspk=pqspk_pub, pqspk_sig=pqspk_sig,
    )
    return record, bundle


# small helpers used by both handshakes ------------------------------------

def load_x25519_pub(raw: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(raw)


def verify_signature(identity_pub: bytes, message: bytes, signature: bytes) -> None:
    """Raise if ``signature`` isn't a valid XEdDSA signature over ``message``."""
    if not xeddsa.verify(identity_pub, message, signature):
        raise ValueError("prekey signature verification failed")


def random_ephemeral() -> X25519PrivateKey:
    return X25519PrivateKey.generate()
