"""X3DH: the Extended Triple Diffie-Hellman key agreement.

X3DH lets Alice start an encrypted session with Bob **while Bob is offline**,
using the prekey bundle he uploaded earlier.  It outputs the 32-byte shared
secret ``SK`` that seeds the Double Ratchet, and authenticates both parties'
identities.

The name comes from the (three or) four DH operations that are hashed
together::

    DH1 = DH(IK_A, SPK_B)     # binds Alice's identity to Bob's signed prekey
    DH2 = DH(EK_A, IK_B)      # binds Bob's identity to Alice's ephemeral
    DH3 = DH(EK_A, SPK_B)     # the core forward-secret exchange
    DH4 = DH(EK_A, OPK_B)     # one-time prekey, if available (extra FS)
    SK  = KDF(F || DH1 || DH2 || DH3 || DH4)

See https://signal.org/docs/specifications/x3dh/.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import keys
from .keys import IdentityKeyPair, PreKeyBundle, PreKeyRecord

_F = b"\xff" * 32  # domain-separation prefix (see the X3DH spec, §2.2)


@dataclass(frozen=True)
class InitialMessage:
    """What the initiator must send so the responder can derive the same SK."""

    ik_dh: bytes          # Alice's identity DH public key
    ik_sig: bytes         # Alice's identity signing public key
    ek: bytes             # Alice's ephemeral public key
    opk_id: int | None    # which of Bob's one-time prekeys was used
    kem_ct: bytes | None = None  # PQXDH ciphertext (unused in plain X3DH)

    _NO_OPK = 0xFFFFFFFF

    def to_bytes(self) -> bytes:
        opk = self._NO_OPK if self.opk_id is None else self.opk_id
        ct = self.kem_ct or b""
        return (
            self.ik_dh + self.ik_sig + self.ek
            + struct.pack(">I", opk)
            + struct.pack(">I", len(ct)) + ct
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "InitialMessage":
        ik_dh, ik_sig, ek = raw[0:32], raw[32:64], raw[64:96]
        (opk,) = struct.unpack(">I", raw[96:100])
        (ct_len,) = struct.unpack(">I", raw[100:104])
        ct = raw[104 : 104 + ct_len]
        return cls(
            ik_dh=ik_dh, ik_sig=ik_sig, ek=ek,
            opk_id=None if opk == cls._NO_OPK else opk,
            kem_ct=ct or None,
        )


def _kdf(ikm: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=SHA256(), length=32, salt=bytes(32), info=info).derive(_F + ikm)


def _associated_data(ik_a_dh, ik_a_sig, ik_b_dh, ik_b_sig) -> bytes:
    return ik_a_dh + ik_a_sig + ik_b_dh + ik_b_sig


def initiate(identity: IdentityKeyPair, bundle: PreKeyBundle) -> tuple[bytes, bytes, InitialMessage]:
    """Alice's side.  Returns ``(shared_key, associated_data, initial_message)``."""
    # 1. Authenticate Bob's signed prekey.
    keys.verify_signature(bundle.ik_sig, bundle.spk, bundle.spk_sig)

    spk_pub = keys.load_x25519_pub(bundle.spk)
    ik_b_dh = keys.load_x25519_pub(bundle.ik_dh)
    ek = keys.random_ephemeral()

    # 2. The DH ladder.
    dh1 = identity.ik_dh.exchange(spk_pub)
    dh2 = ek.exchange(ik_b_dh)
    dh3 = ek.exchange(spk_pub)
    ikm = dh1 + dh2 + dh3
    if bundle.opk is not None:
        ikm += ek.exchange(keys.load_x25519_pub(bundle.opk))

    sk = _kdf(ikm, b"X3DH")
    ad = _associated_data(identity.dh_public, identity.sig_public, bundle.ik_dh, bundle.ik_sig)
    msg = InitialMessage(
        ik_dh=identity.dh_public, ik_sig=identity.sig_public,
        ek=ek.public_key().public_bytes_raw(), opk_id=bundle.opk_id,
    )
    return sk, ad, msg


def respond(identity: IdentityKeyPair, record: PreKeyRecord, msg: InitialMessage) -> tuple[bytes, bytes]:
    """Bob's side.  Returns ``(shared_key, associated_data)`` -- must match Alice's."""
    ik_a_dh = keys.load_x25519_pub(msg.ik_dh)
    ek = keys.load_x25519_pub(msg.ek)

    # Same four DHs, roles swapped so the products are identical.
    dh1 = record.spk.exchange(ik_a_dh)
    dh2 = identity.ik_dh.exchange(ek)
    dh3 = record.spk.exchange(ek)
    ikm = dh1 + dh2 + dh3
    if msg.opk_id is not None:
        opk = record.opks.pop(msg.opk_id)   # one-time: consume it
        ikm += opk.exchange(ek)

    sk = _kdf(ikm, b"X3DH")
    ad = _associated_data(msg.ik_dh, msg.ik_sig, identity.dh_public, identity.sig_public)
    return sk, ad
