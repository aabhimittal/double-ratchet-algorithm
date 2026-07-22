"""PQXDH: X3DH made post-quantum.

PQXDH is X3DH with one extra ingredient: the initiator also **encapsulates**
to a signed post-quantum KEM prekey the responder published, and mixes that
shared secret into ``SK``.  So even the *session setup* -- not just the
ongoing ratchet -- is safe against a future quantum computer that records
today's handshake ("harvest now, decrypt later").

    SK = KDF(F || DH1 || DH2 || DH3 || DH4 || SS_pq)

The KEM ciphertext travels in the initial message alongside Alice's
ephemeral key.  This is exactly the addition Signal shipped as PQXDH.
See https://signal.org/docs/specifications/pqxdh/.
"""
from __future__ import annotations

from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..pq.kem import KEM, default_hybrid_kem
from . import keys
from .keys import IdentityKeyPair, PreKeyBundle, PreKeyRecord
from .x3dh import InitialMessage, _F, _associated_data


def _kdf(ikm: bytes) -> bytes:
    return HKDF(algorithm=SHA256(), length=32, salt=bytes(32), info=b"PQXDH").derive(_F + ikm)


def initiate(
    identity: IdentityKeyPair, bundle: PreKeyBundle, kem: KEM | None = None
) -> tuple[bytes, bytes, InitialMessage]:
    """Alice's side of PQXDH.  Requires a bundle with a post-quantum prekey."""
    if bundle.pqspk is None:
        raise ValueError("bundle has no post-quantum prekey; use plain X3DH")
    kem = kem or default_hybrid_kem()

    keys.verify_signature(bundle.ik_sig, bundle.spk, bundle.spk_sig)
    keys.verify_signature(bundle.ik_sig, bundle.pqspk, bundle.pqspk_sig)

    spk_pub = keys.load_x25519_pub(bundle.spk)
    ik_b_dh = keys.load_x25519_pub(bundle.ik_dh)
    ek = keys.random_ephemeral()

    dh1 = identity.ik_dh.exchange(spk_pub)
    dh2 = ek.exchange(ik_b_dh)
    dh3 = ek.exchange(spk_pub)
    ikm = dh1 + dh2 + dh3
    if bundle.opk is not None:
        ikm += ek.exchange(keys.load_x25519_pub(bundle.opk))

    # The post-quantum contribution.
    kem_ss, kem_ct = kem.encaps(bundle.pqspk)
    ikm += kem_ss

    sk = _kdf(ikm)
    ad = _associated_data(identity.dh_public, identity.sig_public, bundle.ik_dh, bundle.ik_sig)
    msg = InitialMessage(
        ik_dh=identity.dh_public, ik_sig=identity.sig_public,
        ek=ek.public_key().public_bytes_raw(), opk_id=bundle.opk_id, kem_ct=kem_ct,
    )
    return sk, ad, msg


def respond(
    identity: IdentityKeyPair, record: PreKeyRecord, msg: InitialMessage, kem: KEM | None = None
) -> tuple[bytes, bytes]:
    """Bob's side of PQXDH."""
    if record.pqspk is None or msg.kem_ct is None:
        raise ValueError("missing post-quantum prekey material")
    kem = kem or record.kem or default_hybrid_kem()

    ik_a_dh = keys.load_x25519_pub(msg.ik_dh)
    ek = keys.load_x25519_pub(msg.ek)

    dh1 = record.spk.exchange(ik_a_dh)
    dh2 = identity.ik_dh.exchange(ek)
    dh3 = record.spk.exchange(ek)
    ikm = dh1 + dh2 + dh3
    if msg.opk_id is not None:
        ikm += record.opks.pop(msg.opk_id).exchange(ek)

    kem_ss = kem.decaps(record.pqspk[1], msg.kem_ct)
    ikm += kem_ss

    sk = _kdf(ikm)
    ad = _associated_data(msg.ik_dh, msg.ik_sig, identity.dh_public, identity.sig_public)
    return sk, ad
