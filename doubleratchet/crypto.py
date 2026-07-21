"""Low-level cryptographic primitives for the Double Ratchet.

Everything the ratchet needs is expressed here in terms of four building
blocks, exactly as they appear in the Signal spec
(https://signal.org/docs/specifications/doubleratchet/):

* ``GENERATE_DH`` / ``DH``  -- an X25519 Diffie-Hellman group.
* ``kdf_rk``                -- the *root* KDF (HKDF-SHA256).
* ``kdf_ck``                -- the *chain* KDF (HMAC-SHA256).
* ``encrypt`` / ``decrypt`` -- an AEAD (AES-256-GCM) whose key is derived
                               from a single-use message key.

The functions are deliberately tiny and side-effect free so they can be
read top to bottom and unit-tested in isolation.
"""
from __future__ import annotations

import hmac
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --- Diffie-Hellman (the "asymmetric-key ratchet" group) --------------------


def generate_dh() -> X25519PrivateKey:
    """Return a fresh X25519 key pair (the private key exposes ``.public_key``)."""
    return X25519PrivateKey.generate()


def dh(private_key: X25519PrivateKey, public_key: X25519PublicKey) -> bytes:
    """The DH function: a 32-byte shared secret from our private + their public."""
    return private_key.exchange(public_key)


def pub_bytes(public_key: X25519PublicKey) -> bytes:
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
    )

    return public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def pub_from_bytes(raw: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(raw)


# --- Root ratchet: KDF_RK ---------------------------------------------------


def kdf_rk(root_key: bytes, dh_out: bytes, *, info: bytes = b"DoubleRatchet/root") -> tuple[bytes, bytes]:
    """Advance the root chain.

    ``HKDF`` is keyed by the current root key (as *salt*) and fed the fresh
    DH output (as *input keying material*).  The 64 bytes it produces are
    split into the next root key and a brand-new chain key.
    """
    out = HKDF(algorithm=SHA256(), length=64, salt=root_key, info=info).derive(dh_out)
    return out[:32], out[32:]


def kdf_rk_hybrid(
    root_key: bytes, dh_out: bytes, kem_secret: bytes, *, info: bytes = b"TripleRatchet/root"
) -> tuple[bytes, bytes]:
    """Root advance for the post-quantum hybrid ratchet.

    Identical to :func:`kdf_rk` but the input keying material is the
    *concatenation* of the classical DH output and a KEM shared secret, so
    the new root key stays secret as long as **either** primitive is
    unbroken (defence against "harvest now, decrypt later").
    """
    out = HKDF(algorithm=SHA256(), length=64, salt=root_key, info=info).derive(dh_out + kem_secret)
    return out[:32], out[32:]


# --- Symmetric ratchet: KDF_CK ----------------------------------------------

_CK_STEP = b"\x02"  # constant that derives the *next* chain key
_MK_STEP = b"\x01"  # constant that derives the *message* key


def kdf_ck(chain_key: bytes) -> tuple[bytes, bytes]:
    """Turn one chain key into (next_chain_key, message_key) via two HMACs."""
    next_ck = hmac.new(chain_key, _CK_STEP, sha256).digest()
    mk = hmac.new(chain_key, _MK_STEP, sha256).digest()
    return next_ck, mk


# --- AEAD: ENCRYPT / DECRYPT ------------------------------------------------


def _message_keys(mk: bytes) -> tuple[bytes, bytes]:
    """Expand a message key into an AES-256 key and a 96-bit nonce."""
    out = HKDF(
        algorithm=SHA256(), length=44, salt=bytes(32), info=b"DoubleRatchet/msg"
    ).derive(mk)
    return out[:32], out[32:44]  # key, nonce


def encrypt(mk: bytes, plaintext: bytes, associated_data: bytes) -> bytes:
    key, nonce = _message_keys(mk)
    return AESGCM(key).encrypt(nonce, plaintext, associated_data)


def decrypt(mk: bytes, ciphertext: bytes, associated_data: bytes) -> bytes:
    key, nonce = _message_keys(mk)
    return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
