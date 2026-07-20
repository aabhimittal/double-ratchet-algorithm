"""Key Encapsulation Mechanisms (KEMs) for the post-quantum ratchet.

A KEM is the post-quantum analogue of Diffie-Hellman.  Instead of two
public keys combining into a shared secret, the sender *encapsulates* a
fresh secret to the receiver's public key, producing a ciphertext the
receiver *decapsulates*::

    ek, dk      = KEM.keygen()          # receiver
    ss, ct      = KEM.encaps(ek)        # sender
    ss          = KEM.decaps(dk, ct)    # receiver, same ss

Three interchangeable backends are provided:

* :class:`X25519KEM`   -- classical, always available (DH dressed as a KEM).
* :class:`MLKEM768KEM` -- NIST FIPS-203 ML-KEM (Kyber), if ``kyber-py`` is
  installed.
* :class:`HybridKEM`   -- runs several KEMs and mixes their secrets, so the
  result is secure if **any** component is.  This is what the triple ratchet
  uses by default: classical + post-quantum.
"""
from __future__ import annotations

import os
import struct
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class KEM(Protocol):
    name: str

    def keygen(self) -> tuple[bytes, bytes]: ...
    def encaps(self, ek: bytes) -> tuple[bytes, bytes]: ...
    def decaps(self, dk: bytes, ct: bytes) -> bytes: ...


class X25519KEM:
    """A KEM built from X25519: encapsulation == an ephemeral DH."""

    name = "X25519"

    def keygen(self) -> tuple[bytes, bytes]:
        sk = X25519PrivateKey.generate()
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PrivateFormat, PublicFormat, NoEncryption,
        )
        ek = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        dk = sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        return ek, dk

    def encaps(self, ek: bytes) -> tuple[bytes, bytes]:
        eph = X25519PrivateKey.generate()
        ss = eph.exchange(X25519PublicKey.from_public_bytes(ek))
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        ct = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return ss, ct

    def decaps(self, dk: bytes, ct: bytes) -> bytes:
        sk = X25519PrivateKey.from_private_bytes(dk)
        return sk.exchange(X25519PublicKey.from_public_bytes(ct))


class MLKEM768KEM:
    """FIPS-203 ML-KEM-768 via the pure-Python ``kyber-py`` package."""

    name = "ML-KEM-768"

    def __init__(self) -> None:
        try:
            from kyber_py.ml_kem import ML_KEM_768
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "ML-KEM needs the 'kyber-py' package -- `pip install kyber-py`"
            ) from exc
        self._kem = ML_KEM_768

    def keygen(self) -> tuple[bytes, bytes]:
        ek, dk = self._kem.keygen()
        return bytes(ek), bytes(dk)

    def encaps(self, ek: bytes) -> tuple[bytes, bytes]:
        ss, ct = self._kem.encaps(ek)
        return bytes(ss), bytes(ct)

    def decaps(self, dk: bytes, ct: bytes) -> bytes:
        return bytes(self._kem.decaps(dk, ct))


class HybridKEM:
    """Combine several KEMs; the shared secret is safe if any one is.

    Keys and ciphertexts are simply the length-prefixed concatenation of the
    components, and the shared secret is ``HKDF(ss_1 || ss_2 || ...)``.
    """

    def __init__(self, *kems: KEM) -> None:
        if not kems:
            raise ValueError("HybridKEM needs at least one component KEM")
        self.kems = kems
        self.name = "+".join(k.name for k in kems)

    @staticmethod
    def _pack(parts: list[bytes]) -> bytes:
        return b"".join(struct.pack(">I", len(p)) + p for p in parts)

    @staticmethod
    def _unpack(blob: bytes, count: int) -> list[bytes]:
        parts, off = [], 0
        for _ in range(count):
            (n,) = struct.unpack(">I", blob[off : off + 4])
            off += 4
            parts.append(blob[off : off + n])
            off += n
        return parts

    def _combine(self, secrets: list[bytes]) -> bytes:
        return HKDF(
            algorithm=SHA256(), length=32, salt=bytes(32),
            info=b"TripleRatchet/hybrid-kem",
        ).derive(self._pack(secrets))

    def keygen(self) -> tuple[bytes, bytes]:
        eks, dks = [], []
        for k in self.kems:
            ek, dk = k.keygen()
            eks.append(ek)
            dks.append(dk)
        return self._pack(eks), self._pack(dks)

    def encaps(self, ek: bytes) -> tuple[bytes, bytes]:
        eks = self._unpack(ek, len(self.kems))
        secrets, cts = [], []
        for k, e in zip(self.kems, eks):
            ss, ct = k.encaps(e)
            secrets.append(ss)
            cts.append(ct)
        return self._combine(secrets), self._pack(cts)

    def decaps(self, dk: bytes, ct: bytes) -> bytes:
        dks = self._unpack(dk, len(self.kems))
        cts = self._unpack(ct, len(self.kems))
        secrets = [k.decaps(d, c) for k, d, c in zip(self.kems, dks, cts)]
        return self._combine(secrets)


def default_hybrid_kem() -> KEM:
    """Classical X25519 + ML-KEM-768 if available, else X25519 alone."""
    try:
        return HybridKEM(X25519KEM(), MLKEM768KEM())
    except ImportError:  # pragma: no cover
        return HybridKEM(X25519KEM())
