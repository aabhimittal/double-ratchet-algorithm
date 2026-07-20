"""Message headers.

Every ciphertext travels with a small plaintext header that tells the
receiver which ratchet key produced it and where the message sits in the
sending chain.  The header is also folded into the AEAD associated data so
it cannot be tampered with in transit.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from .crypto import pub_bytes, pub_from_bytes


@dataclass(frozen=True)
class Header:
    """Classical Double Ratchet header.

    Attributes:
        dh:  sender's current ratchet **public** key (raw 32 bytes).
        pn:  number of messages in the *previous* sending chain.
        n:   message number within the *current* sending chain.
    """

    dh: bytes  # raw X25519 public key
    pn: int
    n: int

    def to_bytes(self) -> bytes:
        return self.dh + struct.pack(">II", self.pn, self.n)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Header":
        dh, rest = data[:32], data[32:]
        pn, n = struct.unpack(">II", rest[:8])
        return cls(dh=dh, pn=pn, n=n)

    @property
    def public_key(self):
        return pub_from_bytes(self.dh)

    @staticmethod
    def from_public(public_key, pn: int, n: int) -> "Header":
        return Header(dh=pub_bytes(public_key), pn=pn, n=n)
