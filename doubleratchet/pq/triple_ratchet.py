"""Post-quantum hybrid ratchet (an SPQR-style "triple ratchet").

Signal's Double Ratchet gets its future secrecy from a *Diffie-Hellman*
ratchet, and X25519 falls to a quantum computer.  Signal's answer, shipped
in 2025, is the **Sparse Post-Quantum Ratchet (SPQR)**: a third ratchet,
driven by a post-quantum KEM (ML-KEM), braided into the existing two so the
session's root key depends on *both* a classical and a post-quantum secret.
That defeats "harvest now, decrypt later": an attacker recording today's
traffic still can't read it once large quantum computers arrive.

This module implements that idea in the clearest possible form.  Every DH
ratchet step is accompanied by a **fresh KEM encapsulation**, and the root
KDF mixes the DH output with the KEM shared secret
(:func:`~doubleratchet.crypto.kdf_rk_hybrid`).  Each party rotates *both* an
X25519 key and a KEM key pair on every step, so the KEM contributes new
entropy continuously -- not just once at session setup.

The full SPQR wire format additionally erasure-codes each large KEM
ciphertext across several messages so a single lost packet doesn't stall the
ratchet; that transport optimisation is documented in ``docs/spqr.md`` and
deliberately left out here to keep the cryptographic core legible.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .. import crypto
from .kem import KEM, default_hybrid_kem

MAX_SKIP = 1000


@dataclass(frozen=True)
class PQHeader:
    """Header for the hybrid ratchet: classical + KEM public material."""

    dh: bytes       # sender's X25519 ratchet public key (raw)
    kem_ek: bytes   # sender's *new* KEM encapsulation (public) key
    kem_ct: bytes   # KEM ciphertext encapsulated to the receiver's current ek
    pn: int
    n: int

    def to_bytes(self) -> bytes:
        return (
            struct.pack(">I", len(self.dh)) + self.dh
            + struct.pack(">I", len(self.kem_ek)) + self.kem_ek
            + struct.pack(">I", len(self.kem_ct)) + self.kem_ct
            + struct.pack(">II", self.pn, self.n)
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "PQHeader":
        off = 0
        fields = []
        for _ in range(3):
            (ln,) = struct.unpack(">I", data[off : off + 4])
            off += 4
            fields.append(data[off : off + ln])
            off += ln
        pn, n = struct.unpack(">II", data[off : off + 8])
        return cls(dh=fields[0], kem_ek=fields[1], kem_ct=fields[2], pn=pn, n=n)


@dataclass
class TripleRatchet:
    kem: KEM
    dhs: object                       # X25519 key pair
    kem_s: tuple[bytes, bytes]        # our KEM (ek, dk)
    dhr: object | None = None         # their X25519 public key
    kem_r: bytes | None = None        # their KEM ek
    rk: bytes = b""
    cks: bytes | None = None
    ckr: bytes | None = None
    ns: int = 0
    nr: int = 0
    pn: int = 0
    pending_ct: bytes = b""           # KEM ct to advertise for our sending chain
    skipped: dict = field(default_factory=dict)

    # -- constructors --------------------------------------------------------

    @classmethod
    def init_alice(cls, shared_key: bytes, bob_dh_public, bob_kem_ek: bytes, kem: KEM | None = None):
        kem = kem or default_hybrid_kem()
        dhs = crypto.generate_dh()
        kem_s = kem.keygen()
        kem_ss, ct = kem.encaps(bob_kem_ek)
        rk, cks = crypto.kdf_rk_hybrid(shared_key, crypto.dh(dhs, bob_dh_public), kem_ss)
        return cls(kem=kem, dhs=dhs, kem_s=kem_s, dhr=bob_dh_public,
                   kem_r=bob_kem_ek, rk=rk, cks=cks, pending_ct=ct)

    @classmethod
    def init_bob(cls, shared_key: bytes, bob_dh_keypair, bob_kem_keypair: tuple[bytes, bytes],
                 kem: KEM | None = None):
        kem = kem or default_hybrid_kem()
        return cls(kem=kem, dhs=bob_dh_keypair, kem_s=bob_kem_keypair, rk=shared_key)

    # -- public API ----------------------------------------------------------

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> tuple[PQHeader, bytes]:
        self.cks, mk = crypto.kdf_ck(self.cks)
        header = PQHeader(
            dh=crypto.pub_bytes(self.dhs.public_key()),
            kem_ek=self.kem_s[0], kem_ct=self.pending_ct, pn=self.pn, n=self.ns,
        )
        self.ns += 1
        ct = crypto.encrypt(mk, plaintext, associated_data + header.to_bytes())
        return header, ct

    def decrypt(self, header: PQHeader, ciphertext: bytes, associated_data: bytes = b"") -> bytes:
        # Transactional: snapshot and roll back if the AEAD tag fails, so a
        # corrupted/forged packet never advances the ratchet (see the note in
        # DoubleRatchet.decrypt). The KEM key pairs rotate here too, so they are
        # part of the snapshot.
        saved = (
            self.dhs, self.kem_s, self.dhr, self.kem_r, self.rk, self.cks, self.ckr,
            self.ns, self.nr, self.pn, self.pending_ct, dict(self.skipped),
        )
        try:
            return self._decrypt(header, ciphertext, associated_data)
        except Exception:
            (
                self.dhs, self.kem_s, self.dhr, self.kem_r, self.rk, self.cks, self.ckr,
                self.ns, self.nr, self.pn, self.pending_ct, self.skipped,
            ) = saved
            raise

    def _decrypt(self, header: PQHeader, ciphertext: bytes, associated_data: bytes) -> bytes:
        ad = associated_data + header.to_bytes()

        pt = self._try_skipped(header, ciphertext, ad)
        if pt is not None:
            return pt

        if self.dhr is None or header.dh != crypto.pub_bytes(self.dhr):
            self._skip(header.pn)
            self._dh_ratchet(header)

        self._skip(header.n)
        self.ckr, mk = crypto.kdf_ck(self.ckr)
        self.nr += 1
        return crypto.decrypt(mk, ciphertext, ad)

    # -- internals -----------------------------------------------------------

    def _try_skipped(self, header: PQHeader, ciphertext: bytes, ad: bytes):
        mk = self.skipped.pop((header.dh, header.n), None)
        if mk is None:
            return None
        return crypto.decrypt(mk, ciphertext, ad)

    def _skip(self, until: int) -> None:
        if self.ckr is None:
            return
        if self.nr + MAX_SKIP < until:
            raise ValueError("too many skipped messages")
        while self.nr < until:
            self.ckr, mk = crypto.kdf_ck(self.ckr)
            self.skipped[(crypto.pub_bytes(self.dhr), self.nr)] = mk
            self.nr += 1

    def _dh_ratchet(self, header: PQHeader) -> None:
        self.pn = self.ns
        self.ns = 0
        self.nr = 0
        self.dhr = crypto.pub_from_bytes(header.dh)
        self.kem_r = header.kem_ek

        # Receiving chain: decapsulate the ct the peer sent to *our* old ek,
        # and mix it with the classical DH output.
        kem_ss_recv = self.kem.decaps(self.kem_s[1], header.kem_ct)
        self.rk, self.ckr = crypto.kdf_rk_hybrid(
            self.rk, crypto.dh(self.dhs, self.dhr), kem_ss_recv
        )

        # Sending chain: rotate both key pairs, encapsulate fresh entropy to
        # the peer's new ek, and stash the ct to advertise in our headers.
        self.dhs = crypto.generate_dh()
        self.kem_s = self.kem.keygen()
        kem_ss_send, ct = self.kem.encaps(self.kem_r)
        self.pending_ct = ct
        self.rk, self.cks = crypto.kdf_rk_hybrid(
            self.rk, crypto.dh(self.dhs, self.dhr), kem_ss_send
        )
