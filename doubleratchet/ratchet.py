"""The Double Ratchet state machine.

A :class:`DoubleRatchet` owns one party's view of a session.  Two ratchets
turn in lock-step:

* the **DH ratchet** advances whenever a new ratchet public key is seen,
  reseeding the root chain and giving the session *break-in recovery*
  (a.k.a. future secrecy);
* the **symmetric-key ratchet** advances on every message, giving each
  message its own key and *forward secrecy*.

Out-of-order and dropped messages are handled by stashing the message keys
of skipped messages (bounded by :data:`MAX_SKIP`).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import crypto
from .header import Header

MAX_SKIP = 1000  # refuse to derive more than this many skipped keys at once


@dataclass
class DoubleRatchet:
    # DH ratchet key pairs / public keys
    dhs: object                       # our current ratchet key pair (X25519PrivateKey)
    dhr: object | None = None         # their current ratchet public key
    # root and chain keys
    rk: bytes = b""                   # root key
    cks: bytes | None = None          # sending chain key
    ckr: bytes | None = None          # receiving chain key
    # message counters
    ns: int = 0                       # messages sent in current chain
    nr: int = 0                       # messages received in current chain
    pn: int = 0                       # messages sent in previous chain
    # skipped message keys: {(ratchet_pub, n): message_key}
    skipped: dict = field(default_factory=dict)

    # -- constructors --------------------------------------------------------

    @classmethod
    def init_alice(cls, shared_key: bytes, bob_dh_public) -> "DoubleRatchet":
        """The party that sends first.  Needs Bob's signed ratchet key."""
        dhs = crypto.generate_dh()
        rk, cks = crypto.kdf_rk(shared_key, crypto.dh(dhs, bob_dh_public))
        return cls(dhs=dhs, dhr=bob_dh_public, rk=rk, cks=cks)

    @classmethod
    def init_bob(cls, shared_key: bytes, bob_dh_keypair) -> "DoubleRatchet":
        """The party that receives first.  Publishes ``bob_dh_keypair``'s public half."""
        return cls(dhs=bob_dh_keypair, rk=shared_key)

    # -- public API ----------------------------------------------------------

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> tuple[Header, bytes]:
        self.cks, mk = crypto.kdf_ck(self.cks)
        header = Header.from_public(self.dhs.public_key(), self.pn, self.ns)
        self.ns += 1
        ct = crypto.encrypt(mk, plaintext, associated_data + header.to_bytes())
        return header, ct

    def decrypt(self, header: Header, ciphertext: bytes, associated_data: bytes = b"") -> bytes:
        # Decryption is transactional: the DH/symmetric ratchets mutate a lot of
        # state, but that state must only advance for an *authentic* message. We
        # snapshot first and roll back if the AEAD tag fails, so a corrupted or
        # forged packet can't poison the chain and drop later genuine messages.
        # (This is the Signal spec's "operate on a copy, restore on failure".)
        saved = (
            self.dhs, self.dhr, self.rk, self.cks, self.ckr,
            self.ns, self.nr, self.pn, dict(self.skipped),
        )
        try:
            return self._decrypt(header, ciphertext, associated_data)
        except Exception:
            (
                self.dhs, self.dhr, self.rk, self.cks, self.ckr,
                self.ns, self.nr, self.pn, self.skipped,
            ) = saved
            raise

    def _decrypt(self, header: Header, ciphertext: bytes, associated_data: bytes) -> bytes:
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

    def _try_skipped(self, header: Header, ciphertext: bytes, ad: bytes):
        key = (header.dh, header.n)
        mk = self.skipped.pop(key, None)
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

    def _dh_ratchet(self, header: Header) -> None:
        self.pn = self.ns
        self.ns = 0
        self.nr = 0
        self.dhr = header.public_key
        self.rk, self.ckr = crypto.kdf_rk(self.rk, crypto.dh(self.dhs, self.dhr))
        self.dhs = crypto.generate_dh()
        self.rk, self.cks = crypto.kdf_rk(self.rk, crypto.dh(self.dhs, self.dhr))
