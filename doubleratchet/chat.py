"""A high-level Session that ties the whole stack together.

This is the single object an application talks to. It hides the choreography:

    handshake (X3DH / PQXDH)  ->  seeds  ->  ratchet (Double / Triple)
                                              |
                                     encrypt/decrypt text & media

Usage::

    alice_id = new_identity()
    bob_id   = new_identity()
    bob_rec, bob_bundle = publish_prekeys(bob_id, post_quantum=True)

    alice, hello = Session.initiator(alice_id, bob_bundle, post_quantum=True)
    bob          = Session.responder(bob_id, bob_rec, hello, post_quantum=True)

    wire = alice.encrypt(b"hi bob")
    assert bob.decrypt(wire) == b"hi bob"

Every ciphertext is bound to the handshake's associated data (the two
identities), so a message can't be replayed into a different session.
"""
from __future__ import annotations

import struct

from .handshake import IdentityKeyPair, PreKeyBundle, PreKeyRecord
from .handshake import pqxdh, x3dh
from .handshake.x3dh import InitialMessage
from .media import MediaManifest, decrypt_media, encrypt_media
from .pq.kem import KEM, default_hybrid_kem
from .pq.triple_ratchet import PQHeader, TripleRatchet
from .ratchet import DoubleRatchet
from .header import Header


class Session:
    """One party's end of a conversation."""

    def __init__(self, ratchet, associated_data: bytes, post_quantum: bool) -> None:
        self._ratchet = ratchet
        self._ad = associated_data
        self.post_quantum = post_quantum

    # -- setup ---------------------------------------------------------------

    @classmethod
    def initiator(
        cls, identity: IdentityKeyPair, bundle: PreKeyBundle, *,
        post_quantum: bool = False, kem: KEM | None = None,
    ) -> tuple["Session", bytes]:
        """Start a session from a fetched prekey bundle.

        Returns the session and the *handshake bytes* to hand to the responder
        (out of band, or as the first packet).
        """
        if post_quantum:
            kem = kem or default_hybrid_kem()
            sk, ad, initial = pqxdh.initiate(identity, bundle, kem)
            ratchet = TripleRatchet.init_alice(
                sk, x3dh.keys.load_x25519_pub(bundle.spk), bundle.pqspk, kem=kem
            )
        else:
            sk, ad, initial = x3dh.initiate(identity, bundle)
            ratchet = DoubleRatchet.init_alice(sk, x3dh.keys.load_x25519_pub(bundle.spk))
        return cls(ratchet, ad, post_quantum), initial.to_bytes()

    @classmethod
    def responder(
        cls, identity: IdentityKeyPair, record: PreKeyRecord, handshake: bytes, *,
        post_quantum: bool = False, kem: KEM | None = None,
    ) -> "Session":
        """Complete the handshake as the responder, from the initiator's bytes."""
        initial = InitialMessage.from_bytes(handshake)
        if post_quantum:
            kem = kem or record.kem or default_hybrid_kem()
            sk, ad = pqxdh.respond(identity, record, initial, kem)
            ratchet = TripleRatchet.init_bob(sk, record.spk, record.pqspk, kem=kem)
        else:
            sk, ad = x3dh.respond(identity, record, initial)
            ratchet = DoubleRatchet.init_bob(sk, record.spk)
        return cls(ratchet, ad, post_quantum)

    # -- messaging -----------------------------------------------------------

    def encrypt(self, plaintext: bytes) -> bytes:
        header, ct = self._ratchet.encrypt(plaintext, self._ad)
        hb = header.to_bytes()
        return struct.pack(">H", len(hb)) + hb + ct

    def decrypt(self, wire: bytes) -> bytes:
        (hlen,) = struct.unpack(">H", wire[:2])
        hb, ct = wire[2 : 2 + hlen], wire[2 + hlen :]
        header = (PQHeader if self.post_quantum else Header).from_bytes(hb)
        return self._ratchet.decrypt(header, ct, self._ad)

    # -- media (attachment model) -------------------------------------------

    def send_media(self, data: bytes, *, mime: str, filename: str = "") -> tuple[bytes, bytes]:
        """Return ``(control_message, blob)``: send the control message over the
        session, upload the opaque blob anywhere."""
        manifest, blob = encrypt_media(data, mime=mime, filename=filename)
        return self.encrypt(manifest.to_bytes()), blob

    def receive_media(self, control_message: bytes, blob: bytes) -> tuple[MediaManifest, bytes]:
        manifest = MediaManifest.from_bytes(self.decrypt(control_message))
        return manifest, decrypt_media(manifest, blob)
