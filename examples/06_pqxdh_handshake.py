"""PQXDH: the same offline handshake, now post-quantum.

Run: ``python examples/06_pqxdh_handshake.py``

Bob's bundle now also carries a signed ML-KEM prekey. Alice encapsulates to it
and mixes the result into the shared secret, so even the *handshake* resists a
future quantum computer that recorded it. The session then runs on the
post-quantum triple ratchet.
"""
from doubleratchet import Session, new_identity, publish_prekeys


def main() -> None:
    alice_id = new_identity()
    bob_id = new_identity()

    bob_record, bob_bundle = publish_prekeys(bob_id, post_quantum=True)
    print(f"Bob's bundle includes a {len(bob_bundle.pqspk)}-byte post-quantum prekey")

    alice, handshake = Session.initiator(alice_id, bob_bundle, post_quantum=True)
    print(f"Alice ran PQXDH → {len(handshake)}-byte handshake "
          "(includes the KEM ciphertext)")

    bob = Session.responder(bob_id, bob_record, handshake, post_quantum=True)

    msg = bob.decrypt(alice.encrypt(b"Quantum-safe from the very first message."))
    print("Bob decrypts:", msg.decode())
    reply = alice.decrypt(bob.encrypt(b"And every reply rotates a fresh KEM key."))
    print("Alice decrypts:", reply.decode())


if __name__ == "__main__":
    main()
