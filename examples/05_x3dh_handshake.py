"""X3DH: start a session with an offline peer, no pre-shared secret.

Run: ``python examples/05_x3dh_handshake.py``

Bob uploads a prekey bundle once. Alice fetches it later and derives a shared
secret unilaterally; Bob reconstructs the same secret when he comes online and
reads Alice's first message. That secret then seeds the Double Ratchet.
"""
from doubleratchet import Session, new_identity, publish_prekeys


def main() -> None:
    # Long-term identities.
    alice_id = new_identity()
    bob_id = new_identity()

    # Bob publishes a bundle to the server and goes offline.
    bob_record, bob_bundle = publish_prekeys(bob_id, num_one_time=4)
    print("Bob published: identity + signed prekey + "
          f"{len(bob_record.opks)} one-time prekeys")

    # Alice fetches the bundle and starts a session (Bob still offline).
    alice, handshake = Session.initiator(alice_id, bob_bundle)
    print(f"Alice ran X3DH → {len(handshake)}-byte handshake, session ready")

    first = alice.encrypt(b"Hi Bob, this is our first message.")

    # Bob comes online, completes the handshake from Alice's message, reads it.
    bob = Session.responder(bob_id, bob_record, handshake)
    print("Bob decrypts:", bob.decrypt(first).decode())
    print("Bob replies; Alice reads:",
          alice.decrypt(bob.encrypt(b"Hi Alice, got it!")).decode())


if __name__ == "__main__":
    main()
