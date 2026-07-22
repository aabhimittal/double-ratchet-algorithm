"""The whole stack in one script: handshake → ratchet → text → media.

Run: ``python examples/08_full_session.py``

This is the programmatic version of ``dr-chat demo`` — the single
:class:`~doubleratchet.Session` API tying every layer together.
"""
import os

from doubleratchet import Session, new_identity, publish_prekeys


def main() -> None:
    alice_id, bob_id = new_identity(), new_identity()
    bob_record, bob_bundle = publish_prekeys(bob_id, post_quantum=True)

    # PQXDH handshake → post-quantum triple ratchet.
    alice, handshake = Session.initiator(alice_id, bob_bundle, post_quantum=True)
    bob = Session.responder(bob_id, bob_record, handshake, post_quantum=True)

    # Text, both directions.
    for sender, receiver, name, text in [
        (alice, bob, "alice", "hey bob 👋"),
        (bob, alice, "bob", "hi alice — post-quantum e2e 🔐"),
        (alice, bob, "alice", "let me send you a file"),
    ]:
        wire = sender.encrypt(text.encode())
        print(f"{name:>5}: {receiver.decrypt(wire).decode()}")

    # A file, end-to-end (blob would go to a CDN; key rides the ratchet).
    doc = os.urandom(250_000)
    control, blob = alice.send_media(doc, mime="application/pdf", filename="contract.pdf")
    manifest, recovered = bob.receive_media(control, blob)
    print(f"\nalice → bob: {manifest.mime} '{manifest.filename}' "
          f"({manifest.size:,} B), intact={recovered == doc}")


if __name__ == "__main__":
    main()
