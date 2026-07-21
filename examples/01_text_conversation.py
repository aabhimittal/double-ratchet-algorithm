"""A back-and-forth text conversation between Alice and Bob.

Run: ``python examples/01_text_conversation.py``

Watch the ratchet public key change every time the direction of the
conversation flips -- that is the DH ratchet turning and giving the session
its break-in recovery.
"""
import os

from doubleratchet import DoubleRatchet
from doubleratchet.crypto import generate_dh, pub_bytes


def main() -> None:
    # In a real app this shared secret comes from an X3DH handshake.
    shared_secret = os.urandom(32)
    bob_ratchet_key = generate_dh()

    alice = DoubleRatchet.init_alice(shared_secret, bob_ratchet_key.public_key())
    bob = DoubleRatchet.init_bob(shared_secret, bob_ratchet_key)

    script = [
        (alice, bob, "Hi Bob!"),
        (alice, bob, "Are we still on for tomorrow?"),
        (bob, alice, "Hey Alice -- yes, 10am works."),
        (alice, bob, "Perfect, see you then."),
        (bob, alice, "👍"),
    ]

    for sender, receiver, text in script:
        header, ct = sender.encrypt(text.encode())
        plain = receiver.decrypt(header, ct).decode()
        who = "Alice" if sender is alice else "Bob"
        print(f"{who:>5}: {plain}")
        print(f"        ratchet_pub={pub_bytes(sender.dhs.public_key()).hex()[:16]}…  "
              f"ct={ct.hex()[:24]}…")


if __name__ == "__main__":
    main()
