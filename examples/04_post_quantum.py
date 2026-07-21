"""The post-quantum hybrid ("triple") ratchet in action.

Run: ``python examples/04_post_quantum.py``

Every ratchet step mixes a classical X25519 secret with a fresh ML-KEM
shared secret, so an adversary recording this traffic today cannot decrypt
it later with a quantum computer ("harvest now, decrypt later").
"""
import os

from doubleratchet.crypto import generate_dh
from doubleratchet.pq import TripleRatchet, default_hybrid_kem


def main() -> None:
    kem = default_hybrid_kem()
    print(f"KEM in use: {kem.name}\n")

    shared = os.urandom(32)
    bob_dh = generate_dh()
    bob_kem = kem.keygen()

    alice = TripleRatchet.init_alice(shared, bob_dh.public_key(), bob_kem[0], kem=kem)
    bob = TripleRatchet.init_bob(shared, bob_dh, bob_kem, kem=kem)

    script = [
        (alice, bob, "Post-quantum hello!"),
        (bob, alice, "Received -- classical + ML-KEM secret mixed in."),
        (alice, bob, "Each reply rotates a fresh KEM key too."),
        (bob, alice, "So the PQ entropy keeps flowing, not just at setup."),
    ]

    for sender, receiver, text in script:
        header, ct = sender.encrypt(text.encode())
        plain = receiver.decrypt(header, ct).decode()
        who = "Alice" if sender is alice else "Bob"
        print(f"{who:>5}: {plain}")
        print(f"        header size ≈ {len(header.to_bytes()):,} bytes "
              f"(KEM ek {len(header.kem_ek)} + ct {len(header.kem_ct)})")


if __name__ == "__main__":
    main()
