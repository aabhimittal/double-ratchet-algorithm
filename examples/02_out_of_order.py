"""Out-of-order and dropped messages.

Run: ``python examples/02_out_of_order.py``

Networks reorder and drop packets.  The Double Ratchet copes by deriving and
stashing the *message keys* of anything it skipped, so a late or
out-of-sequence packet still decrypts -- while every key stays single-use.
"""
import os

from doubleratchet import DoubleRatchet
from doubleratchet.crypto import generate_dh


def main() -> None:
    shared = os.urandom(32)
    bob_key = generate_dh()
    alice = DoubleRatchet.init_alice(shared, bob_key.public_key())
    bob = DoubleRatchet.init_bob(shared, bob_key)

    messages = [f"packet #{i}".encode() for i in range(6)]
    packets = [alice.encrypt(m) for m in messages]

    # The network delivers them shuffled, and #2 is lost entirely.
    delivery_order = [0, 3, 1, 5, 4]  # (#2 dropped)
    print("Alice sent packets 0..5; network delivers", delivery_order, "and drops #2\n")

    for i in delivery_order:
        header, ct = packets[i]
        print(f"deliver #{i}: {bob.decrypt(header, ct).decode()!r}   "
              f"(stashed skipped keys: {len(bob.skipped)})")

    print("\n#2 finally shows up late...")
    header, ct = packets[2]
    print(f"deliver #2: {bob.decrypt(header, ct).decode()!r}")


if __name__ == "__main__":
    main()
