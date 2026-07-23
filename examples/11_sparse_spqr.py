"""The Sparse Post-Quantum Ratchet transport over a lossy link.

Run: ``python examples/11_sparse_spqr.py``

The classical Double Ratchet runs on every message; a post-quantum KEM ratchet
advances sparsely, its ciphertexts erasure-coded and spread across messages.
Here ~20% of packets are dropped, yet every delivered message decrypts and the
post-quantum secrets still get negotiated and mixed in.
"""
import os
import random

from doubleratchet.pq.sparse import SparsePQTransport


def main() -> None:
    random.seed(2)
    alice, bob = SparsePQTransport.pair(
        os.urandom(32), epoch_len=3, k=2, m=6, shards_per_msg=3
    )
    peers = {"alice": alice, "bob": bob}

    bob_ready = False
    turn = "alice"
    delivered = dropped = 0
    max_frame = 0

    for i in range(60):
        snd = "alice" if (turn == "alice" or not bob_ready) else "bob"
        rcv = "bob" if snd == "alice" else "alice"
        frame = peers[snd].encrypt(f"message {i} from {snd}".encode())
        max_frame = max(max_frame, len(frame))
        if random.random() < 0.2:
            dropped += 1
            continue
        assert peers[rcv].decrypt(frame) == f"message {i} from {snd}".encode()
        delivered += 1
        bob_ready = bob_ready or rcv == "bob"
        turn = "bob" if snd == "alice" else "alice"

    print(f"delivered {delivered} messages, dropped {dropped} (lossy link)")
    print(f"largest frame on the wire: {max_frame} bytes "
          "(a dense KEM header would be ~2,400+)")
    print(f"post-quantum epochs negotiated:  alice←bob {alice.recv_ack}, "
          f"bob←alice {bob.recv_ack}")
    print(f"post-quantum secrets now mixed:  alice {alice.send_committed}, "
          f"bob {bob.send_committed}")
    print("\nEvery delivered message decrypted despite packet loss.")


if __name__ == "__main__":
    main()
