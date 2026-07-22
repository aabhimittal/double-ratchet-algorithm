"""SPQR erasure-coding transport: survive packet loss on big KEM ciphertexts.

Run: ``python examples/07_erasure_transport.py``

A post-quantum KEM ciphertext is ~1 KB — too big for one comfortable packet,
and fatal to the ratchet if that packet is dropped. Reed-Solomon coding spreads
it across many small shards so that *any* sufficient subset rebuilds it.
"""
import os

from doubleratchet.pq import reassemble, shard


def main() -> None:
    kem_ciphertext = os.urandom(1088)  # size of an ML-KEM-768 ciphertext
    k, m = 6, 4                        # 6 data + 4 parity = 10 shards; need any 6

    shards = shard(kem_ciphertext, k=k, m=m, msg_id=1)
    shard_bytes = len(shards[0].to_bytes())
    print(f"{len(kem_ciphertext)}-byte ciphertext → {len(shards)} shards "
          f"of ~{shard_bytes} bytes (need any {k})")

    # Simulate a lossy network dropping 4 of the 10 packets.
    dropped = {1, 3, 6, 8}
    survivors = [s for s in shards if s.index not in dropped]
    print(f"network dropped shards {sorted(dropped)}; "
          f"{len(survivors)} arrived")

    rebuilt = reassemble(survivors)
    print("reconstructed ciphertext matches original:", rebuilt == kem_ciphertext)

    # Losing one too many (only k-1 left) is unrecoverable — as designed.
    too_few = survivors[: k - 1]
    try:
        reassemble(too_few)
    except ValueError as exc:
        print(f"with only {k - 1} shards: {exc}")


if __name__ == "__main__":
    main()
