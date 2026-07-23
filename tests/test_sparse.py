import os
import random

import pytest

from doubleratchet.pq.sparse import EpochNotReadyError, SparsePQTransport, _pq_mix


def lossy_run(seed, p_drop, steps=120, **cfg):
    """Realistic turn-based exchange (Bob only sends after he can) over a lossy link."""
    random.seed(seed)
    alice, bob = SparsePQTransport.pair(os.urandom(32), **cfg)
    peers = {"a": alice, "b": bob}
    bob_ready = False
    turn = "a"
    delivered = 0
    for i in range(steps):
        snd = "a" if (turn == "a" or not bob_ready) else "b"
        rcv = "b" if snd == "a" else "a"
        msg = f"{snd}{i}".encode()
        frame = peers[snd].encrypt(msg)
        if random.random() >= p_drop:
            assert peers[rcv].decrypt(frame) == msg   # correctness invariant
            delivered += 1
            bob_ready = bob_ready or rcv == "b"
            turn = "b" if snd == "a" else "a"
    return alice, bob, delivered


def test_pq_mix_helper():
    assert _pq_mix([]) == b""
    assert _pq_mix([b"a"]) != b""
    assert _pq_mix([b"a", b"b"]) == _pq_mix([b"a", b"b"])
    assert _pq_mix([b"a", b"b"]) != _pq_mix([b"b", b"a"])  # order matters


def test_no_loss_conversation_and_pq_engages():
    alice, bob, delivered = lossy_run(0, 0.0, epoch_len=3, k=4, m=3, shards_per_msg=2)
    assert delivered == 120
    # Post-quantum epochs were negotiated and are being mixed into the AEAD AD.
    assert alice.send_committed > 0 and bob.send_committed > 0
    assert alice.recv_ack > 0 and bob.recv_ack > 0


@pytest.mark.parametrize("seed", range(6))
def test_correctness_and_reconstruction_under_loss(seed):
    # High redundancy (any 2 of 8) so epochs survive ~25% frame loss.
    alice, bob, _ = lossy_run(seed, 0.25, epoch_len=3, k=2, m=6, shards_per_msg=3)
    assert alice.recv_ack > 0 and bob.recv_ack > 0


@pytest.mark.parametrize("seed", range(4))
def test_correctness_under_heavy_loss_even_if_pq_stalls(seed):
    # At 45% loss a KEM epoch may lose too many shards to rebuild (no retransmit),
    # which stalls the *post-quantum* ratchet — but every DELIVERED message must
    # still decrypt, because the classical Double Ratchet underneath is intact.
    lossy_run(seed, 0.45, epoch_len=4, k=4, m=3, shards_per_msg=2)


def test_epoch_reordered_ahead_of_shards_is_retryable():
    # If a level-tagged message is reordered ahead of its epoch's shards, decrypt
    # raises EpochNotReadyError WITHOUT mutating ratchet state, so a retry after
    # the shards arrive still works.
    alice, bob = SparsePQTransport.pair(os.urandom(32), epoch_len=3, k=4, m=3, shards_per_msg=2)
    # Warm up until Alice is committing a post-quantum epoch (level > 0).
    for _ in range(40):
        bob.decrypt(alice.encrypt(b"warm"))
        alice.decrypt(bob.encrypt(b"back"))
        if alice.send_committed > 0:
            break
    assert alice.send_committed > 0

    frame = alice.encrypt(b"tagged")            # carries level == alice.send_committed
    # Simulate the shards for that epoch not having arrived yet.
    saved_secrets, saved_ack = dict(bob.recv_secrets), bob.recv_ack
    nr_before = bob.dr.nr
    bob.recv_secrets.clear()
    bob.recv_ack = 0

    with pytest.raises(EpochNotReadyError):
        bob.decrypt(frame)
    assert bob.dr.nr == nr_before               # no ratchet state consumed

    # Shards "arrive" -> retry the same frame succeeds.
    bob.recv_secrets, bob.recv_ack = saved_secrets, saved_ack
    assert bob.decrypt(frame) == b"tagged"


def test_kem_ciphertext_is_never_sent_whole():
    # The whole point: a single message never carries the full KEM ciphertext.
    alice, bob = SparsePQTransport.pair(os.urandom(32), epoch_len=2, k=4, m=3, shards_per_msg=2)
    sizes = []
    for i in range(20):
        frame = alice.encrypt(b"x")
        bob.decrypt(frame)
        reply = bob.encrypt(b"y")
        alice.decrypt(reply)
        sizes.append(len(frame))
    # A dense header would be ~2 KB+; sparse frames stay small.
    assert max(sizes) < 1500
