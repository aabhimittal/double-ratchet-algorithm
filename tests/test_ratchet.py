import os

import pytest

from doubleratchet import DoubleRatchet
from doubleratchet.crypto import generate_dh


def new_session():
    """Simulate the post-X3DH state: a shared secret plus Bob's ratchet key."""
    shared = os.urandom(32)
    bob = generate_dh()
    alice = DoubleRatchet.init_alice(shared, bob.public_key())
    bob = DoubleRatchet.init_bob(shared, bob)
    return alice, bob


def test_single_message():
    alice, bob = new_session()
    hdr, ct = alice.encrypt(b"hello bob")
    assert bob.decrypt(hdr, ct) == b"hello bob"


def test_ping_pong_advances_dh_ratchet():
    alice, bob = new_session()
    for i in range(10):
        sender, receiver = (alice, bob) if i % 2 == 0 else (bob, alice)
        msg = f"message {i}".encode()
        hdr, ct = sender.encrypt(msg)
        assert receiver.decrypt(hdr, ct) == msg


def test_multiple_in_same_chain():
    alice, bob = new_session()
    msgs = [f"m{i}".encode() for i in range(5)]
    packets = [alice.encrypt(m) for m in msgs]
    for (hdr, ct), m in zip(packets, msgs):
        assert bob.decrypt(hdr, ct) == m


def test_out_of_order_within_chain():
    alice, bob = new_session()
    packets = [alice.encrypt(f"m{i}".encode()) for i in range(5)]
    # Deliver 4, 0, 2, 1, 3 -- skipped keys must be stashed and reused.
    for i in [4, 0, 2, 1, 3]:
        hdr, ct = packets[i]
        assert bob.decrypt(hdr, ct) == f"m{i}".encode()


def test_dropped_message_then_continue():
    alice, bob = new_session()
    p0 = alice.encrypt(b"zero")
    _p1 = alice.encrypt(b"one")   # dropped in transit
    p2 = alice.encrypt(b"two")
    assert bob.decrypt(*p0) == b"zero"
    assert bob.decrypt(*p2) == b"two"      # skips over the missing #1
    assert bob.decrypt(*_p1) == b"one"     # late arrival still decrypts


def test_associated_data_binding():
    alice, bob = new_session()
    hdr, ct = alice.encrypt(b"secret", associated_data=b"alice->bob")
    with pytest.raises(Exception):
        bob.decrypt(hdr, ct, associated_data=b"mallory->bob")


def test_tampered_ciphertext_rejected():
    alice, bob = new_session()
    hdr, ct = alice.encrypt(b"secret")
    tampered = ct[:-1] + bytes([ct[-1] ^ 0x01])
    with pytest.raises(Exception):
        bob.decrypt(hdr, tampered)


def test_failed_decrypt_does_not_poison_the_chain():
    # A corrupted/forged packet must not advance ratchet state: the genuine
    # message (and the rest of the chain) must still decrypt afterward.
    alice, bob = new_session()
    p0 = alice.encrypt(b"zero")
    p1 = alice.encrypt(b"one")

    hdr0, ct0 = p0
    forged = ct0[:-1] + bytes([ct0[-1] ^ 0x01])
    with pytest.raises(Exception):
        bob.decrypt(hdr0, forged)          # tag fails; state must roll back

    assert bob.decrypt(*p0) == b"zero"     # genuine #0 still works
    assert bob.decrypt(*p1) == b"one"      # and the chain is intact


def test_failed_decrypt_rolls_back_dh_ratchet():
    # A forged *new-chain* header must not trigger an irreversible DH ratchet.
    alice, bob = new_session()
    bob.decrypt(*alice.encrypt(b"warmup"))
    reply = bob.encrypt(b"hi")
    alice.decrypt(*reply)
    genuine = alice.encrypt(b"new chain msg")   # carries Alice's new ratchet key

    hdr, ct = genuine
    forged = ct[:-1] + bytes([ct[-1] ^ 0x01])
    with pytest.raises(Exception):
        bob.decrypt(hdr, forged)
    assert bob.decrypt(*genuine) == b"new chain msg"
