import os

import pytest

from doubleratchet.crypto import generate_dh
from doubleratchet.pq import (
    HybridKEM,
    MLKEM768KEM,
    TripleRatchet,
    X25519KEM,
    default_hybrid_kem,
)

KEMS = [X25519KEM(), HybridKEM(X25519KEM())]
try:
    MLKEM768KEM()
    KEMS += [MLKEM768KEM(), HybridKEM(X25519KEM(), MLKEM768KEM())]
    HAVE_MLKEM = True
except ImportError:
    HAVE_MLKEM = False


@pytest.mark.parametrize("kem", KEMS, ids=lambda k: k.name)
def test_kem_encaps_decaps(kem):
    ek, dk = kem.keygen()
    ss1, ct = kem.encaps(ek)
    ss2 = kem.decaps(dk, ct)
    assert ss1 == ss2 and len(ss1) >= 32


def triple_session(kem):
    shared = os.urandom(32)
    bob_dh = generate_dh()
    bob_kem = kem.keygen()
    alice = TripleRatchet.init_alice(shared, bob_dh.public_key(), bob_kem[0], kem=kem)
    bob = TripleRatchet.init_bob(shared, bob_dh, bob_kem, kem=kem)
    return alice, bob


@pytest.mark.parametrize("kem", KEMS, ids=lambda k: k.name)
def test_triple_ratchet_ping_pong(kem):
    alice, bob = triple_session(kem)
    for i in range(8):
        sender, receiver = (alice, bob) if i % 2 == 0 else (bob, alice)
        msg = f"pq message {i}".encode()
        hdr, ct = sender.encrypt(msg)
        assert receiver.decrypt(hdr, ct) == msg


@pytest.mark.parametrize("kem", KEMS, ids=lambda k: k.name)
def test_triple_ratchet_out_of_order(kem):
    alice, bob = triple_session(kem)
    packets = [alice.encrypt(f"m{i}".encode()) for i in range(5)]
    for i in [3, 0, 4, 1, 2]:
        hdr, ct = packets[i]
        assert bob.decrypt(hdr, ct) == f"m{i}".encode()


@pytest.mark.parametrize("kem", KEMS, ids=lambda k: k.name)
def test_triple_ratchet_failed_decrypt_rolls_back(kem):
    alice, bob = triple_session(kem)
    p0 = alice.encrypt(b"zero")
    p1 = alice.encrypt(b"one")
    hdr0, ct0 = p0
    with pytest.raises(Exception):
        bob.decrypt(hdr0, ct0[:-1] + bytes([ct0[-1] ^ 0x01]))
    assert bob.decrypt(*p0) == b"zero"
    assert bob.decrypt(*p1) == b"one"


def test_default_hybrid_kem_is_pq_when_available():
    kem = default_hybrid_kem()
    if HAVE_MLKEM:
        assert "ML-KEM" in kem.name
    ek, dk = kem.keygen()
    ss1, ct = kem.encaps(ek)
    assert kem.decaps(dk, ct) == ss1
