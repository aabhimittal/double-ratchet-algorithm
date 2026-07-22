import os

import pytest

from doubleratchet import Session, new_identity, publish_prekeys


def establish(pq):
    alice_id, bob_id = new_identity(), new_identity()
    bob_rec, bob_bundle = publish_prekeys(bob_id, post_quantum=pq)
    alice, hello = Session.initiator(alice_id, bob_bundle, post_quantum=pq)
    bob = Session.responder(bob_id, bob_rec, hello, post_quantum=pq)
    return alice, bob


@pytest.mark.parametrize("pq", [False, True])
def test_bidirectional_conversation(pq):
    alice, bob = establish(pq)
    assert bob.decrypt(alice.encrypt(b"hi bob")) == b"hi bob"
    assert alice.decrypt(bob.encrypt(b"hey alice")) == b"hey alice"
    for i in range(6):
        a, b = (alice, bob) if i % 2 else (bob, alice)
        m = f"msg {i}".encode()
        assert b.decrypt(a.encrypt(m)) == m


@pytest.mark.parametrize("pq", [False, True])
def test_media_over_session(pq):
    alice, bob = establish(pq)
    data = os.urandom(300_000)
    ctrl, blob = alice.send_media(data, mime="audio/ogg", filename="vn.ogg")
    manifest, recovered = bob.receive_media(ctrl, blob)
    assert recovered == data and manifest.mime == "audio/ogg"


@pytest.mark.parametrize("pq", [False, True])
def test_tampered_wire_rejected(pq):
    alice, bob = establish(pq)
    wire = bytearray(alice.encrypt(b"secret"))
    wire[-1] ^= 0x01
    with pytest.raises(Exception):
        bob.decrypt(bytes(wire))


def test_cross_session_message_does_not_decrypt():
    alice, bob = establish(False)
    _, eve = establish(False)
    wire = alice.encrypt(b"for bob only")
    with pytest.raises(Exception):
        eve.decrypt(wire)
