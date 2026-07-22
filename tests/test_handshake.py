import pytest

from doubleratchet.handshake import new_identity, publish_prekeys
from doubleratchet.handshake import pqxdh, x3dh
from doubleratchet.handshake.x3dh import InitialMessage


def test_x3dh_agrees_on_shared_secret():
    alice, bob = new_identity(), new_identity()
    rec, bundle = publish_prekeys(bob)
    sk_a, ad_a, msg = x3dh.initiate(alice, bundle)
    sk_b, ad_b = x3dh.respond(bob, rec, msg)
    assert sk_a == sk_b and ad_a == ad_b
    assert len(sk_a) == 32


def test_x3dh_without_one_time_prekey():
    alice, bob = new_identity(), new_identity()
    rec, bundle = publish_prekeys(bob, num_one_time=0)
    assert bundle.opk is None
    sk_a, _, msg = x3dh.initiate(alice, bundle)
    sk_b, _ = x3dh.respond(bob, rec, msg)
    assert sk_a == sk_b


def test_one_time_prekey_is_consumed():
    alice, bob = new_identity(), new_identity()
    rec, bundle = publish_prekeys(bob, num_one_time=1)
    _, _, msg = x3dh.initiate(alice, bundle)
    x3dh.respond(bob, rec, msg)
    with pytest.raises(KeyError):        # the opk was popped; can't be reused
        x3dh.respond(bob, rec, msg)


def test_forged_signed_prekey_signature_rejected():
    alice, bob, mallory = new_identity(), new_identity(), new_identity()
    rec, bundle = publish_prekeys(bob)
    # Mallory re-signs Bob's prekey with her own identity.
    forged = type(bundle)(**{**bundle.__dict__, "spk_sig": mallory.sign(bundle.spk)})
    with pytest.raises(Exception):
        x3dh.initiate(alice, forged)


def test_pqxdh_agrees_and_is_post_quantum():
    alice, bob = new_identity(), new_identity()
    rec, bundle = publish_prekeys(bob, post_quantum=True)
    assert bundle.pqspk is not None
    sk_a, ad_a, msg = pqxdh.initiate(alice, bundle)
    sk_b, ad_b = pqxdh.respond(bob, rec, msg)
    assert sk_a == sk_b and ad_a == ad_b
    assert msg.kem_ct is not None


def test_pqxdh_requires_pq_prekey():
    alice, bob = new_identity(), new_identity()
    _, bundle = publish_prekeys(bob, post_quantum=False)
    with pytest.raises(ValueError):
        pqxdh.initiate(alice, bundle)


def test_initial_message_serialization_roundtrip():
    alice, bob = new_identity(), new_identity()
    rec, bundle = publish_prekeys(bob, post_quantum=True)
    _, _, msg = pqxdh.initiate(alice, bundle)
    back = InitialMessage.from_bytes(msg.to_bytes())
    assert back == msg


def test_bundle_serialization_roundtrip():
    _, bundle = publish_prekeys(new_identity(), post_quantum=True)
    from doubleratchet.handshake.keys import PreKeyBundle
    assert PreKeyBundle.from_bytes(bundle.to_bytes()) == bundle
