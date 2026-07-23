import hashlib
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from doubleratchet import xeddsa


def test_ed25519_group_ops_match_reference():
    # Deriving an Ed25519 public key from a seed exercises clamp + scalarmult +
    # base point + encoding; check it against pyca/cryptography's Ed25519.
    for _ in range(5):
        seed = os.urandom(32)
        h = hashlib.sha512(seed).digest()
        mine = xeddsa._encodepoint(xeddsa._scalarmult(xeddsa._B, xeddsa._clamp_scalar(h[:32])))
        ref = (
            Ed25519PrivateKey.from_private_bytes(seed)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        assert mine == ref


def test_sign_verify_roundtrip_with_x25519_key():
    # The KEY POINT: the same X25519 key that does DH also verifies signatures.
    for _ in range(15):
        sk = X25519PrivateKey.generate()
        priv = sk.private_bytes_raw()
        pub = sk.public_key().public_bytes_raw()  # this is the DH public key
        msg = os.urandom(os.urandom(1)[0])
        sig = xeddsa.sign(priv, msg)
        assert len(sig) == 64
        assert xeddsa.verify(pub, msg, sig)


def test_wrong_message_rejected():
    sk = X25519PrivateKey.generate()
    sig = xeddsa.sign(sk.private_bytes_raw(), b"hello")
    assert not xeddsa.verify(sk.public_key().public_bytes_raw(), b"hell0", sig)


def test_tampered_signature_rejected():
    sk = X25519PrivateKey.generate()
    pub = sk.public_key().public_bytes_raw()
    sig = bytearray(xeddsa.sign(sk.private_bytes_raw(), b"msg"))
    sig[40] ^= 0x01
    assert not xeddsa.verify(pub, b"msg", bytes(sig))


def test_wrong_key_rejected():
    a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    sig = xeddsa.sign(a.private_bytes_raw(), b"msg")
    assert not xeddsa.verify(b.public_key().public_bytes_raw(), b"msg", sig)


def test_malformed_signature_rejected():
    sk = X25519PrivateKey.generate()
    pub = sk.public_key().public_bytes_raw()
    assert not xeddsa.verify(pub, b"m", b"too short")
    # s >= L must be rejected
    assert not xeddsa.verify(pub, b"m", b"\x00" * 32 + b"\xff" * 32)


def test_deterministic_with_fixed_nonce():
    sk = X25519PrivateKey.generate().private_bytes_raw()
    s1 = xeddsa.sign(sk, b"x", nonce=b"\x00" * 64)
    s2 = xeddsa.sign(sk, b"x", nonce=b"\x00" * 64)
    assert s1 == s2
