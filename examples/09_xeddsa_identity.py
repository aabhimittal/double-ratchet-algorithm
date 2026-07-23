"""One identity key that both does Diffie-Hellman and signs (XEdDSA).

Run: ``python examples/09_xeddsa_identity.py``

Before, an identity needed two keys (X25519 for DH, Ed25519 for signatures).
XEdDSA lets a single X25519 key do both, so an identity is exactly one
32-byte public key — the same one used for DH is used to verify signatures.
"""
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from doubleratchet import new_identity, xeddsa


def main() -> None:
    identity = new_identity()
    pub = identity.public                     # 32 bytes — the whole identity
    print(f"identity public key: {pub.hex()}  ({len(pub)} bytes)")

    # 1) It signs (XEdDSA).
    signed_prekey = X25519PrivateKey.generate().public_key().public_bytes_raw()
    signature = identity.sign(signed_prekey)
    print(f"signed a prekey → {len(signature)}-byte signature")
    print("verifies with the SAME public key:",
          xeddsa.verify(pub, signed_prekey, signature))

    # 2) The very same key also does Diffie-Hellman.
    peer = new_identity()
    ours = identity.ik.exchange(peer.ik.public_key())
    theirs = peer.ik.exchange(identity.ik.public_key())
    print("and performs DH (same key):", ours == theirs)

    # Tampering is caught.
    print("tampered prekey rejected:",
          not xeddsa.verify(pub, signed_prekey + b"!", signature))


if __name__ == "__main__":
    main()
