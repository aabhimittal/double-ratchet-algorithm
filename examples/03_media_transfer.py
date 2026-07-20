"""Sending an image (or any media) end-to-end encrypted.

Run: ``python examples/03_media_transfer.py``

The blob is encrypted once with a random media key and (in a real app)
uploaded to a CDN.  Only the small manifest -- which carries that key --
travels through the forward-secret ratchet.
"""
import os

from doubleratchet import DoubleRatchet, MediaManifest, decrypt_media, encrypt_media
from doubleratchet.crypto import generate_dh


def main() -> None:
    shared = os.urandom(32)
    bob_key = generate_dh()
    alice = DoubleRatchet.init_alice(shared, bob_key.public_key())
    bob = DoubleRatchet.init_bob(shared, bob_key)

    # Pretend this is a 1.5 MB photo.
    photo = os.urandom(1_500_000)
    manifest, blob = encrypt_media(photo, mime="image/jpeg", filename="beach.jpg")
    print(f"photo: {len(photo):,} bytes -> encrypted blob {len(blob):,} bytes "
          f"in {manifest.chunks} chunks")

    # 1) Upload `blob` to any untrusted store (it's opaque ciphertext).
    cdn = {"beach.jpg": blob}

    # 2) Send the manifest through the ratchet.
    header, ct = alice.encrypt(manifest.to_bytes())
    print(f"manifest sent over ratchet as {len(ct)} bytes of ciphertext")

    # --- Bob's side ---
    got = MediaManifest.from_bytes(bob.decrypt(header, ct))
    downloaded = cdn[got.filename]
    recovered = decrypt_media(got, downloaded)

    print(f"Bob received {got.mime} '{got.filename}' ({got.size:,} bytes)")
    print("integrity + content match:", recovered == photo)


if __name__ == "__main__":
    main()
