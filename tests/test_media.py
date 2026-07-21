import os

import pytest

from doubleratchet import (
    DoubleRatchet,
    MediaManifest,
    decrypt_media,
    encrypt_media,
)
from doubleratchet.crypto import generate_dh


def session():
    shared = os.urandom(32)
    bob_k = generate_dh()
    return DoubleRatchet.init_alice(shared, bob_k.public_key()), DoubleRatchet.init_bob(shared, bob_k)


@pytest.mark.parametrize("size", [0, 1, 100, 64 * 1024, 200 * 1024])
def test_roundtrip_various_sizes(size):
    data = os.urandom(size)
    manifest, blob = encrypt_media(data, mime="application/octet-stream", chunk_size=64 * 1024)
    assert decrypt_media(manifest, blob) == data


def test_manifest_travels_over_ratchet():
    alice, bob = session()
    data = os.urandom(150_000)
    manifest, blob = encrypt_media(data, mime="image/png", filename="cat.png")

    # Only the tiny manifest goes through the ratchet; the blob goes via CDN.
    hdr, ct = alice.encrypt(manifest.to_bytes())
    received = MediaManifest.from_bytes(bob.decrypt(hdr, ct))

    assert received.mime == "image/png"
    assert received.filename == "cat.png"
    assert decrypt_media(received, blob) == data


def test_corrupted_chunk_detected():
    data = os.urandom(80_000)
    manifest, blob = encrypt_media(data, mime="video/mp4")
    corrupt = bytearray(blob)
    corrupt[len(corrupt) // 2] ^= 0x01
    with pytest.raises(Exception):
        decrypt_media(manifest, bytes(corrupt))


def test_truncation_detected():
    data = os.urandom(200_000)
    manifest, blob = encrypt_media(data, mime="application/pdf", chunk_size=64 * 1024)
    # Drop the last framed chunk: size/digest check must fail.
    forged = MediaManifest(
        key=manifest.key, mime=manifest.mime, filename=manifest.filename,
        size=manifest.size, chunk_size=manifest.chunk_size,
        chunks=manifest.chunks - 1, digest=manifest.digest,
    )
    with pytest.raises(Exception):
        decrypt_media(forged, blob)
