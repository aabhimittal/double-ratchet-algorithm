"""All-media-types extension.

The Double Ratchet is happiest with small payloads: every message key is
single-use, and skipped-key storage grows with message count.  Shipping a
40 MB video *as* a ratchet message is therefore a bad idea.

Real messengers solve this the way this module does:

1.  The media blob is encrypted **once** with a fresh random *media key*
    using a chunked AEAD (so it can be streamed and range-fetched, and so a
    single corrupt chunk fails loudly instead of poisoning the whole file).
2.  Only a tiny :class:`MediaManifest` -- the media key, content type, size
    and a whole-file digest -- travels through the ratchet as an ordinary
    (forward-secret) text message.
3.  The (already encrypted) blob is uploaded to any dumb blob store / CDN.

This keeps the ratchet fast while giving images, audio, video, documents --
*any* byte stream -- the same end-to-end guarantees as text.
"""
from __future__ import annotations

import json
import os
import struct
from dataclasses import asdict, dataclass
from hashlib import sha256

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DEFAULT_CHUNK = 64 * 1024  # 64 KiB plaintext per chunk


@dataclass(frozen=True)
class MediaManifest:
    """The small, ratchet-carried descriptor of an encrypted blob."""

    key: bytes          # 32-byte media key (secret)
    mime: str           # e.g. "image/png", "video/mp4", "application/pdf"
    filename: str
    size: int           # plaintext length in bytes
    chunk_size: int
    chunks: int         # number of AEAD chunks in the blob
    digest: bytes       # SHA-256 of the *plaintext* (end-to-end integrity)

    def to_bytes(self) -> bytes:
        d = asdict(self)
        d["key"] = self.key.hex()
        d["digest"] = self.digest.hex()
        return json.dumps(d, separators=(",", ":")).encode()

    @classmethod
    def from_bytes(cls, raw: bytes) -> "MediaManifest":
        d = json.loads(raw.decode())
        d["key"] = bytes.fromhex(d["key"])
        d["digest"] = bytes.fromhex(d["digest"])
        return cls(**d)


def _chunk_key_nonce(media_key: bytes, index: int) -> tuple[bytes, bytes]:
    out = HKDF(
        algorithm=SHA256(), length=44, salt=bytes(32),
        info=b"DoubleRatchet/media" + struct.pack(">I", index),
    ).derive(media_key)
    return out[:32], out[32:44]


def _chunk_ad(index: int, total: int) -> bytes:
    # Binding index and total into the AEAD stops reordering and truncation.
    return struct.pack(">II", index, total)


def encrypt_media(
    data: bytes, *, mime: str, filename: str = "", chunk_size: int = DEFAULT_CHUNK
) -> tuple[MediaManifest, bytes]:
    """Encrypt ``data`` into a blob and return (manifest, encrypted_blob)."""
    media_key = os.urandom(32)
    plain_chunks = [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)] or [b""]
    total = len(plain_chunks)

    blob = bytearray()
    for index, pc in enumerate(plain_chunks):
        key, nonce = _chunk_key_nonce(media_key, index)
        ct = AESGCM(key).encrypt(nonce, pc, _chunk_ad(index, total))
        blob += struct.pack(">I", len(ct)) + ct

    manifest = MediaManifest(
        key=media_key, mime=mime, filename=filename, size=len(data),
        chunk_size=chunk_size, chunks=total, digest=sha256(data).digest(),
    )
    return manifest, bytes(blob)


def decrypt_media(manifest: MediaManifest, blob: bytes) -> bytes:
    """Decrypt and integrity-check a blob against its manifest."""
    out = bytearray()
    offset = 0
    for index in range(manifest.chunks):
        (clen,) = struct.unpack(">I", blob[offset : offset + 4])
        offset += 4
        ct = blob[offset : offset + clen]
        offset += clen
        key, nonce = _chunk_key_nonce(manifest.key, index)
        out += AESGCM(key).decrypt(nonce, ct, _chunk_ad(index, manifest.chunks))

    if len(out) != manifest.size or sha256(out).digest() != manifest.digest:
        raise ValueError("media integrity check failed")
    return bytes(out)


def encrypt_media_stream(chunks, *, media_key: bytes, total: int):
    """Streaming encryptor: yield encrypted framed chunks lazily.

    ``chunks`` is any iterable of plaintext byte chunks; ``total`` is how many
    there will be (needed to bind against truncation).  Use when the media is
    too large to hold in memory.
    """
    for index, pc in enumerate(chunks):
        key, nonce = _chunk_key_nonce(media_key, index)
        ct = AESGCM(key).encrypt(nonce, pc, _chunk_ad(index, total))
        yield struct.pack(">I", len(ct)) + ct
