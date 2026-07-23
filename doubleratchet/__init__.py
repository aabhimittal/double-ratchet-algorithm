"""A readable, well-tested Double Ratchet with media and post-quantum extensions."""
from .header import Header
from .ratchet import DoubleRatchet, MAX_SKIP
from .media import (
    MediaManifest,
    encrypt_media,
    decrypt_media,
    encrypt_media_stream,
)
from . import xeddsa
from .chat import Session
from .handshake import (
    IdentityKeyPair,
    PreKeyBundle,
    PreKeyRecord,
    new_identity,
    publish_prekeys,
)

__all__ = [
    "DoubleRatchet",
    "Header",
    "MAX_SKIP",
    "MediaManifest",
    "encrypt_media",
    "decrypt_media",
    "encrypt_media_stream",
    "Session",
    "IdentityKeyPair",
    "PreKeyBundle",
    "PreKeyRecord",
    "new_identity",
    "publish_prekeys",
    "xeddsa",
]

__version__ = "0.3.0"
