"""Persist an identity + prekey record to disk so the CLI can act asynchronously.

The whole point of X3DH is that you can register today and receive a message
tomorrow -- which means the responder's private keys have to outlive a single
process. This stores them as a JSON keyfile (hex-encoded). It holds secret
key material, so in a real app it would be encrypted at rest; here it is
plaintext for legibility.
"""
from __future__ import annotations

import json
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .handshake.keys import IdentityKeyPair, PreKeyRecord
from .pq.kem import default_hybrid_kem


def save(path: str, identity: IdentityKeyPair, record: PreKeyRecord, *, post_quantum: bool) -> None:
    data = {
        "ik": identity.ik.private_bytes_raw().hex(),
        "spk": record.spk.private_bytes_raw().hex(),
        "opks": {str(i): p.private_bytes_raw().hex() for i, p in record.opks.items()},
        "pqspk": [record.pqspk[0].hex(), record.pqspk[1].hex()] if record.pqspk else None,
        "pq": post_quantum,
    }
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f)


def load(path: str) -> tuple[IdentityKeyPair, PreKeyRecord, bool]:
    with open(path) as f:
        data = json.load(f)

    identity = IdentityKeyPair(X25519PrivateKey.from_private_bytes(bytes.fromhex(data["ik"])))
    record = PreKeyRecord(
        spk=X25519PrivateKey.from_private_bytes(bytes.fromhex(data["spk"])),
        opks={int(i): X25519PrivateKey.from_private_bytes(bytes.fromhex(p))
              for i, p in data["opks"].items()},
    )
    if data["pqspk"] is not None:
        record.pqspk = (bytes.fromhex(data["pqspk"][0]), bytes.fromhex(data["pqspk"][1]))
        record.kem = default_hybrid_kem()
    return identity, record, data["pq"]
