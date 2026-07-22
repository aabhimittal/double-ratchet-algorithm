"""Reed-Solomon erasure coding + message sharding for the SPQR transport.

SPQR's problem: a KEM ciphertext (~1 KB) is large next to a text message, and
if the one packet carrying it is dropped, the whole ratchet stalls.  SPQR's
fix is to **spread each KEM payload across several packets with redundancy**,
so the receiver can rebuild it from *any* sufficient subset -- no single
packet is huge and no single loss is fatal.

This module provides that mechanism:

* :class:`ReedSolomon` -- a systematic RS code over GF(256): ``k`` data shards
  plus ``m`` parity shards, and *any* ``k`` of the ``k+m`` reconstruct.
* :func:`shard` / :func:`reassemble` -- fragment an arbitrary payload into
  self-describing shards and rebuild it once enough arrive.

"Systematic" means the first ``k`` shards are the original data split up, so
in the common no-loss case reassembly is just concatenation -- the parity is
only touched when something is missing.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from . import gf256


def _vandermonde(rows: int, cols: int) -> list[list[int]]:
    # v[i][j] = i^j in GF(256); its top square block is invertible.
    return [[gf256._EXP[(i * j) % 255] if not (j == 0) else 1 for j in range(cols)] for i in range(rows)]


class ReedSolomon:
    """Systematic Reed-Solomon over GF(256): ``k`` data + ``m`` parity shards."""

    def __init__(self, k: int, m: int) -> None:
        if k < 1 or m < 0 or k + m > 255:
            raise ValueError("need 1<=k and k+m<=255")
        self.k, self.m = k, m
        # Build a (k+m) x k coding matrix whose top k rows are the identity
        # (making the code systematic) and whose bottom m rows generate parity.
        vander = _vandermonde(k + m, k)
        top_inv = gf256.mat_invert([row[:k] for row in vander[:k]])
        self.matrix = gf256.mat_mul(vander, top_inv)   # top k rows == identity

    def encode(self, data_shards: list[bytes]) -> list[bytes]:
        """Given ``k`` equal-length data shards, return ``m`` parity shards."""
        assert len(data_shards) == self.k
        length = len(data_shards[0])
        parity = []
        for row in self.matrix[self.k :]:
            out = bytearray(length)
            for j, coeff in enumerate(row):
                if coeff == 0:
                    continue
                src = data_shards[j]
                for b in range(length):
                    out[b] ^= gf256.mul(coeff, src[b])
            parity.append(bytes(out))
        return parity

    def decode(self, shards: dict[int, bytes]) -> list[bytes]:
        """Rebuild the ``k`` data shards from any ``k`` received shards.

        ``shards`` maps shard index (0..k+m-1) to its bytes.
        """
        if len(shards) < self.k:
            raise ValueError(f"need >= {self.k} shards, got {len(shards)}")
        idx = sorted(shards)[: self.k]
        length = len(shards[idx[0]])
        sub = [self.matrix[i] for i in idx]
        inv = gf256.mat_invert(sub)
        received = [shards[i] for i in idx]
        out = []
        for row in inv:
            rec = bytearray(length)
            for j, coeff in enumerate(row):
                if coeff == 0:
                    continue
                src = received[j]
                for b in range(length):
                    rec[b] ^= gf256.mul(coeff, src[b])
            out.append(bytes(rec))
        return out


@dataclass(frozen=True)
class Shard:
    """One self-describing fragment of a sharded payload."""

    msg_id: int
    index: int          # 0..n-1
    k: int              # data shards needed to reconstruct
    n: int              # total shards produced (k + m)
    total_len: int      # original payload length (data shards are zero-padded)
    payload: bytes

    def to_bytes(self) -> bytes:
        return (
            struct.pack(">IHHHI", self.msg_id, self.index, self.k, self.n, self.total_len)
            + self.payload
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Shard":
        msg_id, index, k, n, total_len = struct.unpack(">IHHHI", raw[:14])
        return cls(msg_id=msg_id, index=index, k=k, n=n, total_len=total_len, payload=raw[14:])


def shard(payload: bytes, *, k: int, m: int, msg_id: int = 0) -> list[Shard]:
    """Fragment ``payload`` into ``k + m`` shards; any ``k`` reconstruct it."""
    rs = ReedSolomon(k, m)
    shard_len = (len(payload) + k - 1) // k or 1
    padded = payload.ljust(shard_len * k, b"\x00")
    data = [padded[i * shard_len : (i + 1) * shard_len] for i in range(k)]
    parity = rs.encode(data)
    all_shards = data + parity
    n = k + m
    return [
        Shard(msg_id=msg_id, index=i, k=k, n=n, total_len=len(payload), payload=p)
        for i, p in enumerate(all_shards)
    ]


def reassemble(received: list[Shard]) -> bytes:
    """Rebuild the original payload from a subset of its shards (>= k needed).

    The exact ``(k, n)`` come from the shards themselves, so the decode matrix
    is identical to the one used when encoding regardless of which shards were
    lost.
    """
    if not received:
        raise ValueError("no shards")
    k, n = received[0].k, received[0].n
    total_len = received[0].total_len
    rs = ReedSolomon(k, n - k)
    by_index = {s.index: s.payload for s in received}
    data = rs.decode(by_index)
    return b"".join(data)[:total_len]
