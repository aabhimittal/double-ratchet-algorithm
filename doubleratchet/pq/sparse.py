"""The Sparse Post-Quantum Ratchet transport (true SPQR shard scheduling).

The `TripleRatchet` in this package is the *dense* design: it crams the whole
KEM public key + ciphertext (~2 KB) into **every** ratchet step's header. That
is simple but wasteful and fragile -- one lost packet stalls the ratchet.

SPQR is the *sparse* design, and this module implements its transport:

* The cheap **classical Double Ratchet runs on every message** (X25519 header,
  ~40 bytes), carrying forward secrecy and break-in recovery as usual.
* A **post-quantum KEM ratchet advances sparsely** -- once every ``epoch_len``
  messages. Each epoch's KEM ciphertext is **Reed-Solomon erasure-coded** and
  its shards **ride along a few at a time** in ordinary message headers, so no
  message is bloated and any ``k`` of ``k+m`` shards rebuild the payload.
* The recovered PQ shared secret is folded into the message AEAD's associated
  data -- but only once **both sides provably hold it**, tracked by a small
  epoch/ack handshake, so the two ends never desynchronise.

The result: continuous post-quantum entropy woven into a classical ratchet,
resilient to packet loss, with the big ciphertexts amortised across the
stream. This is the piece the docs previously described but left unwired.

Simplifications (documented in docs/spqr.md):

* Each party's KEM *key pair* is fixed for the session and only the
  encapsulation randomness rotates per epoch (so every epoch still yields a
  fresh, independent shared secret). Full SPQR also rotates the KEM key pairs
  for post-compromise security.
* The classical Double Ratchet underneath tolerates arbitrary reordering and
  loss. The *post-quantum commitment* additionally assumes messages are not
  reordered **ahead of** the shards carrying their epoch; if that happens the
  frame raises :class:`EpochNotReadyError` (before mutating any state) and can
  be retried once the shards arrive. Ordinary loss with in-order survivors --
  the common case -- never triggers it.
"""
from __future__ import annotations

import struct
from collections import deque
from dataclasses import dataclass, field
from hashlib import sha256

from .. import crypto
from ..header import Header
from ..ratchet import DoubleRatchet
from .erasure import Shard, reassemble, shard
from .kem import KEM, default_hybrid_kem


class EpochNotReadyError(Exception):
    """A frame references a PQ epoch whose shards this endpoint hasn't gathered yet.

    Raised only when a level-tagged message is reordered *ahead of* the shards
    carrying its epoch. No ratchet state is mutated before it is raised, so the
    frame can be safely retried once the missing shards arrive.
    """


def _pq_mix(secrets: list[bytes]) -> bytes:
    """Deterministic mix of all committed epoch secrets, used as extra AEAD AD."""
    if not secrets:
        return b""
    h = sha256(b"SPQR/pq-mix")
    for s in secrets:
        h.update(struct.pack(">I", len(s)))
        h.update(s)
    return h.digest()


@dataclass
class SparsePQTransport:
    """One party's SPQR endpoint, wrapping a classical :class:`DoubleRatchet`."""

    dr: DoubleRatchet
    kem: KEM
    my_kem: tuple[bytes, bytes]        # (ek, dk): peers encapsulate to my ek
    peer_ek: bytes                     # peer's ek: I encapsulate to it
    epoch_len: int = 5
    k: int = 4
    m: int = 3
    shards_per_msg: int = 2

    # sending KEM ratchet
    send_epoch: int = 0
    send_committed: int = 0            # epochs the peer has acked -> mixed into my AD
    send_secrets: dict = field(default_factory=dict)   # epoch -> ss (I generated)
    _outbox: deque = field(default_factory=deque)
    _sent: int = 0
    _last_epoch_at: int = 0

    # receiving KEM ratchet
    recv_secrets: dict = field(default_factory=dict)   # epoch -> ss (I recovered)
    recv_buffers: dict = field(default_factory=dict)   # epoch -> {index: payload}
    recv_ack: int = 0                                  # highest *contiguous* epoch I hold

    # -- construction --------------------------------------------------------

    @classmethod
    def pair(cls, shared_key: bytes | None = None, *, kem: KEM | None = None, **cfg):
        """Build a linked (alice, bob) pair sharing a secret and each other's KEM ek.

        Convenience for demos/tests; in production ``shared_key`` and the KEM
        prekeys come from a PQXDH handshake.
        """
        import os

        kem = kem or default_hybrid_kem()
        shared_key = shared_key or os.urandom(32)
        bob_dh = crypto.generate_dh()
        alice_kem = kem.keygen()
        bob_kem = kem.keygen()

        alice = cls(
            dr=DoubleRatchet.init_alice(shared_key, bob_dh.public_key()),
            kem=kem, my_kem=alice_kem, peer_ek=bob_kem[0], **cfg,
        )
        bob = cls(
            dr=DoubleRatchet.init_bob(shared_key, bob_dh),
            kem=kem, my_kem=bob_kem, peer_ek=alice_kem[0], **cfg,
        )
        return alice, bob

    # -- messaging -----------------------------------------------------------

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        self._maybe_start_epoch()
        riders = [self._outbox.popleft() for _ in range(min(self.shards_per_msg, len(self._outbox)))]

        level = self.send_committed
        mix = _pq_mix([self.send_secrets[e] for e in range(1, level + 1)])
        header, ct = self.dr.encrypt(plaintext, associated_data + mix)
        self._sent += 1

        frame = struct.pack(">HHB", level, self.recv_ack, len(riders))
        for s in riders:
            sb = s.to_bytes()
            frame += struct.pack(">H", len(sb)) + sb
        return frame + header.to_bytes() + ct

    def decrypt(self, frame: bytes, associated_data: bytes = b"") -> bytes:
        level, peer_ack, n = struct.unpack(">HHB", frame[:5])
        off = 5
        for _ in range(n):
            (slen,) = struct.unpack(">H", frame[off : off + 2])
            off += 2
            self._ingest_shard(Shard.from_bytes(frame[off : off + slen]))
            off += slen

        # The peer has acknowledged my epochs up to peer_ack; start mixing them.
        self.send_committed = max(self.send_committed, peer_ack)

        header = Header.from_bytes(frame[off : off + 40])
        ct = frame[off + 40 :]
        if level > self.recv_ack:
            # The sender only raises its committed level after we acked an epoch,
            # so with in-order-per-direction delivery this can't happen. It can
            # only arise if a level-tagged message is *reordered ahead of* the
            # shards that carry its epoch. No ratchet state has been mutated yet
            # (we're before dr.decrypt), so the caller may retry this frame once
            # the epoch's shards arrive. See the module docstring.
            raise EpochNotReadyError(
                f"message references post-quantum epoch {level}; only {self.recv_ack} recovered"
            )
        mix = _pq_mix([self.recv_secrets[e] for e in range(1, level + 1)])
        return self.dr.decrypt(header, ct, associated_data + mix)

    # -- KEM ratchet internals ----------------------------------------------

    def _maybe_start_epoch(self) -> None:
        if self._outbox or (self._sent - self._last_epoch_at) < self.epoch_len:
            return
        self.send_epoch += 1
        ss, ct = self.kem.encaps(self.peer_ek)    # fresh shared secret this epoch
        self.send_secrets[self.send_epoch] = ss
        for s in shard(ct, k=self.k, m=self.m, msg_id=self.send_epoch):
            self._outbox.append(s)
        self._last_epoch_at = self._sent

    def _ingest_shard(self, s: Shard) -> None:
        if s.msg_id in self.recv_secrets:
            return
        buf = self.recv_buffers.setdefault(s.msg_id, {})
        buf[s.index] = s.payload
        if len(buf) >= s.k:
            ct = reassemble([Shard(s.msg_id, i, s.k, s.n, s.total_len, p)
                             for i, p in buf.items()])
            self.recv_secrets[s.msg_id] = self.kem.decaps(self.my_kem[1], ct)
            self.recv_buffers.pop(s.msg_id, None)
            # advance the ack to the highest *contiguous* recovered epoch
            while (self.recv_ack + 1) in self.recv_secrets:
                self.recv_ack += 1
