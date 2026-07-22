import os
import random

import pytest

from doubleratchet.pq import gf256
from doubleratchet.pq.erasure import ReedSolomon, Shard, reassemble, shard


def test_gf256_field_laws():
    # a * a^-1 == 1 for all non-zero a; mul/div are inverse.
    for a in range(1, 256):
        assert gf256.mul(a, gf256.inv(a)) == 1
    for _ in range(1000):
        a, b = random.randint(1, 255), random.randint(1, 255)
        assert gf256.div(gf256.mul(a, b), b) == a


def test_matrix_inverse_identity():
    m = [[gf256._EXP[(i * j) % 255] for j in range(4)] for i in range(1, 5)]
    inv = gf256.mat_invert(m)
    prod = gf256.mat_mul(m, inv)
    assert prod == [[1 if i == j else 0 for j in range(4)] for i in range(4)]


@pytest.mark.parametrize("k,m", [(1, 1), (3, 2), (6, 4), (10, 6), (16, 8)])
def test_reed_solomon_any_k_reconstructs(k, m):
    rs = ReedSolomon(k, m)
    data = [os.urandom(32) for _ in range(k)]
    parity = rs.encode(data)
    allshards = {i: s for i, s in enumerate(data + parity)}
    # Keep an arbitrary k-subset (drop m of them).
    for _ in range(20):
        keep = dict(random.sample(list(allshards.items()), k))
        assert rs.decode(keep) == data


def test_shard_reassemble_with_random_losses():
    for _ in range(50):
        payload = os.urandom(random.randint(1, 4096))
        k, m = random.randint(1, 8), random.randint(1, 6)
        shards = shard(payload, k=k, m=m, msg_id=42)
        # serialize + drop up to m shards
        wire = [Shard.from_bytes(s.to_bytes()) for s in shards]
        drop = set(random.sample(range(k + m), random.randint(0, m)))
        survivors = [s for s in wire if s.index not in drop]
        assert reassemble(survivors) == payload


def test_too_few_shards_raises():
    shards = shard(os.urandom(100), k=4, m=2)
    with pytest.raises(ValueError):
        reassemble(shards[:3])            # only 3 < k=4


def test_no_loss_is_just_the_data_shards():
    payload = b"the systematic property means data shards are the original bytes"
    shards = shard(payload, k=4, m=3)
    data_only = [s for s in shards if s.index < 4]
    assert reassemble(data_only) == payload
