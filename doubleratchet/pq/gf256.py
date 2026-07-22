"""Arithmetic in GF(2^8), the finite field Reed-Solomon coding runs over.

Every byte value 0..255 is an element of the field.  Addition is XOR;
multiplication is polynomial multiplication modulo the AES/RS primitive
polynomial ``x^8 + x^4 + x^3 + x^2 + 1`` (0x11d).  We precompute exp/log
tables so multiply and inverse are table lookups.
"""
from __future__ import annotations

_PRIM = 0x11D
_EXP = [0] * 512
_LOG = [0] * 256


def _build_tables() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= _PRIM
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_build_tables()


def mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(256) division by zero")
    if a == 0:
        return 0
    return _EXP[_LOG[a] - _LOG[b] + 255]


def inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("GF(256) inverse of zero")
    return _EXP[255 - _LOG[a]]


# --- matrix helpers over GF(256) (used to build/invert the coding matrix) ---


def mat_mul(a: list[list[int]], b: list[list[int]]) -> list[list[int]]:
    rows, inner, cols = len(a), len(b), len(b[0])
    out = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        for k in range(inner):
            aik = a[i][k]
            if aik == 0:
                continue
            for j in range(cols):
                out[i][j] ^= mul(aik, b[k][j])
    return out


def mat_invert(m: list[list[int]]) -> list[list[int]]:
    """Gauss-Jordan inverse of a square matrix over GF(256)."""
    n = len(m)
    a = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(m)]
    for col in range(n):
        # find a pivot
        pivot = next((r for r in range(col, n) if a[r][col] != 0), None)
        if pivot is None:
            raise ValueError("matrix is singular")
        a[col], a[pivot] = a[pivot], a[col]
        iv = inv(a[col][col])
        a[col] = [mul(v, iv) for v in a[col]]
        for r in range(n):
            if r != col and a[r][col] != 0:
                factor = a[r][col]
                a[r] = [x ^ mul(factor, y) for x, y in zip(a[r], a[col])]
    return [row[n:] for row in a]
