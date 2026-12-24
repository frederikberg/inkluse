"""
Ed25519 verification with the strict checks of spec/format.md §2.6.

`cryptography` (OpenSSL) verifies pure Ed25519 and refuses a non-canonical S.
It does not refuse small-order keys or commitments, so those, and non-canonical
encodings of A and R, are checked here first in plain integer arithmetic on
the curve: decompress each point and multiply it by the cofactor 8.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

_Point = tuple[int, int]


def _decompress(encoded: bytes) -> _Point | None:
    """The affine point a 32-byte encoding names, or None when the encoding
    is not canonical or names no point."""
    value = int.from_bytes(encoded, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x = (u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P)) % _P
    check = (v * x * x) % _P
    if check == (-u) % _P:
        x = (x * _SQRT_M1) % _P
    elif check != u:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = _P - x
    return x, y


def _add(a: _Point, b: _Point) -> _Point:
    """Twisted Edwards addition (a = -1), complete on this curve."""
    x1, y1 = a
    x2, y2 = b
    t = (_D * x1 * x2 * y1 * y2) % _P
    x3 = ((x1 * y2 + y1 * x2) * pow(1 + t, _P - 2, _P)) % _P
    y3 = ((y1 * y2 + x1 * x2) * pow(1 - t, _P - 2, _P)) % _P
    return x3, y3


def _is_small_order(point: _Point) -> bool:
    """Whether 8·P is the identity."""
    for _ in range(3):
        point = _add(point, point)
    return point == (0, 1)


def _acceptable_point(encoded: bytes) -> bool:
    """A canonical encoding of a point that is not of small order."""
    point = _decompress(encoded)
    return point is not None and not _is_small_order(point)


def verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """
    Whether `signature` is a strictly valid Ed25519 signature of `message`.

    Args:
        public_key: A (32 bytes)
        signature: R ‖ S (64 bytes)
        message: The signed bytes

    Returns:
        True only if every strict check and the signature equation hold
    """
    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:
        return False
    if int.from_bytes(signature[32:], "little") >= _L:
        return False
    if not _acceptable_point(public_key) or not _acceptable_point(signature[:32]):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except InvalidSignature:
        return False
    return True
