"""Encodings and hashes of spec/format.md §1 and §2: Label, H2, H2t, padding, base64url, hex."""

from __future__ import annotations

import base64
import hashlib
import re

LABEL_PREFIX = b"inkluse/1/"
H2_SIZE = 128

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
_HEX_RE = re.compile(r"^(?:[0-9a-f]{2})*$")


def u8(value: int) -> bytes:
    """One unsigned byte."""
    return value.to_bytes(1, "big")


def u32(value: int) -> bytes:
    """A big-endian unsigned 32-bit integer."""
    return value.to_bytes(4, "big")


def u64(value: int) -> bytes:
    """A big-endian unsigned 64-bit integer."""
    return value.to_bytes(8, "big")


def label(name: str, *fields: bytes) -> bytes:
    """
    Label(name, f1, …, fk): the one framing of every hash, derivation and signature input.

    Args:
        name: ASCII label name (§12)
        fields: Byte-string fields, each framed by its u32 length

    Returns:
        The encoded label
    """
    encoded = name.encode("ascii")
    parts = [LABEL_PREFIX, u32(len(encoded)), encoded]
    for field in fields:
        parts += [u32(len(field)), field]
    return b"".join(parts)


def padded_len(length: int) -> int:
    """padded_len(L) of §2.5: 256, 1024 or 4096 for short lengths, padme(L) above 4096."""
    for bucket in (256, 1024, 4096):
        if length <= bucket:
            return bucket
    exponent = length.bit_length() - 1
    mask = (1 << (exponent - exponent.bit_length())) - 1
    return (length + mask) & ~mask


def h2(data: bytes) -> bytes:
    """H2(x) = SHA-512(x) ‖ SHA3-512(x), 128 bytes."""
    return hashlib.sha512(data).digest() + hashlib.sha3_512(data).digest()


def h2t(data: bytes, size: int) -> bytes:
    """
    H2t(x, n): equal halves of SHA-512 and SHA3-512, the only shortened combined hash.

    Args:
        data: Input bytes
        size: Output length n, even and at most 128

    Returns:
        n bytes
    """
    if size % 2 or not 0 < size <= H2_SIZE:
        raise ValueError(f"H2t length must be even and at most {H2_SIZE}: {size}")
    half = size // 2
    return hashlib.sha512(data).digest()[:half] + hashlib.sha3_512(data).digest()[:half]


class H2Stream:
    """H2 over data that arrives in pieces."""

    def __init__(self) -> None:
        self._sha2 = hashlib.sha512()
        self._sha3 = hashlib.sha3_512()

    def update(self, data: bytes) -> None:
        """Feed the next piece."""
        self._sha2.update(data)
        self._sha3.update(data)

    def digest(self) -> bytes:
        """H2 of everything fed so far."""
        return self._sha2.digest() + self._sha3.digest()


def b64url_encode(data: bytes) -> str:
    """base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """
    Decode base64url without padding, refusing every non-canonical form.

    Raises:
        ValueError: Padding, a character outside the alphabet, an impossible
            length, or a final character whose unused bits are not zero
    """
    if not _B64URL_RE.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("not canonical base64url")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64url_encode(data) != text:
        raise ValueError("not canonical base64url: unused bits are set")
    return data


def hex_decode(text: str, size: int) -> bytes:
    """
    Decode lowercase hex of an exact byte length.

    Raises:
        ValueError: Uppercase, odd length, or not `size` bytes
    """
    if len(text) != 2 * size or not _HEX_RE.fullmatch(text):
        raise ValueError(f"expected {2 * size} lowercase hex characters")
    return bytes.fromhex(text)
