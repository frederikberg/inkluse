"""Primitives of spec/format.md §1–§2: labels, H2, KDF2, padding, the layered
AEAD and the strict text encodings."""

import hashlib
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


class FormatError(ValueError):
    """Bytes the format refuses; the message names the rule."""


# §12: the one output length of each derivation label.
DERIVATION_LENGTHS = {
    "authority": 64,
    "owner-sign": 64,
    "owner-ed25519": 32,
    "owner-slh": 24,
    "reader": 64,
    "writer": 64,
    "local": 32,
    "next": 64,
    "epoch": 64,
    "salt-key": 64,
    "salt": 32,
    "rec": 88,
    "chunk": 88,
    "redaction-note": 64,
    "local-seal": 64,
}


def u8(v: int) -> bytes:
    """One unsigned byte."""
    return v.to_bytes(1, "big")


def u32(v: int) -> bytes:
    """Big-endian u32."""
    return v.to_bytes(4, "big")


def u64(v: int) -> bytes:
    """Big-endian u64."""
    return v.to_bytes(8, "big")


def label(name: str, *fields: bytes) -> bytes:
    """Label(name, f1, …, fk) of §2.2."""
    out = b"inkluse/1/" + u32(len(name)) + name.encode("ascii")
    for f in fields:
        out += u32(len(f)) + f
    return out


def h2(x: bytes) -> bytes:
    """SHA-512(x) ‖ SHA3-512(x)."""
    return hashlib.sha512(x).digest() + hashlib.sha3_512(x).digest()


def h2t(x: bytes, n: int) -> bytes:
    """SHA-512(x)[0:n/2] ‖ SHA3-512(x)[0:n/2]."""
    if n % 2 or not 0 < n <= 128:
        raise ValueError("H2t takes an even n up to 128")
    return hashlib.sha512(x).digest()[: n // 2] + hashlib.sha3_512(x).digest()[: n // 2]


def hmac_sha512(key: bytes, msg: bytes) -> bytes:
    """HMAC-SHA-512."""
    return hmac.new(key, msg, hashlib.sha512).digest()


def hmac_sha3_512(key: bytes, msg: bytes) -> bytes:
    """HMAC-SHA3-512 (block size 72 bytes)."""
    return hmac.new(key, msg, hashlib.sha3_512).digest()


def kdf2(key: bytes, ikm: bytes, name: str, fields: tuple[bytes, ...], n: int) -> bytes:
    """KDF2(K, ikm, Label(name, fields), n) of §2.3."""
    if len(key) != 64:
        raise ValueError("symmetric keys are 64 bytes")
    if DERIVATION_LENGTHS.get(name) != n:
        raise ValueError(f"label {name} is not registered for {n} bytes")
    info = label(name, *fields)
    prk1 = hmac_sha512(key[:32], ikm)
    prk2 = hmac_sha3_512(key[32:], ikm)
    a = HKDFExpand(hashes.SHA512(), n, info).derive(prk1)
    b = HKDFExpand(hashes.SHA3_512(), n, info).derive(prk2)
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def prf2(key: bytes, name: str, *fields: bytes) -> bytes:
    """PRF2(K, Label(name, fields), n) with the label's registered n."""
    return kdf2(key, b"", name, fields, DERIVATION_LENGTHS[name])


def padded_len(length: int) -> int:
    """padded_len of §2.5."""
    if length <= 256:
        return 256
    if length <= 1024:
        return 1024
    if length <= 4096:
        return 4096
    e = length.bit_length() - 1  # floor(log2(L))
    s = e.bit_length()  # floor(log2(e)) + 1
    mask = (1 << (e - s)) - 1
    return (length + mask) & ~mask


def frame(m: bytes) -> bytes:
    """u32(len(m)) ‖ m ‖ zeros, padded to padded_len(4 + len(m))."""
    p = u32(len(m)) + m
    return p + bytes(padded_len(len(p)) - len(p))


def unframe(p: bytes) -> bytes:
    """Reverses frame; refuses a prefix beyond the plaintext, a length other
    than the prefix's bucket, and non-zero padding."""
    if len(p) < 4:
        raise FormatError("padded plaintext shorter than its prefix")
    n = int.from_bytes(p[:4], "big")
    if n > len(p) - 4:
        raise FormatError("length prefix beyond the plaintext")
    if padded_len(4 + n) != len(p):
        raise FormatError("plaintext not padded to its bucket")
    if any(p[4 + n :]):
        raise FormatError("non-zero padding")
    return p[4 : 4 + n]


def seal_layers(keys: bytes, aad: bytes, p: bytes) -> bytes:
    """AES-256-GCM(k_b, n_b, aad, ChaCha20-Poly1305(k_a, n_a, aad, p))."""
    k_a, n_a, k_b, n_b = keys[0:32], keys[32:44], keys[44:76], keys[76:88]
    inner = ChaCha20Poly1305(k_a).encrypt(n_a, p, aad)
    return AESGCM(k_b).encrypt(n_b, inner, aad)


def open_layers(keys: bytes, aad: bytes, c: bytes) -> bytes:
    """Removes AES-256-GCM, then ChaCha20-Poly1305."""
    k_a, n_a, k_b, n_b = keys[0:32], keys[32:44], keys[44:76], keys[76:88]
    try:
        inner = AESGCM(k_b).decrypt(n_b, c, aad)
        return ChaCha20Poly1305(k_a).decrypt(n_a, inner, aad)
    except InvalidTag as e:
        raise FormatError("sealed but unreadable") from e


_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def b64url_encode(data: bytes) -> str:
    """base64url without padding."""
    out = []
    for i in range(0, len(data), 3):
        chunk = data[i : i + 3]
        v = int.from_bytes(chunk + bytes(3 - len(chunk)), "big")
        for j in range(len(chunk) + 1):
            out.append(_B64[(v >> (18 - 6 * j)) & 63])
    return "".join(out)


def b64url_decode(s: str) -> bytes:
    """Strict base64url: no padding, nothing outside the alphabet, zero
    unused bits."""
    if len(s) % 4 == 1 or any(c not in _B64 for c in s):
        raise FormatError("not canonical base64url")
    out = b""
    for i in range(0, len(s), 4):
        chunk = s[i : i + 4]
        v = 0
        for j, c in enumerate(chunk):
            v |= _B64.index(c) << (18 - 6 * j)
        n = len(chunk) - 1
        if v & ((1 << (24 - 8 * n)) - 1):
            raise FormatError("not canonical base64url")
        out += v.to_bytes(3, "big")[:n]
    return out


def hex_decode(s: str) -> bytes:
    """Lowercase hex only."""
    if len(s) % 2 or any(c not in "0123456789abcdef" for c in s):
        raise FormatError("not lowercase hex")
    return bytes.fromhex(s)
