"""SLH-DSA (FIPS 205) verification and key generation for SLH-DSA-SHA2-192s and
SLH-DSA-SHAKE-192s, written from the standard.

Only what a reader needs: Algorithm 18's key generation from three seeds (to
derive the owner's public keys from the root) and pure verification with a
context string (Algorithm 24 over Algorithm 20). No signing.
"""

import functools
import hashlib
import hmac
from dataclasses import dataclass

# Parameters shared by both 192s sets (FIPS 205 Table 2).
N = 24
H = 63
D = 7
HP = 9  # h'
A = 14
K = 17
LG_W = 4
W = 16
M = 39
LEN1 = 8 * N // LG_W  # 48
LEN2 = 3
LEN = LEN1 + LEN2
SIG_LEN = (1 + K * (1 + A) + H + D * LEN) * N  # 16 224
PK_LEN = 2 * N

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class Adrs:
    """The 32-byte address of FIPS 205 §4.2."""

    def __init__(self) -> None:
        self.b = bytearray(32)

    def copy(self) -> "Adrs":
        a = Adrs()
        a.b[:] = self.b
        return a

    def _set(self, start: int, end: int, v: int) -> None:
        self.b[start:end] = v.to_bytes(end - start, "big")

    def layer(self, v: int) -> None:
        self._set(0, 4, v)

    def tree(self, v: int) -> None:
        self._set(4, 16, v)

    def type_and_clear(self, v: int) -> None:
        self._set(16, 20, v)
        self.b[20:32] = bytes(12)

    def key_pair(self, v: int) -> None:
        self._set(20, 24, v)

    def get_key_pair(self) -> int:
        return int.from_bytes(self.b[20:24], "big")

    def chain(self, v: int) -> None:  # also tree height
        self._set(24, 28, v)

    def hash(self, v: int) -> None:  # also tree index
        self._set(28, 32, v)

    def get_tree_index(self) -> int:
        return int.from_bytes(self.b[28:32], "big")

    def compressed(self) -> bytes:
        """ADRSc for the SHA2 sets: layer byte, 8 tree bytes, type byte, rest."""
        return bytes(self.b[3:4] + self.b[8:16] + self.b[19:20] + self.b[20:32])


@dataclass(frozen=True)
class Hashes:
    """The tweakable hash functions of one parameter set (FIPS 205 §11)."""

    shake: bool

    def prf(self, pk_seed: bytes, sk_seed: bytes, adrs: Adrs) -> bytes:
        """PRF(PK.seed, SK.seed, ADRS)."""
        return self.f(pk_seed, adrs, sk_seed)

    def f(self, pk_seed: bytes, adrs: Adrs, m: bytes) -> bytes:
        """F(PK.seed, ADRS, M1); PRF has the same form with SK.seed as M1."""
        h = _seeded(self.shake, False, pk_seed).copy()
        if self.shake:
            h.update(adrs.b + m)
            return h.digest(N)  # type: ignore[call-arg]
        h.update(adrs.compressed() + m)
        return h.digest()[:N]

    def h(self, pk_seed: bytes, adrs: Adrs, m: bytes) -> bytes:
        """H and T_l; the SHA2 sets of category 3 use SHA-512 for both."""
        h = _seeded(self.shake, True, pk_seed).copy()
        if self.shake:
            h.update(adrs.b + m)
            return h.digest(N)  # type: ignore[call-arg]
        h.update(adrs.compressed() + m)
        return h.digest()[:N]

    def h_msg(self, r: bytes, pk_seed: bytes, pk_root: bytes, m: bytes) -> bytes:
        if self.shake:
            return hashlib.shake_256(r + pk_seed + pk_root + m).digest(M)
        seed = r + pk_seed + hashlib.sha512(r + pk_seed + pk_root + m).digest()
        return mgf1_sha512(seed, M)

    def prf_msg(self, sk_prf: bytes, opt_rand: bytes, m: bytes) -> bytes:
        if self.shake:
            return hashlib.shake_256(sk_prf + opt_rand + m).digest(N)
        return hmac.new(sk_prf, opt_rand + m, hashlib.sha512).digest()[:N]


@functools.lru_cache(maxsize=8)
def _seeded(shake: bool, wide: bool, pk_seed: bytes) -> "hashlib._Hash":
    """The hash state after PK.seed and its padding block, copied per call."""
    if shake:
        return hashlib.shake_256(pk_seed)
    if wide:
        return hashlib.sha512(pk_seed + bytes(128 - N))
    return hashlib.sha256(pk_seed + bytes(64 - N))


SHA2_192S = Hashes(shake=False)
SHAKE_192S = Hashes(shake=True)


def mgf1_sha512(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    """Algorithm 4."""
    out = []
    i = bits = total = 0
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) % (1 << b))
    return out


def chain(hs: Hashes, x: bytes, i: int, s: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 5."""
    tmp = x
    for j in range(i, i + s):
        adrs.hash(j)
        tmp = hs.f(pk_seed, adrs, tmp)
    return tmp


def wots_pk_gen(hs: Hashes, sk_seed: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 6."""
    sk_adrs = adrs.copy()
    sk_adrs.type_and_clear(WOTS_PRF)
    sk_adrs.key_pair(adrs.get_key_pair())
    tmp = b""
    for i in range(LEN):
        sk_adrs.chain(i)
        sk = hs.prf(pk_seed, sk_seed, sk_adrs)
        adrs.chain(i)
        tmp += chain(hs, sk, 0, W - 1, pk_seed, adrs)
    pk_adrs = adrs.copy()
    pk_adrs.type_and_clear(WOTS_PK)
    pk_adrs.key_pair(adrs.get_key_pair())
    return hs.h(pk_seed, pk_adrs, tmp)


def wots_pk_from_sig(hs: Hashes, sig: bytes, m: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 8."""
    msg = base_2b(m, LG_W, LEN1)
    csum = sum(W - 1 - v for v in msg)
    csum <<= (8 - (LEN2 * LG_W) % 8) % 8
    msg += base_2b(csum.to_bytes((LEN2 * LG_W + 7) // 8, "big"), LG_W, LEN2)
    tmp = b""
    for i in range(LEN):
        adrs.chain(i)
        tmp += chain(hs, sig[i * N : (i + 1) * N], msg[i], W - 1 - msg[i], pk_seed, adrs)
    pk_adrs = adrs.copy()
    pk_adrs.type_and_clear(WOTS_PK)
    pk_adrs.key_pair(adrs.get_key_pair())
    return hs.h(pk_seed, pk_adrs, tmp)


def xmss_node(hs: Hashes, sk_seed: bytes, i: int, z: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 9."""
    if z == 0:
        adrs.type_and_clear(WOTS_HASH)
        adrs.key_pair(i)
        return wots_pk_gen(hs, sk_seed, pk_seed, adrs)
    lnode = xmss_node(hs, sk_seed, 2 * i, z - 1, pk_seed, adrs)
    rnode = xmss_node(hs, sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.type_and_clear(TREE)
    adrs.chain(z)
    adrs.hash(i)
    return hs.h(pk_seed, adrs, lnode + rnode)


def xmss_pk_from_sig(
    hs: Hashes, idx: int, sig_xmss: bytes, m: bytes, pk_seed: bytes, adrs: Adrs
) -> bytes:
    """Algorithm 11."""
    adrs.type_and_clear(WOTS_HASH)
    adrs.key_pair(idx)
    sig = sig_xmss[: LEN * N]
    auth = sig_xmss[LEN * N :]
    node = wots_pk_from_sig(hs, sig, m, pk_seed, adrs)
    adrs.type_and_clear(TREE)
    adrs.hash(idx)
    for k in range(HP):
        adrs.chain(k + 1)
        a_k = auth[k * N : (k + 1) * N]
        if (idx >> k) % 2 == 0:
            adrs.hash(adrs.get_tree_index() // 2)
            node = hs.h(pk_seed, adrs, node + a_k)
        else:
            adrs.hash((adrs.get_tree_index() - 1) // 2)
            node = hs.h(pk_seed, adrs, a_k + node)
    return node


def ht_verify(
    hs: Hashes,
    m: bytes,
    sig_ht: bytes,
    pk_seed: bytes,
    idx_tree: int,
    idx_leaf: int,
    pk_root: bytes,
) -> bool:
    """Algorithm 13."""
    xmss_len = (HP + LEN) * N
    adrs = Adrs()
    adrs.tree(idx_tree)
    node = xmss_pk_from_sig(hs, idx_leaf, sig_ht[:xmss_len], m, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.layer(j)
        adrs.tree(idx_tree)
        node = xmss_pk_from_sig(
            hs, idx_leaf, sig_ht[j * xmss_len : (j + 1) * xmss_len], node, pk_seed, adrs
        )
    return hmac.compare_digest(node, pk_root)


def fors_pk_from_sig(hs: Hashes, sig_fors: bytes, md: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 17."""
    indices = base_2b(md, A, K)
    roots = b""
    for i in range(K):
        base = i * (A + 1) * N
        sk = sig_fors[base : base + N]
        auth = sig_fors[base + N : base + (A + 1) * N]
        adrs.chain(0)
        adrs.hash(i * (1 << A) + indices[i])
        node = hs.f(pk_seed, adrs, sk)
        for j in range(A):
            adrs.chain(j + 1)
            a_j = auth[j * N : (j + 1) * N]
            if (indices[i] >> j) % 2 == 0:
                adrs.hash(adrs.get_tree_index() // 2)
                node = hs.h(pk_seed, adrs, node + a_j)
            else:
                adrs.hash((adrs.get_tree_index() - 1) // 2)
                node = hs.h(pk_seed, adrs, a_j + node)
        roots += node
    pk_adrs = adrs.copy()
    pk_adrs.type_and_clear(FORS_ROOTS)
    pk_adrs.key_pair(adrs.get_key_pair())
    return hs.h(pk_seed, pk_adrs, roots)


def keygen(hs: Hashes, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    """Algorithm 18: returns (public key, private key)."""
    if not len(sk_seed) == len(sk_prf) == len(pk_seed) == N:
        raise ValueError("SLH-DSA seeds are 24 bytes")
    adrs = Adrs()
    adrs.layer(D - 1)
    pk_root = xmss_node(hs, sk_seed, 0, HP, pk_seed, adrs)
    return pk_seed + pk_root, sk_seed + sk_prf + pk_seed + pk_root


def verify_internal(hs: Hashes, m: bytes, sig: bytes, pk: bytes) -> bool:
    """Algorithm 20."""
    if len(sig) != SIG_LEN or len(pk) != PK_LEN:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    r = sig[:N]
    sig_fors = sig[N : N + K * (1 + A) * N]
    sig_ht = sig[N + K * (1 + A) * N :]
    digest = hs.h_msg(r, pk_seed, pk_root, m)
    md_len = (K * A + 7) // 8
    tree_len = (H - H // D + 7) // 8
    leaf_len = (H // D + 7) // 8
    md = digest[:md_len]
    idx_tree = int.from_bytes(digest[md_len : md_len + tree_len], "big") % (1 << (H - H // D))
    idx_leaf = int.from_bytes(digest[md_len + tree_len : md_len + tree_len + leaf_len], "big") % (
        1 << (H // D)
    )
    adrs = Adrs()
    adrs.tree(idx_tree)
    adrs.type_and_clear(FORS_TREE)
    adrs.key_pair(idx_leaf)
    pk_fors = fors_pk_from_sig(hs, sig_fors, md, pk_seed, adrs)
    return ht_verify(hs, pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)


def verify(hs: Hashes, pk: bytes, m: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """Algorithm 24, pure SLH-DSA with a context string."""
    if len(ctx) > 255:
        return False
    return verify_internal(hs, bytes([0, len(ctx)]) + ctx + m, sig, pk)
