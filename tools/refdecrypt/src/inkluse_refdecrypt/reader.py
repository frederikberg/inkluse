"""The Inkluse format for a reader, from spec/format.md: keys and identifiers
(§3), records, chains and entries (§4, §5), clear records, the writer rule
and the judge rule (§6), blobs (§7), redaction notes (§8), statements and the
directory (§9), the stream rules a reader applies (§10.3) and text forms
(§11)."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import ed25519, slhdsa
from .crypto import (
    FormatError,
    b64url_decode,
    b64url_encode,
    h2,
    h2t,
    kdf2,
    label,
    open_layers,
    padded_len,
    prf2,
    seal_layers,
    u8,
    u32,
    u64,
    unframe,
)
from .wire import Message, parse

HEADER_LEN = 84
MAX_SEQ = 4095
MAX_MSG = 64 * 1024
MAX_PADDED = 1 << 24
ED_LEN = 64
TRIPLE_LEN = 64 + 2 * slhdsa.SIG_LEN
KINDS = {0: "open", 1: "entry", 2: "mark", 3: "seal"}
CHUNK = 1 << 20
MAX_BLOB = CHUNK * CHUNK
MAX_EPOCH_BYTES = 1 << 26
TOMBSTONE_LEN = HEADER_LEN + 128


@dataclass(frozen=True)
class KeySet:
    """Three public keys of one signer (§2.6)."""

    ed25519: bytes
    slh_sha2: bytes
    slh_shake: bytes

    def fields(self) -> tuple[bytes, bytes, bytes]:
        """The key set as three label fields."""
        return (self.ed25519, self.slh_sha2, self.slh_shake)

    @staticmethod
    def parse(m: Message | None) -> "KeySet":
        """Reads a KeySet message and checks the key lengths."""
        if m is None:
            raise FormatError("missing key set")
        ks = KeySet(m.bytes_(1), m.bytes_(2), m.bytes_(3))
        if (len(ks.ed25519), len(ks.slh_sha2), len(ks.slh_shake)) != (32, 48, 48):
            raise FormatError("key set: wrong key length")
        return ks


# §3: keys and identifiers.


def authority(k: bytes) -> bytes:
    """AK, from the archive key K."""
    return prf2(k, "authority")


def owner_seeds(ak: bytes) -> tuple[bytes, dict[str, tuple[bytes, bytes, bytes]]]:
    """The owner's Ed25519 seed and, per SLH-DSA scheme, (SK.seed, SK.prf, PK.seed)."""
    os_key = prf2(ak, "owner-sign")
    ed = prf2(os_key, "owner-ed25519")
    slh = {}
    for scheme in ("sha2-192s", "shake-192s"):
        s = scheme.encode()
        slh[scheme] = (
            prf2(os_key, "owner-slh", s, b"sk-seed"),
            prf2(os_key, "owner-slh", s, b"sk-prf"),
            prf2(os_key, "owner-slh", s, b"pk-seed"),
        )
    return ed, slh


def owner_keys(ak: bytes) -> KeySet:
    """The owner's public key set, derived from AK (§3.3)."""
    ed_seed, slh = owner_seeds(ak)
    ed_pk = (
        Ed25519PrivateKey.from_private_bytes(ed_seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    sha2_pk, _ = slhdsa.keygen(slhdsa.SHA2_192S, *slh["sha2-192s"])
    shake_pk, _ = slhdsa.keygen(slhdsa.SHAKE_192S, *slh["shake-192s"])
    return KeySet(ed_pk, sha2_pk, shake_pk)


def owner_anchor(owner: KeySet) -> bytes:
    """OA = H2t(Label("owner", key set), 64)."""
    return h2t(label("owner", *owner.fields()), 64)


def tenant_id(oa: bytes) -> bytes:
    """OA[0:8] ‖ OA[32:40]."""
    return oa[0:8] + oa[32:40]


def device_id(keys: KeySet) -> bytes:
    """H2t(Label("device", key set), 16)."""
    return h2t(label("device", *keys.fields()), 16)


def reader_key(k: bytes, generation: int) -> bytes:
    """RK[g], from the archive key K."""
    if generation < 1:
        raise FormatError("generations start at 1")
    return prf2(k, "reader", u32(generation))


def writer_key(rk: bytes, device: bytes) -> bytes:
    """W[d,g] = C[0]."""
    return prf2(rk, "writer", device)


def local_key(rk: bytes, install_salt: bytes) -> bytes:
    """LC, the replica's SQLCipher key."""
    return prf2(rk, "local", install_salt)


def chain_key(w: bytes, epoch: int) -> bytes:
    """C[e], stepping from C[0] = W."""
    c = w
    for _ in range(epoch):
        c = prf2(c, "next")
    return c


def epoch_key(c: bytes, tenant: bytes, device: bytes, generation: int, epoch: int) -> bytes:
    """EK[e] for suite 0."""
    return prf2(c, "epoch", tenant, device, u32(generation), u32(epoch), u8(0))


def genesis(tenant: bytes, device: bytes) -> bytes:
    """u_{-1}."""
    return h2(label("genesis", tenant, device))


# §4: records.


@dataclass(frozen=True)
class Header:
    """The 84-byte record header."""

    kind: str
    tenant: bytes
    device: bytes
    generation: int
    epoch: int
    seq: int
    salt: bytes
    raw: bytes

    @property
    def position(self) -> tuple[int, int, int]:
        """(gen, epoch, seq)."""
        return (self.generation, self.epoch, self.seq)


def parse_header(b: bytes) -> Header:
    """Parses and checks a header (§4.1); the tenant is the caller's to check."""
    if len(b) < HEADER_LEN:
        raise FormatError("record shorter than its header")
    raw = b[:HEADER_LEN]
    if raw[0:4] != b"IKL1":
        raise FormatError("bad magic")
    if raw[4] not in KINDS:
        raise FormatError("unknown record kind")
    if raw[5] != 0:
        raise FormatError("unknown suite")
    if raw[6:8] != b"\0\0":
        raise FormatError("unknown flags")
    h = Header(
        kind=KINDS[raw[4]],
        tenant=raw[8:24],
        device=raw[24:40],
        generation=int.from_bytes(raw[40:44], "big"),
        epoch=int.from_bytes(raw[44:48], "big"),
        seq=int.from_bytes(raw[48:52], "big"),
        salt=raw[52:84],
        raw=raw,
    )
    if h.generation < 1:
        raise FormatError("generation 0")
    if h.seq > MAX_SEQ:
        raise FormatError("seq above 4095")
    if h.kind != "entry" and any(h.salt):
        raise FormatError("non-zero salt on a clear record")
    if (h.kind == "open") != (h.seq == 0):
        raise FormatError("an epoch's record at seq 0 is its open, and only that")
    return h


@dataclass(frozen=True)
class Parsed:
    """A record split by its layout (§4.2)."""

    header: Header
    body: bytes
    msg: bytes = b""
    signatures: bytes = b""


def parse_record(record: bytes) -> Parsed:
    """Splits a record and checks its layout and lengths."""
    h = parse_header(record)
    body = record[HEADER_LEN:]
    if h.kind == "entry":
        p_len = len(body) - 32
        if p_len < 0 or p_len > MAX_PADDED or padded_len(p_len) != p_len:
            raise FormatError("entry ciphertext is not a padded length")
        return Parsed(h, body)
    if len(body) < 4:
        raise FormatError("clear record without a message length")
    n = int.from_bytes(body[:4], "big")
    if n > MAX_MSG:
        raise FormatError("clear message above 64 KiB")
    sig_len = TRIPLE_LEN if h.kind == "seal" else ED_LEN
    if len(body) != 4 + n + sig_len:
        raise FormatError("clear record length does not match its layout")
    return Parsed(h, body, body[4 : 4 + n], body[4 + n :])


def parse_tombstone(b: bytes) -> Header:
    """Checks a tombstone (§4.3): 212 bytes, the header of an entry."""
    if len(b) != TOMBSTONE_LEN:
        raise FormatError("tombstone is not 212 bytes")
    h = parse_header(b)
    if h.kind != "entry":
        raise FormatError("only entries can be tombstones")
    return h


def record_hash(header: bytes, body_hash: bytes) -> bytes:
    """rh = H2(Label("record", header, H2(body)))."""
    return h2(label("record", header, body_hash))


def rh(record: bytes) -> bytes:
    """rh of a full record."""
    return record_hash(record[:HEADER_LEN], h2(record[HEADER_LEN:]))


def chain_next(t: bytes, r: bytes) -> bytes:
    """t_i."""
    return h2(label("chain", t, r))


def epoch_chain_next(u: bytes, r: bytes) -> bytes:
    """u_k."""
    return h2(label("epoch-chain", u, r))


# §5: entries.


def _salt(k: bytes, r: bytes, bound: bytes, p: bytes) -> bytes:
    """KDF2(PRF2(K, "salt-key"), ikm = r ‖ bound ‖ H2(p), Label("salt"), 32)."""
    return kdf2(prf2(k, "salt-key"), r + bound + h2(p), "salt", (), 32)


def _rec_keys(k: bytes, salt: bytes) -> bytes:
    """k_a ‖ n_a ‖ k_b ‖ n_b."""
    return prf2(k, "rec", salt)


def seal_entry(ek: bytes, header0: bytes, p: bytes, r: bytes) -> bytes:
    """Seals a padded plaintext under a zero-salt header (§5.2)."""
    salt = _salt(ek, r, header0, p)
    header = header0[:52] + salt
    return header + seal_layers(_rec_keys(ek, salt), header, p)


def open_entry(ek: bytes, record: bytes) -> bytes:
    """Opens an entry and returns its encoded Entry (§5.4)."""
    parsed = parse_record(record)
    h = parsed.header
    if h.kind != "entry":
        raise FormatError("not an entry")
    p = open_layers(_rec_keys(ek, h.salt), h.raw, parsed.body)
    return unframe(p)


# §6: clear records.


@dataclass(frozen=True)
class Pin:
    """A directory pin (version, H2(body))."""

    version: int
    body_hash: bytes

    @staticmethod
    def parse(m: Message | None) -> "Pin":
        """Reads a DirectoryPin."""
        if m is None:
            raise FormatError("missing directory pin")
        p = Pin(m.uint(1), m.bytes_(2))
        if len(p.body_hash) != 128:
            raise FormatError("directory pin hash is not 128 bytes")
        return p


def _hash128(b: bytes, what: str) -> bytes:
    """Checks a 128-byte hash field."""
    if len(b) != 128:
        raise FormatError(f"{what} is not 128 bytes")
    return b


def verify_clear(parsed: Parsed, keys: KeySet, full: bool = True) -> None:
    """Verifies a clear record's signature: Ed25519 for open and mark, all
    three for a seal (only the Ed25519 part when not `full`)."""
    m = label("record-sig", parsed.header.raw, parsed.msg)
    if parsed.header.kind == "seal" and full:
        verify_triple(keys, m, parsed.signatures)
    elif not ed25519.verify(keys.ed25519, m, parsed.signatures[:ED_LEN]):
        raise FormatError("Ed25519 signature does not verify")


def verify_triple(keys: KeySet, m: bytes, sig: bytes) -> None:
    """A triple signature is valid only if all three verify."""
    if len(sig) != TRIPLE_LEN:
        raise FormatError("triple signature is not 32 512 bytes")
    s1, s2, s3 = sig[:64], sig[64 : 64 + slhdsa.SIG_LEN], sig[64 + slhdsa.SIG_LEN :]
    if not ed25519.verify(keys.ed25519, m, s1):
        raise FormatError("Ed25519 signature does not verify")
    if not slhdsa.verify(slhdsa.SHA2_192S, keys.slh_sha2, m, s2):
        raise FormatError("SLH-DSA-SHA2-192s signature does not verify")
    if not slhdsa.verify(slhdsa.SHAKE_192S, keys.slh_shake, m, s3):
        raise FormatError("SLH-DSA-SHAKE-192s signature does not verify")


# §7: blobs.


def chunk_count(size: int) -> int:
    """N = ceil(padded_len(S) / 2^20), at most 2^20; S at most 2^40."""
    if size > MAX_BLOB:
        raise FormatError("blob above 2^40 bytes")
    n = -(-padded_len(size) // CHUNK)
    if n > CHUNK:
        raise FormatError("blob above 2^20 chunks")
    return n


def _chunk_parts(bs: bytes, blob_id: bytes, h: bytes, i: int, n: int) -> tuple[bytes, bytes]:
    """The chunk's layer keys and associated data."""
    fin = u8(1 if i == n - 1 else 0)
    keys = kdf2(bs, h, "chunk", (blob_id, u32(i), u32(n), fin), 88)
    return keys, label("chunk-aad", blob_id, u32(i), u32(n), fin)


def seal_chunk(bs: bytes, blob_id: bytes, h: bytes, i: int, n: int, chunk: bytes) -> bytes:
    """Seals chunk i of n."""
    keys, aad = _chunk_parts(bs, blob_id, h, i, n)
    return seal_layers(keys, aad, chunk)


def open_blob(
    bs: bytes, blob_id: bytes, size: int, n: int, h: bytes, hc: bytes, blob: bytes
) -> bytes:
    """Checks hc, opens every chunk, checks the padding and h."""
    if chunk_count(size) != n:
        raise FormatError("chunk count does not follow from the size")
    t = padded_len(size)
    if len(blob) != t + 32 * n:
        raise FormatError("blob length does not follow from its size")
    if h2(blob) != hc:
        raise FormatError("blob does not match its ciphertext hash")
    m = b""
    off = 0
    for i in range(n):
        ln = min(CHUNK, t - i * CHUNK) + 32
        keys, aad = _chunk_parts(bs, blob_id, h, i, n)
        m += open_layers(keys, aad, blob[off : off + ln])
        off += ln
    if any(m[size:]):
        raise FormatError("non-zero blob padding")
    if h2(m[:size]) != h:
        raise FormatError("blob does not match its plaintext hash")
    return m[:size]


# §8: the sealed redaction note.


def open_note(rk: bytes, tenant: bytes, name: str, sealed: bytes) -> bytes:
    """Opens Redaction.sealed_note and returns the encoded RedactionNote."""
    nk = prf2(rk, "redaction-note", name.encode())
    aad = label("redaction-note-aad", tenant, name.encode())
    if len(sealed) < 32:
        raise FormatError("sealed note shorter than its salt")
    salt = sealed[:32]
    return unframe(open_layers(_rec_keys(nk, salt), aad, sealed[32:]))


# §9: statements.

CLASSES = ("directory", "redaction", "purge", "claim")


@dataclass(frozen=True)
class Statement:
    """A Statement envelope as received."""

    tenant: bytes
    klass: str
    name: str
    version: int
    body: bytes
    signature: bytes

    @staticmethod
    def parse(b: bytes) -> "Statement":
        """Reads a Statement message, which must be canonical protobuf."""
        m = parse("Statement", b)
        return Statement(m.bytes_(1), m.text(2), m.text(3), m.uint(4), m.bytes_(5), m.bytes_(6))

    def pin(self) -> Pin:
        """(version, H2(body))."""
        return Pin(self.version, h2(self.body))


def _ident(s: str) -> bool:
    """[a-z0-9-]+."""
    return bool(s) and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in s)


def verify_statement(st: Statement, owner: KeySet, tenant: bytes) -> None:
    """Envelope rules of §9.1/§9.2 and the owner's triple signature."""
    if st.tenant != tenant:
        raise FormatError("statement names another tenant")
    if not (_ident(st.klass) and _ident(st.name)):
        raise FormatError("statement class or name outside [a-z0-9-]")
    allowed = {
        "directory": st.name == "main" and st.version >= 1,
        "redaction": st.name.isdigit()
        and st.name[0] != "0"
        and int(st.name) < 2**64
        and st.version == 1,
        "purge": st.name == "main" and st.version == 1,
        "claim": st.name == "main" and st.version == 0,
    }
    if not allowed.get(st.klass, False):
        raise FormatError("statement class, name or version not allowed")
    m = label(
        "statement", tenant, st.klass.encode(), st.name.encode(), u64(st.version), h2(st.body)
    )
    verify_triple(owner, m, st.signature)


@dataclass
class Device:
    """One directory entry for a device."""

    id: bytes
    keys: KeySet
    watched: bool
    enrolled_at_ms: int
    revoked: bool
    last_valid_seal: tuple[tuple[int, int, int], bytes] | None


@dataclass
class Directory:
    """A verified directory version."""

    pin: Pin
    owner: KeySet
    generations: dict[int, bool]
    devices: dict[bytes, Device]
    prev_hash: bytes


def verify_directory(st: Statement, oa: bytes) -> Directory:
    """Verifies a directory statement against the owner anchor (§9.3)."""
    if st.klass != "directory":
        raise FormatError("not a directory statement")
    body = parse("Directory", st.body)
    owner = KeySet.parse(body.message(1))
    if owner_anchor(owner) != oa:
        raise FormatError("directory owner keys do not yield the owner anchor")
    verify_statement(st, owner, tenant_id(oa))
    generations: dict[int, bool] = {}
    for g in body.repeated(2):
        gm = Message(g)
        number, status = gm.uint(1), gm.uint(2)
        if number < 1 or number in generations or status not in (1, 2):
            raise FormatError("generation number or status")
        generations[number] = status == 1
    if sum(generations.values()) != 1:
        raise FormatError("exactly one generation is active")
    devices: dict[bytes, Device] = {}
    for d in body.repeated(3):
        dm = Message(d)
        keys = KeySet.parse(dm.message(3))
        did = dm.bytes_(1)
        if device_id(keys) != did:
            raise FormatError("device id does not follow from its keys")
        if did in devices:
            raise FormatError("device ids are unique")
        if dm.uint(2) != 1:
            raise FormatError("device role: the role is IMPORTER")
        watched, enrolled = dm.boolean(4), dm.int64(8)
        status = dm.uint(5)
        which = [n for n in dm.order if n in (6, 7)]
        if status == 1 and not which:
            devices[did] = Device(did, keys, watched, enrolled, False, None)
        elif status == 2 and which:
            if which[-1] == 6:
                ref = dm.message(6)
                assert ref is not None
                pos = (ref.uint(1), ref.uint(2), ref.uint(3))
                seal = (pos, _hash128(ref.bytes_(4), "revocation rh"))
                devices[did] = Device(did, keys, watched, enrolled, True, seal)
            elif dm.boolean(7):
                devices[did] = Device(did, keys, watched, enrolled, True, None)
            else:
                raise FormatError("no_valid_seal must be true when set")
        else:
            raise FormatError("device status and revocation do not agree")
    prev = body.bytes_(5)
    if (st.version == 1) != (len(prev) == 0) or (st.version > 1 and len(prev) != 128):
        raise FormatError("previous hash")
    return Directory(st.pin(), owner, generations, devices, prev)


def verify_directory_chain(statements: list[Statement], oa: bytes) -> list[Directory]:
    """Consecutive versions: step 1, prev_hash chain, no entry removed."""
    out: list[Directory] = []
    for st in statements:
        d = verify_directory(st, oa)
        if out:
            p = out[-1]
            if d.pin.version != p.pin.version + 1 or d.prev_hash != p.pin.body_hash:
                raise FormatError("directory versions do not chain")
            if not set(p.devices) <= set(d.devices) or not set(p.generations) <= set(d.generations):
                raise FormatError("directory entries are never removed")
        out.append(d)
    return out


# §10.3: the stream rules a reader applies.


@dataclass
class Head:
    """A verified stream position, after a batch always a checkpoint."""

    position: tuple[int, int, int]
    t: bytes
    u_prev: bytes
    last_rh: bytes
    final: bool
    # The last record is a seal whose three signatures were checked.
    sealed: bool
    # Record bytes of the epoch so far, a tombstone counting 212 (§4.4).
    epoch_bytes: int
    # Whether the batch was checked with all three signatures of each seal.
    full: bool

    def u_after(self) -> bytes | None:
        """u after this epoch, once it is final."""
        return epoch_chain_next(self.u_prev, self.last_rh) if self.final else None


@dataclass
class Judge:
    """What a reader knows besides the batch."""

    tenant: bytes
    device: bytes
    keys: KeySet
    generation_listed: Callable[[int], bool]
    pin_known: Callable[[Pin], bool]
    redacted: Callable[[tuple[int, int, int], bytes], bool]
    full_signatures: bool = True
    last_valid_seal: tuple[tuple[int, int, int], bytes] | None = None
    revoked_without_seal: bool = False
    pins: list[Pin] = field(default_factory=list)


def apply_batch(head: Head | None, batch: list[tuple[str, bytes]], j: Judge) -> Head:
    """Applies a batch of ("record" | "tombstone", bytes) to the verified head
    and returns the new head; raises FormatError if the batch is refused."""
    if not batch:
        raise FormatError("empty batch")
    if j.revoked_without_seal:
        raise FormatError("revoked with no valid seal: nothing counts")
    items: list[tuple[Header, bytes, Parsed | None, bytes]] = []
    for kind, b in batch:
        if kind == "tombstone":
            h = parse_tombstone(b)
            items.append((h, record_hash(b[:HEADER_LEN], b[HEADER_LEN:]), None, b[HEADER_LEN:]))
        else:
            p = parse_record(b)
            items.append((p.header, rh(b), p, h2(p.body)))
    first = items[0][0]
    for i, (h, *_) in enumerate(items):
        if h.tenant != j.tenant:
            raise FormatError("record names another tenant")
        if h.device != j.device:
            raise FormatError("record names another device")
        if (h.generation, h.epoch) != (first.generation, first.epoch) or h.seq != first.seq + i:
            raise FormatError("a batch is one contiguous run of one (gen, epoch)")

    t: bytes | None
    epoch_bytes = 0
    if first.seq == 0:
        if head is None:
            if first.epoch != 0 or not j.generation_listed(first.generation):
                raise FormatError("a device's first epoch is (g, 0) for a listed generation")
            u_prev = genesis(j.tenant, j.device)
        else:
            u = head.u_after()
            if u is None:
                raise FormatError("the preceding epoch has no final checkpoint")
            g, e, _ = head.position
            next_epoch = (first.generation, first.epoch) == (g, e + 1)
            next_gen = (
                first.generation > g and first.epoch == 0 and j.generation_listed(first.generation)
            )
            if not (next_epoch or next_gen):
                raise FormatError("not the next epoch or generation")
            u_prev = u
        t = None
    else:
        if head is None:
            raise FormatError("a stream starts with an open")
        g, e, s = head.position
        if (g, e) != (first.generation, first.epoch) or head.final or first.seq != s + 1:
            raise FormatError("batch does not continue the verified stream")
        t, u_prev, epoch_bytes = head.t, head.u_prev, head.epoch_bytes

    new_head: Head | None = None
    last_rh = b""
    for i, (h, r, parsed, body_hash) in enumerate(items):
        if j.last_valid_seal is not None:
            cut_pos, cut_rh = j.last_valid_seal
            if h.position > cut_pos:
                break
            if h.position == cut_pos and (h.kind != "seal" or r != cut_rh):
                raise FormatError("revoked device's stream does not reach its last valid seal")
        epoch_bytes += TOMBSTONE_LEN if parsed is None else HEADER_LEN + len(parsed.body)
        if epoch_bytes > MAX_EPOCH_BYTES:
            raise FormatError("epoch above 64 MiB of record bytes")
        t_before = t
        t = r if t is None else chain_next(t, r)
        last_rh = r
        new_head = None
        if parsed is None:
            if not j.redacted(h.position, body_hash):
                raise FormatError("tombstone at a position no redaction names")
            continue
        if h.kind == "entry":
            continue
        verify_clear(parsed, j.keys, j.full_signatures)
        m = parse("Open" if h.kind == "open" else "Checkpoint", parsed.msg)
        if h.kind == "open":
            if _hash128(m.bytes_(4), "open u_prev") != u_prev:
                raise FormatError("open u_prev is not the u after the preceding epoch")
            j.pins.append(Pin.parse(m.message(3)))
            continue
        pin = Pin.parse(m.message(2))
        if _hash128(m.bytes_(3), "checkpoint t_prev") != t_before:
            raise FormatError("checkpoint t_prev does not match the chain")
        if _hash128(m.bytes_(4), "checkpoint u_prev") != u_prev:
            raise FormatError("checkpoint u_prev is not the epoch's")
        final = m.boolean(5)
        if final and i + 1 != len(items):
            raise FormatError("records follow a final checkpoint")
        if not j.pin_known(pin):
            raise FormatError("a checkpoint pins a directory the reader does not hold")
        j.pins.append(pin)
        sealed = h.kind == "seal" and j.full_signatures
        new_head = Head(h.position, t, u_prev, r, final, sealed, epoch_bytes, j.full_signatures)
    if new_head is None or t is None:
        raise FormatError("a batch ends in a mark or seal")
    assert new_head.last_rh == last_rh
    return new_head


# §6.3: the writer rule and the judge rule.


def stands_unsealed(before: bool, kind: str) -> bool:
    """Whether an entry stands unsealed after a record of `kind`: an entry
    leaves one standing, a seal covers all of them."""
    if kind == "entry":
        return True
    if kind == "seal":
        return False
    return before


def check_run(unsealed_before: bool, seal_due: bool, run: Sequence[bytes], cancelled: bool) -> bool:
    """Checks one run (one epoch, open to final checkpoint) against the writer
    rule, given whether a seal was due by the writer's seal interval when it
    closed, taking the run to have had the time its first seal takes; returns
    whether an entry stands unsealed after it."""
    unsealed = unsealed_before
    first_checkpoint = True
    closed = False
    for i, b in enumerate(run):
        p = parse_record(b)
        kind = p.header.kind
        if closed:
            raise FormatError("a record after the run's final checkpoint")
        if (i == 0) != (kind == "open"):
            raise FormatError("a run is one epoch from its open")
        if kind in ("mark", "seal"):
            if parse("Checkpoint", p.msg).boolean(5):
                want = "seal" if (unsealed or seal_due) and not cancelled else "mark"
                if kind != want:
                    raise FormatError(f"the run closes with a {kind}, the rule asks a {want}")
                closed = True
            elif first_checkpoint and unsealed_before and kind != "seal":
                raise FormatError(
                    "a run that begins while an entry stands unsealed opens with a mark"
                )
            first_checkpoint = False
        unsealed = stands_unsealed(unsealed, kind)
    if not closed:
        raise FormatError("a run ends in a final checkpoint")
    return unsealed


@dataclass(frozen=True)
class Thresholds:
    """The judge's configuration."""

    warning_ms: int
    alarm_ms: int
    seal_warning_ms: int
    seal_alarm_ms: int
    skew_ms: int

    def level(self, clock_ms: int, now_ms: int) -> str:
        """fresh, warning or alarm for a device or source clock read at now_ms."""
        return _level(now_ms - clock_ms, self.warning_ms, self.alarm_ms)

    def seal_level(self, clock_ms: int, now_ms: int) -> str:
        """fresh, warning or alarm for a seal clock read at now_ms."""
        return _level(now_ms - clock_ms, self.seal_warning_ms, self.seal_alarm_ms)


def _level(age: int, warning_ms: int, alarm_ms: int) -> str:
    if age > alarm_ms:
        return "alarm"
    if age > warning_ms:
        return "warning"
    return "fresh"


IMPORT_FAILED = 3


@dataclass(frozen=True)
class NewestCheckpoint:
    """The fields of a device's newest checkpoint the judge reads."""

    generation: int
    wall_time_ms: int
    source_as_of_ms: int
    last_import: int


def judge(
    watched: bool,
    revoked: bool,
    enrolled_at_ms: int,
    newest: NewestCheckpoint | None,
    newest_seal_ms: int | None,
    generation_retired_at_ms: int | None,
    t: Thresholds,
    now_ms: int,
) -> dict[str, object]:
    """One device's three clocks and whether it writes on behind a rotation:
    {"verdict": "not_judged" | "unverified"}, or {"verdict": "judged",
    "device": level, "source": level, "seal": level, "failed": bool,
    "behind_rotation": bool}. `newest_seal_ms` is the wall time of the newest
    seal whose three signatures verified; `generation_retired_at_ms` the
    issued_at_ms of the first directory version that retires the newest
    checkpoint's generation."""
    if revoked or not watched:
        return {"verdict": "not_judged"}
    if newest is not None and newest.wall_time_ms > now_ms + t.skew_ms:
        return {"verdict": "unverified"}
    device_clock = enrolled_at_ms if newest is None else newest.wall_time_ms
    if newest is None or newest.source_as_of_ms == 0:
        source_clock = enrolled_at_ms
    else:
        source_clock = newest.source_as_of_ms
    failed = newest is not None and newest.last_import == IMPORT_FAILED
    behind_rotation = (
        not failed
        and newest is not None
        and generation_retired_at_ms is not None
        and newest.wall_time_ms > generation_retired_at_ms + t.warning_ms
    )
    seal_clock = enrolled_at_ms if newest_seal_ms is None else newest_seal_ms
    return {
        "verdict": "judged",
        "device": t.level(device_clock, now_ms),
        "source": t.level(source_clock, now_ms),
        "seal": t.seal_level(seal_clock, now_ms),
        "failed": failed,
        "behind_rotation": behind_rotation,
    }


# §11: text forms.

PREFIX_LENGTHS: dict[str, int | None] = {
    "inkluse-archive-key-1": 64,
    "inkluse-read-key-1": None,
    "inkluse-signal-backup-key-1": 32,
    "inkluse-anchor-1": 64,
}


def _text_check(prefix: str, payload: bytes) -> bytes:
    """H2t(Label("text-check", prefix, payload), 4)."""
    return h2t(label("text-check", prefix.encode(), payload), 4)


def text_encode(prefix: str, payload: bytes) -> str:
    """<prefix>.<base64url(payload)>.<base64url(check)>."""
    return f"{prefix}.{b64url_encode(payload)}.{b64url_encode(_text_check(prefix, payload))}"


def text_decode(prefix: str, s: str) -> bytes:
    """Decodes the text form of `prefix`."""
    parts = s.split(".")
    if len(parts) != 3:
        raise FormatError("text form is not prefix.payload.check")
    if parts[0] != prefix:
        raise FormatError("wrong text form prefix")
    payload = b64url_decode(parts[1])
    if b64url_decode(parts[2]) != _text_check(prefix, payload):
        raise FormatError("wrong text form check")
    n = PREFIX_LENGTHS[prefix]
    if n is not None and len(payload) != n:
        raise FormatError("payload of the wrong length")
    return payload
