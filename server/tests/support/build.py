"""
Building owner keys, statements and record streams from spec/format.md.

Written from the specification on its own and sharing no code with
inkluse_vault.format, so a test that builds bytes here and has the vault judge
them checks the vault against the specification, not against itself. The
SLH-DSA keys and signatures are random bytes of the right size: the vault does
not verify hash-based signatures (format.md §9.1).
"""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from inkluse.v1 import api_pb2, common_pb2, record_pb2, statement_pb2

SLH_SIGNATURE_SIZE = 16224
OPEN, ENTRY, MARK, SEAL = 0, 1, 2, 3

Encode = Callable[[bytes], bytes]


def be32(value: int) -> bytes:
    """Big-endian u32."""
    return value.to_bytes(4, "big")


def lbl(name: str, *fields: bytes) -> bytes:
    """Label(name, f1, …) per format.md §2.2."""
    out = b"inkluse/1/" + be32(len(name)) + name.encode()
    for f in fields:
        out += be32(len(f)) + f
    return out


def hh(data: bytes) -> bytes:
    """H2 per format.md §2.1."""
    return hashlib.sha512(data).digest() + hashlib.sha3_512(data).digest()


def hht(data: bytes, n: int) -> bytes:
    """H2t per format.md §2.1."""
    return hashlib.sha512(data).digest()[: n // 2] + hashlib.sha3_512(data).digest()[: n // 2]


def now_ms() -> int:
    """The clock in milliseconds."""
    return int(time.time() * 1000)


@dataclass
class Signer:
    """An Ed25519 key with two random SLH-DSA public keys beside it."""

    key: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)
    slh_sha2: bytes = field(default_factory=lambda: os.urandom(48))
    slh_shake: bytes = field(default_factory=lambda: os.urandom(48))

    @property
    def ed25519(self) -> bytes:
        """The Ed25519 public key."""
        return self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def fields(self) -> tuple[bytes, bytes, bytes]:
        """The key set's three label fields."""
        return self.ed25519, self.slh_sha2, self.slh_shake

    def keyset(self) -> common_pb2.KeySet:
        """The protobuf KeySet."""
        return common_pb2.KeySet(
            ed25519=self.ed25519, slh_dsa_sha2_192s=self.slh_sha2, slh_dsa_shake_192s=self.slh_shake
        )

    def sign(self, message: bytes) -> bytes:
        """A 64-byte Ed25519 signature."""
        return self.key.sign(message)

    def triple(self, message: bytes) -> bytes:
        """Ed25519 signature followed by two SLH-DSA-sized fillers."""
        return self.sign(message) + os.urandom(2 * SLH_SIGNATURE_SIZE)


@dataclass
class Owner(Signer):
    """A tenant's owner."""

    @property
    def anchor(self) -> bytes:
        """OA = H2t(Label("owner", key set), 64)."""
        return hht(lbl("owner", *self.fields), 64)

    @property
    def tenant(self) -> bytes:
        """tenant id = OA[0:8] ‖ OA[32:40]."""
        return self.anchor[0:8] + self.anchor[32:40]

    def statement(
        self, cls: str, name: str, version: int, body: bytes, *, tenant: bytes | None = None
    ) -> bytes:
        """A signed Statement message."""
        tid = self.tenant if tenant is None else tenant
        signed = lbl(
            "statement", tid, cls.encode(), name.encode(), version.to_bytes(8, "big"), hh(body)
        )
        return statement_pb2.Statement(
            tenant=tid,
            statement_class=cls,
            name=name,
            version=version,
            body=body,
            signature=self.triple(signed),
        ).SerializeToString()

    def claim(
        self,
        vault: str,
        issuer: str,
        subject: str,
        *,
        not_after_ms: int | None = None,
        nonce: bytes | None = None,
    ) -> bytes:
        """The owner-signed claim of tenant creation."""
        body = statement_pb2.Claim(
            vault=vault,
            oidc_issuer=issuer,
            oidc_subject=subject,
            not_after_ms=now_ms() + 600_000 if not_after_ms is None else not_after_ms,
            nonce=os.urandom(16) if nonce is None else nonce,
        ).SerializeToString()
        return self.statement("claim", "main", 0, body)


@dataclass
class Device(Signer):
    """A writing device."""

    @property
    def id(self) -> bytes:
        """device id = H2t(Label("device", key set), 16)."""
        return hht(lbl("device", *self.fields), 16)


def directory_body(
    owner: Owner,
    devices: list[Device],
    *,
    revoked: tuple[Device, ...] = (),
    generations: tuple[int, ...] = (1,),
    prev: bytes = b"",
) -> bytes:
    """A Directory body; the last listed generation is the active one."""
    directory = statement_pb2.Directory(owner=owner.keyset(), issued_at_ms=now_ms(), prev_hash=prev)
    for number in generations:
        directory.generations.add(
            number=number,
            status=statement_pb2.GENERATION_STATUS_ACTIVE
            if number == generations[-1]
            else statement_pb2.GENERATION_STATUS_RETIRED,
        )
    for device in devices:
        entry = directory.devices.add(
            id=device.id,
            role=common_pb2.ROLE_IMPORTER,
            keys=device.keyset(),
            status=statement_pb2.DEVICE_STATUS_REVOKED
            if device in revoked
            else statement_pb2.DEVICE_STATUS_ACTIVE,
        )
        if device in revoked:
            entry.no_valid_seal = True
    return directory.SerializeToString()


def header(
    kind: int, tenant: bytes, device: bytes, gen: int, epoch: int, seq: int, salt: bytes = bytes(32)
) -> bytes:
    """The 84-byte record header of format.md §4.1."""
    return (
        b"IKL1"
        + bytes([kind, 0])
        + b"\0\0"
        + tenant
        + device
        + be32(gen)
        + be32(epoch)
        + be32(seq)
        + salt
    )


def seal_entry(head0: bytes, plaintext: bytes) -> bytes:
    """An entry sealed with throwaway keys: what the vault sees is the same shape."""
    entry = be32(len(plaintext)) + plaintext
    p = entry + bytes(max(256, 1024 if len(entry) > 256 else 256) - len(entry))
    salt = os.urandom(32)
    head = head0[:52] + salt
    c1 = ChaCha20Poly1305(os.urandom(32)).encrypt(os.urandom(12), p, head)
    c2 = AESGCM(os.urandom(32)).encrypt(os.urandom(12), c1, head)
    return head + c2


def rh_of(record: bytes) -> bytes:
    """rh = H2(Label("record", header, H2(body)))."""
    return hh(lbl("record", record[:84], hh(record[84:])))


@dataclass
class Writer:
    """
    A device writing its stream, tracking position and chains as a writer would.

    Attributes:
        pin: The (version, body hash) of the directory checkpoints name
    """

    device: Device
    tenant: bytes
    pin: tuple[int, bytes]
    gen: int = 1
    epoch: int = -1
    seq: int = 0
    t: bytes = b""
    u: bytes = b""
    u_prev: bytes = b""

    def __post_init__(self) -> None:
        """Start before the first epoch."""
        self.u = hh(lbl("genesis", self.tenant, self.device.id))

    def _clear(self, kind: int, message: bytes) -> bytes:
        """A signed clear record at the next position."""
        head = header(kind, self.tenant, self.device.id, self.gen, self.epoch, self.seq)
        signed = lbl("record-sig", head, message)
        signature = self.device.triple(signed) if kind == SEAL else self.device.sign(signed)
        return head + be32(len(message)) + message + signature

    def _advance(self, record: bytes) -> bytes:
        """Fold a record into the chain."""
        r = rh_of(record)
        self.t = r if self.seq == 0 else hh(lbl("chain", self.t, r))
        self.seq += 1
        return record

    def open(self, *, gen: int | None = None, encode: Encode = bytes) -> bytes:
        """
        The open of the next epoch (or epoch 0 of a later generation); `encode` maps
        the Open message's canonical bytes to the bytes signed and sent.
        """
        if gen is not None and gen != self.gen:
            self.gen, self.epoch = gen, 0
        else:
            self.epoch += 1
        self.seq = 0
        self.u_prev = self.u
        message = record_pb2.Open(
            wall_time_ms=now_ms(),
            software="test-writer 0",
            directory=common_pb2.DirectoryPin(version=self.pin[0], body_hash=self.pin[1]),
            u_prev=self.u_prev,
        ).SerializeToString()
        return self._advance(self._clear(OPEN, encode(message)))

    def entry(self, plaintext: bytes) -> bytes:
        """A sealed entry."""
        head0 = header(ENTRY, self.tenant, self.device.id, self.gen, self.epoch, self.seq)
        return self._advance(seal_entry(head0, plaintext))

    def filler(self, padded: int) -> bytes:
        """
        An entry of `padded` plaintext bytes (a padded length) that is zeros after its
        header: the vault judges an entry by its shape alone.
        """
        head0 = header(ENTRY, self.tenant, self.device.id, self.gen, self.epoch, self.seq)
        return self._advance(head0 + bytes(padded + 32))

    def checkpoint(self, *, final: bool, seal: bool = False, encode: Encode = bytes) -> bytes:
        """
        A mark (or seal) covering everything before it; `encode` maps the Checkpoint
        message's canonical bytes to the bytes signed and sent.
        """
        message = record_pb2.Checkpoint(
            wall_time_ms=now_ms(),
            directory=common_pb2.DirectoryPin(version=self.pin[0], body_hash=self.pin[1]),
            t_prev=self.t,
            u_prev=self.u_prev,
            final=final,
            source_as_of_ms=now_ms(),
            last_import=record_pb2.IMPORT_RESULT_OK,
        ).SerializeToString()
        record = self._advance(self._clear(SEAL if seal else MARK, encode(message)))
        if final:
            self.u = hh(lbl("epoch-chain", self.u_prev, rh_of(record)))
        return record

    def epoch_batch(
        self, *plaintexts: bytes, seal: bool = False, final: bool = True
    ) -> list[bytes]:
        """open, the entries, and a closing checkpoint."""
        return [
            self.open(),
            *(self.entry(p) for p in plaintexts),
            self.checkpoint(final=final, seal=seal),
        ]


def batch(records: list[bytes]) -> bytes:
    """A RecordBatch body."""
    return api_pb2.RecordBatch(records=records).SerializeToString()
