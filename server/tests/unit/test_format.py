"""
The format layer's own edges: encodings a decoder must refuse, Ed25519's strict
checks, and the batch rules that need no database.

Byte constructions are built by tests/support/build.py, written separately from
the code under test, so these check the vault against spec/format.md.
"""

from __future__ import annotations

import os
from collections.abc import Callable

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from inkluse.v1 import common_pb2, record_pb2, statement_pb2
from inkluse_vault.format import Refused, ed25519
from inkluse_vault.format.primitives import b64url_decode, hex_decode, label
from inkluse_vault.format.records import parse_record, parse_segment, record_hash
from inkluse_vault.format.statements import (
    DirectoryDevice,
    DirectoryView,
    KeySet,
    check_directory,
    device_id,
    owner_anchor,
    parse_redaction,
    parse_statement,
    tenant_id,
)
from inkluse_vault.format.stream import BatchContext, StreamHead, accept_batch, parse_batch
from tests.support.build import Device, Owner, Writer, directory_body, hh, rh_of

# Ed25519 group order L, and the identity point's encoding (y = 1), which has order 1.
_L = 2**252 + 27742317777372353535851937790883648493
_IDENTITY = (1).to_bytes(32, "little")


def test_label_framing_matches_the_spec_example() -> None:
    """format.md §2.2: Label("reader", u32(1)) frames the integer as a 4-byte field."""
    assert label("reader", (1).to_bytes(4, "big")) == (
        b"inkluse/1/" + b"\0\0\0\x06reader" + b"\0\0\0\x04" + b"\0\0\0\x01"
    )


@pytest.mark.parametrize("text", ["AA==", "A", "AB", "A+B/", "AAA."])
def test_base64url_has_one_text_form_per_byte_string(text: str) -> None:
    """Padding, foreign characters, impossible lengths and set unused bits are refused."""
    with pytest.raises(ValueError):
        b64url_decode(text)


def test_hex_refuses_uppercase() -> None:
    """format.md §1: a decoder rejects uppercase hex."""
    with pytest.raises(ValueError):
        hex_decode("AB" * 16, 16)


def test_identifiers_agree_with_the_independent_construction() -> None:
    """OA, tenant id and device id as the spec defines them."""
    owner, device = Owner(), Device()
    keys = KeySet(*owner.fields)
    assert owner_anchor(keys) == owner.anchor
    assert tenant_id(owner_anchor(keys)) == owner.tenant
    assert device_id(KeySet(*device.fields)) == device.id


def test_strict_ed25519() -> None:
    """A valid signature passes; non-canonical S, a small-order key or commitment, and a
    non-canonical key encoding do not."""
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    message = os.urandom(32)
    signature = key.sign(message)
    assert ed25519.verify(public, signature, message)

    s = int.from_bytes(signature[32:], "little")
    assert not ed25519.verify(public, signature[:32] + (s + _L).to_bytes(32, "little"), message)
    assert not ed25519.verify(_IDENTITY, signature, message)
    assert not ed25519.verify(public, _IDENTITY + signature[32:], message)
    # y = p is the non-canonical encoding of y = 0.
    non_canonical = (2**255 - 19).to_bytes(32, "little")
    assert not ed25519.verify(non_canonical, signature, message)
    assert not ed25519.verify(public, signature, message + b"x")


def test_a_tombstone_hashes_like_its_record() -> None:
    """rh computed from header ‖ H2(body) equals rh of the full record."""
    writer = Writer(Device(), os.urandom(16), (1, bytes(128)))
    entry = writer.epoch_batch(b"x")[1]
    assert record_hash(entry[:84], hh(entry[84:])) == parse_record(entry).rh == rh_of(entry)


def test_a_torn_last_frame_is_left_out_and_others_refused() -> None:
    """A frame cut short at the end is an append in progress; an unknown type is an error."""
    frames = b"\x01\0\0\0\x02ab" + b"\x01\0\0\0\x09abc"
    assert parse_segment(frames) == [(1, b"ab")]
    with pytest.raises(Refused):
        parse_segment(b"\x03\0\0\0\x01a")


def context(
    device: Device,
    tenant: bytes,
    pin: tuple[int, bytes],
    generations: frozenset[int] = frozenset({1}),
) -> BatchContext:
    """A directory listing one active device in the given generations."""
    view = DirectoryView(
        generations=generations,
        devices={device.id: DirectoryDevice(ed25519=device.ed25519, active=True)},
    )
    return BatchContext(
        tenant=tenant, device=device.id, directory=view, pins={pin[0]: pin[1]}, epoch_bytes=0
    )


def test_three_epochs_chain() -> None:
    """Each epoch's open carries u after the previous; the head follows the stream."""
    device, tenant, pin = Device(), os.urandom(16), (1, os.urandom(128))
    writer, ctx, head = Writer(device, tenant, pin), context(device, tenant, pin), None
    for _ in range(3):
        head = accept_batch(
            head, parse_batch(writer.epoch_batch(b"a", b"b"), tenant, device.id), ctx
        )
    assert head is not None
    assert (head.epoch, head.next_seq, head.final, head.t) == (2, 4, True, writer.t)
    assert head.u_after() == writer.u


def test_a_reordered_epoch_is_refused() -> None:
    """Swapping two entries breaks their seq numbers before anything is hashed."""
    device, tenant, pin = Device(), os.urandom(16), (1, os.urandom(128))
    batch = Writer(device, tenant, pin).epoch_batch(b"a", b"b")
    batch[1], batch[2] = batch[2], batch[1]
    with pytest.raises(Refused) as refused:
        parse_batch(batch, tenant, device.id)
    assert refused.value.code == "batch_malformed"


def varint(value: int) -> bytes:
    """A minimal protobuf varint."""
    out = b""
    while value > 0x7F:
        out += bytes([value & 0x7F | 0x80])
        value >>= 7
    return out + bytes([value])


def drop_wall_time(message: bytes) -> bytes:
    """The message without its leading field 1 (wall_time_ms, a varint)."""
    assert message[0] == 0x08
    end = 1
    while message[end] & 0x80:
        end += 1
    return message[end + 1 :]


def last_import_length_delimited(message: bytes) -> bytes:
    """last_import (field 7, a varint) sent with the length-delimited wire type."""
    assert message.endswith(b"\x38\x01")
    return message[:-2] + b"\x3a\x01\x01"


def fields_out_of_order(message: bytes) -> bytes:
    """wall_time_ms moved behind the other fields."""
    rest = drop_wall_time(message)
    return rest + message[: len(message) - len(rest)]


def unknown_field_inside_the_pin(message: bytes) -> bytes:
    """An unknown field in the nested DirectoryPin, the rest unchanged."""
    checkpoint = record_pb2.Checkpoint.FromString(message)
    pin = checkpoint.directory.SerializeToString() + b"\xa8\x01\x01"
    checkpoint.ClearField("directory")
    wall_time = message[: len(message) - len(drop_wall_time(message))]
    rest = drop_wall_time(checkpoint.SerializeToString())
    return wall_time + b"\x12" + varint(len(pin)) + pin + rest


NON_CANONICAL = {
    "unknown field": lambda m: m + b"\xa8\x01\x01",
    "unknown field inside a nested message": unknown_field_inside_the_pin,
    "unknown field as a group": lambda m: m + b"\xab\x01\xac\x01",
    "unknown field number 2^29 + 5": lambda m: m + varint((2**29 + 5) << 3) + b"\x01",
    "ten-byte varint, tenth byte 0x7f": lambda m: (
        b"\x08" + b"\x85" + b"\x80" * 8 + b"\x7f" + drop_wall_time(m)
    ),
    "varint with a redundant zero byte": lambda m: b"\x08\x81\x00" + drop_wall_time(m),
    "varint field sent length-delimited": last_import_length_delimited,
    "field sent twice": lambda m: m + b"\x38\x01",
    "fields out of ascending order": fields_out_of_order,
}


def appended(
    batch: list[bytes], tenant: bytes, device: Device, ctx: BatchContext, head: StreamHead | None
) -> StreamHead:
    """Parse a batch and judge it against `head`."""
    return accept_batch(head, parse_batch(batch, tenant, device.id), ctx)


def test_a_later_generation_starts_with_an_open() -> None:
    """A mark in generation 2 that continues generation 1's chains without an open is
    refused, though its t_prev and u_prev match the stored epoch."""
    device, tenant, pin = Device(), os.urandom(16), (1, os.urandom(128))
    ctx = context(device, tenant, pin, frozenset({1, 2}))
    writer = Writer(device, tenant, pin)
    head = appended(writer.epoch_batch(b"a"), tenant, device, ctx, None)
    writer.gen, writer.epoch, writer.seq = 2, 0, 1
    with pytest.raises(Refused) as refused:
        appended([writer.checkpoint(final=False)], tenant, device, ctx, head)
    assert refused.value.code == "generation_rule"
    writer.gen, writer.epoch, writer.seq, writer.u = 1, 0, 0, head.u_after()
    assert appended([writer.open(gen=2), writer.checkpoint(final=True)], tenant, device, ctx, head)


def test_an_open_carries_a_directory_pin() -> None:
    """An open with no pin, or a pin without a 128-byte hash, refuses its batch."""

    def without_pin(message: bytes) -> bytes:
        opened = record_pb2.Open.FromString(message)
        opened.ClearField("directory")
        return opened.SerializeToString()

    def short_hash(message: bytes) -> bytes:
        opened = record_pb2.Open.FromString(message)
        opened.directory.body_hash = opened.directory.body_hash[:64]
        return opened.SerializeToString()

    device, tenant, pin = Device(), os.urandom(16), (1, os.urandom(128))
    for encode in (without_pin, short_hash):
        writer = Writer(device, tenant, pin)
        batch = [writer.open(encode=encode), writer.entry(b"x"), writer.checkpoint(final=True)]
        with pytest.raises(Refused) as refused:
            appended(batch, tenant, device, context(device, tenant, pin), None)
        assert refused.value.code == "record_malformed"


@pytest.mark.parametrize("encode", list(NON_CANONICAL.values()), ids=list(NON_CANONICAL))
def test_a_checkpoint_is_its_canonical_encoding(encode: Callable[[bytes], bytes]) -> None:
    """A signed checkpoint whose message bytes are not the canonical encoding of its
    fields refuses the batch, though a lenient parser reads the same fields from it."""
    device, tenant, pin = Device(), os.urandom(16), (1, os.urandom(128))
    writer = Writer(device, tenant, pin)
    batch = [writer.open(), writer.entry(b"x"), writer.checkpoint(final=True, encode=encode)]
    with pytest.raises(Refused) as refused:
        appended(batch, tenant, device, context(device, tenant, pin), None)
    assert refused.value.code == "record_malformed"


def test_an_open_is_its_canonical_encoding() -> None:
    """An Open whose software string is not UTF-8, or that carries an unknown field."""
    device, tenant, pin = Device(), os.urandom(16), (1, os.urandom(128))
    for encode in (
        lambda m: m.replace(b"test-writer 0", b"test-writer \xff"),
        NON_CANONICAL["unknown field"],
    ):
        writer = Writer(device, tenant, pin)
        batch = [writer.open(encode=encode), writer.checkpoint(final=True)]
        with pytest.raises(Refused) as refused:
            appended(batch, tenant, device, context(device, tenant, pin), None)
        assert refused.value.code == "record_malformed"


def test_statements_are_their_canonical_encoding() -> None:
    """An envelope or a body with a field its schema does not define is refused."""
    owner = Owner()
    redaction = statement_pb2.Redaction(wall_time_ms=1, note_gen=1).SerializeToString()
    envelope = owner.statement("redaction", "1", 1, redaction)
    assert parse_redaction(parse_statement(envelope).body).targets == ()
    with pytest.raises(Refused) as refused:
        parse_statement(NON_CANONICAL["unknown field"](envelope))
    assert (refused.value.code, refused.value.status) == ("statement_malformed", 400)
    with pytest.raises(Refused) as refused:
        parse_redaction(redaction + b"\xa8\x01\x01")
    assert refused.value.code == "body_invalid"


def test_an_entry_length_is_a_padded_length() -> None:
    """An entry whose length beyond header and tags is not a value of padded_len."""
    entry = Writer(Device(), os.urandom(16), (1, bytes(128))).epoch_batch(b"x")[1]
    parse_record(entry)
    for spoiled in (entry + bytes(44), entry[:-1]):
        with pytest.raises(Refused) as refused:
            parse_record(spoiled)
        assert refused.value.code == "record_malformed"


def test_an_open_is_at_seq_0_and_only_there() -> None:
    """A record's header alone refuses an open past seq 0 and any other kind at seq 0."""
    opening, entry, _ = Writer(Device(), os.urandom(16), (1, bytes(128))).epoch_batch(b"x")
    for spoiled in (
        opening[:48] + (1).to_bytes(4, "big") + opening[52:],
        entry[:48] + bytes(4) + entry[52:],
    ):
        with pytest.raises(Refused) as refused:
            parse_record(spoiled)
        assert refused.value.code == "record_malformed"


def spoil_directory(owner: Owner, devices: list[Device], spoil: str) -> bytes:
    """A directory body broken in one content rule of format.md §9.3."""
    directory = statement_pb2.Directory.FromString(
        directory_body(owner, devices, revoked=(devices[1],))
    )
    active, revoked = directory.devices
    if spoil == "role unspecified":
        active.role = common_pb2.ROLE_UNSPECIFIED
    elif spoil == "unknown role":
        active.role = 7  # type: ignore[assignment]
    elif spoil == "active with a revocation":
        active.no_valid_seal = True
    elif spoil == "revoked without a revocation":
        revoked.ClearField("no_valid_seal")
    elif spoil == "no_valid_seal false":
        revoked.no_valid_seal = False
    elif spoil == "last valid seal without a 128-byte hash":
        revoked.last_valid_seal.record_hash = bytes(64)
    elif spoil == "device status unspecified":
        active.status = statement_pb2.DEVICE_STATUS_UNSPECIFIED
    elif spoil == "generation status unspecified":
        directory.generations.add(number=2, status=statement_pb2.GENERATION_STATUS_UNSPECIFIED)
    return directory.SerializeToString()


DIRECTORY_SPOILS = [
    "role unspecified",
    "unknown role",
    "active with a revocation",
    "revoked without a revocation",
    "no_valid_seal false",
    "last valid seal without a 128-byte hash",
    "device status unspecified",
    "generation status unspecified",
]


@pytest.mark.parametrize("spoil", DIRECTORY_SPOILS)
def test_directory_content_rules(spoil: str) -> None:
    """Role, status against revocation, and generation status (format.md §9.3)."""
    owner, devices = Owner(), [Device(), Device()]
    keys = KeySet(*owner.fields)
    check_directory(directory_body(owner, devices, revoked=(devices[1],)), keys, None)
    with pytest.raises(Refused) as refused:
        check_directory(spoil_directory(owner, devices, spoil), keys, None)
    assert refused.value.code == "body_invalid"


def test_directory_entries_are_never_removed() -> None:
    """A successor that leaves out a device or a generation of its predecessor is refused."""
    owner, devices = Owner(), [Device(), Device()]
    keys = KeySet(*owner.fields)
    first = directory_body(owner, devices, generations=(1, 2))
    check_directory(directory_body(owner, devices, generations=(1, 2), prev=hh(first)), keys, first)
    for successor in (
        directory_body(owner, devices[:1], generations=(1, 2), prev=hh(first)),
        directory_body(owner, devices, generations=(2,), prev=hh(first)),
    ):
        with pytest.raises(Refused) as refused:
            check_directory(successor, keys, first)
        assert refused.value.code == "body_invalid"
