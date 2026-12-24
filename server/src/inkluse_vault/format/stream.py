"""
The batch rules of spec/format.md §4.4, §4.5 and §10.2.

parse_batch() checks a batch on its own; accept_batch() checks it against the
stored head of its stream and the vault's directory and returns the new head.
Recognising an exact repeat needs the stored record hashes, which the caller
loads for a batch is_behind() the head and hands to repeat_verdict().
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from inkluse_vault.format import Refused, ed25519
from inkluse_vault.format.records import (
    CHECKPOINT_KINDS,
    MAX_EPOCH_BYTES,
    Kind,
    Record,
    chain_step,
    check_size,
    epoch_chain_step,
    genesis,
    parse_checkpoint,
    parse_open,
    parse_record,
    record_signature_input,
)
from inkluse_vault.format.statements import DirectoryDevice, DirectoryView


@dataclass(frozen=True)
class StreamHead:
    """
    Where a device's stored stream ends.

    Attributes:
        gen: Generation of the newest epoch
        epoch: The newest epoch
        next_seq: Records stored in that epoch
        final: Whether that epoch ends in a final checkpoint
        t: The running hash over that epoch's stored records
        u_prev: u before that epoch (its open's u_prev)
        last_rh: Record hash of the epoch's last stored record
    """

    gen: int
    epoch: int
    next_seq: int
    final: bool
    t: bytes
    u_prev: bytes
    last_rh: bytes

    def u_after(self) -> bytes:
        """u after this epoch; only meaningful once it is final."""
        return epoch_chain_step(self.u_prev, self.last_rh)


@dataclass(frozen=True)
class BatchContext:
    """
    What a batch is judged against besides its stream's head.

    Attributes:
        tenant: The route's tenant id
        device: The route's device id
        directory: The vault's current directory, None before the first one
        pins: Body hash of every directory version the vault holds, by version
        epoch_bytes: Record bytes the vault holds of the head's epoch, a tombstone
            counting as its 212; what a batch continuing that epoch adds to
    """

    tenant: bytes
    device: bytes
    directory: DirectoryView | None
    pins: Mapping[int, bytes]
    epoch_bytes: int


def parse_batch(records: Sequence[bytes], tenant: bytes, device: bytes) -> list[Record]:
    """
    Parse a batch and check what holds without any stored state.

    Raises:
        Refused: 413 for an oversized record (checked before anything is hashed);
            422 for a malformed record, a header naming another tenant or device,
            records of more than one epoch or not contiguous, or a batch not ending
            in a checkpoint
    """
    if not records:
        raise Refused("batch_empty", "a batch holds at least one record", status=400)
    for data in records:
        check_size(data)
    parsed = [parse_record(data) for data in records]
    check_shape(parsed, tenant, device)
    return parsed


def check_shape(parsed: Sequence[Record], tenant: bytes, device: bytes) -> None:
    """
    The rules parse_batch() applies once records are parsed: one tenant, device and
    epoch, contiguous, ending in a checkpoint. Where an open may stand is a header
    rule (parse_header()).

    Raises:
        Refused: 422 record_misaddressed, batch_malformed or no_checkpoint
    """
    first = parsed[0].header
    for index, record in enumerate(parsed):
        header = record.header
        if header.tenant != tenant or header.device != device:
            raise Refused("record_misaddressed", "a header names another tenant or device")
        if (header.gen, header.epoch) != (first.gen, first.epoch):
            raise Refused("batch_malformed", "a batch holds records of one (gen, epoch)")
        if header.seq != first.seq + index:
            raise Refused("batch_malformed", "sequence numbers are not contiguous")
    if parsed[-1].header.kind not in CHECKPOINT_KINDS:
        raise Refused("no_checkpoint", "a batch ends in a mark or seal")


def is_behind(head: StreamHead | None, record: Record) -> bool:
    """Whether a record's position is one the stream has already stored."""
    if head is None:
        return False
    gen, epoch, seq = record.header.position
    return (gen, epoch) < (head.gen, head.epoch) or (
        (gen, epoch) == (head.gen, head.epoch) and seq < head.next_seq
    )


def repeat_verdict(
    batch: Sequence[Record], stored: Mapping[tuple[int, int, int], bytes]
) -> bool | None:
    """
    Judge a batch at positions the stream has already stored.

    Args:
        batch: The output of parse_batch()
        stored: The record hash stored at each of the batch's positions that has one

    Returns:
        True for an exact repeat (every record's rh, which a tombstone keeps, equals the
        stored one), False for other bytes at a stored position, None when nothing is
        stored at any of its positions, so the batch is judged like any other
    """
    if not stored:
        return None
    return all(stored.get(r.header.position) == r.rh for r in batch)


def active_device(directory: DirectoryView | None, device: bytes) -> DirectoryDevice:
    """
    A device the current directory lists as active: the only devices anyone writes as.

    Raises:
        Refused: 422 device_not_active otherwise, or when there is no directory
    """
    found = directory.devices.get(device) if directory else None
    if found is None or not found.active:
        raise Refused("device_not_active", "the device is not active in the current directory")
    return found


def _check_start(head: StreamHead | None, first: Record, ctx: BatchContext) -> None:
    """Refuse a batch that does not start where the stored stream continues."""
    gen, epoch, seq = first.header.position
    listed = ctx.directory is not None and gen in ctx.directory.generations
    if head is None:
        if not listed:
            raise Refused("generation_rule", f"generation {gen} is not in the directory")
        if (epoch, seq) != (0, 0):
            raise Refused("not_continuation", "a device's first batch opens epoch 0", 409)
        return
    if gen < head.gen:
        raise Refused("generation_rule", "the device has records in a later generation")
    if gen == head.gen and epoch == head.epoch:
        if seq != head.next_seq or head.final:
            raise Refused("not_continuation", "the batch starts at another position", 409)
        return
    if not head.final:
        raise Refused("not_continuation", "the stored epoch has no final checkpoint yet", 409)
    if gen == head.gen:
        if (epoch, seq) != (head.epoch + 1, 0):
            raise Refused("not_continuation", "the next epoch is the stored one plus 1", 409)
        return
    if not listed or (epoch, seq) != (0, 0):
        raise Refused(
            "generation_rule", "a later generation is listed and starts with an open at (0, 0)"
        )


def accept_batch(head: StreamHead | None, batch: Sequence[Record], ctx: BatchContext) -> StreamHead:
    """
    Check that a batch continues the stored stream, and compute the new head.

    Args:
        head: The stored head, None before the device's first batch
        batch: The output of parse_batch(), no record of it already stored
        ctx: Directory and pins

    Returns:
        The head after the batch

    Raises:
        Refused: 409 not_continuation; 422 generation_rule, device_not_active,
            signature_invalid, chain_mismatch, pin_unknown or epoch_too_large
    """
    _check_start(head, batch[0], ctx)
    device = active_device(ctx.directory, ctx.device)

    continuing = head is not None and batch[0].header.seq > 0
    held = ctx.epoch_bytes if continuing else 0
    if held + sum(len(r.data) for r in batch) > MAX_EPOCH_BYTES:
        raise Refused("epoch_too_large", f"the epoch would hold more than {MAX_EPOCH_BYTES} bytes")
    t = head.t if continuing and head else b""
    u_prev = head.u_prev if continuing and head else b""
    expected_u = genesis(ctx.tenant, ctx.device) if head is None else head.u_after()
    final = False
    for record in batch:
        kind = record.header.kind
        if kind != Kind.ENTRY:
            signature = record.signatures[: ed25519.SIGNATURE_SIZE]
            message = record_signature_input(record.header.raw, record.message)
            if not ed25519.verify(device.ed25519, signature, message):
                raise Refused("signature_invalid", f"record at seq {record.header.seq}")
        if kind == Kind.OPEN:
            opened = parse_open(record.message)
            if opened.u_prev != expected_u:
                raise Refused("chain_mismatch", "the open's u_prev is not u after the last epoch")
            u_prev = opened.u_prev
            t = record.rh
            continue
        if kind in CHECKPOINT_KINDS:
            checkpoint = parse_checkpoint(record.message)
            if checkpoint.t_prev != t:
                raise Refused("chain_mismatch", f"t_prev at seq {record.header.seq}")
            if checkpoint.u_prev != u_prev:
                raise Refused("chain_mismatch", "a checkpoint's u_prev differs from its open's")
            pin = checkpoint.directory
            if ctx.pins.get(pin.version) != pin.body_hash:
                raise Refused("pin_unknown", f"directory version {pin.version} with that hash")
            if checkpoint.final and record is not batch[-1]:
                raise Refused("batch_malformed", "nothing follows a final checkpoint")
            final = checkpoint.final
        t = chain_step(t, record.rh)

    last = batch[-1].header
    return StreamHead(
        gen=last.gen,
        epoch=last.epoch,
        next_seq=last.seq + 1,
        final=final,
        t=t,
        u_prev=u_prev,
        last_rh=batch[-1].rh,
    )
