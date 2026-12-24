"""
Protobuf messages read in the clear whose bytes are signed or hashed.

Such a message is accepted only as the canonical encoding of its fields: known
fields only, in ascending field order, each once, minimal varints, no groups.
The check parses, re-encodes and compares bytes, so two implementations that
each apply it agree on which bytes are valid, whatever their parsers tolerate.
"""

from __future__ import annotations

from google.protobuf.message import DecodeError, Message
from google.protobuf.unknown_fields import UnknownFieldSet

from inkluse_vault.format import Refused


def _has_unknown_fields(message: Message) -> bool:
    """Whether the message or any message inside it kept fields its schema does not define."""
    if len(UnknownFieldSet(message)):
        return True
    for descriptor, value in message.ListFields():
        if descriptor.message_type is None:
            continue
        nested = value if descriptor.is_repeated else [value]
        if any(_has_unknown_fields(item) for item in nested):
            return True
    return False


def parse_canonical[M: Message](
    message: M, data: bytes, code: str, what: str, status: int = 422
) -> M:
    """
    Parse `data` into `message`, accepting only the canonical encoding of its fields.

    Args:
        message: An empty message of the expected type, filled in place
        data: The bytes as received
        code: The refusal code for bytes that are not a canonical encoding
        what: The message's name in the refusal's detail
        status: The refusal's HTTP status

    Returns:
        `message`

    Raises:
        Refused: `code` when it does not parse or is not canonical
    """
    try:
        message.ParseFromString(data)
    except DecodeError as exc:
        raise Refused(code, f"the {what} does not parse", status) from exc
    if _has_unknown_fields(message) or message.SerializeToString(deterministic=True) != data:
        raise Refused(code, f"the {what} is not the canonical encoding of its fields", status)
    return message
