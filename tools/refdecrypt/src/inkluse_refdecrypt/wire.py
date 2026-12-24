"""A protobuf wire-format reader, enough to read the messages of
spec/proto/inkluse/v1 by field number, and the canonical-encoding rule of
spec/format.md §1: a message is parsed by its schema, encoded again, and
refused unless that gives back the bytes received. Bodies that are hashed or
signed are used as received; this only reads fields out of them."""

from .crypto import FormatError

# Field number → (type, label) per message, from spec/proto/inkluse/v1. A type
# is a scalar name or the name of a message; a label is "one" (no explicit
# presence: omitted when default), "msg" (a message field, encoded when set),
# "rep" (repeated) or "oneof" (encoded when set, even with a default value).
SCHEMA: dict[str, dict[int, tuple[str, str]]] = {
    "KeySet": {1: ("bytes", "one"), 2: ("bytes", "one"), 3: ("bytes", "one")},
    "DirectoryPin": {1: ("uint64", "one"), 2: ("bytes", "one")},
    "RecordRef": {
        1: ("uint32", "one"),
        2: ("uint32", "one"),
        3: ("uint32", "one"),
        4: ("bytes", "one"),
    },
    "Open": {
        1: ("int64", "one"),
        2: ("string", "one"),
        3: ("DirectoryPin", "msg"),
        4: ("bytes", "one"),
    },
    "Checkpoint": {
        1: ("int64", "one"),
        2: ("DirectoryPin", "msg"),
        3: ("bytes", "one"),
        4: ("bytes", "one"),
        5: ("bool", "one"),
        6: ("int64", "one"),
        7: ("enum", "one"),
    },
    "Statement": {
        1: ("bytes", "one"),
        2: ("string", "one"),
        3: ("string", "one"),
        4: ("uint64", "one"),
        5: ("bytes", "one"),
        6: ("bytes", "one"),
    },
    "Directory": {
        1: ("KeySet", "msg"),
        2: ("Generation", "rep"),
        3: ("Device", "rep"),
        4: ("int64", "one"),
        5: ("bytes", "one"),
    },
    "Generation": {1: ("uint32", "one"), 2: ("enum", "one")},
    "Device": {
        1: ("bytes", "one"),
        2: ("enum", "one"),
        3: ("KeySet", "msg"),
        4: ("bool", "one"),
        5: ("enum", "one"),
        6: ("RecordRef", "oneof"),
        7: ("bool", "oneof"),
        8: ("int64", "one"),
    },
    "Redaction": {
        1: ("RedactionTarget", "rep"),
        2: ("bytes", "rep"),
        3: ("int64", "one"),
        4: ("uint32", "one"),
        5: ("bytes", "one"),
    },
    "RedactionNote": {1: ("MessageIdentity", "rep"), 2: ("bytes", "rep"), 3: ("bytes", "rep")},
    "MessageIdentity": {1: ("StableId", "msg"), 2: ("StableId", "msg"), 3: ("int64", "one")},
    "RedactionTarget": {
        1: ("bytes", "one"),
        2: ("uint32", "one"),
        3: ("uint32", "one"),
        4: ("uint32", "one"),
        5: ("bytes", "one"),
    },
    "Purge": {
        1: ("string", "one"),
        2: ("int64", "one"),
        3: ("int64", "one"),
        4: ("bytes", "one"),
    },
    "Claim": {
        1: ("string", "one"),
        2: ("string", "one"),
        3: ("string", "one"),
        4: ("int64", "one"),
        5: ("bytes", "one"),
    },
    "ReadKey": {
        1: ("bytes", "one"),
        2: ("string", "one"),
        3: ("GenerationKey", "rep"),
        4: ("DirectoryPin", "msg"),
        5: ("int64", "one"),
    },
    "GenerationKey": {1: ("uint32", "one"), 2: ("bytes", "one")},
    "Entry": {
        1: ("Observation", "oneof"),
        2: ("Media", "oneof"),
        3: ("ImportReport", "oneof"),
    },
    "Observation": {
        1: ("enum", "one"),
        2: ("enum", "one"),
        3: ("bytes", "one"),
        4: ("bytes", "one"),
        5: ("int64", "one"),
        6: ("bytes", "one"),
        7: ("uint32", "one"),
        8: ("LocalRef", "rep"),
        9: ("string", "one"),
        10: ("string", "rep"),
        11: ("uint32", "one"),
    },
    "LocalRef": {1: ("enum", "one"), 2: ("uint64", "one"), 3: ("StableId", "msg")},
    "StableId": {
        n: (t, "oneof")
        for n, t in {
            1: "bytes",
            2: "bytes",
            3: "string",
            4: "bytes",
            5: "bytes",
            6: "bytes",
            7: "bool",
            8: "bool",
            9: "bool",
            10: "string",
            11: "bytes",
        }.items()
    },
    "Media": {
        1: ("BlobRef", "msg"),
        2: ("bytes", "one"),
        3: ("string", "one"),
        4: ("string", "one"),
        5: ("string", "one"),
        6: ("bytes", "one"),
        7: ("int64", "one"),
        8: ("bytes", "one"),
    },
    "BlobRef": {
        1: ("bytes", "one"),
        2: ("bytes", "one"),
        3: ("bytes", "one"),
        4: ("bytes", "one"),
        5: ("uint64", "one"),
        6: ("uint32", "one"),
    },
    "ImportReport": {
        **{n: ("int64", "one") for n in (1, 2, 4)},
        3: ("string", "one"),
        **{n: ("uint64", "one") for n in (5, 6, 7, 8, 9)},
        10: ("ChatCount", "rep"),
        11: ("Skipped", "rep"),
        12: ("bool", "one"),
        13: ("string", "one"),
        **{n: ("uint64", "one") for n in (14, 15, 17, 18, 20, 21)},
        16: ("FieldCount", "rep"),
        19: ("bool", "one"),
        22: ("Breaker", "msg"),
        23: ("bool", "one"),
    },
    "FieldCount": {1: ("string", "one"), 2: ("uint64", "one")},
    "Breaker": {n: ("uint64", "one") for n in (1, 2, 3)},
    "ChatCount": {
        1: ("StableId", "msg"),
        2: ("uint64", "one"),
        3: ("int64", "one"),
        4: ("int64", "one"),
        5: ("uint64", "one"),
        6: ("uint64", "one"),
    },
    "Skipped": {1: ("string", "one"), 2: ("string", "one"), 3: ("uint64", "one")},
}
VARINT_TYPES = {"int64", "uint64", "int32", "uint32", "enum", "bool"}
U64 = (1 << 64) - 1


def _varint(b: bytes, i: int) -> tuple[int, int]:
    """Reads a varint at i; returns (value, next offset)."""
    v = shift = 0
    for n in range(10):
        if i >= len(b):
            raise FormatError("truncated varint")
        c = b[i]
        i += 1
        v |= (c & 0x7F) << shift
        shift += 7
        if n == 9 and c > 1:
            break
        if not c & 0x80:
            return v, i
    raise FormatError("varint beyond 64 bits")


def _encode_varint(v: int) -> bytes:
    """The shortest encoding of a value below 2^64."""
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if not v:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _scalar(kind: str, v: int) -> int | bool:
    """A varint as the value of its type, as a protobuf parser reads it."""
    if kind == "int64":
        return v - (1 << 64) if v >= 1 << 63 else v
    if kind in ("int32", "enum"):
        v &= 0xFFFFFFFF
        return v - (1 << 32) if v >= 1 << 31 else v
    if kind == "uint32":
        return v & 0xFFFFFFFF
    if kind == "bool":
        return v != 0
    return v


def _decode(name: str, data: bytes) -> dict[int, object]:
    """Parses a message by its schema the way a protobuf parser does: the last
    occurrence of a field wins, occurrences of a message field merge, a oneof
    keeps its last member."""
    schema = SCHEMA[name]
    fields: dict[int, object] = {}
    parts: dict[int, bytes] = {}
    i = 0
    while i < len(data):
        key, i = _varint(data, i)
        number, wire = key >> 3, key & 7
        if number not in schema:
            raise FormatError(f"{name}: unknown field {number}")
        kind, lab = schema[number]
        value: object
        if kind in VARINT_TYPES:
            if wire != 0:
                raise FormatError(f"{name}: field {number} has the wrong wire type")
            raw, i = _varint(data, i)
            value = _scalar(kind, raw)
        else:
            if wire != 2:
                raise FormatError(f"{name}: field {number} has the wrong wire type")
            n, i = _varint(data, i)
            if i + n > len(data):
                raise FormatError("truncated field")
            raw_b, i = data[i : i + n], i + n
            if kind == "string":
                try:
                    value = raw_b.decode("utf-8")
                except UnicodeDecodeError:
                    raise FormatError(f"{name}: field {number} is not UTF-8") from None
            elif kind == "bytes":
                value = raw_b
            else:
                if lab == "rep":
                    value = _decode(kind, raw_b)
                else:
                    parts[number] = parts.get(number, b"") + raw_b
                    value = _decode(kind, parts[number])
        if lab == "rep":
            lst = fields.setdefault(number, [])
            assert isinstance(lst, list)
            lst.append(value)
        else:
            if lab == "oneof":
                for other, (_, olab) in schema.items():
                    if olab == "oneof" and other != number:
                        fields.pop(other, None)
            fields[number] = value
    return fields


def _encode_value(kind: str, v: object) -> bytes:
    """One value's wire bytes, without its tag."""
    if kind in VARINT_TYPES:
        assert isinstance(v, int)
        return _encode_varint(int(v) & U64)
    if kind == "string":
        assert isinstance(v, str)
        b = v.encode("utf-8")
    elif kind == "bytes":
        assert isinstance(v, bytes)
        b = v
    else:
        assert isinstance(v, dict)
        b = _encode(kind, v)
    return _encode_varint(len(b)) + b


def _encode(name: str, fields: dict[int, object]) -> bytes:
    """The canonical encoding: ascending field numbers, defaults of fields
    without explicit presence left out."""
    schema = SCHEMA[name]
    out = b""
    for number in sorted(fields):
        kind, lab = schema[number]
        wire = 0 if kind in VARINT_TYPES else 2
        tag = _encode_varint(number << 3 | wire)
        v = fields[number]
        values = v if lab == "rep" else [v]
        assert isinstance(values, list)
        for item in values:
            if lab == "one" and item in (0, False, b"", ""):
                continue
            out += tag + _encode_value(kind, item)
    return out


def parse(name: str, data: bytes) -> "Message":
    """Reads a message that must be the canonical encoding of its fields
    (format.md §1): refused unless encoding what was parsed gives back `data`."""
    if _encode(name, _decode(name, data)) != data:
        raise FormatError(f"{name} is not canonical protobuf")
    return Message(data)


class Message:
    """The fields of one message: field number → occurrences in order."""

    def __init__(self, data: bytes) -> None:
        self.fields: dict[int, list[int | bytes]] = {}
        self.order: list[int] = []
        i = 0
        while i < len(data):
            key, i = _varint(data, i)
            number, wire = key >> 3, key & 7
            if number == 0:
                raise FormatError("field number 0")
            value: int | bytes
            if wire == 0:
                value, i = _varint(data, i)
            elif wire == 1:
                value, i = data[i : i + 8], i + 8
            elif wire == 2:
                n, i = _varint(data, i)
                value, i = data[i : i + n], i + n
            elif wire == 5:
                value, i = data[i : i + 4], i + 4
            else:
                raise FormatError("unsupported wire type")
            if i > len(data):
                raise FormatError("truncated field")
            self.fields.setdefault(number, []).append(value)
            self.order.append(number)

    def uint(self, n: int) -> int:
        """A varint scalar; the last occurrence wins, absent is 0."""
        v = self.fields.get(n, [0])[-1]
        if not isinstance(v, int):
            raise FormatError(f"field {n} is not a varint")
        return v

    def int64(self, n: int) -> int:
        """A signed 64-bit varint."""
        v = self.uint(n)
        return v - (1 << 64) if v >= 1 << 63 else v

    def boolean(self, n: int) -> bool:
        """A bool field."""
        return self.uint(n) != 0

    def bytes_(self, n: int) -> bytes:
        """A bytes or string field; the last occurrence wins, absent is empty."""
        v = self.fields.get(n, [b""])[-1]
        if not isinstance(v, bytes):
            raise FormatError(f"field {n} is not length-delimited")
        return v

    def text(self, n: int) -> str:
        """A string field."""
        return self.bytes_(n).decode("utf-8")

    def has(self, n: int) -> bool:
        """Whether the field occurs."""
        return n in self.fields

    def message(self, n: int) -> "Message | None":
        """An embedded message; occurrences merge, as protobuf specifies."""
        if n not in self.fields:
            return None
        parts = self.fields[n]
        if not all(isinstance(p, bytes) for p in parts):
            raise FormatError(f"field {n} is not a message")
        return Message(b"".join(p for p in parts if isinstance(p, bytes)))

    def repeated(self, n: int) -> list[bytes]:
        """A repeated bytes or message field, each occurrence on its own."""
        out = []
        for p in self.fields.get(n, []):
            if not isinstance(p, bytes):
                raise FormatError(f"field {n} is not length-delimited")
            out.append(p)
        return out
