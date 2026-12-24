from inkluse.v1 import common_pb2 as _common_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class ReadKey(_message.Message):
    __slots__ = ("owner_anchor", "vault", "keys", "floor", "issued_at_ms")
    OWNER_ANCHOR_FIELD_NUMBER: _ClassVar[int]
    VAULT_FIELD_NUMBER: _ClassVar[int]
    KEYS_FIELD_NUMBER: _ClassVar[int]
    FLOOR_FIELD_NUMBER: _ClassVar[int]
    ISSUED_AT_MS_FIELD_NUMBER: _ClassVar[int]
    owner_anchor: bytes
    vault: str
    keys: _containers.RepeatedCompositeFieldContainer[GenerationKey]
    floor: _common_pb2.DirectoryPin
    issued_at_ms: int
    def __init__(self, owner_anchor: _Optional[bytes] = ..., vault: _Optional[str] = ..., keys: _Optional[_Iterable[_Union[GenerationKey, _Mapping]]] = ..., floor: _Optional[_Union[_common_pb2.DirectoryPin, _Mapping]] = ..., issued_at_ms: _Optional[int] = ...) -> None: ...

class GenerationKey(_message.Message):
    __slots__ = ("generation", "reader_key")
    GENERATION_FIELD_NUMBER: _ClassVar[int]
    READER_KEY_FIELD_NUMBER: _ClassVar[int]
    generation: int
    reader_key: bytes
    def __init__(self, generation: _Optional[int] = ..., reader_key: _Optional[bytes] = ...) -> None: ...
