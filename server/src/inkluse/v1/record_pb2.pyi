from inkluse.v1 import common_pb2 as _common_pb2
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class ImportResult(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    IMPORT_RESULT_NONE: _ClassVar[ImportResult]
    IMPORT_RESULT_OK: _ClassVar[ImportResult]
    IMPORT_RESULT_WAITING: _ClassVar[ImportResult]
    IMPORT_RESULT_FAILED: _ClassVar[ImportResult]
    IMPORT_RESULT_OK_MEDIA_INCOMPLETE: _ClassVar[ImportResult]
IMPORT_RESULT_NONE: ImportResult
IMPORT_RESULT_OK: ImportResult
IMPORT_RESULT_WAITING: ImportResult
IMPORT_RESULT_FAILED: ImportResult
IMPORT_RESULT_OK_MEDIA_INCOMPLETE: ImportResult

class Open(_message.Message):
    __slots__ = ("wall_time_ms", "software", "directory", "u_prev")
    WALL_TIME_MS_FIELD_NUMBER: _ClassVar[int]
    SOFTWARE_FIELD_NUMBER: _ClassVar[int]
    DIRECTORY_FIELD_NUMBER: _ClassVar[int]
    U_PREV_FIELD_NUMBER: _ClassVar[int]
    wall_time_ms: int
    software: str
    directory: _common_pb2.DirectoryPin
    u_prev: bytes
    def __init__(self, wall_time_ms: _Optional[int] = ..., software: _Optional[str] = ..., directory: _Optional[_Union[_common_pb2.DirectoryPin, _Mapping]] = ..., u_prev: _Optional[bytes] = ...) -> None: ...

class Checkpoint(_message.Message):
    __slots__ = ("wall_time_ms", "directory", "t_prev", "u_prev", "final", "source_as_of_ms", "last_import")
    WALL_TIME_MS_FIELD_NUMBER: _ClassVar[int]
    DIRECTORY_FIELD_NUMBER: _ClassVar[int]
    T_PREV_FIELD_NUMBER: _ClassVar[int]
    U_PREV_FIELD_NUMBER: _ClassVar[int]
    FINAL_FIELD_NUMBER: _ClassVar[int]
    SOURCE_AS_OF_MS_FIELD_NUMBER: _ClassVar[int]
    LAST_IMPORT_FIELD_NUMBER: _ClassVar[int]
    wall_time_ms: int
    directory: _common_pb2.DirectoryPin
    t_prev: bytes
    u_prev: bytes
    final: bool
    source_as_of_ms: int
    last_import: ImportResult
    def __init__(self, wall_time_ms: _Optional[int] = ..., directory: _Optional[_Union[_common_pb2.DirectoryPin, _Mapping]] = ..., t_prev: _Optional[bytes] = ..., u_prev: _Optional[bytes] = ..., final: _Optional[bool] = ..., source_as_of_ms: _Optional[int] = ..., last_import: _Optional[_Union[ImportResult, str]] = ...) -> None: ...
