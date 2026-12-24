from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from typing import ClassVar as _ClassVar, Optional as _Optional

DESCRIPTOR: _descriptor.FileDescriptor

class Role(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ROLE_UNSPECIFIED: _ClassVar[Role]
    ROLE_IMPORTER: _ClassVar[Role]
ROLE_UNSPECIFIED: Role
ROLE_IMPORTER: Role

class KeySet(_message.Message):
    __slots__ = ("ed25519", "slh_dsa_sha2_192s", "slh_dsa_shake_192s")
    ED25519_FIELD_NUMBER: _ClassVar[int]
    SLH_DSA_SHA2_192S_FIELD_NUMBER: _ClassVar[int]
    SLH_DSA_SHAKE_192S_FIELD_NUMBER: _ClassVar[int]
    ed25519: bytes
    slh_dsa_sha2_192s: bytes
    slh_dsa_shake_192s: bytes
    def __init__(self, ed25519: _Optional[bytes] = ..., slh_dsa_sha2_192s: _Optional[bytes] = ..., slh_dsa_shake_192s: _Optional[bytes] = ...) -> None: ...

class DirectoryPin(_message.Message):
    __slots__ = ("version", "body_hash")
    VERSION_FIELD_NUMBER: _ClassVar[int]
    BODY_HASH_FIELD_NUMBER: _ClassVar[int]
    version: int
    body_hash: bytes
    def __init__(self, version: _Optional[int] = ..., body_hash: _Optional[bytes] = ...) -> None: ...

class RecordRef(_message.Message):
    __slots__ = ("gen", "epoch", "seq", "record_hash")
    GEN_FIELD_NUMBER: _ClassVar[int]
    EPOCH_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    RECORD_HASH_FIELD_NUMBER: _ClassVar[int]
    gen: int
    epoch: int
    seq: int
    record_hash: bytes
    def __init__(self, gen: _Optional[int] = ..., epoch: _Optional[int] = ..., seq: _Optional[int] = ..., record_hash: _Optional[bytes] = ...) -> None: ...
