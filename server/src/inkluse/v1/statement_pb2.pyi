from inkluse.v1 import common_pb2 as _common_pb2
from inkluse.v1 import entry_pb2 as _entry_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class GenerationStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    GENERATION_STATUS_UNSPECIFIED: _ClassVar[GenerationStatus]
    GENERATION_STATUS_ACTIVE: _ClassVar[GenerationStatus]
    GENERATION_STATUS_RETIRED: _ClassVar[GenerationStatus]

class DeviceStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    DEVICE_STATUS_UNSPECIFIED: _ClassVar[DeviceStatus]
    DEVICE_STATUS_ACTIVE: _ClassVar[DeviceStatus]
    DEVICE_STATUS_REVOKED: _ClassVar[DeviceStatus]
GENERATION_STATUS_UNSPECIFIED: GenerationStatus
GENERATION_STATUS_ACTIVE: GenerationStatus
GENERATION_STATUS_RETIRED: GenerationStatus
DEVICE_STATUS_UNSPECIFIED: DeviceStatus
DEVICE_STATUS_ACTIVE: DeviceStatus
DEVICE_STATUS_REVOKED: DeviceStatus

class Statement(_message.Message):
    __slots__ = ("tenant", "statement_class", "name", "version", "body", "signature")
    TENANT_FIELD_NUMBER: _ClassVar[int]
    STATEMENT_CLASS_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    BODY_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    tenant: bytes
    statement_class: str
    name: str
    version: int
    body: bytes
    signature: bytes
    def __init__(self, tenant: _Optional[bytes] = ..., statement_class: _Optional[str] = ..., name: _Optional[str] = ..., version: _Optional[int] = ..., body: _Optional[bytes] = ..., signature: _Optional[bytes] = ...) -> None: ...

class Directory(_message.Message):
    __slots__ = ("owner", "generations", "devices", "issued_at_ms", "prev_hash")
    OWNER_FIELD_NUMBER: _ClassVar[int]
    GENERATIONS_FIELD_NUMBER: _ClassVar[int]
    DEVICES_FIELD_NUMBER: _ClassVar[int]
    ISSUED_AT_MS_FIELD_NUMBER: _ClassVar[int]
    PREV_HASH_FIELD_NUMBER: _ClassVar[int]
    owner: _common_pb2.KeySet
    generations: _containers.RepeatedCompositeFieldContainer[Generation]
    devices: _containers.RepeatedCompositeFieldContainer[Device]
    issued_at_ms: int
    prev_hash: bytes
    def __init__(self, owner: _Optional[_Union[_common_pb2.KeySet, _Mapping]] = ..., generations: _Optional[_Iterable[_Union[Generation, _Mapping]]] = ..., devices: _Optional[_Iterable[_Union[Device, _Mapping]]] = ..., issued_at_ms: _Optional[int] = ..., prev_hash: _Optional[bytes] = ...) -> None: ...

class Generation(_message.Message):
    __slots__ = ("number", "status")
    NUMBER_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    number: int
    status: GenerationStatus
    def __init__(self, number: _Optional[int] = ..., status: _Optional[_Union[GenerationStatus, str]] = ...) -> None: ...

class Device(_message.Message):
    __slots__ = ("id", "role", "keys", "watched", "status", "last_valid_seal", "no_valid_seal", "enrolled_at_ms")
    ID_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    KEYS_FIELD_NUMBER: _ClassVar[int]
    WATCHED_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    LAST_VALID_SEAL_FIELD_NUMBER: _ClassVar[int]
    NO_VALID_SEAL_FIELD_NUMBER: _ClassVar[int]
    ENROLLED_AT_MS_FIELD_NUMBER: _ClassVar[int]
    id: bytes
    role: _common_pb2.Role
    keys: _common_pb2.KeySet
    watched: bool
    status: DeviceStatus
    last_valid_seal: _common_pb2.RecordRef
    no_valid_seal: bool
    enrolled_at_ms: int
    def __init__(self, id: _Optional[bytes] = ..., role: _Optional[_Union[_common_pb2.Role, str]] = ..., keys: _Optional[_Union[_common_pb2.KeySet, _Mapping]] = ..., watched: _Optional[bool] = ..., status: _Optional[_Union[DeviceStatus, str]] = ..., last_valid_seal: _Optional[_Union[_common_pb2.RecordRef, _Mapping]] = ..., no_valid_seal: _Optional[bool] = ..., enrolled_at_ms: _Optional[int] = ...) -> None: ...

class Redaction(_message.Message):
    __slots__ = ("targets", "blob_ids", "wall_time_ms", "note_gen", "sealed_note")
    TARGETS_FIELD_NUMBER: _ClassVar[int]
    BLOB_IDS_FIELD_NUMBER: _ClassVar[int]
    WALL_TIME_MS_FIELD_NUMBER: _ClassVar[int]
    NOTE_GEN_FIELD_NUMBER: _ClassVar[int]
    SEALED_NOTE_FIELD_NUMBER: _ClassVar[int]
    targets: _containers.RepeatedCompositeFieldContainer[RedactionTarget]
    blob_ids: _containers.RepeatedScalarFieldContainer[bytes]
    wall_time_ms: int
    note_gen: int
    sealed_note: bytes
    def __init__(self, targets: _Optional[_Iterable[_Union[RedactionTarget, _Mapping]]] = ..., blob_ids: _Optional[_Iterable[bytes]] = ..., wall_time_ms: _Optional[int] = ..., note_gen: _Optional[int] = ..., sealed_note: _Optional[bytes] = ...) -> None: ...

class RedactionNote(_message.Message):
    __slots__ = ("messages", "identities", "file_hashes")
    MESSAGES_FIELD_NUMBER: _ClassVar[int]
    IDENTITIES_FIELD_NUMBER: _ClassVar[int]
    FILE_HASHES_FIELD_NUMBER: _ClassVar[int]
    messages: _containers.RepeatedCompositeFieldContainer[MessageIdentity]
    identities: _containers.RepeatedScalarFieldContainer[bytes]
    file_hashes: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, messages: _Optional[_Iterable[_Union[MessageIdentity, _Mapping]]] = ..., identities: _Optional[_Iterable[bytes]] = ..., file_hashes: _Optional[_Iterable[bytes]] = ...) -> None: ...

class MessageIdentity(_message.Message):
    __slots__ = ("chat", "author", "sent_time_ms")
    CHAT_FIELD_NUMBER: _ClassVar[int]
    AUTHOR_FIELD_NUMBER: _ClassVar[int]
    SENT_TIME_MS_FIELD_NUMBER: _ClassVar[int]
    chat: _entry_pb2.StableId
    author: _entry_pb2.StableId
    sent_time_ms: int
    def __init__(self, chat: _Optional[_Union[_entry_pb2.StableId, _Mapping]] = ..., author: _Optional[_Union[_entry_pb2.StableId, _Mapping]] = ..., sent_time_ms: _Optional[int] = ...) -> None: ...

class RedactionTarget(_message.Message):
    __slots__ = ("device", "gen", "epoch", "seq", "body_hash")
    DEVICE_FIELD_NUMBER: _ClassVar[int]
    GEN_FIELD_NUMBER: _ClassVar[int]
    EPOCH_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    BODY_HASH_FIELD_NUMBER: _ClassVar[int]
    device: bytes
    gen: int
    epoch: int
    seq: int
    body_hash: bytes
    def __init__(self, device: _Optional[bytes] = ..., gen: _Optional[int] = ..., epoch: _Optional[int] = ..., seq: _Optional[int] = ..., body_hash: _Optional[bytes] = ...) -> None: ...

class Purge(_message.Message):
    __slots__ = ("vault", "not_after_ms", "wall_time_ms", "nonce")
    VAULT_FIELD_NUMBER: _ClassVar[int]
    NOT_AFTER_MS_FIELD_NUMBER: _ClassVar[int]
    WALL_TIME_MS_FIELD_NUMBER: _ClassVar[int]
    NONCE_FIELD_NUMBER: _ClassVar[int]
    vault: str
    not_after_ms: int
    wall_time_ms: int
    nonce: bytes
    def __init__(self, vault: _Optional[str] = ..., not_after_ms: _Optional[int] = ..., wall_time_ms: _Optional[int] = ..., nonce: _Optional[bytes] = ...) -> None: ...

class Claim(_message.Message):
    __slots__ = ("vault", "oidc_issuer", "oidc_subject", "not_after_ms", "nonce")
    VAULT_FIELD_NUMBER: _ClassVar[int]
    OIDC_ISSUER_FIELD_NUMBER: _ClassVar[int]
    OIDC_SUBJECT_FIELD_NUMBER: _ClassVar[int]
    NOT_AFTER_MS_FIELD_NUMBER: _ClassVar[int]
    NONCE_FIELD_NUMBER: _ClassVar[int]
    vault: str
    oidc_issuer: str
    oidc_subject: str
    not_after_ms: int
    nonce: bytes
    def __init__(self, vault: _Optional[str] = ..., oidc_issuer: _Optional[str] = ..., oidc_subject: _Optional[str] = ..., not_after_ms: _Optional[int] = ..., nonce: _Optional[bytes] = ...) -> None: ...
