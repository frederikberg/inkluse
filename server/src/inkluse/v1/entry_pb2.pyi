from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class Source(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    SOURCE_UNSPECIFIED: _ClassVar[Source]
    SOURCE_SIGNAL_BACKUP: _ClassVar[Source]
    SOURCE_SIGNAL_EXPORT: _ClassVar[Source]

class RawKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    RAW_KIND_UNSPECIFIED: _ClassVar[RawKind]
    RAW_KIND_BACKUP_INFO: _ClassVar[RawKind]
    RAW_KIND_BACKUP_FRAME: _ClassVar[RawKind]
    RAW_KIND_EXPORT_LINE: _ClassVar[RawKind]

class LocalRefKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    LOCAL_REF_KIND_UNSPECIFIED: _ClassVar[LocalRefKind]
    LOCAL_REF_KIND_RECIPIENT: _ClassVar[LocalRefKind]
    LOCAL_REF_KIND_CHAT: _ClassVar[LocalRefKind]
    LOCAL_REF_KIND_CUSTOM_COLOR: _ClassVar[LocalRefKind]
SOURCE_UNSPECIFIED: Source
SOURCE_SIGNAL_BACKUP: Source
SOURCE_SIGNAL_EXPORT: Source
RAW_KIND_UNSPECIFIED: RawKind
RAW_KIND_BACKUP_INFO: RawKind
RAW_KIND_BACKUP_FRAME: RawKind
RAW_KIND_EXPORT_LINE: RawKind
LOCAL_REF_KIND_UNSPECIFIED: LocalRefKind
LOCAL_REF_KIND_RECIPIENT: LocalRefKind
LOCAL_REF_KIND_CHAT: LocalRefKind
LOCAL_REF_KIND_CUSTOM_COLOR: LocalRefKind

class Entry(_message.Message):
    __slots__ = ("observation", "media", "import_report")
    OBSERVATION_FIELD_NUMBER: _ClassVar[int]
    MEDIA_FIELD_NUMBER: _ClassVar[int]
    IMPORT_REPORT_FIELD_NUMBER: _ClassVar[int]
    observation: Observation
    media: Media
    import_report: ImportReport
    def __init__(self, observation: _Optional[_Union[Observation, _Mapping]] = ..., media: _Optional[_Union[Media, _Mapping]] = ..., import_report: _Optional[_Union[ImportReport, _Mapping]] = ...) -> None: ...

class Observation(_message.Message):
    __slots__ = ("source", "raw_kind", "account_id", "raw", "observed_at_ms", "identity", "canonical_table", "refs", "snapshot", "stripped", "message_ordinal")
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    RAW_KIND_FIELD_NUMBER: _ClassVar[int]
    ACCOUNT_ID_FIELD_NUMBER: _ClassVar[int]
    RAW_FIELD_NUMBER: _ClassVar[int]
    OBSERVED_AT_MS_FIELD_NUMBER: _ClassVar[int]
    IDENTITY_FIELD_NUMBER: _ClassVar[int]
    CANONICAL_TABLE_FIELD_NUMBER: _ClassVar[int]
    REFS_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_FIELD_NUMBER: _ClassVar[int]
    STRIPPED_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_ORDINAL_FIELD_NUMBER: _ClassVar[int]
    source: Source
    raw_kind: RawKind
    account_id: bytes
    raw: bytes
    observed_at_ms: int
    identity: bytes
    canonical_table: int
    refs: _containers.RepeatedCompositeFieldContainer[LocalRef]
    snapshot: str
    stripped: _containers.RepeatedScalarFieldContainer[str]
    message_ordinal: int
    def __init__(self, source: _Optional[_Union[Source, str]] = ..., raw_kind: _Optional[_Union[RawKind, str]] = ..., account_id: _Optional[bytes] = ..., raw: _Optional[bytes] = ..., observed_at_ms: _Optional[int] = ..., identity: _Optional[bytes] = ..., canonical_table: _Optional[int] = ..., refs: _Optional[_Iterable[_Union[LocalRef, _Mapping]]] = ..., snapshot: _Optional[str] = ..., stripped: _Optional[_Iterable[str]] = ..., message_ordinal: _Optional[int] = ...) -> None: ...

class LocalRef(_message.Message):
    __slots__ = ("kind", "local_id", "stable")
    KIND_FIELD_NUMBER: _ClassVar[int]
    LOCAL_ID_FIELD_NUMBER: _ClassVar[int]
    STABLE_FIELD_NUMBER: _ClassVar[int]
    kind: LocalRefKind
    local_id: int
    stable: StableId
    def __init__(self, kind: _Optional[_Union[LocalRefKind, str]] = ..., local_id: _Optional[int] = ..., stable: _Optional[_Union[StableId, _Mapping]] = ...) -> None: ...

class StableId(_message.Message):
    __slots__ = ("aci", "pni", "e164", "group", "distribution_list", "call_link", "self", "release_notes", "deleted_contact", "username", "custom_color")
    ACI_FIELD_NUMBER: _ClassVar[int]
    PNI_FIELD_NUMBER: _ClassVar[int]
    E164_FIELD_NUMBER: _ClassVar[int]
    GROUP_FIELD_NUMBER: _ClassVar[int]
    DISTRIBUTION_LIST_FIELD_NUMBER: _ClassVar[int]
    CALL_LINK_FIELD_NUMBER: _ClassVar[int]
    SELF_FIELD_NUMBER: _ClassVar[int]
    RELEASE_NOTES_FIELD_NUMBER: _ClassVar[int]
    DELETED_CONTACT_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    CUSTOM_COLOR_FIELD_NUMBER: _ClassVar[int]
    aci: bytes
    pni: bytes
    e164: str
    group: bytes
    distribution_list: bytes
    call_link: bytes
    self: bool
    release_notes: bool
    deleted_contact: bool
    username: str
    custom_color: bytes
    def __init__(self_, aci: _Optional[bytes] = ..., pni: _Optional[bytes] = ..., e164: _Optional[str] = ..., group: _Optional[bytes] = ..., distribution_list: _Optional[bytes] = ..., call_link: _Optional[bytes] = ..., self: _Optional[bool] = ..., release_notes: _Optional[bool] = ..., deleted_contact: _Optional[bool] = ..., username: _Optional[str] = ..., custom_color: _Optional[bytes] = ...) -> None: ...

class Media(_message.Message):
    __slots__ = ("blob", "account_id", "signal_media_name", "mime_type", "file_name", "thumbnail", "observed_at_ms", "signal_plaintext_hash")
    BLOB_FIELD_NUMBER: _ClassVar[int]
    ACCOUNT_ID_FIELD_NUMBER: _ClassVar[int]
    SIGNAL_MEDIA_NAME_FIELD_NUMBER: _ClassVar[int]
    MIME_TYPE_FIELD_NUMBER: _ClassVar[int]
    FILE_NAME_FIELD_NUMBER: _ClassVar[int]
    THUMBNAIL_FIELD_NUMBER: _ClassVar[int]
    OBSERVED_AT_MS_FIELD_NUMBER: _ClassVar[int]
    SIGNAL_PLAINTEXT_HASH_FIELD_NUMBER: _ClassVar[int]
    blob: BlobRef
    account_id: bytes
    signal_media_name: str
    mime_type: str
    file_name: str
    thumbnail: bytes
    observed_at_ms: int
    signal_plaintext_hash: bytes
    def __init__(self, blob: _Optional[_Union[BlobRef, _Mapping]] = ..., account_id: _Optional[bytes] = ..., signal_media_name: _Optional[str] = ..., mime_type: _Optional[str] = ..., file_name: _Optional[str] = ..., thumbnail: _Optional[bytes] = ..., observed_at_ms: _Optional[int] = ..., signal_plaintext_hash: _Optional[bytes] = ...) -> None: ...

class BlobRef(_message.Message):
    __slots__ = ("id", "secret", "plaintext_hash", "ciphertext_hash", "size", "chunk_count")
    ID_FIELD_NUMBER: _ClassVar[int]
    SECRET_FIELD_NUMBER: _ClassVar[int]
    PLAINTEXT_HASH_FIELD_NUMBER: _ClassVar[int]
    CIPHERTEXT_HASH_FIELD_NUMBER: _ClassVar[int]
    SIZE_FIELD_NUMBER: _ClassVar[int]
    CHUNK_COUNT_FIELD_NUMBER: _ClassVar[int]
    id: bytes
    secret: bytes
    plaintext_hash: bytes
    ciphertext_hash: bytes
    size: int
    chunk_count: int
    def __init__(self, id: _Optional[bytes] = ..., secret: _Optional[bytes] = ..., plaintext_hash: _Optional[bytes] = ..., ciphertext_hash: _Optional[bytes] = ..., size: _Optional[int] = ..., chunk_count: _Optional[int] = ...) -> None: ...

class ImportReport(_message.Message):
    __slots__ = ("started_at_ms", "finished_at_ms", "snapshot", "snapshot_created_at_ms", "observations_written", "observations_known", "media_written", "media_referenced", "media_missing", "chats", "skipped", "dry_run", "source_version", "messages_new", "messages_changed", "unknown_removed", "media_bytes_waiting", "media_bytes_waiting_for_signal", "snapshot_complete", "media_not_on_phone", "media_damaged", "breaker", "past_breaker")
    STARTED_AT_MS_FIELD_NUMBER: _ClassVar[int]
    FINISHED_AT_MS_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_CREATED_AT_MS_FIELD_NUMBER: _ClassVar[int]
    OBSERVATIONS_WRITTEN_FIELD_NUMBER: _ClassVar[int]
    OBSERVATIONS_KNOWN_FIELD_NUMBER: _ClassVar[int]
    MEDIA_WRITTEN_FIELD_NUMBER: _ClassVar[int]
    MEDIA_REFERENCED_FIELD_NUMBER: _ClassVar[int]
    MEDIA_MISSING_FIELD_NUMBER: _ClassVar[int]
    CHATS_FIELD_NUMBER: _ClassVar[int]
    SKIPPED_FIELD_NUMBER: _ClassVar[int]
    DRY_RUN_FIELD_NUMBER: _ClassVar[int]
    SOURCE_VERSION_FIELD_NUMBER: _ClassVar[int]
    MESSAGES_NEW_FIELD_NUMBER: _ClassVar[int]
    MESSAGES_CHANGED_FIELD_NUMBER: _ClassVar[int]
    UNKNOWN_REMOVED_FIELD_NUMBER: _ClassVar[int]
    MEDIA_BYTES_WAITING_FIELD_NUMBER: _ClassVar[int]
    MEDIA_BYTES_WAITING_FOR_SIGNAL_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_COMPLETE_FIELD_NUMBER: _ClassVar[int]
    MEDIA_NOT_ON_PHONE_FIELD_NUMBER: _ClassVar[int]
    MEDIA_DAMAGED_FIELD_NUMBER: _ClassVar[int]
    BREAKER_FIELD_NUMBER: _ClassVar[int]
    PAST_BREAKER_FIELD_NUMBER: _ClassVar[int]
    started_at_ms: int
    finished_at_ms: int
    snapshot: str
    snapshot_created_at_ms: int
    observations_written: int
    observations_known: int
    media_written: int
    media_referenced: int
    media_missing: int
    chats: _containers.RepeatedCompositeFieldContainer[ChatCount]
    skipped: _containers.RepeatedCompositeFieldContainer[Skipped]
    dry_run: bool
    source_version: str
    messages_new: int
    messages_changed: int
    unknown_removed: _containers.RepeatedCompositeFieldContainer[FieldCount]
    media_bytes_waiting: int
    media_bytes_waiting_for_signal: int
    snapshot_complete: bool
    media_not_on_phone: int
    media_damaged: int
    breaker: Breaker
    past_breaker: bool
    def __init__(self, started_at_ms: _Optional[int] = ..., finished_at_ms: _Optional[int] = ..., snapshot: _Optional[str] = ..., snapshot_created_at_ms: _Optional[int] = ..., observations_written: _Optional[int] = ..., observations_known: _Optional[int] = ..., media_written: _Optional[int] = ..., media_referenced: _Optional[int] = ..., media_missing: _Optional[int] = ..., chats: _Optional[_Iterable[_Union[ChatCount, _Mapping]]] = ..., skipped: _Optional[_Iterable[_Union[Skipped, _Mapping]]] = ..., dry_run: _Optional[bool] = ..., source_version: _Optional[str] = ..., messages_new: _Optional[int] = ..., messages_changed: _Optional[int] = ..., unknown_removed: _Optional[_Iterable[_Union[FieldCount, _Mapping]]] = ..., media_bytes_waiting: _Optional[int] = ..., media_bytes_waiting_for_signal: _Optional[int] = ..., snapshot_complete: _Optional[bool] = ..., media_not_on_phone: _Optional[int] = ..., media_damaged: _Optional[int] = ..., breaker: _Optional[_Union[Breaker, _Mapping]] = ..., past_breaker: _Optional[bool] = ...) -> None: ...

class FieldCount(_message.Message):
    __slots__ = ("path", "count")
    PATH_FIELD_NUMBER: _ClassVar[int]
    COUNT_FIELD_NUMBER: _ClassVar[int]
    path: str
    count: int
    def __init__(self, path: _Optional[str] = ..., count: _Optional[int] = ...) -> None: ...

class Breaker(_message.Message):
    __slots__ = ("known_messages", "changed_messages", "sample_size")
    KNOWN_MESSAGES_FIELD_NUMBER: _ClassVar[int]
    CHANGED_MESSAGES_FIELD_NUMBER: _ClassVar[int]
    SAMPLE_SIZE_FIELD_NUMBER: _ClassVar[int]
    known_messages: int
    changed_messages: int
    sample_size: int
    def __init__(self, known_messages: _Optional[int] = ..., changed_messages: _Optional[int] = ..., sample_size: _Optional[int] = ...) -> None: ...

class ChatCount(_message.Message):
    __slots__ = ("chat", "messages", "first_sent_ms", "last_sent_ms", "timed_messages", "skipped_by_policy")
    CHAT_FIELD_NUMBER: _ClassVar[int]
    MESSAGES_FIELD_NUMBER: _ClassVar[int]
    FIRST_SENT_MS_FIELD_NUMBER: _ClassVar[int]
    LAST_SENT_MS_FIELD_NUMBER: _ClassVar[int]
    TIMED_MESSAGES_FIELD_NUMBER: _ClassVar[int]
    SKIPPED_BY_POLICY_FIELD_NUMBER: _ClassVar[int]
    chat: StableId
    messages: int
    first_sent_ms: int
    last_sent_ms: int
    timed_messages: int
    skipped_by_policy: int
    def __init__(self, chat: _Optional[_Union[StableId, _Mapping]] = ..., messages: _Optional[int] = ..., first_sent_ms: _Optional[int] = ..., last_sent_ms: _Optional[int] = ..., timed_messages: _Optional[int] = ..., skipped_by_policy: _Optional[int] = ...) -> None: ...

class Skipped(_message.Message):
    __slots__ = ("what", "reason", "count")
    WHAT_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    COUNT_FIELD_NUMBER: _ClassVar[int]
    what: str
    reason: str
    count: int
    def __init__(self, what: _Optional[str] = ..., reason: _Optional[str] = ..., count: _Optional[int] = ...) -> None: ...
