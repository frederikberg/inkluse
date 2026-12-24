# Vendored from libsignal

Copied unchanged from [libsignal](https://github.com/signalapp/libsignal) at tag `v0.110.0`, commit
`8e12b1526f34313ca1d5a59dcea355e47caecde8`, the commit [`spec/field-table.md`](../../../spec/field-table.md)
was checked against. Copyright Signal Messenger, LLC, licensed AGPL-3.0-only, the licence of this
repository (`LICENSE` at the root).

| here | in libsignal |
|---|---|
| `backup.proto` | `rust/message-backup/src/proto/backup.proto` |
| `canonical-backup.binproto` | `rust/message-backup/tests/res/canonical-backup.binproto` |
| `test-cases/valid/*.jsonproto` | `rust/message-backup/tests/res/test-cases/valid/` |
| `test-cases/valid-encrypted/*.source.jsonproto` | `rust/message-backup/tests/res/test-cases/valid-encrypted/` |
| `../../signal-backup/tests/libsignal/*.binproto.encrypted` | `rust/message-backup/tests/res/test-cases/valid-encrypted/` |

`backup.proto` is the descriptor the canonical walker navigates by and the source of the generated
types projection decodes into. The test cases are libsignal's own: real schema, invented data. A
`.jsonproto` file is a JSON5 array, `BackupInfo` first and one `Frame` per element after it, in the
protobuf JSON mapping.

Refreshing to a newer commit is a field-table change: the table binds field numbers of the pinned
descriptor, so a new pin goes with a new table version. The tag here and the tag of the libsignal
crates in the root `Cargo.toml` move together. `scripts/vendor_libsignal.py` copies every file of
the table from the commit named above, and `--check` (run by CI) fails while one differs.
