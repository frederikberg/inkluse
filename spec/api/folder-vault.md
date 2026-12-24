# Folder vault

A vault can be a plain folder instead of a server. `inkluse mirror --to <dir>` writes this
layout, every read command accepts it with `--vault <dir>`, and an import writes it with no server
and no sign-in. It holds only sealed or clear-and-signed bytes, so it can be synced to any storage.
It is also the format of a migration: mirror out, upload in.

What a server keeps beyond it — members, sign-ins, invites, quotas, ingest order — has no place
here.

## Layout

```
<dir>/
├── inkluse-store.json                         {"format": "inkluse-folder-1", "owner_anchor": "<128 hex>"}
├── statements/<class>/<name>/<version>.stmt   one Statement message, exactly as signed and stored
├── streams/<device>/<gen>/<epoch>.seg         the records of one epoch, see Segments
├── blobs/<id[0:2]>/<id>.blob                  one complete blob: sealed chunks concatenated
└── incoming/                                  files being written; readers ignore it
```

- `<device>` and `<id>` are lowercase hex (32 characters); `<id[0:2]>` is the first two.
- `<gen>`, `<epoch>` and `<version>` are decimal, zero-padded to 10, 10 and 20 digits, so that a
  plain sort is numeric order.
- `<class>` and `<name>` are the statement's own (format.md §9.2), from `[a-z0-9-]`, so they are
  safe as path components.
- The current version of a statement is the highest `<version>` present.
- A blob's file records no device: which device uploaded it is not part of the layout.
- Nothing else may appear outside `incoming/`; a reader reports any other file as unexpected and
  otherwise ignores it.

## As an archive

Uploaded into an empty tenant (`importTenant` in [openapi.yaml](openapi.yaml), which says what of
it counts), the layout is one uncompressed tar stream with paths relative to `<dir>`.

## Segments

A segment is a sequence of frames, one per position of the epoch, starting at `seq 0`:

```
frame = u8(type) ‖ u32(len(data)) ‖ data
type 1  data is the record
type 2  data is a tombstone: the 84-byte header ‖ H2(record[84:])  (212 bytes)
```

The `k`-th frame holds `seq k`. A frame cut short at the end of the file is an append in progress
and is ignored; any other malformed frame is an error.

## Writing

- A writer holds an exclusive advisory lock (`flock`) on `inkluse-store.json` while it appends or
  replaces anything. Readers take no lock.
- Appending a batch obeys the same rules as the server (format.md §10.2): all of it or none, an
  exact repeat of what is there counts as stored, and the file is synced before the batch counts
  as stored. A refused batch reports the stored head, as the server does.
- Applying a redaction replaces frames by tombstones: the new segment is written under `incoming/`,
  synced, and renamed over the old one. A mirror does this only when told to
  (`mirror --apply-redactions`).
- A blob is assembled under `incoming/` and renamed into `blobs/` only once complete; a `.blob`
  file is never changed afterwards, and deleted only by applying a redaction that names it.
- Statements are written under `incoming/` and renamed into place; an existing `.stmt` file is
  never replaced.
