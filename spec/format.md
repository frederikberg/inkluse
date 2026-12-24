# Inkluse format, version 1

This document and the protobuf files under [`proto/`](proto/) define every byte Inkluse writes,
hashes, signs or encrypts. Two implementations built from them alone must produce and accept the
same bytes. MUST, MUST NOT and SHOULD mean what RFC 2119 says.

The specification is licensed under AGPL-3.0-only or Apache-2.0, at your option
([`LICENSE-APACHE`](LICENSE-APACHE), [`../LICENSE`](../LICENSE)).

The test vectors in [`vectors/`](vectors/) (§14) pin every byte below: a change to the format
changes them, and the format is not frozen before the first stable release.

## 1. Conventions

- Integers in binary layouts are unsigned and **big-endian**: `u8`, `u16`, `u32`, `u64`.
- `a ‖ b` is concatenation. `x[i:j]` is the bytes from offset `i` up to, not including, `j`.
- Strings in labels and prefixes are ASCII, without a terminator.
- **base64url** is RFC 4648 §5 without padding. A decoder MUST reject padding, characters outside
  the alphabet, and a final character whose unused bits are not zero, so every byte string has
  exactly one text form.
- **hex** is lowercase, two characters per byte. A decoder MUST reject uppercase.
- Times are milliseconds since the Unix epoch, UTC, as `int64`.
- Fixed sizes: tenant id 16 bytes, owner anchor 64, device id 16, blob id 16.
- Protobuf messages are proto3, defined in [`proto/inkluse/v1/`](proto/inkluse/v1/). A protobuf
  body that is hashed, signed or encrypted is used **as received**: no implementation re-encodes it
  before hashing or verifying.
- **Canonical encoding.** Every message of `record.proto`, `statement.proto`, `entry.proto` and
  `text.proto`, and every message nested in one, MUST be the canonical encoding of its fields:
  known field numbers only, in ascending field-number order, each field once (the elements of a
  repeated field consecutive), every varint (tags and lengths included) in its shortest form, no
  groups and no fixed-width wire types, and no field without explicit presence carrying its default
  value; a `oneof` member that is set is encoded even when its value is the default. Values are
  those of the field's type: `bool` is 0 or 1, `uint32` below 2^32, `int32` and enum values the
  64-bit sign extension of a 32-bit value, `string` valid UTF-8. Every implementation enforces this
  the same way: parse the bytes, re-encode the parsed message, and refuse unless the result equals
  the input. A protobuf encoder emits this form as long as every `oneof`'s members have
  consecutive field numbers with no other field between them (some encoders write a `oneof` at the
  place of its lowest-numbered member); the schemas keep to that, and a new field keeps to it too.
  The messages of `api.proto` are transport only and exempt.

## 2. Primitives

| Name | Definition |
|---|---|
| SHA-512, SHA3-512 | FIPS 180-4, FIPS 202 |
| HMAC-SHA-512 | RFC 2104, block size 128 bytes |
| HMAC-SHA3-512 | RFC 2104 with SHA3-512, block size 72 bytes (NIST's ACVP HMAC-SHA3-512 cases in `vectors/nist.json` are its vectors) |
| HKDF-Expand-SHA-512, HKDF-Expand-SHA3-512 | RFC 5869 §2.3 with the respective HMAC |
| ChaCha20-Poly1305 | RFC 8439 §2.8: 32-byte key, 12-byte nonce, 16-byte tag appended |
| AES-256-GCM | NIST SP 800-38D: 32-byte key, 12-byte nonce, 16-byte tag appended |
| Ed25519 | RFC 8032 §5.1, pure Ed25519 (no context, no pre-hash) |
| SLH-DSA-SHA2-192s, SLH-DSA-SHAKE-192s | FIPS 205, pure SLH-DSA with an **empty context string** |

### 2.1 Combined hash

```
H2(x)       = SHA-512(x) ‖ SHA3-512(x)                                   128 bytes
H2t(x, n)   = SHA-512(x)[0 : n/2] ‖ SHA3-512(x)[0 : n/2]                n even, n ≤ 128
```

`H2t` is the only way a combined hash is shortened: equal halves of both families, so a shortened
value still rests on either family. A prefix of `H2` (which would be SHA-512 alone) is never used.

### 2.2 Labels

Every derivation, hash input and signature input is built with one encoding:

```
Label(name, f1, …, fk) = "inkluse/1/" ‖ u32(len(name)) ‖ name ‖ u32(len(f1)) ‖ f1 ‖ … ‖ u32(len(fk)) ‖ fk
```

`name` is ASCII; each field `fi` is a byte string. Integers enter a label as fixed-width fields, so
`Label("reader", u32(1))` carries the field length 4 and the bytes `00 00 00 01`. Each name is
used in exactly one place, listed in §12.

### 2.3 Symmetric keys and the combiner

Every symmetric key `K` is 64 bytes, split `K1 = K[0:32]`, `K2 = K[32:64]`.

```
KDF2(K, ikm, info, n):
    prk1 = HMAC-SHA-512 (key = K1, msg = ikm)
    prk2 = HMAC-SHA3-512(key = K2, msg = ikm)
    return HKDF-Expand-SHA-512(prk1, info, n)  XOR  HKDF-Expand-SHA3-512(prk2, info, n)

PRF2(K, info, n) = KDF2(K, ikm = "" (empty), info, n)
```

`info` is always a `Label`. Each label name has exactly one output length `n` (§12): HKDF's output
for a shorter `n` is a prefix of the longer one, so one label at two lengths would relate them.

### 2.4 Randomness

Random bytes come from the operating system at the moment of use (`getrandom` or the platform's
equivalent). No user-space generator is used. Nothing depends on that randomness being unique:
where a random value meets a key, the derivation also takes position or content (§5.3, §7.2).

### 2.5 Padding

```
padded_len(L):
    L ≤ 256   → 256
    L ≤ 1024  → 1024
    L ≤ 4096  → 4096
    otherwise → padme(L)

padme(L):                                   L > 4096
    E = floor(log2(L))
    S = floor(log2(E)) + 1
    z = E − S
    mask = 2^z − 1
    return (L + mask) AND NOT mask
```

Examples: `padded_len(0) = 256`, `padded_len(300) = 1024`, `padded_len(4097) = 4352`,
`padded_len(5000) = 5120`, `padded_len(2^20) = 2^20`, `padded_len(2^20 + 1) = 1 081 344`. Padding
bytes are zero; a reader MUST reject non-zero padding.

### 2.6 Signatures

- **Ed25519** signatures are 64 bytes. A verifier MUST reject a non-canonical `S` (`S ≥ L`), a
  non-canonical encoding of `R` or `A`, and a small-order `A` or `R` (the checks of
  `ed25519-dalek`'s `verify_strict`). Signing is deterministic per RFC 8032.
- **SLH-DSA**, both parameter sets: public key 48 bytes, signature 16 224 bytes. Signing uses the
  hedged variant (`opt_rand` from the operating system); vectors use the deterministic variant
  (`opt_rand = PK.seed`). Both verify identically.
- A **triple signature** is `sig_ed25519 ‖ sig_slh_sha2 ‖ sig_slh_shake`, 64 + 16 224 + 16 224 =
  32 512 bytes, all over the same message, valid only if all three verify. An implementation that
  cannot verify SLH-DSA reports "hash-based signatures not checked", never "valid".
- A **key set** is three public keys. Wherever it is hashed it enters as three label fields
  `ed25519_pk (32), slh_sha2_pk (48), slh_shake_pk (48)`; in protobuf it is `KeySet`.

## 3. Keys and identifiers

### 3.1 The archive key

```
K      64 bytes from the operating system of the device that creates the archive
```

`K` is the root of the derivation tree. Nothing below it is random; everything is derived and
needs no backup.

### 3.2 Derivation tree

```
AK         = PRF2(K,  Label("authority"),                                    64)
OS         = PRF2(AK, Label("owner-sign"),                                   64)
  ed_seed  = PRF2(OS, Label("owner-ed25519"),                                32)
  for scheme in "sha2-192s", "shake-192s", part in "sk-seed", "sk-prf", "pk-seed":
  seed     = PRF2(OS, Label("owner-slh", scheme, part),                      24)
RK[g]      = PRF2(K,  Label("reader", u32(g)),                               64)    generation g ≥ 1
  W[d,g]   = PRF2(RK[g], Label("writer", d),                                 64)    d: device id
  LC       = PRF2(RK[g], Label("local", install_salt),                       32)    SQLCipher key
```

`install_salt` is 32 bytes from the operating system, stored in clear beside the replica. `LC` keys
the local copy's SQLCipher database and nothing else; it uses the newest generation in the local
copy's read key, and after a rotation the replica is re-keyed to the new generation's `LC` when it
is next opened. SQLCipher encrypts with AES-256 alone: the local copy is the one store that rests on
a single cipher. The small secrets a client keeps beside it are local seals (§10.5).

### 3.3 Owner keys from seeds

- **Ed25519**: `ed_seed` is the 32-byte RFC 8032 private key.
- **SLH-DSA**, each scheme: the three 24-byte seeds go to FIPS 205 Algorithm 18,
  `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`.

Any implementation of Algorithm 18 produces the same keys; NIST's ACVP SLH-DSA keyGen vectors
(three seeds in, key pair out) decide. The Rust core uses the `fips205` crate's
`KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed)`, a documented public constructor (in `fips205`
0.5.0: `src/lib.rs`, the `KeyGen` impl's `keygen_from_seed`, which feeds the three seeds to
Algorithm 21 through a fixed byte source; `src/traits.rs`, the trait's documented default). The
crate is pinned with `=`, and the ACVP keyGen vectors (`vectors/nist.json`) run in the core's
tests, so a change in a later release fails CI rather than changing every owner key and the owner
anchor. The `slh-dsa` crate (0.2.0) is not used: its seeded constructor
`SigningKey::slh_keygen_internal` is `#[doc(hidden)]` and documented as "not intended for general use", `SigningKey::new` depends on the
crate's internal draw order, and its serialized-key constructor needs the public root, which only
key generation computes.

Owner private keys are never stored; every owner act re-derives them from `K`.

### 3.4 Owner anchor, tenant id, device id

```
OA         = H2t(Label("owner", owner key set), 64)                      64 bytes
tenant id  = OA[0:8] ‖ OA[32:40]                                         16 bytes
device id  = H2t(Label("device", device key set), 16)                    16 bytes
```

`OA` is the trust anchor: a directory is valid only if its owner key set yields the `OA` the
reader holds (from its read key, or the memory of a keyless checker, §10.3). The tenant id
equals `H2t(Label("owner", …), 16)`; it names a tenant inside records and labels, and no check
relies on it for authenticity. A vault keys tenants by `OA`, never by the tenant id. A device id
is bound to the device's keys, so no device can claim another device's id.

### 3.5 Device keys

A device (an importer) generates its own Ed25519 and two SLH-DSA key pairs from the operating
system when it enrols itself, before anything is signed with the archive key. They never leave the
device and are never derived from `K`. A device enrols itself by deriving the owner keys from `K`
and signing the directory version that lists it (§9.3); listing a device the directory already
holds changes nothing.

## 4. Records

A stream is everything one device writes. Its records are addressed by `(gen, epoch, seq)`.

### 4.1 Header

```
offset size  field
0      4     magic   "IKL1"
4      1     kind    0 open · 1 entry · 2 mark · 3 seal
5      1     suite   0
6      2     flags   0
8      16    tenant  tenant id
24     16    device  device id
40     4     gen     generation, ≥ 1
44     4     epoch   from 0 within (device, gen)
48     4     seq     from 0 within the epoch, ≤ 4095
52     32    salt    entry: §5.2; open, mark, seal: 32 zero bytes
                                                                    total 84 bytes
```

Writers, readers and the vault MUST refuse any other magic, kind, suite or flags value, a tenant
other than the stream's, a `gen` of 0, a `seq` above 4095, an `open` at a `seq` other than 0 or
another kind at `seq` 0, and a non-zero salt on a clear record. A reader refuses
the whole batch (§10.2) that contains such a record.

### 4.2 Layouts

```
entry    = header ‖ ciphertext                                   §5
clear    = header ‖ u32(len(msg)) ‖ msg ‖ signatures             §6       (open, mark, seal)
body     = record[84:]                                           everything after the header
```

`msg` is the protobuf message of the kind: `Open`, or `Checkpoint` for mark and seal.
`signatures` is one Ed25519 signature (64 bytes) for open and mark, a triple signature (32 512
bytes) for seal. The record ends there; trailing bytes are an error. An entry's padded plaintext is
at most 16 MiB (`2^24` bytes); a clear `msg` is at most 64 KiB.

### 4.3 Record hash and tombstone

```
rh(record)  = H2(Label("record", header, H2(body)))
tombstone   = header ‖ H2(body)                                  212 bytes
```

A tombstone stands in for a redacted record. Its `rh` is computed from its two parts and equals the
`rh` of the record it replaces. Only records of kind `entry` may be tombstones.

### 4.4 Epochs and generations

- `C[0] = W[d,g]`, `C[e+1] = PRF2(C[e], Label("next"), 64)`.
- `EK[e] = PRF2(C[e], Label("epoch", tenant, device, u32(gen), u32(e), u8(suite)), 64)`.
- `EK` exists in memory only and is never written to disk.
- An epoch's record at `seq 0` is its `open`; sequence numbers are contiguous; the epoch's last
  record is a mark or seal with `final = true`, and nothing follows it in that epoch.
- Epoch numbers are contiguous from 0 per `(device, gen)`. An `open` is accepted (by the vault and
  by readers) only if the device's preceding epoch ended in a final checkpoint (a final mark or a
  final seal: the final seal §6.3 asks of a writer at a generation change is the writer's rule,
  and no judge refuses a final mark there), the open's `u_prev`
  equals the `u` after that epoch (§4.5), and its `(gen, epoch)` is `(g, e+1)` after `(g, e)`, or
  `(g', 0)` for a generation `g' > g` that the directory lists. A device's first open is `(g, 0)`
  for a generation the directory lists (a writer uses the active one), with `u_prev = u_{-1}`.
  Once a device has a record in `g+1`, nothing further from it in `g` is accepted.
- Maxima per epoch: 4096 records (the `seq` limit of §4.1); 64 MiB (`2^26` bytes) of record
  bytes, the sum of `len(record)` over the epoch's records, open and final checkpoint included;
  and one hour of wall time, which a writer keeps by writing nothing but the epoch's final
  checkpoint more than one hour after its open. Writers, readers and the vault MUST refuse a batch
  after which an epoch holds more than `2^26` record bytes, counting each record as they hold it (a
  tombstone as its 212 bytes, so redaction never makes an honest epoch exceed the limit). The hour
  is measured on the writer's own clock and no judge checks it. The maxima are limits, not
  triggers: a batch writer such as the importer opens a new epoch only when a run reaches one, and
  otherwise uses one epoch per run (§6.3).

### 4.5 Chains

```
t_0      = rh(open)
t_i      = H2(Label("chain", t_{i-1}, rh(record_i)))                      i ≥ 1, every kind
u_{-1}   = H2(Label("genesis", tenant, device))
u_k      = H2(Label("epoch-chain", u_{k-1}, rh(final checkpoint of the device's k-th epoch)))
```

`t` runs inside one epoch. `u` runs over every epoch of the device in `(gen, epoch)` order across
generations; `k` counts the device's epochs from 0. A checkpoint at `seq s` carries `t_{s-1}` and
`u_{k-1}`, the `u` before its own epoch; so does the epoch's `open`.

## 5. Entries

### 5.1 Plaintext

The plaintext is a protobuf `Entry` ([`entry.proto`](proto/inkluse/v1/entry.proto)), length-prefixed
and padded. What an `Observation` keeps of Signal's bytes, and how it is identified, is the field
table's ([`field-table.md`](field-table.md)).

```
p = u32(len(entry)) ‖ entry ‖ zero bytes,   len(p) = padded_len(4 + len(entry)) ≤ 2^24
```

A reader MUST reject `p` whose length prefix exceeds `len(p) − 4`, whose length is not
`padded_len(4 + prefix)`, or whose padding is not zero. So an entry whose `len(record) − 116` is
not a value of `padded_len` is malformed before it is opened.

### 5.2 Sealing

```
SK      = PRF2(EK[e], Label("salt-key"), 64)
r       = 32 bytes from the operating system, never stored or sent
salt    = KDF2(SK, ikm = r ‖ header0 ‖ H2(p), Label("salt"), 32)        header0: the header, salt zero
k_a ‖ n_a ‖ k_b ‖ n_b = PRF2(EK[e], Label("rec", salt), 88)             32 ‖ 12 ‖ 32 ‖ 12
header  = header0 with the salt filled in
c1      = ChaCha20-Poly1305.Seal(k_a, n_a, aad = header, p)
c2      = AES-256-GCM.Seal     (k_b, n_b, aad = header, c1)
entry   = header ‖ c2                                                  116 bytes beyond len(p)
```

### 5.3 Why the salt is derived

Two entries share keys only if `r`, position and plaintext all repeat, which reveals that the same
thing was written twice at the same place and nothing else. A duplicated process memory (a VM clone
or a restored snapshot) therefore causes no key or nonce reuse.

### 5.4 Opening

A reader derives `EK[e]` from its read key and the keys from the header's salt, removes AES-256-GCM,
then ChaCha20-Poly1305, and unpads. An entry under a valid checkpoint that fails to open is
reported as "sealed but unreadable" and does not stop the stream.

## 6. Clear records

### 6.1 Signature input

```
m = Label("record-sig", header, msg)
```

The device named in the header signs `m` with its Ed25519 key (open, mark) or with all three of its
keys (seal); its keys come from the directory (§9).

### 6.2 Messages

- **open** (`Open`): wall time, software version, directory pin, `u_prev` (§4.5). Its pin is a
  `DirectoryPin` with a 128-byte hash, like a checkpoint's; readers count it (§10.3).
- **mark** and **seal** (`Checkpoint`): wall time; directory pin; `t_prev` (`t` through
  `seq − 1`); `u_prev` (equal to the epoch's open); `final`; the source clock and `last_import`.
  The covered count is the record's own `seq`.
- **The source clock** `source_as_of_ms` is Signal's `BackupInfo.backupTimeMs` from the newest
  authenticated backup whose text the writer has imported; it advances with text, whether or not
  every attachment has arrived. 0 means nothing imported yet. `last_import` is the result of the
  writer's latest import run: ok, ok with media incomplete, waiting, or failed.

### 6.3 Marks, seals and the two clocks

- Every upload batch ends in a mark or seal (§10.2). Records under a valid mark are class
  **ed25519**: nobody without the device's key can add, drop, reorder or alter them.
- A seal is a checkpoint with the triple signature. It covers every earlier record of the device
  through `t_prev` and `u_prev`; records under a valid seal are class **full**. A seal is valid
  only once all three of its signatures verified: a judge that checks Ed25519 alone (the vault)
  never grants class full, and a verdict records which signatures it checked, so a head persisted
  from it keeps that. There is no third class: records not under a checkpoint are never applied.
- **Writer rule.** A writer writes one epoch per run (one pass over its source) and seals by what
  stands unsealed, and by its seal clock once that is older than its **seal interval**, a
  writer's configured duration below the judges' seal warning threshold (reference value 7 days).
  An entry of the device's stream **stands unsealed** while no seal follows it in chain order. A
  seal is **due** while the device's seal clock (below) is older than the seal interval.
  - A run's closing checkpoint, the epoch's final one, is a seal when an entry stands unsealed or a
    seal is due, and a mark otherwise.
  - A run that begins while an entry stands unsealed makes its first checkpoint a seal, if it has
    the time a seal takes.
  - A writer that is cancelled closes with a mark; its next run then begins with an entry
    unsealed.
  - A generation change closes the old generation with a final seal (§10.1).

  Judges do not enforce the writer rule: records under a mark are valid and class ed25519 however
  much stands unsealed.
- Time is the writer's signed wall time; the vault's clock is never used for a verdict. "Newest"
  means last in chain order, never the largest time. A newest checkpoint whose wall time is ahead
  of the judge's own clock (beyond a configured skew) makes the device **unverified**. Only
  devices whose directory entry is `watched` are judged; revoked devices are not judged.
- **Judge rule.** A judge holds two pairs of thresholds in its configuration, each a warning and an
  alarm: one for the device and source clocks (reference values 48 and 72 hours), one for the seal
  clock (reference values 10 and 14 days). Each of a device's three clocks is **fresh** while
  `now − clock` is at most its warning threshold, a **warning** while it is at most its alarm
  threshold, and an **alarm** beyond.
  - The **device clock** is the wall time of the device's newest checkpoint, or the device's
    `enrolled_at_ms` while it has none.
  - The **source clock** is the newest checkpoint's `source_as_of_ms`, or the device's
    `enrolled_at_ms` while that is 0 or there is no checkpoint. A newest checkpoint whose
    `last_import` is `FAILED` makes the source **failed** whatever the clock says.
  - The **seal clock** is the wall time of the device's newest seal whose three signatures the
    judge verified, or the device's `enrolled_at_ms` while there is none. A seal checked with
    Ed25519 alone does not move it.
  - A device is **behind a rotation** when its newest checkpoint lies in a generation that the
    judge's directory retires, its `last_import` is not `FAILED`, and its wall time is later than
    the warning threshold after the `issued_at_ms` of the first directory version that retires that
    generation. Every read key issued before that version reads what the device writes. A writer
    that sees the rotation moves to the new generation, or writes its one `FAILED` seal (§10.1);
    one that keeps writing in the old generation was not shown the directory.
- **What the seal clock bounds.** Marks and opens carry Ed25519 alone. Were Ed25519 broken, whoever
  holds the vault could drop a device's newest records and append forged marks with fresh times,
  or, holding a read key as well, forged entries under them: the device and source clocks stay
  fresh. Seals carry both hash-based signatures as well, so the seal clock keeps aging, and such a
  stretch goes at most the seal warning threshold without a warning and the seal alarm threshold
  without an alarm (with the reference values, 10 and 14 days after the device's newest seal).

## 7. Blobs

### 7.1 Layout

A blob is one attachment's file, stored apart from the entry that names it.

```
S       = file size;   T = padded_len(S)
m       = file ‖ zero bytes up to T
chunks  = m in pieces of 2^20 bytes, the last possibly shorter;   N = ceil(T / 2^20),  1 ≤ N ≤ 2^20
```

### 7.2 Keys

```
BS       = 64 bytes from the operating system
blob id  = 16 bytes from the operating system
h        = H2(file)                                             computed before the first chunk is sealed
k_a ‖ n_a ‖ k_b ‖ n_b = KDF2(BS, ikm = h, Label("chunk", blob id, u32(i), u32(N), u8(final)), 88)
aad      = Label("chunk-aad", blob id, u32(i), u32(N), u8(final))         final = 1 only for i = N−1
sealed_i = AES-256-GCM.Seal(k_b, n_b, aad, ChaCha20-Poly1305.Seal(k_a, n_a, aad, chunk_i))
blob     = sealed_0 ‖ … ‖ sealed_{N−1}                                    each chunk 32 bytes longer
hc       = H2(blob)
```

Where the source carries its own MAC over the file (Signal's attachments do), the writer verifies
it before computing `h`. Chunk keys depend on `BS`, the blob id, `h` and the chunk's place, so
a file that changes between two upload attempts under the same `BS`, or one file sealed twice
under one `BS` with two ids, never meets the same key and nonce twice. Equal files never produce
equal ciphertext or ids.

### 7.3 Reference and order

The entry naming a blob carries a `BlobRef`: id, `BS`, `h`, `hc`, `S`, `N`. A reader refuses a
reference whose `S` exceeds `2^40` (checked before padding it) or whose `N` does not follow from
`S`. A blob is uploaded to completion before the entry naming it is put in a batch.

The writer reads the file twice — once for `h`, once to seal — from one open handle or a private
copy, and completes the blob only if the sealing pass recomputes the same `h`. A resumed upload
recomputes `h`; if it differs, the writer abandons the blob and seals the file again under a new
blob id and a new `BS`. A resumed upload of an unfinished blob that the vault has dropped
starts again the same way, under a new blob id and a new `BS`. The vault stores each chunk once (a second
write to a stored chunk is refused) and completes a blob only if the stored bytes hash to the `hc`
the writer names. Readers check each chunk as they read it and `h` after a full read; range reads
are reader-authenticated only. `hc` lets anyone holding the entry check a stored or mirrored copy
without decrypting.

## 8. Redaction

Redaction removes an entry's bytes and keeps its place in the chain.

- Only the owner redacts, with a `redaction` statement (§9.2). Only kind `entry` can be redacted.
  Each target is `(device, gen, epoch, seq, H2(body))`; a statement may also name blob ids.
- The vault refuses a redaction whose `H2(body)` differs from what it stores at that position, and
  applies a valid one when it stores it: each target becomes its tombstone (§4.3), each named blob
  is deleted.
- A reader loads and verifies every redaction statement before it reads any stream, and re-reads
  the list on every sync. Every named position counts as redacted whether the vault serves a
  tombstone or the full bytes; rows, index entries and cached media derived from it are deleted. A
  tombstone at a position no statement names refuses the batch.
- **Suppression.** A redaction statement carries a sealed note naming what was redacted in terms
  that survive a re-import: message identities `(chat, author, sent time)`, observation
  identities, and the files of the blobs it names by Signal's plaintext hash
  (`Media.signal_plaintext_hash`). The importer writes no observation that matches any note and
  uploads no file a note names, so the next backup does not bring a redacted message or its file
  back. A message's sent time is the original message's: for an edited message, the `dateSent` of
  its oldest revision, so every revision and every backup of it match one identity. A message
  identity matches every message of that chat and author sent at that time.

  ```
  NK    = PRF2(RK[note_gen], Label("redaction-note", name), 64)
  aad   = Label("redaction-note-aad", tenant, name)
  p     = u32(len(note)) ‖ note ‖ zero bytes,   len(p) = padded_len(4 + len(note))
  salt  = KDF2(PRF2(NK, Label("salt-key"), 64), ikm = r ‖ aad ‖ H2(p), Label("salt"), 32)
  k_a ‖ n_a ‖ k_b ‖ n_b = PRF2(NK, Label("rec", salt), 88)
  sealed_note = salt ‖ AES-256-GCM.Seal(k_b, n_b, aad, ChaCha20-Poly1305.Seal(k_a, n_a, aad, p))
  ```

  `note` is a `RedactionNote`, `r` 32 bytes from the operating system, `note_gen` a generation the
  read keys hold. The `NK` label differs from every entry derivation, so no note key equals an
  epoch key. A reader refuses `p` by the rules of §5.1.
- A mirror applies redactions only when told to (`mirror --apply-redactions`), and then only after
  verifying all three owner signatures against `OA`.
- Redaction is a request an honest host follows. A host that kept the bytes, every mirror not told
  to apply it, every replica and the source folder are separate copies.

## 9. Statements

### 9.1 Envelope and signature

A statement is a protobuf `Statement` ([`statement.proto`](proto/inkluse/v1/statement.proto)):
tenant, class, name, version, the body bytes, and the owner's triple signature over

```
Label("statement", tenant, class, name, u64(version), H2(body))
```

`class` and `name` are ASCII from `[a-z0-9-]`. Versions of one `(class, name)` start at 1 and grow
by exactly 1; a claim is version 0. The vault verifies the owner's Ed25519 signature and the
version step before storing; readers verify all three signatures and the owner keys against `OA`.

A **directory pin** (`DirectoryPin`) is a directory statement's `(version, H2(body))`.

### 9.2 Classes

| class | name | body |
|---|---|---|
| `directory` | `main` | `Directory` |
| `redaction` | `1`, `2`, `3`, … in decimal, contiguous; each at version 1 | `Redaction` |
| `purge` | `main`, version 1 | `Purge` |
| `claim` | `main`, version 0; never stored as a statement | `Claim` |

Redaction names are contiguous so a reader can tell when one is withheld. `Purge` names the vault's
base URL, a `not_after_ms` at most 7 days after its wall time, and a 16-byte random nonce; the vault
accepts it only for its own URL, before that time, and with a nonce it has not seen. `Claim` is
presented when a tenant is created (vault URL, the creating sign-in's OIDC issuer and subject,
`not_after_ms`, nonce) and proves that the person creating the tenant holds the owner keys; the
vault checks every field and the Ed25519 signature, and remembers the nonce.

### 9.3 The directory

`Directory` lists the owner key set; every generation (number, status; exactly one active); every
device (id, role, key set, whether it is `watched`, status, enrolment time, and for a revoked
device its last valid seal as `(gen, epoch, seq, rh)` or explicitly none). Device ids are unique,
each is the id its key set yields (§3.4), its role is `IMPORTER`, and entries are never removed:
every generation is `ACTIVE` or `RETIRED`, and every device and generation a version lists stays
listed in every later version. It names no person or chat; device names live in local copies.

`watched` means that judges judge the device's clocks (§6.3). A later version may switch it off:
that is how a device goes out of use. It stays enrolled, and everything it wrote stays valid. Only
a revocation retracts anything.

Every version after the first carries `prev_hash`, the `H2` of the previous version's body, so the
versions form a chain. Readers check it along the versions they are given. An owner act builds on
the newest version it has verified and refuses one below the acting client's memory (§10.3).

A revoked device's stream counts only up to the named seal, and only if the stream holds a seal at
that position with exactly that `rh`; otherwise none of it counts, and with "none" nothing does. A
reader refuses a batch that holds the named position with another kind or another `rh`, and
every batch of a device revoked with "none"; of a batch that crosses the named seal, the records
after it are left out.
Records after the named seal that a replica had applied are retracted at its next sync, with one
exception: a revocation whose cut lies below a seal the replica verified with all three signatures
(with "none": any such seal) stops its sync and retracts nothing until the replica's owner accepts
it. The acting client names the seal its store shows; one that remembers nothing cannot tell an
older seal from the newest, and the replica that verified the newer one is where that shows. An
acting client refuses "none" for a stream its store holds records of, unless the owner asks for
exactly that cut.

## 10. Writer and reader rules

### 10.1 Writer

The device's signing keys come from the writer's caller. State directory (excluded from backups
and volume snapshots, mode 0700): the outbox of finished records, marks and seals included; the
highest directory version seen; the progress of an unfinished blob (§7.3: its id, its `BS` under a
local seal (§10.5), `h`, the next chunk, and `H2` of the sealed chunks before and at the next chunk,
kept before that chunk is sent; a resumed upload sends neither unless it seals them to the same
bytes, and otherwise starts over under a new blob id and `BS`). In memory only: `EK`. Every record, checkpoints included, is in
the outbox and synced to disk before it is uploaded, and the writer's position `(next seq, t, u)`,
with whether an entry stands unsealed (§6.3), is always recomputed from the outbox, never kept
beside it, so no crash point can produce two different signed records at one position.

- Before opening an epoch, fetch the directory and verify it against `OA`; refuse a version below
  the highest seen. If it cannot be fetched, continue under the highest version seen; never write
  having seen none. Revoked: stop. New generation: close the old one with a final seal first.
- Append: seal the entry, write it to the outbox, sync to disk.
- Upload batches (§10.2). Stored: done. Refused with the stored head: if that head is a point of
  the writer's own outbox history (same position, same `t`), resume after it; otherwise stop and
  alarm ("the vault holds other bytes at my position"). No answer: retry the same bytes. Nothing
  else in a reply changes what the writer writes.
- After a crash: recompute the position from the outbox, write a final mark for the dangling
  epoch, then open a new epoch.
- A writer that meets an active generation its read key has no key for writes one seal with
  `last_import = FAILED` and then nothing until it has the key.
- A writer whose state is lost enrols itself as a new device; state is never restored from a
  backup.

### 10.2 Batches

A batch is a contiguous run of records of one `(device, gen, epoch)` that ends in a mark or seal.
The vault stores a batch as a whole or not at all, and only when:

- every header names the route's tenant and device and the position it is stored at;
- it continues the stored stream: its first `seq` is the epoch's stored count, or it starts a new
  epoch with an `open` that meets the epoch boundary rule of §4.4;
- the generation rule of §4.4 holds;
- every clear record's Ed25519 signature verifies under the device's key in the vault's current
  directory, and the device is active there;
- every checkpoint's `t_prev` equals the chain the vault computes over its stored records of the
  epoch and the batch, every `u_prev` in the batch is the epoch's, and no record follows a final
  checkpoint;
- every checkpoint's directory pin, not only the closing one's, names a version the vault holds,
  with that hash; the `open` carries a directory pin whose hash is 128 bytes (§6.2), which is not
  looked up;
- every clear message is canonical (§1), and the epoch stays within its record bytes (§4.4).

These are the reader's stream rules (§10.3) with Ed25519 as the only signature checked.

Size and rate limits apply before any hashing. A repeat is recognised by `rh`, which also matches a
tombstone, and answered as stored; stored bytes are never rewritten. An honest vault never serves a
record that is not under a checkpoint.

### 10.3 Reader

Persisted: highest verified directory pin; per stream the verified head `(gen, epoch, seq, t, u)`,
the record bytes of its epoch so far and whether it was verified with all three signatures; newest
seal per device.

A **keyless checker** (a status check that holds the owner anchor and no read key) persists a
**memory** of public data: the highest directory pin it has verified and each device's newest
seal position. A lower directory version, another hash at a version it knows, or a stream that
ends below a remembered seal is an alarm. A reader holding a read key keeps the same memory, and
the memory is its floor: a read key's floor only raises a lower one, so a read key keeps reading
while the directory gains versions. A read key whose floor names another directory at the version
the memory holds is refused (a fork); one that holds no key of the active generation reads nothing
new and is reported as such.

- **Directories held.** A reader fetches and chain-verifies every directory version from 1 up to
  the newest it is served, whatever its floor: a batch whose checkpoint pins a version the reader
  does not hold is refused, and honest streams pin every version they were written under. The floor
  governs only the rollback and fork checks below.
- **Choosing the directory.** A candidate `D` must verify against `OA` (all three signatures) and
  be at or above the reader's floor (its persisted version, else the floor it was issued with:
  the read key's, or the keyless checker's memory). Count the directory pins in opens and
  checkpoints valid under `D`, leaving out those signed by a device `D` marks revoked at positions
  after the last valid seal `D` names. A counted pin above `D`'s version means rollback: stop. A
  counted pin at or below it whose hash differs from the known directory of that version means a
  fork: stop.
- **Streams.** Contiguous `seq` and epoch numbers; recompute `t` and `u`; verify clear records
  against the device's keys; every checkpoint's pin names a version the reader holds, with that
  hash; canonical clear messages (§1); the epoch's record bytes (§4.4); tombstones only as §8
  allows; unknown kinds, suites and flags refuse the batch.
- **Forks.** A stored head that no longer matches what the vault serves, or two validly signed
  records at one position seen across a vault and a mirror: the device is forked, nothing after the
  fork point counts as verified, and the owner resolves it by a revocation naming the last good
  seal.
- **Staleness.** The two clocks of §6.3. A vault that withholds a watched device's newest records
  shows clocks that age, so even a reader with no memory reports the withholding once a clock
  passes the judge's thresholds.

### 10.4 Mirrors

A mirror checks each blob against the `hc` the vault lists, never deletes an object because the
source stopped listing it, never applies a purge, and applies redactions only as §8 says.

### 10.5 Local seals

A small secret that a client keeps in its state directory (a blob secret of an unfinished upload,
the import's counts per chat) is sealed under a key of the read key with both ciphers, the way a
redaction note is:

```
LS    = PRF2(RK[g], Label("local-seal", use), 64)
aad   = Label("local-seal-aad", use, context)
salt  = KDF2(PRF2(LS, Label("salt-key"), 64), ikm = r ‖ aad ‖ H2(p), Label("salt"), 32)
k_a ‖ n_a ‖ k_b ‖ n_b = PRF2(LS, Label("rec", salt), 88)
local = salt ‖ AES-256-GCM.Seal(k_b, n_b, aad, ChaCha20-Poly1305.Seal(k_a, n_a, aad, p))
```

`r` is 32 bytes from the operating system, `g` a generation the client's read key holds, and `p`
the secret, unpadded. `use` and its context are `blob-secret` with the blob id, or `import-chats`
with an empty context. A local seal never leaves the device; under another generation, use or
context it does not open, and the client then starts that work again.

## 11. Text forms

Every secret or exchanged object has one text form:

```
<prefix>.<base64url(payload)>.<base64url(H2t(Label("text-check", prefix, payload), 4))>
```

The check catches typing and copy errors; it is not authentication. A decoder MUST reject a wrong
prefix, a wrong check and a payload of the wrong length.

| prefix | payload | secret |
|---|---|---|
| `inkluse-archive-key-1` | the archive key `K`, 64 bytes | yes |
| `inkluse-read-key-1` | `ReadKey` | yes |
| `inkluse-signal-backup-key-1` | Signal's 32-byte `BackupKey` | yes |
| `inkluse-anchor-1` | `OA`, 64 bytes | no |

The typed form is the only form any command accepts for `BackupKey`. Signal's own 64-character
recovery key has no Inkluse text form: only `signal-key derive` and the phone app's setup read it,
and every other command refuses a bare 64-character string.

### 11.1 Read key

`ReadKey` ([`text.proto`](proto/inkluse/v1/text.proto)): `OA`, vault address, every `(g, RK[g])`
it may read, the directory pin at issue as the floor of a reader that has no memory yet (§10.3),
issue time. The holder reads everything of
the generations it lists and cannot compute `AK`: it cannot sign as owner, add a device, revoke or
rotate. Writing needs a device's signing keys as well.

## 12. Label registry

Every label name, its use and, for derivations, its output length. A new use adds a row; no row is
reused.

| name | fields | use | n |
|---|---|---|---|
| `authority` | — | `AK` | 64 |
| `owner-sign` | — | `OS` | 64 |
| `owner-ed25519` | — | owner Ed25519 seed | 32 |
| `owner-slh` | scheme, part | owner SLH-DSA seeds | 24 |
| `reader` | u32 g | `RK[g]` | 64 |
| `writer` | device id | `W[d,g]` | 64 |
| `local` | install salt | `LC`, the local copy's SQLCipher key | 32 |
| `next` | — | `C[e+1]` | 64 |
| `epoch` | tenant, device, u32 gen, u32 e, u8 suite | `EK[e]` | 64 |
| `salt-key` | — | `SK` (under `EK`, `NK` or `LS`) | 64 |
| `salt` | — | entry, note and local seal salt | 32 |
| `rec` | salt | entry, note and local seal keys | 88 |
| `chunk` | blob id, u32 i, u32 N, u8 final | chunk keys | 88 |
| `chunk-aad` | blob id, u32 i, u32 N, u8 final | chunk associated data | — |
| `owner` | owner key set | `OA` (`H2t`, 64) | — |
| `device` | device key set | device id (`H2t`, 16) | — |
| `record` | header, H2(body) | `rh` | — |
| `chain` | t, rh | `t_i` | — |
| `genesis` | tenant, device | `u_{-1}` | — |
| `epoch-chain` | u, rh | `u_k` | — |
| `record-sig` | header, msg | clear record signatures | — |
| `statement` | tenant, class, name, u64 version, H2(body) | statement signatures | — |
| `identity` | canonical form | observation identity (`H2t`, 64) | — |
| `group` | group master key | stable group id (`H2t`, 32) | — |
| `call-link` | call link root key | stable call link id (`H2t`, 32) | — |
| `redaction-note` | statement name | `NK` | 64 |
| `redaction-note-aad` | tenant, statement name | note associated data | — |
| `local-seal` | use | `LS` | 64 |
| `local-seal-aad` | use, context | local seal associated data | — |
| `custom-color` | canonical color | stable custom color id (`H2t`, 32) | — |
| `text-check` | prefix, payload | text form check (`H2t`, 4) | — |

## 13. Libraries

The Rust core and the Python reference reader agree on every vector and share no format code.

- Rust: RustCrypto `chacha20poly1305`, `aes-gcm`, `hmac`, `sha2`, `sha3` (HKDF-Expand is written
  over `hmac` and checked against `hkdf` in the tests); `ed25519-dalek` with `curve25519-dalek` for
  the encoding checks of §2.6; `fips205` (§3.3); `getrandom`. CI fails if a user-space random
  generator enters `crates/core`'s dependency tree.
- Python (`tools/refdecrypt`): `cryptography` provides every primitive but SLH-DSA, which its
  releases do not offer (checked at 51.0.1). The reference reader implements SLH-DSA key generation
  and verification for both parameter sets from FIPS 205, checked against `vectors/nist.json`, so
  it verifies all three signatures of a triple; it reads protobuf bodies by field number.

## 14. Test vectors

[`vectors/`](vectors/) holds JSON files. `nist.json` is extracted from NIST's ACVP files; the
others are generated deterministically by the Rust core's tests, which rebuild them and fail on
any difference. The reference reader checks every one. Byte strings
are lowercase hex, record positions are `[gen, epoch, seq]`, and each file opens with a
`description`. Each `*_invalid` list holds inputs an implementation MUST refuse, with the rule that
refuses them as `reason`; each such input is valid but for that one rule, so an implementation
that leaves the rule out accepts it. Where the vault takes part, `vault_refuses` says whether it
refuses the input too: it checks Ed25519 only (§10.2), so batches whose only fault is in an
SLH-DSA signature are refused by readers alone.

| file | contents |
|---|---|
| `primitives.json` | `H2`, `H2t`, `Label`, `KDF2` for every derivation label of §12, `padded_len`, the length-prefixed frame, base64url and hex |
| `nist.json` | NIST ACVP cases: HMAC-SHA3-512; SLH-DSA-SHA2-192s and -SHAKE-192s key generation, deterministic signing and verification (pure, with a context) |
| `ed25519.json` | the strict checks of §2.6, among them cases a permissive verifier accepts |
| `keys.json` | the derivation tree from the archive key to owner keys, `OA`, tenant id, reader, writer, chain, epoch and local keys, device ids, `u_{-1}` |
| `blobs.json` | sealed blobs, two two-chunk blobs given by a byte pattern, blobs to refuse, references to refuse before any blob is read |
| `scenario.json` | one tenant: read key, three directory versions, one device's stream over two generations in four batches with the head after each, the entries' derivations, a redaction with its note and tombstone, a revocation cutting the last batch, a directory version that switches the device to not watched, purge and claim statements, text forms. The stream's epochs as runs under the writer rule (`runs`: the end of each, whether an entry stands unsealed before and after it, and whether a seal was due), followed by two runs in the last `batches_valid` item, and the last of them again when a seal is due (`runs_seal_due`); the judge rule at two configured threshold sets (`judge_cases`: the three clocks and a device behind a rotation). To refuse: batches (after a number of the honest ones; an item is a `record`, a `tombstone`, or `record_zeros`, a header followed by zero bytes up to `len`), records and tombstones, entries, notes, directory chains, single statements, revocations (the honest batch refused under each), text forms, and runs that break the writer rule (`runs_invalid`, after a number of the runs; every judge accepts their records, only the writer rule refuses them). `batches_valid` holds batches outside the honest stream that every judge accepts |
