# Trust model

What Inkluse protects, against whom, and what it accepts. Read this before you decide where a
vault runs and which computer gets the read key.

## In one paragraph

Everything is encrypted on the phone before it leaves, with a key only you have. The server
stores what it gets and cannot read it. It also cannot change anything unnoticed, because every
upload is signed by your phone and your computer checks the signatures; what it deletes or holds
back, the computer's daily check notices once it has seen it. Noticing is not keeping: the
attachments live at the server alone unless `inkluse mirror` copies them elsewhere. Your password
manager holds the master key. A computer can read the archive only while you hand it a read-only
key; before and after, its copy of the archive is ciphertext. Whatever a program on that computer
was shown while it had the key is as private as that computer.

## The keys

- **The archive key** (`inkluse-archive-key-1.…`) is the one secret everything else follows from.
  The phone app makes it when you create an archive (or `inkluse init` does on a computer), you
  save it in your password manager, and the app forgets it once setup is through (while a screen
  shows or takes it, the app holds it as ordinary text, which the platform may keep in memory
  until it is reused). You need it
  again for a new phone, a new read key, a lost device, and the owner's commands on a computer.
- **The read key** (`inkluse-read-key-1.…`) reads everything written up to the next rotation and
  can write nothing. The phone keeps it and shows it on the Keys screen; it is what a computer
  is given.
- **Each device's signing keys** stay on that device. A phone enrols itself into the archive's
  device list, which the archive key signs, and every batch it uploads carries its Ed25519
  signature. A run that closes over records no seal covers yet, and at least one run a week,
  adds two hash-based signatures (SLH-DSA-SHA2-192s and SLH-DSA-SHAKE-192s): a seal.

Content is sealed twice, with ChaCha20-Poly1305 and then AES-256-GCM, under keys derived through
SHA-512 and SHA3-512 together. No public-key step protects content. Every byte of this is in
[`spec/format.md`](../spec/format.md).

## Who gets what

| Who | Gets | Does not get | Accepted |
|---|---|---|---|
| **The server, its operator, its backups, another tenant** | per archive: the sign-in subjects, device ids and public keys, IP addresses, the device name a phone sends; per record: which device wrote it, its position, its padded size, when it was uploaded; every signed checkpoint with its time, the time of the newest imported backup and the last run's result; per file: a random id, its padded size, when it was read; per redaction: which positions and files were redacted, and when. It can delete, withhold, delay, or serve an older consistent state | any message, name, number or file; a forged, altered, reordered or dropped record that a reader accepts; whether a known file is in the archive | denial of service; traffic analysis by size and time; showing a client that remembers nothing (a phone being set up) an older consistent state |
| **Someone on the network** | what TLS leaves: sizes, times, the server's name. With TLS broken, the server's view | more than the server | — |
| **A lost or stolen phone, locked** | nothing beyond what the phone's own encryption protects: the read key, the device's signing key, Signal's backup key and the sign-in are Keychain or Keystore items of that device; the app's index holds hashes and identifiers under the platform's file encryption | the archive key, which is not stored once setup is through | — |
| **A lost phone, unlocked, or a malicious app with Inkluse's sandbox** | the read key (reads everything), the device key (writes as that phone until revoked), Signal's backup key. Signal itself is on the same phone | the archive key; enrolling, revoking, redacting or deleting | answering *Lost or stolen* for it revokes it at its last valid seal and starts a new key generation. A new phone remembers no seal, so the vault shows it which one is last; a computer that verified a later seal keeps its copy and stops its sync until you accept the revocation (`inkluse sync --accept-revocation`) |
| **A copy of the computer's disk, outside a window** | the encrypted local copy, the configuration (server address, owner anchor), what `inkluse` remembers of the device list and the files, the means to sign in and download sealed bytes; on a computer that imports, the importer's state: times, counts and positions, with the counts per chat sealed under the read key, and the device's signing keys in a file readable by its user only | anything of the archive in clear | the local copy is SQLCipher, which encrypts with AES-256 alone: with AES broken, a copy of the disk alone opens its text. Everything the vault holds stays under both ciphers. On a computer that imports, the disk copy writes as that device until it is revoked |
| **Someone present on the computer as root, outside a window** | the above, and the means to replace `inkluse` or the key command and wait for the next window | anything before that window opens | a computer you do not trust gets no read key |
| **The computer during a window, or a compromise that began in one** | the read key, and with it everything written up to the next rotation, for as long as it keeps the key. A window is machine-wide: the key command's output is readable by every process of that user while it lasts | writing, forging, redacting, deleting | the computer is trusted while it has the key; a new read key (rotation) is the remedy afterwards. A vault that hides the rotation from a phone keeps the old key reading what that phone writes: `inkluse sync` and `inkluse status` say so (exit 12) once the phone writes on in the old generation past the warning threshold after the rotation |
| **Whatever an agent or script was shown** | every message, attachment or export it read is wherever its output goes (a transcript, a model provider, a log), for as long as those keep it | what nobody asked for | ending a window ends reading; it does not take back what was read |
| **Text other people wrote** | anyone who can send you a Signal message writes text an agent may later read, and may try to steer it | — | `--json` wraps such text as untrusted data, and chats you never accepted are left out by default ([command-line.md](command-line.md)). These are labels and seatbelts, not a fence |
| **A read key and a hostile server together** | reading; crafting entries that decrypt | getting them accepted: nothing counts unless it stands under a checkpoint signed by an enrolled device | — |
| **A quantum computer with the server's data** | nothing of the content: every key is derived through SHA-2 and SHA-3 together and every record is sealed with both ciphers | — | with Ed25519 broken as well, whoever holds the vault can drop what a device wrote after its newest seal and hold the archive still under forged fresh marks, and with a read key as well add forged messages there. A phone seals at least once a week, and the seal clock of `inkluse status` and `inkluse sync` warns and then alarms on the age of a device's newest seal (with the default `[clocks]` of [`config/cli.toml`](../config/cli.toml), after 10 and 14 days), so such a stretch lasts at most that long before the alarm ([`spec/format.md`](../spec/format.md) §6.3) |
| **Your password manager compromised, or its account closed** | the archive key, hence everything; a closed account takes the key with it | — | the archive key lives where that account lives: move it before the account ends. A password manager whose vault key is wrapped with RSA falls to a quantum computer too. A leaked archive key has no rotation: every generation's key follows from it, so only a new archive with a new key ends it, and what the old archive holds stays readable to whoever has the old key |
| **Signal** | nothing: Inkluse never contacts Signal's service | — | Signal can change its backup format; a change Inkluse does not know stops at the checks below instead of writing wrong records |
| **The project's own supply chain** | a malicious build does what the app can do | hiding in the format: the [independent Python reader](../tools/refdecrypt/) and the frozen test vectors check it | releases carry SHA-256 checksums and build attestations of the files and the image; a TestFlight build cannot be checked against the source this way |

## What stays out by construction

- No machine other than the phone ever sees Signal's backup in clear, so nothing else meets what
  a backup carries beyond messages (the Signal PIN among it). The import strips account secrets
  before sealing: Signal's PIN, profile keys and group master keys never enter the archive
  ([`spec/field-table.md`](../spec/field-table.md)).
- No long-lived process holds a read key. `inkluse` has no unlock state of its own: it asks the
  configured command for the key each time, and that command failing means locked. It locks its
  memory against swap on a best-effort basis, where the memory-lock limit (`ulimit -l`) is
  unlimited or leaves 4 GiB beyond its own size; elsewhere a key it holds can reach swap, so use
  encrypted swap or none.
- The first look on a new phone uploads nothing. A wrong reading of Signal's format therefore
  cannot put wrong records into the archive.

## What the archive keeps on purpose

It keeps what Signal would let vanish: disappearing messages, other people's timed messages
included, and messages deleted for everyone, each marked as such. On both phones, the first-look
screen has a switch to skip disappearing messages instead. Reading commands leave both out unless asked
(`--include-expired`, `--include-deleted`).

## How a rollback is noticed

A phone that is set up fresh remembers nothing, so a hostile server could show it an older device
list. The setup screen shows the device list's version and key generation for that reason, and
a computer that has synced once remembers the newest device list and stream positions it
verified. `inkluse status`, which needs no key and is meant to run daily, exits 7 when the vault
serves less than that computer verified before.
