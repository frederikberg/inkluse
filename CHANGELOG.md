# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.2] - 2026-12-24

Coming from 0.2.1: the local state of an importing computer is rebuilt on its first run (the
import's passes start again and an unfinished attachment upload starts over). `inkluse sync` can
now stop with a question, a revocation it will not apply on its own, and answers it with
`--accept-revocation`. `inkluse sync` and `inkluse status` have a new exit code, 12.

### Keys and safety

- `inkluse sync` and `inkluse status` say when a watched phone keeps archiving under a key
  generation that a rotation retired (exit 12, *ROTATION NOT SEEN*): a read key from before that
  rotation would still read what it writes.
- A third clock: the age of a device's newest fully signed seal, warning at 10 and alarm at 14 days
  (`[clocks] seal_warning_days` and `seal_alarm_days` in `config/cli.toml`). `inkluse status`
  prints it. Phones seal at least once a week, even with nothing new.
- A revocation that cuts below a seal the local copy verified stops `inkluse sync` and removes
  nothing until `inkluse sync --accept-revocation <device>`.
- `inkluse device retire --lost` shows the seal it cuts at and what that discards, and signs exactly
  that. A lost device the vault shows records of but no valid seal needs `--no-valid-seal`; the
  phone apps refuse that answer.
- The import's counts per chat and an unfinished upload's secret are sealed with both ciphers.
- A resumed attachment upload never sends a chunk again unless it seals to the bytes sent before.
- Key bytes of read keys and of the local copy's key statement are wiped after use.
- `inkluse` locks its memory against swap where the system's memory-lock limit leaves room, and
  says so on a terminal when a command reads a key without that lock.
- Plain http to a host written after a user part (`http://localhost:80@host/`) is refused; the
  command line and the phone library share one address check.
- The trust model states what the local copy and an importing computer's disk rest on, and that a
  leaked archive key has no rotation, only a new archive.

### The phone apps

- iPhone: an app ended during an import (swiped away, a crash, a restart) opens on "The import
  stopped before it was done." with what waits, and continues the import; the notifications and the
  nightly run are planned from the moment the import starts.
- An import writes how far it got while it runs (`keep_progress_seconds` in
  `config/import.json5`); after an app is ended mid-run the status says the import stopped, on
  Android too.
- iPhone: a failed look for the sign-in's archives offers *Try again* instead of offering to create
  one.
- Both apps: the import names its step of three and what it counts, and during media the time left
  at the current speed. The running screen on the iPhone says that swiping Inkluse away stops the
  import.
- Both apps: the review before adding a phone says how many other devices it asks about and why
  *Add this phone* waits; the Keys act is called *Another device changed the archive's key*.
- Both apps: Back on a new archive key keeps that key; a plain http:// address is answered with
  "The address has to start with https://."; the slow signing steps say they take a moment; a wrong
  recovery key offers no diagnostic.
- iPhone: the mobile-data footer follows the switch; a folder chosen outside Inkluse is shown and
  can be undone.
- Android: *New read key* asks what it means before it does anything; *Start import* says that
  Android's settings open next and which switch to turn off; a notification planned for later names
  its day by date; the notification permission is asked once; a tap on a switch's label moves the
  switch; a new *Things to know* list.
- The phone apps page says what a first import needs, that the read key is saved once the first
  import has finished, how to end a lost phone's sign-in, and what a rotation done on a computer
  looks like on the phone.

### The command line

- `inkluse sign-ins` lists the sign-ins of the account at the vault and `inkluse sign-ins end`
  ends one, so a lost phone can be cut off. Ending it does not end the phone's session at the
  identity provider; with the default handle claim, ending one ends all of that person's.
- `inkluse operator invites` lists the invite codes that can still be used and
  `inkluse operator invites cancel` cancels one.
- `inkluse operator invite` no longer prints the code on a terminal; pipe it or use `--to`.
- The `--json` documents gain the seal clock, the generation of each device and the new reasons.

### The server

- The vault lists the invite codes that can still be used and cancels one
  (`GET /api/v1/admin/invites`, `DELETE /api/v1/admin/invites/{invite}`).

## [0.2.1] - 2026-12-24

### Added

- `inkluse operator invite`, `operator archives` and `operator quota`, for whoever runs a vault:
  an invite code that lets another person create one archive with a quota and a validity (defaults
  in `config/cli.toml`), printed alone on standard output or sent to a sink; every archive with its
  creation time, usage and quota; one archive's quota changed. They need only a sign-in the vault
  lists as an operator, and a sign-in it does not list gets the vault's refusal in one line.
- The end-to-end proof carries a voice note and an edited message from Signal's folder through the
  vault, the command line and the reference reader, and has the vault's operator invite a second
  person; each of the two reaches only their own archive.
- The release refuses a tag whose version the install examples in the README and
  `docs/command-line.md` do not name.

### Changed

- The README and the phone apps page say how far behind the archive runs: usually one to two days,
  longer when the phone does not charge or Inkluse was swiped away, and how to bring it up to date
  at once.
- The guides cover inviting someone (the code, the sign-in at the vault's identity provider, the
  app, the vault's address), where the vault's address comes from, that Inkluse's *Paste* asks for
  no paste permission, what to do when Signal shows no on-device backups and that the wait in
  Signal is Signal's own backup, what an employer's device management can block, not locking the
  phone or swiping Inkluse away during the first import, and how the read key reaches a computer.

## [0.2.0] - 2026-12-24

The first public version.

### Added

- **Inkluse for iPhone** (iOS 26 or later): sign-in, with notifications asked for right then;
  setting up or joining an archive with the archive key pasted back from a password manager (the
  app's own copy is refused) and an invite code where the vault wants one; Signal's backup folder
  under *On My iPhone*, a check that uploads nothing and ends in a first look, or in *Check again*,
  a shareable diagnostic and a field for another recovery key; a first import with the screen kept
  on that continues in the background where iOS allows; nightly imports on power; a status screen
  that always offers a run and starts one on open when the archive is behind; media on Wi-Fi only
  unless a two-way mobile-data switch allows it, with an unknown network counted as mobile data; a
  Keys screen for the read key, a new read key, the devices, a rotation made elsewhere and a changed
  Signal recovery key. Keys survive a failed read of the Keychain or the setup file, and a key gone
  from the Keychain is said and notifies; keys on screen are covered in the app switcher and
  forgotten when the app leaves, and *Copy* stops saying copied once the copy has expired; the help
  and the status screen say never to swipe the app away and to turn off *Offload Unused Apps*; *Set
  up this phone again*, *Not in use any more* and *Lost or stolen* ask first, and a new key
  generation waits for a running import. Only a refused refresh token ends the sign-in. A screen
  names the licence, the source and the notices of the libraries the app links. The release lane
  refuses a signed app that holds debug code.
- **Inkluse for Android** (Android 8 or later, arm64-v8a): the same setup, check, first look with
  *Skip disappearing messages*, status screen and Keys screen, an invite code kept sealed until the
  archive is created, and a *Licence and source* screen with the third-party notices; imports that
  survive the app being ended, and short background slots when Android refuses the first import's
  foreground service; nightly imports while charging on Wi-Fi; media that stops when the phone
  leaves Wi-Fi; a request at the end of setup to be exempt from Android's pause of unused apps, and
  a status line until it is; a withdrawn folder permission said as such, with the folder chosen
  again from the status screen or Keys. Keys that cannot be read are never erased: a trouble screen
  offers *Try again* and *Set up this phone again*. Release builds look once a week at the
  repository's newest release and notify once for each newer version. The APK carries native code
  for arm64-v8a and x86_64 only, and the release check refuses one with debug code or another ABI.
- **What both phones say**: one table, [`spec/phone-states.json`](spec/phone-states.json), fixes the
  sentence, the buttons and the notification of every state on both phones. Every state that stops
  the archive notifies at once and again every three days while it stands, with a title of its own;
  a stale clock notifies at its alarm and then every three days, and says whether Signal or the
  import is behind; notifications missed while they were off come once they are on, and a
  notification that no longer holds is taken back on the iPhone. Messages the import had to leave
  out are counted and said, background runs that get nowhere ask for the app to be opened, and
  failures on the phone itself (storage, a key) are shown and notify. A setup left before *Start
  import* is reminded of a day after its last step. A full archive at the server is a state of its
  own that notifies with the archive's numbers, and the first look says the room left against the
  attachments. The diagnostic is kept across app starts, is offered when Signal's folder cannot be
  read as well, and the apps say where it goes.
- **The phone library** (`crates/mobile`): keys, setup, the owner's acts and import runs behind
  Swift and Kotlin bindings, with the import configuration built in, all cryptography and all
  requests to the vault; TLS through rustls with post-quantum key exchange; `https://` only, plain
  `http://` only to the phone itself; build scripts for Android (arm64-v8a, x86_64) and an iOS
  xcframework.
- **Reading Signal's on-device backup** (`crates/signal-backup`) with none of Signal's code: keys
  from the recovery key, snapshots chosen by their authenticated backup time and told apart as
  complete, waiting for media, not ready, or still being written by Signal for Android, the main
  file authenticated before use and streamed frame by frame, attachment files checked by MAC,
  padding and content hash. [`spec/signal-backup.md`](spec/signal-backup.md) states every rule;
  tests check agreement with libsignal in both directions.
- **The import** (`crates/import`), the same on every platform: three passes with text before media
  and media newest first, keyed by Signal's plaintext hash; a breaker that stops a run changing more
  than a few percent of the known messages and uploads only a sample until passed, and that a later
  field table renaming a common field does not trip; frames the reader refuses are counted, fail a
  check, stop an import above a configured share and are left out and said below it; a file over the
  vault's size limit does not hold up the others, and a full archive (`quota_exceeded`,
  `storage_full`) ends the run as such; the files of a redacted or skipped disappearing message are
  not uploaded; a check mode with a first look and a content-free diagnostic; a run budget, cancel,
  expiry by the system, and a reserve for the closing seal; a run that ends on its budget continues
  where it stopped, so a history of any size gets through over short background slots; a completed
  upload is not repeated after a crash; a run reports the messages it wrote itself; a state file a
  version cannot read never stops a run; the import's state holds no chat identifier in clear and is
  readable by its user only; a local status that says each clock's level and when each notification
  is due, and records a run the app did not start. [`config/import.json5`](config/import.json5)
  holds every default.
- **The format** ([`spec/format.md`](spec/format.md)): one archive key as the root and a read key
  for reading; records sealed with ChaCha20-Poly1305 and AES-256-GCM under keys derived through
  SHA-2 and SHA-3; Ed25519 on every batch and two SLH-DSA signatures on every seal; devices that
  enrol themselves into an owner-signed device list with a `watched` flag per device; redaction;
  clocks judged against configured thresholds. A message's identity is a hash of its content alone,
  so a new phone, a reinstalled Signal or a new field table re-imports only what changed. Test
  vectors, and an independent Python reader that agrees with them.
- **The local copy** (`crates/replica`): a small plain index on the phone and a full SQLCipher copy
  on a computer, answering the import's questions with the same code. Every read, SQL included,
  leaves out the chats `agent_chats` and `hidden_chats` name (any identifier of a person or group,
  in any letter case) and chats never accepted by Signal's own rule (message requests, blocked
  contacts and groups) unless lifted. The account's own messages name `you` as their author.
- **The command line** (`inkluse`): sync, search, read, chats, people, stats, read-only SQL,
  attachments and a plain export, on the read key from a configured source; JSON documents with
  other people's text wrapped as untrusted, the archive's freshness in every answer, and a JSON
  Schema; a keyless daily `status` that remembers what it verified, the files the vault listed
  included, and exits with distinct codes (stale, failed, rollback or a lost file, locked key, not
  configured); `mirror`, a keyless sealed copy of everything, files included; `login` that takes the
  vault from the read key, with `--port` for a computer without a browser, and configuration written
  by the first sync; the owner's commands on the archive key (`init`, `read-key`, `rotate`,
  `device`, `redact`, `purge`); `import` over a Signal backup folder on a computer that `init
  --importer` enrolled, reporting refused frames and refused attachments, `signal-key derive`, and
  `debug changed`, which names the fields behind a tripped breaker without content; `device list`
  with times. Published for Linux x86_64 and arm64, on glibc 2.35 or later.
- **The vault**: a multi-tenant store for sealed records, sealed files and signed statements that
  checks OIDC tokens itself and takes a full batch of 4,096 records; operators who create archives
  without an invite; `auth.operator_reader_subjects` that read every archive an operator
  administers; the folder vault ([`spec/api/folder-vault.md`](spec/api/folder-vault.md)) as the same
  store in a plain folder; a request limit per sign-in answered with 429 and `Retry-After`, which
  the clients wait out; 507 `quota_exceeded` for a full archive and 507 `storage_full` for a full
  disk; `offline_access` asked for by default, so sign-ins outlive their first token;
  `auth.sign_in_days` for the apps; a start refused on a base URL with a trailing slash or an
  unknown `INKLUSE_VAULT_` variable; a container image and a Helm chart.
- **One release** from a tag: the vault image and chart, `inkluse` for Linux, the Android APK, the
  iPhone app on TestFlight and a GitHub Release with checksums and build attestations, refused
  unless the version agrees everywhere it is kept, and published only when every part, the
  end-to-end proof included, succeeded.
- **A weekly check of Signal's format**: the backup reader against libsignal's newest release,
  opening an issue when they disagree.
- **An end-to-end proof on invented data** (`e2e.yaml`): one invented person's Signal folder through
  the phone library into a vault built from the commit, `inkluse` configured by the read key alone,
  the independent reference reader, the owner's acts, the states that need a person and `inkluse
  import` of the same folder, beside the Android app on an emulator against the same kind of vault
  and the iPhone app on the simulator. The fixture seeder writes later nights, a person-sized
  history with a large video and a night with a field changed throughout.
