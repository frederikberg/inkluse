<p align="center">
  <img src="docs/images/header.svg" alt="A column of chat messages flowing into one sealed speech bubble" width="100%">
</p>

<table>
<tr>
<td width="100">
<img src="docs/images/logo.svg" alt="Inkluse" width="84">
</td>
<td>
<h1>Inkluse</h1>
An end-to-end encrypted archive of your Signal history, on a server you do not have to trust.
</td>
</tr>
</table>

[![CI](https://github.com/frederikberg/inkluse/actions/workflows/ci.yaml/badge.svg)](https://github.com/frederikberg/inkluse/actions/workflows/ci.yaml)
[![Release](https://img.shields.io/github/v/release/frederikberg/inkluse)](https://github.com/frederikberg/inkluse/releases)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg)](LICENSE)

Signal can write an encrypted backup of your history onto your phone every night. The Inkluse
app reads that backup on the same phone, seals every message and file with a key only you hold, and
uploads only the sealed bytes. On your computer, `inkluse` keeps a searchable copy of the text that
opens only while you hand it a read-only key.

<p align="center">
  <img src="docs/images/iphone-first-look-import-status.png" alt="Three iPhone screens: what Signal's backup holds before anything is uploaded, the first import running at step 1 of 3 with its progress ring, and the status after a run with media waiting for Wi-Fi and Continue import" width="85%">
</p>

## Why

- **Your history outlives your phone and Signal's own limits.** Signal keeps one copy, on one
  phone, and lets disappearing messages vanish. The archive keeps every message and every file
  Signal has on the phone, marked as it was (disappearing, deleted for everyone), until you
  redact it.
- **The server learns no content and cannot change any unnoticed.** Records are sealed on the
  phone with ChaCha20-Poly1305 and AES-256-GCM under keys derived through SHA-2 and SHA-3
  together. Every upload is signed by the phone that wrote it (Ed25519), and a run that wrote
  something closes with two hash-based signatures as well, so a reader notices a forged, altered or
  reordered record. No public-key step protects content. The server still sees who signs in,
  sizes and times, and it can delete or hold back what it stores;
  [docs/trust-model.md](docs/trust-model.md) lists all of it.
- **No Signal client of its own.** Inkluse reads the backup Signal itself writes. Nothing logs in
  to Signal, nothing is linked to your account, and nothing talks to Signal's servers.
- **The computer is locked by default.** `inkluse` reads only while its key command hands out the
  read key, from a password manager or a secret store. Outside that window, the local copy on
  disk is ciphertext. A daily keyless check tells you when a phone stops archiving or the server
  serves less than before: an older device list, a shorter stream, a file it listed earlier.
- **Built to be read by agents and scripts.** Every command prints JSON with a schema, other
  people's text is marked as untrusted data, every answer says how current the archive is, and
  chats you never accepted stay out by default.

## How it fits together

```mermaid
flowchart LR
  S["Signal on the phone<br/>its nightly backup"] --> A["Inkluse app<br/>reads, seals, signs"]
  A -- "sealed records and files" --> V[("vault<br/>a server or a folder")]
  V -- "sealed records; files when asked" --> C["inkluse on a computer<br/>encrypted local copy"]
  K["your password manager<br/>archive key, read key"] -. "read key, for a window" .-> C
```

The phone is the only machine that sees Signal's backup in clear. It decrypts the backup with
Signal's recovery key, turns each message into a record, seals it under the archive's keys, and
uploads the sealed bytes; the decrypted data exists only in the app's memory, on the phone where
Signal's data lives anyway. The **vault** stores sealed bytes for many people, checks that
uploads are signed by an enrolled device, and holds no key. The computer verifies every record
before it keeps it; it keeps the text, and fetches a file from the vault when a command asks for
one. One Rust library does the import on every platform, so `inkluse import` runs
the same import over a backup folder you copy to a computer yourself, which then sees it in
clear as well. [docs/trust-model.md](docs/trust-model.md) says who gets what.

## What you need

- Signal on an iPhone with iOS 26 or later, or on a 64-bit Android phone with Android 8 or later.
- A vault to sign in to over HTTPS: one someone runs for you, or your own (Postgres, a volume,
  and an OpenID Connect identity provider).
- A password manager. The archive key lives there and nowhere else; a new phone, a new read key
  and a lost device all need it.
- For reading: a Linux computer, x86_64 or arm64, with glibc 2.35 or later (Debian 12, Ubuntu
  22.04 and newer).

## Install

**Phone apps.** The iPhone app comes through TestFlight, by invitation from whoever runs a build,
or you build it yourself; there is no public TestFlight link. The Android app comes as a signed APK
on each [release](https://github.com/frederikberg/inkluse/releases) and looks once a week for a
newer one. Neither is in a store. Setup takes about fifteen minutes of your hands, step by step in
[docs/phone-apps.md](docs/phone-apps.md).

**`inkluse` on a computer.** A tarball per architecture on each release, with `SHA256SUMS` and a
build attestation ([docs/command-line.md](docs/command-line.md#install) shows how to check it):

```bash
version=0.2.2 arch=x86_64        # or arm64
base=https://github.com/frederikberg/inkluse/releases/download/v$version
curl -LO "$base/inkluse-$version-linux-$arch.tar.gz" -LO "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "inkluse-$version-linux-$arch.tar.gz" && install -m 755 "inkluse-$version-linux-$arch/inkluse" ~/.local/bin/
```

Then tell it where the read key comes from, sign in, and sync once. The read key names the vault,
and the first sync configures the rest:

```toml
# ~/.config/inkluse/config.toml
read_key_from = "cmd:pass show inkluse/read-key"
```

```bash
inkluse login && inkluse sync && inkluse chats
```

**The vault.** A container image and a Helm chart are published with every release:

```bash
helm install inkluse-vault oci://ghcr.io/frederikberg/charts/inkluse-vault \
  --version <version> -f values.yaml
```

[docs/self-hosting.md](docs/self-hosting.md) covers the identity provider's client, the
container route and who may create an archive.

## Configuration

Each part has one file with every default and what it does:
[`config/vault.yaml`](config/vault.yaml) for the vault (overridden by a sparse
`config-custom/vault.override.yaml` and `INKLUSE_VAULT_<SECTION>_<KEY>` variables; the database
URL is the one secret), [`config/cli.toml`](config/cli.toml) for `inkluse` (your
`~/.config/inkluse/config.toml` sets what differs), and [`config/import.json5`](config/import.json5)
for the import, which the phone apps carry.

<p align="center">
  <img src="docs/images/terminal-read.svg" alt="A terminal running inkluse chats, inkluse search and inkluse stats --by chat on an invented archive" width="100%">
</p>

## Docs

- [docs/phone-apps.md](docs/phone-apps.md): setting up the iPhone or Android app, what the
  status screen and each notification mean and what to do, a new phone, setting a phone up
  again, things to know
- [docs/command-line.md](docs/command-line.md): `inkluse`, its keys and configuration, reading,
  the seatbelts, JSON for agents, the owner's commands, running a vault, the daily check, exit
  codes
- [docs/self-hosting.md](docs/self-hosting.md): running a vault with Helm or a container, the
  identity provider, operators, inviting someone
- [docs/trust-model.md](docs/trust-model.md): what the server, a lost phone, the computer and an
  agent get, and what is accepted
- [docs/development.md](docs/development.md): layout, building and testing every part, CI and
  the end-to-end proof, releases and third-party notices, the weekly check of Signal's format,
  shipping your own iPhone build
- [`spec/`](spec/): the format, byte by byte, and the vault API

## What leaves the phone

- **To the vault:** sealed records and sealed files, padded, signed by the phone;
  in clear, the times of its checkpoints, the time of the newest backup it archived and how the
  last run ended, plus what any server sees of a client (its sign-in, its IP address, the device
  name it sends). Never a message, name, number, file or key.
- **To your identity provider:** the sign-in, in the system browser.
- **To Signal:** nothing.
- **To GitHub, from Android release builds:** once a week, one request for the newest release of
  this repository, with nothing in it but the request.
- **A diagnostic you share yourself** (offered when a run fails in a way only an update or you can
  fix): which step failed and the rule it broke, the app and platform, the shape of the folder and
  counts by kind. It holds no message text, name, number, key, file name or path. It goes where
  you share it; the app says to paste it into a new
  [issue](https://github.com/frederikberg/inkluse/issues).

## Known limitations

- **Attachments have one home: the vault.** The computer's local copy holds the text; a second
  copy of the files exists only where `inkluse mirror` writes one. The daily `status` notices a
  file the vault drops; it cannot bring it back.
- **Usually one to two days behind.** The archive holds what Signal's newest on-device backup
  holds. Signal writes that backup nightly on its own schedule and Inkluse imports on its own
  nightly run, each while the phone charges and the system allows it; the archive trails longer
  when the phone does not charge or, on the iPhone, Inkluse was swiped away. *Back Up Now* in
  Signal followed by *Archive now* in Inkluse brings it up to date within minutes.
- **No way to look at the archive but a terminal or an agent.** There is no web interface:
  a page served by the vault would hold the key in code the untrusted server delivers. Search on
  the phone is Signal's own.
- **Media Signal never downloaded is not in the archive**, nor media it has offloaded from the
  phone. The first look says how many attachments that is.
- **iOS 26 or later**, and on the iPhone the nightly run happens when iOS grants the app time in
  the background, while it charges. iOS starts none after Inkluse was swiped away in the app
  switcher, and may offload an app nobody opens when storage runs low. When the runs keep ending
  before they get anywhere, the app asks to be opened; the status screen and the daily check on
  the computer say when nothing runs.
- **64-bit Android phones only** (arm64-v8a), Android 8 or later. Android pauses an app nobody
  opens for a few months; Inkluse asks to be exempt at the end of setup.
- **The archive key passes through the app as ordinary text** while a screen shows or takes it,
  and the platform may keep copies of that memory until it is reused.
- **Distribution:** TestFlight and an APK, no store listings. A TestFlight build stops launching
  90 days after upload; TestFlight brings the next one. The Android app learns of a new version
  from its weekly look at the releases and notifies once; installing it is up to you.
- **Signal's plaintext export cannot be imported**, only its encrypted on-device backup.
- **`inkluse` is published for Linux only**, with glibc 2.35 or later.

## Prior art

Each of these was there first and does part of the job well. Inkluse shares no code with them.

- **Signal's own backups** (part of the Signal apps, AGPL-3.0): an end-to-end encrypted copy on
  Signal's servers or on the device, refreshed every day so the account can be restored. It is a
  restore point, not an archive: what was deleted or disappeared leaves the next copy, and the free
  tier on Signal's servers keeps 45 days of media. Inkluse reads the on-device one and keeps what
  it has seen.
- **[signalbackup-tools](https://github.com/bepaald/signalbackup-tools)** (GPL-3.0): a command
  line tool for the backup files of Signal for Android. It decrypts, repairs and merges them and
  exports chats to HTML, text or CSV, run by hand on a computer.
- **[signal-export](https://github.com/carderne/signal-export)** (MIT): exports the chats Signal
  Desktop holds to Markdown or HTML, with their attachments, on the computer Signal Desktop runs
  on.

Inkluse exists beside them for one setup: an archive that grows by itself from the
phone, keeps what Signal lets vanish, and sits on a server that never sees a word of it.

## Not affiliated

Inkluse is not affiliated with, endorsed or sponsored by Signal Messenger LLC or the Signal
Technology Foundation. Signal is their trademark.

## License

[AGPL-3.0-only](LICENSE). The source of every build is this repository. The format specification
([`spec/`](spec/)), the format crate ([`crates/core`](crates/core/)) and the reference reader
([`tools/refdecrypt`](tools/refdecrypt/)) are also available under the
[Apache License 2.0](spec/LICENSE-APACHE), so that other implementations of the format can use
them freely. [`crates/model/libsignal`](crates/model/libsignal/) holds Signal's backup schema and
test cases, copied from libsignal (Signal Messenger, LLC, AGPL-3.0-only).

**Third-party notices.** The apps link libraries of other projects, SQLCipher and OpenSSL among
them, under their own licences. Each app shows the licence, the address of this source and every
library's licence text on its *Licence and source* screen: on the iPhone from the question mark on
the status screen, on Android from the first screen and from Keys. The texts come from
[`apps/ios/Inkluse/ThirdPartyNotices.json`](apps/ios/Inkluse/ThirdPartyNotices.json) and
[`apps/android/app/src/main/assets/third-party-notices.txt`](apps/android/app/src/main/assets/third-party-notices.txt),
written from the dependencies by `scripts/third_party_notices.py` and
`apps/android/tooling/third_party_notices.py`. The `inkluse` tarball carries `LICENSE` and
[`THIRD-PARTY-NOTICES.txt`](crates/cli/THIRD-PARTY-NOTICES.txt), the crates it is built from
(statically linked SQLCipher and OpenSSL among them) with their licence texts, written by the same
script. The vault image carries `/app/LICENSE` and `/app/THIRD-PARTY-NOTICES.txt`, which the
image build writes from the Python packages it installed (`scripts/python_notices.py`); the build
fails on a package that declares no licence and ships no licence text. CI fails when a committed
notices file is not what its script writes.
