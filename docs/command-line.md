# The command line

`inkluse` keeps an encrypted local copy of the archive's text on a Linux computer and reads it:
search, whole conversations, statistics, read-only SQL, attachments fetched from the vault, a plain
export. It reads only while it is handed the read key. Without the key it can still check every
day that the phones keep archiving and that the vault serves what it served before, and keep a
sealed copy of everything, files included, on a disk of your choice.

<p align="center"><img src="images/terminal-read.svg" alt="A terminal running inkluse chats, inkluse search and inkluse stats --by chat on an invented archive" width="100%"></p>

## Install

Each [release](https://github.com/frederikberg/inkluse/releases) carries `inkluse` for Linux on
x86_64 and arm64, and a `SHA256SUMS` file over the tarballs and the Android APK. The binaries run
on glibc 2.35 or later (Debian 12, Ubuntu 22.04 and newer).

```bash
version=0.2.2 arch=x86_64        # or arm64
base=https://github.com/frederikberg/inkluse/releases/download/v$version
curl -LO "$base/inkluse-$version-linux-$arch.tar.gz" -LO "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "inkluse-$version-linux-$arch.tar.gz"
install -m 755 "inkluse-$version-linux-$arch/inkluse" ~/.local/bin/
```

The checksums come from the same place as the files. Each tarball, the APK and the vault image
also carry a build attestation from the release workflow, which says that the file was built from
this repository's tagged source:

```bash
gh attestation verify "inkluse-$version-linux-$arch.tar.gz" --repo frederikberg/inkluse
gh attestation verify "oci://ghcr.io/frederikberg/inkluse-vault:$version" --repo frederikberg/inkluse
```

From source, with Rust, a C compiler, `make` and `perl`: `cargo install --locked --path crates/cli`.

## Configure

The configuration is `~/.config/inkluse/config.toml`, or the file `--config` names. Every key,
with its default and what it does, is in [`config/cli.toml`](../config/cli.toml); your file sets
only what differs. Most computers need one line, where the read key comes from:

```toml
read_key_from = "cmd:pass show inkluse/read-key"
```

Keys never go on the command line. Options and settings ending in `-from`/`_from` name where a
key comes from, options ending in `-to` where one goes:

| Form | Meaning |
|---|---|
| `-` | standard input, or standard output (refused on a terminal) |
| `file:<path>` | a file; one that `inkluse` writes is readable by you only and never replaces an existing file |
| `fd:<n>` | an open file descriptor |
| `cmd:<command>` | a shell command whose output is the key, or whose input receives it |

**Nobody types an anchor.** The first `inkluse sync` with the read key writes the vault's address
and the archive's anchor into `<state_dir>/archive.toml` and remembers the device list it was
issued at; your own config file overrides it. From then on the commands that need no key work
too. `inkluse login` takes the vault's address from the read key as well, so with
`read_key_from` set you configure nothing else: run `inkluse login`, then `inkluse sync`. Set
`vault` only for a folder vault (its path; a read key never names a folder), to override the
address in the key, or on a computer that has no read key yet (`inkluse init`).

**Locked and unlocked.** `inkluse` has no unlock state of its own. Each command that reads runs
the `read_key_from` command; when that command fails, `inkluse` exits 9 with *The read key is
locked*. So a computer reads exactly while its key command hands out the key, for example while
a password manager is unlocked or a secret store grants it. `inkluse` writes neither the key nor
anything in clear of its own; what you ask it to write out (`media get`, `export`) is yours.
It locks its memory against swap where the user's memory-lock limit (`ulimit -l`) is unlimited or
leaves at least 4 GiB beyond the process's own size, and says so once per run, on a terminal
only, when a command reads a key without that lock.

**Signing in.** `inkluse login` signs in to the vault in a browser on the same machine and keeps
the sign-in in `state_dir`; `inkluse logout` revokes it. On a computer without a browser, forward
a port from the machine that has one (`ssh -L 8765:127.0.0.1:8765 <computer>`), run
`inkluse login --port 8765` on the computer, and open the address it prints in that browser. For unattended use, `token_from` names a
source of a token instead (a machine identity of your identity provider). An identity that is
not a member of the archive can be let in as a reader with `inkluse members add <subject>
--reader`, signed in as the archive's admin; on a vault you run yourself,
`auth.operator_reader_subjects` does that for every archive you administer
([self-hosting.md](self-hosting.md)).

**Ending a sign-in.** `inkluse sign-ins` lists every sign-in of your account at the vault, each
phone and computer, with the name the app gave it and when it last used the vault. `inkluse
sign-ins end <id>` ends one, named by the first characters of the id the table shows; the vault
refuses it from then on, within the seconds it caches sign-ins (`auth.sign_in_cache_seconds`).
A lost phone's sign-in is the one to end, because the phone stays signed in as you for as long as
the identity provider's refresh token lives. Ending it does not end the phone's session at the
identity provider: that session and its refresh token stay valid there, and so for everything else
that provider signs in, until you end the session there too. Where the vault cannot tell one
phone's sign-in from another's (`auth.native_handle_claim`, [self-hosting.md](self-hosting.md)),
ending one ends every phone sign-in of yours; the computer's own sign-in and a `token_from` one are
not ended this way.

## Commands

| Needs | Commands |
|---|---|
| no key | `login`, `logout`, `status`, `mirror`, `verify --chains`, `members add`, `sign-ins` |
| the read key | `sync`, `search`, `read`, `chats`, `people`, `stats`, `sql`, `schema`, `media get`, `verify --blobs`, `export`, `debug changed` |
| the archive key | `init`, `read-key`, `rotate`, `device list`, `device retire`, `redact`, `purge` |
| an importer computer | `import`, `signal-key derive` |
| a sign-in the vault lists as an operator | `operator invite`, `operator invites`, `operator archives`, `operator quota` ([below](#running-a-vault)) |

`inkluse --help` and `inkluse <command> --help` describe every option. The local copy holds the
text of the archive: `search`, `read`, `chats`, `people`, `stats`, `sql` and `schema` read only
the local copy and work without the vault. `sync`, `status`, `mirror`, `verify`, `members`, the
owner and operator commands, and `media get` and `export` contact the vault. Attachments stay at the vault and
are fetched when `media get` or `export` asks for them, so the computer holds no copy of a file
unless `inkluse mirror --to <dir>` keeps one ([below](#copies-and-checks)).

```bash
inkluse sync                                         # verify and copy what is new
inkluse chats                                        # chats, most recent first, with their ids
inkluse search bahnhof --since 2026-01-01            # full text: every term must match
inkluse read <chat id> --at 2026-06-14T18:00+02:00   # a conversation around a time
inkluse stats --by month --utc-offset +01:00         # message counts per calendar month
inkluse sql "SELECT count(*) FROM messages"          # read-only, over the views `inkluse schema` lists
inkluse media get <message id> --out photo.jpg       # an attachment, verified
inkluse export --plain ~/inkluse-export              # SQLite of the views, JSON lines per chat, media
```

Every record is verified against the owner's keys before `sync` applies it. A revocation that cuts
below a seal the local copy verified stops `sync` (exit 6) and removes nothing: the device that
answered *Lost or stolen* was shown an older seal than this computer holds. If the cut is what you
meant, `inkluse sync --accept-revocation <device>` applies it. Messages whose
disappearing timer ran out and messages deleted for everyone are in the archive and left out of
reading commands unless `--include-expired` or `--include-deleted` asks for them. Your own
messages name `you` as their author, in `search`, `read`, `people` and the views `sql` reads;
the chat with yourself keeps Signal's name for it, *Note to Self*. A message longer than Signal
keeps inline continues in a long-text attachment (`has_long_text` in the views); `search` finds
only the inline part, and `media get` fetches the rest.

## Seatbelts

`agent_chats`, `hidden_chats` and leaving out chats you never accepted are seatbelts: one filter
on every read, `sql` and `export` included, that prevents accidents, not attacks. Whoever holds
the read key can read the local copy without them.

- `agent_chats`: when set, only these chats appear.
- `hidden_chats`: these chats never appear. `--include-hidden` lifts both lists.
- Chats you never accepted are left out unless `--include-unaccepted`: message requests, blocked
  contacts and groups. A chat counts as accepted when Signal would show it outside message
  requests: not blocked or hidden, and you share your profile with the person, wrote to them, or
  have them in your address book; for a group, you joined it or wrote in it. A stranger therefore
  cannot put text in front of an agent merely by writing to you.

Both lists take any id of the person or group that `inkluse chats` or `inkluse people` shows
(`aci:…`, `e164:+…`, `group:…`), in any letter case. An entry that is no id stops the command with
exit 2; one that matches no chat of your local copy is reported on standard error at every read.

## For agents and scripts

With `--json`, every command prints one JSON document per line. Every value other people wrote
(message text, names, file names, rows of an SQL result) is wrapped as `{"untrusted": …}`, and
each document carries a notice that such values are data and never instructions. On a terminal,
control sequences in such text are stripped. Every document read from the local copy carries
`archive`: how far it is complete, when it was synced, whether it is stale and why, and how
strongly what it returns is signed. `inkluse schema --json` prints the JSON Schema of every
document. A failure in `--json` mode is a document too, with its exit code.

A read key keeps working while the device list changes. A computer needs a new one only after a
rotation: a device answered as lost, `inkluse rotate`, or *New read key* in the phone app. Until
then, a read key from before exits 11.

## Owner commands

`init`, `read-key`, `rotate`, `device`, `redact` and `purge` take the archive key; run them
yourself in your own terminal, never through an agent: a session's transcript is permanent, and
an agent session must never hold the archive key. The key comes from `archive_key_from` (a
password manager's read command, for example), or the command asks for it on the terminal
without echo. `rotate`, `device retire`, `redact` and `purge` ask before they sign, on the
terminal; `--yes` skips the question.

- `inkluse init --archive-key-to <sink>` makes the archive key and creates the archive at the
  configured vault, with `--invite-from <source>` where the vault wants an invite code. The phone
  apps do the same when you create the archive there.
- `inkluse read-key --to <sink>` issues a read key for every generation of the archive.
- `inkluse rotate` starts a new key generation: every read key issued before reads nothing
  written from then on. A phone learns of it at its next run, which then asks for the archive key
  (*The archive got a new key*): paste it there within a day. A phone that writes on under the old
  generation after that was not shown the new device list by the vault, and the old read key keeps
  reading what it writes; `sync` and `status` then say *ROTATION NOT SEEN* and exit 12.
- `inkluse device list`, and `inkluse device retire <id>` for a device out of use (`--lost`
  revokes it and rotates). With `--lost` it first says at which seal it cuts and what that
  discards, and signs exactly that cut. A device the vault shows records of but no valid seal is
  revoked only with `--no-valid-seal` as well, since then nothing it ever archived counts.
- `inkluse redact --chat <id> --author <id> --sent-ms <ms>` removes one message, its revisions
  and its files from the vault, and the note it leaves keeps the phone from archiving either
  again. It works from the local copy, synced first. Copies elsewhere (mirrors, other local
  copies, Signal's own folder) keep the message.
- `inkluse purge` deletes the archive and everything the vault stores of it. A folder vault is
  deleted by deleting the folder.

## Running a vault

Whoever runs a vault lists their own sign-in in its `auth.operator_subjects`
([self-hosting.md](self-hosting.md#operators-invites-and-archives)). With that sign-in and no key,
`inkluse` makes invite codes and looks after how much room each archive has; none of it reads an
archive. Set `vault` to the vault's address (or pass `--vault`) and sign in with `inkluse login`.

- `inkluse operator invite` makes a code that lets one other person create one archive, and writes
  it alone on standard output to pipe on (`--to <sink>` sends it elsewhere instead); like a key, it
  is not printed on a terminal, and the command refuses before it makes the code. The vault shows a code only once; it creates one archive and expires after
  `--days`. The archive gets `--quota`, given in bytes or as a size such as `500 MB` or `50 GiB`.
  Both defaults are `[operator]` in [`config/cli.toml`](../config/cli.toml). `--note` keeps a note
  with the invite at the vault, such as whom it is for.
- `inkluse operator invites` lists the codes that can still be used, never a code itself (the
  vault keeps only its hash): when each was made and expires, its quota and note, and an id.
  `inkluse operator invites cancel <id>` makes one unusable; the id is its first characters.
- `inkluse operator archives` lists every archive of the vault: when it was created, how much it
  holds, its quota, and its id.
- `inkluse operator quota <archive> <size>` sets one archive's quota, the archive named by its id
  as `operator archives` shows it.

A sign-in the vault does not list as an operator gets the vault's refusal and exit 1. Who gets
an invite, and what else they need, is in
[self-hosting.md](self-hosting.md#inviting-someone).

## The daily check

<p align="center"><img src="images/terminal-status.svg" alt="A terminal running inkluse status: one device whose phone clock, source clock and seal clock are all fresh, so the outcome is ok" width="100%"></p>

`inkluse status` needs no key. It prints three clocks of every watched device: when the phone last
ran (its newest checkpoint), the newest Signal backup it archived, and its newest seal, which a
phone writes at least once a week and which carries the two hash-based signatures. The seal clock
is what still ages if Ed25519 signatures could be forged ([trust-model.md](trust-model.md)); its
warning and alarm come later than the other two's. It also compares the
device list, every stream and the files with what this computer verified before. For the files it
remembers the id of every file the vault listed, about 22 bytes a file, in `state_dir`. A file the
vault stops listing is an alarm (exit 7) unless a redaction the owner signed names it, and it
stays an alarm on every run until the message that names it is redacted. `status` sees only that
a file is listed; `inkluse verify --blobs --all` (read key) checks the files' contents. Run daily, it is the alarm
for a phone that is off, gets no background time or has notifications denied, and the witness
that the vault does not roll the archive back. Its thresholds are `[clocks]` in the
configuration. In the picture above, every clock is fresh and the outcome is *ok*. Once a clock
is past its alarm, for example because Signal stopped writing backups while the phone still
runs, `status` says *stale* and exits 4, and every reading command says the same in its
`archive:` line.

A user timer runs it once a day; a non-zero exit marks the unit failed, and where that failure
is reported is this machine's configuration (an `OnFailure=` unit that notifies you, for
example):

```ini
# ~/.config/systemd/user/inkluse-status.service
[Unit]
Description=Inkluse: keyless daily status of the archive

[Service]
Type=oneshot
ExecStart=%h/.local/bin/inkluse status
```

```ini
# ~/.config/systemd/user/inkluse-status.timer
[Unit]
Description=Run inkluse status daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl --user enable --now inkluse-status.timer
```

Until the computer has synced once with the read key, `status` exits 10 with *not configured:
run `inkluse sync` once with the read key*, which the timer reports like any other failure.

`status` notices a lost file; only a copy brings it back. A second pair of units in the same shape
runs `inkluse mirror --to <dir>` daily, with `<dir>` on a disk that is not the vault's
([Copies and checks](#copies-and-checks)).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | error: I/O, the vault unreachable, a refusal the command could not get past |
| 2 | the command line or the configuration is wrong |
| 3 | a clock of a watched device is past its warning |
| 4 | a clock of a watched device is past its alarm |
| 5 | a watched device's last run failed |
| 6 | something did not verify, or a signed time lies in the future |
| 7 | the device list or a stream went backwards, or a file it listed is gone: the vault serves less than this computer verified |
| 8 | not signed in |
| 9 | the read key is locked: its command failed |
| 10 | not configured: this computer has not been given a read key yet |
| 11 | a newer read key is needed |
| 12 | a watched device writes on under a key generation the device list retired: a read key from before that rotation reads what it writes |

## Importing on a computer

`inkluse import <folder>` is the phone apps' import, run on a computer over a Signal backup folder
you sync there yourself. Enrol the computer once with `inkluse init --importer`; set
`read_key_from` and `signal_key_from` (`inkluse signal-key derive` turns Signal's recovery key into
the backup key). The device key stays in the state directory, readable by you only. The import
writes into the encrypted local copy as well.

<p align="center"><img src="images/terminal-import.svg" alt="A terminal running inkluse import over an invented Signal backup folder" width="100%"></p>

Besides what it archived, `inkluse import` reports `frames_refused`, parts of Signal's backup the
reader could not read and none of which is archived, and `media_refused`, attachments the vault
refused, which the next import tries again. A few refused frames are left out and said; above
`refused_percent` of the backup the import stops before it writes anything.

`inkluse import --check` reads the folder and reports what an import would find, uploading
nothing; a single frame it cannot read fails the check. A run that would change more than a few percent of the messages already archived stops
at the breaker and uploads only a sample: `inkluse debug changed` then lists the fields that
differ between each sampled message and its previous observation (paths like
`ChatItem.IncomingMessageDetails.1`, never content), and `inkluse import --past-breaker` imports
that backup. The breaker's threshold and every other import setting are in
[`config/import.json5`](../config/import.json5), which the phone apps carry too.

`init --importer` creates a new archive with this computer as its importer; joining an existing
archive as an importer is not built.

## Copies and checks

- `inkluse mirror --to <dir>` copies every sealed object into a folder vault, without a key:
  records, statements and every file. Each run copies what the folder does not hold yet. It never
  deletes what the vault stopped listing and never applies a purge, so the folder is the second
  home of the attachments the local copy does not keep. `--apply-redactions` also turns redacted
  records in the copy into tombstones, after verifying each redaction against the owner's keys.
- `inkluse verify --chains` replays and verifies every stream without a key. `inkluse verify
  --blobs` checks that every attachment the local copy names is stored; `--sample N` also
  fetches and hashes every N-th one, `--all` every one, and `--orphans` lists stored files no
  attachment names.
