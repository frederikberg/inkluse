//! The `inkluse` command: the local copy of an Inkluse archive on a
//! computer, read with the read key; the keyless daily status; and the
//! owner's commands on the archive key.

mod config;
mod fail;
mod importer;
mod keyless;
mod login;
mod memory;
mod operator;
mod output;
mod owner;
mod read;
mod secret;
mod sign_ins;
mod time;
mod vault;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::config::{Config, Overrides};
use crate::fail::{Code, Fail};

fn after_help() -> String {
    format!(
        "\
Keys never go on the command line. Options and settings ending in -from or
_from name where one comes from, options ending in -to where one goes:
  -              standard input, or standard output (refused on a terminal)
  file:<path>    a file; written ones are created readable by you only and
                 never replace an existing file
  fd:<n>         an open file descriptor:  --read-key-from fd:3
  cmd:<command>  a shell command whose output is the key, or whose input
                 receives it:  read_key_from = \"cmd:pass show inkluse/read-key\"

Without a key: login, logout, status, mirror, verify --chains, members, sign-ins.
With the read key: sync, search, read, chats, people, stats, sql, media,
verify --blobs, export. The first sync configures this computer from it.
The local copy holds the text: search, read, chats, people, stats, sql and
schema read it alone, without the vault. Attachments stay at the vault:
media get and export fetch them, mirror copies every file elsewhere.
With the archive key (from archive_key_from, else asked on the terminal):
init, read-key, rotate, device, redact, purge.
As an importer (after init --importer), with the read key and Signal's
backup key (signal_key_from): import; signal-key derive makes that key from
Signal's recovery key; debug changed (read key) names the fields behind a
tripped breaker.
As the vault's operator (a sign-in it lists in auth.operator_subjects), with
no key: operator invite, operator invites, operator archives, operator quota.

Output is a table; --json prints one JSON document per line instead, whose
shape `inkluse schema --json` gives as a JSON Schema. Text other people
wrote is wrapped there as {{\"untrusted\": …}}, and every document read from
the local copy carries `archive`: how far it is complete and how fresh.

Exit codes: {}.

Configuration: ~/.config/inkluse/config.toml or --config <file>, over the
defaults in config/cli.toml.",
        Code::help()
    )
}

#[derive(Parser)]
#[command(
    name = "inkluse",
    version,
    about = "The local copy of an end-to-end encrypted archive of a Signal history",
    after_help = after_help(),
    propagate_version = true
)]
struct Cli {
    /// Configuration file (default: ~/.config/inkluse/config.toml when it exists)
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// The vault: its https:// address, or a folder vault (config: vault)
    #[arg(long, global = true, value_name = "URL|DIR")]
    vault: Option<String>,
    /// Where the read key comes from (config: read_key_from)
    #[arg(long, global = true, value_name = "SOURCE")]
    read_key_from: Option<String>,
    /// Where the archive key comes from (config: archive_key_from)
    #[arg(long, global = true, value_name = "SOURCE")]
    archive_key_from: Option<String>,
    /// Show the chats agent_chats and hidden_chats leave out
    #[arg(long, global = true)]
    include_hidden: bool,
    /// Show chats never accepted: message requests, blocked contacts and groups
    #[arg(long, global = true)]
    include_unaccepted: bool,
    /// Print one JSON document per line instead of a table
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

/// Which messages a query returns. Without --include-*, messages whose timer
/// ran out and messages deleted for everyone are left out.
#[derive(Args, Clone, Default)]
pub struct When {
    /// Sent at or after this time (2026-12-01, 2026-12-01T18:30+01:00, or ms)
    #[arg(long, value_name = "TIME")]
    pub since: Option<String>,
    /// Sent before this time
    #[arg(long, value_name = "TIME")]
    pub until: Option<String>,
    /// Include messages whose disappearing timer ran out
    #[arg(long)]
    pub include_expired: bool,
    /// Include messages their sender deleted for everyone
    #[arg(long)]
    pub include_deleted: bool,
}

#[derive(Args, Clone, Default)]
pub struct Filter {
    /// Only this chat (repeatable); ids as `chats` shows them
    #[arg(long = "chat", value_name = "ID")]
    pub chats: Vec<String>,
    /// Never this chat (repeatable)
    #[arg(long = "not-chat", value_name = "ID")]
    pub not_chats: Vec<String>,
    /// Only messages by this person (repeatable); ids as `people` shows them
    #[arg(long = "author", value_name = "ID")]
    pub authors: Vec<String>,
    #[command(flatten)]
    pub when: When,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum By {
    Total,
    Chat,
    Author,
    Kind,
    Year,
    Month,
    Day,
    Weekday,
    Hour,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign in to the vault in a browser; the sign-in is kept in state_dir
    #[command(
        long_about = "Sign in to the vault in a browser; the sign-in is kept in state_dir.\n\n\
        The browser is sent back to http://127.0.0.1:<port>/callback on this machine. On a \
        computer without a browser, choose the port and forward it from the machine that has \
        one: `ssh -L 8765:127.0.0.1:8765 <this computer>`, then `inkluse login --port 8765` \
        here and open the address it prints over there."
    )]
    Login {
        /// Listen for the browser's return on this port (default: any free one)
        #[arg(long)]
        port: Option<u16>,
    },
    /// Revoke and forget the sign-in kept on this machine
    Logout,
    /// Keyless health check: both clocks of every watched device, the device
    /// list, the streams and the files against what this computer verified
    /// before
    #[command(
        long_about = "Keyless health check: both clocks of every watched device, the device \
        list, the streams and the files against what this computer verified before.\n\n\
        Needs no key: the sign-in, the anchor and the memory the first sync wrote. The memory \
        keeps the id of every file the vault listed; a file it stops listing is an alarm \
        unless a verified redaction names it. Exits non-zero when a clock is stale, a last run \
        failed, something did not verify, or the vault serves less than was verified before; \
        run it daily from a timer."
    )]
    Status,
    /// Copy every sealed object into a folder vault (keyless)
    Mirror {
        #[arg(long, value_name = "DIR")]
        to: PathBuf,
        /// Also turn redacted records in the copy into tombstones, after
        /// verifying every redaction against the owner's keys
        #[arg(long)]
        apply_redactions: bool,
    },
    /// Verify the chains (keyless) or the attachments the local copy names
    Verify {
        /// Replay and verify every stream, holding no read key
        #[arg(long)]
        chains: bool,
        /// Check that every attachment the local copy names is stored, by hash
        #[arg(long)]
        blobs: bool,
        /// With --blobs: also fetch and hash every N-th one
        #[arg(long, value_name = "N", conflicts_with = "all")]
        sample: Option<usize>,
        /// With --blobs: fetch and hash all of them
        #[arg(long)]
        all: bool,
        /// With --blobs: list stored blobs no attachment names
        #[arg(long)]
        orphans: bool,
    },
    /// Sign-ins that may use the archive at the vault
    #[command(subcommand)]
    Members(MembersCmd),
    /// Your sign-ins at the vault, each phone and computer; `end` ends one
    #[command(
        long_about = "Your sign-ins at the vault, each phone and computer, with the name the app \
        gave it and when it last used the vault; `inkluse sign-ins end <ID>` ends one.\n\n\
        Name a sign-in by the first characters of the id the table shows. An ended sign-in is \
        refused by the vault from then on: this is how a lost phone stops reaching the archive. \
        It does not end the phone's session at the identity provider, which stays valid there \
        until it is ended there too. Where the vault cannot tell one phone's sign-in from \
        another's (auth.native_handle_claim), ending one ends them all."
    )]
    SignIns {
        #[command(subcommand)]
        end: Option<SignInsCmd>,
    },
    /// Verify and copy what the vault holds into the local copy
    #[command(
        long_about = "Verify and copy what the vault holds into the local copy.\n\n\
        Every record is verified against the owner's keys before it is applied. The first sync \
        configures this computer from the read key: the vault, the anchor and the device list \
        it was issued at. When the last sync found records waiting or refused, this one reads \
        the vault from its first record again; --from-start does that always."
    )]
    Sync {
        /// Read the vault from its first record again
        #[arg(long)]
        from_start: bool,
        /// Apply this device's revocation although it cuts below a seal the
        /// local copy verified: what it archived after the cut leaves the copy
        #[arg(long, value_name = "DEVICE")]
        accept_revocation: Option<String>,
    },
    /// Full-text search: every term must match a word start, or (three
    /// characters or more) any part of a word
    Search {
        #[arg(required = true, value_name = "TERM")]
        terms: Vec<String>,
        #[command(flatten)]
        filter: Filter,
        /// At most this many results (config: limits.search)
        #[arg(long)]
        limit: Option<u32>,
        /// Skip this many results first
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// Messages of one chat around a message, a time, the start or the end
    Read {
        /// The chat, as `chats` shows its id
        chat: String,
        /// Centre on this message (its id)
        #[arg(long, value_name = "MESSAGE", conflicts_with_all = ["at", "oldest"])]
        around: Option<i64>,
        /// Centre on this time
        #[arg(long, value_name = "TIME", conflicts_with = "oldest")]
        at: Option<String>,
        /// The first messages of the chat
        #[arg(long)]
        oldest: bool,
        /// Messages before the centre (config: limits.read_before)
        #[arg(long)]
        before: Option<u32>,
        /// Messages from the centre on (config: limits.read_after)
        #[arg(long)]
        after: Option<u32>,
        #[command(flatten)]
        when: When,
    },
    /// Chats, most recent first
    Chats,
    /// People whose names, username or number contain NAME (all without it)
    People {
        name: Option<String>,
        /// At most this many (config: limits.people)
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Message counts grouped by chat, author, kind or calendar bucket
    Stats {
        #[arg(long, value_enum)]
        by: By,
        /// Calendar buckets at this UTC offset (Z, +01:00, -05:00)
        #[arg(long, value_name = "OFFSET", allow_hyphen_values = true)]
        utc_offset: Option<String>,
        #[command(flatten)]
        filter: Filter,
        /// At most this many rows
        #[arg(long)]
        limit: Option<u32>,
    },
    /// One read-only SQL statement over the documented views (`inkluse schema`)
    Sql {
        /// The statement, or - to read it from standard input
        query: String,
    },
    /// The documented views, and with --json the JSON Schema of every document
    Schema,
    /// Attachments
    #[command(subcommand)]
    Media(MediaCmd),
    /// Write what the local copy shows in plain form: SQLite of the
    /// documented views, JSON lines per chat, media files
    Export {
        /// A new or empty directory
        #[arg(long, value_name = "DIR")]
        plain: PathBuf,
    },
    /// Owner: make the archive key and create the archive
    #[command(long_about = "Make the archive key and create the archive.\n\n\
        The archive key is the one secret everything else follows from; it goes to \
        --archive-key-to and is printed nowhere. Then the archive is created at the \
        configured vault with an empty device list, and this computer is configured for it.")]
    Init {
        /// Where the archive key goes (for example a command that stores it
        /// in a password manager)
        #[arg(long, value_name = "SINK")]
        archive_key_to: String,
        /// Where the vault's invite code comes from (a vault over https only)
        #[arg(long, value_name = "SOURCE")]
        invite_from: Option<String>,
        /// Also enrol this computer as the archive's importer
        #[arg(long)]
        importer: bool,
    },
    /// Owner: issue a read key for every generation of the archive
    ReadKey {
        /// Where the read key goes
        #[arg(long, value_name = "SINK")]
        to: String,
    },
    /// Owner: start a new generation; every read key issued before reads
    /// nothing written from then on
    Rotate {
        /// Where the new read key goes
        #[arg(long, value_name = "SINK")]
        read_key_to: Option<String>,
        /// Do not ask before signing
        #[arg(long)]
        yes: bool,
    },
    /// Owner: the archive's devices
    #[command(subcommand)]
    Device(DeviceCmd),
    /// Owner: remove one message, its revisions and its files from the vault
    #[command(
        long_about = "Remove one message, its revisions and its files from the vault.\n\n\
        Works from the local copy, synced first with every generation's key. The message is \
        named by chat, author and sent time as every reading command prints them. Prints what \
        it signs and asks first. Redaction is a request an honest vault follows: copies \
        elsewhere (mirrors, other local copies, Signal's own folder) keep it."
    )]
    Redact {
        #[arg(long, value_name = "ID")]
        chat: String,
        #[arg(long, value_name = "ID")]
        author: String,
        /// The message's sent_ms
        #[arg(long, value_name = "MS")]
        sent_ms: i64,
        /// Do not ask before signing
        #[arg(long)]
        yes: bool,
    },
    /// Owner: delete the archive and everything the vault stores of it
    Purge {
        /// Do not ask before signing
        #[arg(long)]
        yes: bool,
    },
    /// Importer: one import run over a Signal backup folder on this computer
    #[command(
        long_about = "One import run over a Signal backup folder on this computer, the same \
        run the phone apps make: what is new since the last run is sealed and uploaded as this \
        computer's device, text first, then media.\n\n\
        Needs this computer enrolled (`inkluse init --importer`), the read key and Signal's \
        backup key (signal_key_from). A run that would change too many known messages stops \
        at the breaker and uploads a sample only: `inkluse debug changed` names the fields, \
        --past-breaker imports that backup anyway."
    )]
    Import {
        /// Signal's backup folder (the folder holding SignalBackups, or that folder)
        folder: PathBuf,
        /// Read the folder and report what an import would find; upload nothing
        #[arg(long, conflicts_with = "past_breaker")]
        check: bool,
        /// Import the backup the breaker stopped at, once
        #[arg(long)]
        past_breaker: bool,
        /// Where Signal's backup key comes from (config: signal_key_from)
        #[arg(long, value_name = "SOURCE")]
        signal_key_from: Option<String>,
    },
    /// Signal's backup key
    #[command(subcommand)]
    SignalKey(SignalKeyCmd),
    /// Diagnosis
    #[command(subcommand)]
    Debug(DebugCmd),
    /// Running a vault: invite codes, every archive's usage and quota
    #[command(subcommand)]
    Operator(OperatorCmd),
}

#[derive(Subcommand)]
enum OperatorCmd {
    /// Make an invite code that lets another person create one archive
    #[command(
        long_about = "Make an invite code that lets another person create one archive.\n\n\
        The code goes to --to, by default to standard output, which must not be a terminal; it \
        is shown only once, creates one archive and is valid until it expires. The person signs in at the vault's \
        identity provider and enters the code where the phone app creates the archive, or \
        passes it to `inkluse init --invite-from`. Needs a sign-in the vault lists as an operator."
    )]
    Invite {
        /// The new archive's quota: bytes, or a size such as 500 MB or 50 GiB
        /// (config: operator.invite_quota)
        #[arg(long, value_name = "SIZE")]
        quota: Option<String>,
        /// Days the code is valid before it is used (config: operator.invite_days)
        #[arg(long, value_name = "DAYS")]
        days: Option<u32>,
        /// A note the vault keeps with the invite, such as whom it is for
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
        /// Where the code goes (default: standard output, which must not be a terminal)
        #[arg(long, value_name = "SINK")]
        to: Option<String>,
    },
    /// Invite codes that can still be used; `cancel` ends one
    #[command(
        long_about = "Invite codes that can still be used: neither used, expired nor cancelled. \
        A code itself is never shown again; name an invite by the first characters of the id the \
        table shows. `inkluse operator invites cancel <ID>` makes its code unusable."
    )]
    Invites {
        #[command(subcommand)]
        cancel: Option<InvitesCmd>,
    },
    /// Every archive of the vault: created, used, quota
    Archives,
    /// Set one archive's quota
    Quota {
        /// The archive, as `operator archives` shows it (or its owner anchor)
        archive: String,
        /// The new quota: bytes, or a size such as 500 MB or 50 GiB
        #[arg(value_name = "SIZE")]
        size: String,
    },
}

#[derive(Subcommand)]
enum SignInsCmd {
    /// End a sign-in: the vault refuses it from now on
    End {
        /// The sign-in, by the first characters of its id as `sign-ins` shows it
        #[arg(value_name = "ID")]
        id: String,
    },
}

#[derive(Subcommand)]
enum InvitesCmd {
    /// Cancel an invite: its code is refused from now on
    Cancel {
        /// The invite, by the first characters of its id as `operator invites` shows it
        #[arg(value_name = "ID")]
        id: String,
    },
}

#[derive(Subcommand)]
enum SignalKeyCmd {
    /// Make Signal's backup key from Signal's recovery key; the recovery key
    /// itself is not kept
    Derive {
        /// Where the recovery key comes from (default: asked on the terminal)
        #[arg(long, value_name = "SOURCE")]
        from: Option<String>,
        /// Where Signal's backup key goes
        #[arg(long, value_name = "SINK")]
        to: String,
    },
}

#[derive(Subcommand)]
enum DebugCmd {
    /// The field paths that differ between the two newest observations of
    /// each message a tripped breaker sampled; never content
    Changed,
}

#[derive(Subcommand)]
enum MembersCmd {
    /// Let a sign-in subject read the archive (needs an admin's sign-in)
    Add {
        /// The subject as the identity provider names it
        subject: String,
        /// The role: reader, the only one a person adds
        #[arg(long, required = true)]
        reader: bool,
    },
}

#[derive(Subcommand)]
enum MediaCmd {
    /// Write an attachment's file, verified, to a file or standard output
    Get {
        /// The message id
        message: i64,
        /// Which attachment of the message, from 0
        #[arg(long, default_value_t = 0)]
        index: i64,
        /// A new file, or - for standard output (not a terminal)
        #[arg(long, value_name = "FILE")]
        out: String,
        /// Refuse a file larger than this (config: limits.media_bytes)
        #[arg(long)]
        max_bytes: Option<u64>,
    },
}

#[derive(Subcommand)]
enum DeviceCmd {
    /// The devices in the device list: watched, revoked, newest checkpoint and seal
    List,
    /// A device out of use: no longer watched; with --lost, revoked at its
    /// last valid seal and a new generation started
    Retire {
        /// The device id, as `device list` shows it
        device: String,
        /// The device is lost or stolen
        #[arg(long)]
        lost: bool,
        /// With --lost, for a device the vault shows records of but no
        /// valid seal: nothing it ever archived counts any more
        #[arg(long, requires = "lost")]
        no_valid_seal: bool,
        /// Do not ask before signing
        #[arg(long)]
        yes: bool,
    },
}

fn run(cli: Cli) -> fail::Result<Code> {
    let cfg = Config::load(
        cli.config.as_deref(),
        Overrides {
            vault: cli.vault,
            read_key_from: cli.read_key_from,
            archive_key_from: cli.archive_key_from,
            include_hidden: cli.include_hidden,
            include_unaccepted: cli.include_unaccepted,
        },
    )?;
    let j = cli.json;
    match cli.command {
        Cmd::Login { port } => keyless::login(&cfg, j, port.unwrap_or(0)),
        Cmd::Logout => keyless::logout(&cfg, j),
        Cmd::Status => keyless::status(&cfg, j),
        Cmd::Mirror {
            to,
            apply_redactions,
        } => keyless::mirror(&cfg, j, &to, apply_redactions),
        Cmd::Verify {
            chains,
            blobs,
            sample,
            all,
            orphans,
        } => read::verify(
            &cfg,
            j,
            chains,
            blobs,
            if all { Some(1) } else { sample },
            orphans,
        ),
        Cmd::Members(MembersCmd::Add { subject, reader: _ }) => {
            keyless::members_add(&cfg, j, &subject)
        }
        Cmd::SignIns { end: None } => sign_ins::list(&cfg, j),
        Cmd::SignIns {
            end: Some(SignInsCmd::End { id }),
        } => sign_ins::end(&cfg, j, &id),
        Cmd::Sync {
            from_start,
            accept_revocation,
        } => read::sync(&cfg, j, from_start, accept_revocation.as_deref()),
        Cmd::Search {
            terms,
            filter,
            limit,
            offset,
        } => read::search(&cfg, j, &terms.join(" "), &filter, limit, offset),
        Cmd::Read {
            chat,
            around,
            at,
            oldest,
            before,
            after,
            when,
        } => read::read(
            &cfg,
            j,
            &chat,
            read::Centre { around, at, oldest },
            before,
            after,
            &when,
        ),
        Cmd::Chats => read::chats(&cfg, j),
        Cmd::People { name, limit } => read::people(&cfg, j, name.as_deref().unwrap_or(""), limit),
        Cmd::Stats {
            by,
            utc_offset,
            filter,
            limit,
        } => read::stats(&cfg, j, by, utc_offset.as_deref(), &filter, limit),
        Cmd::Sql { query } => read::sql(&cfg, j, &query),
        Cmd::Schema => read::schema(j),
        Cmd::Media(MediaCmd::Get {
            message,
            index,
            out,
            max_bytes,
        }) => read::media_get(&cfg, j, message, index, &out, max_bytes),
        Cmd::Export { plain } => read::export(&cfg, j, &plain),
        Cmd::Init {
            archive_key_to,
            invite_from,
            importer,
        } => owner::init(&cfg, j, &archive_key_to, invite_from.as_deref(), importer),
        Cmd::ReadKey { to } => owner::read_key(&cfg, j, &to),
        Cmd::Rotate { read_key_to, yes } => owner::rotate(&cfg, j, read_key_to.as_deref(), yes),
        Cmd::Device(DeviceCmd::List) => owner::device_list(&cfg, j),
        Cmd::Device(DeviceCmd::Retire {
            device,
            lost,
            no_valid_seal,
            yes,
        }) => owner::device_retire(&cfg, j, &device, lost, no_valid_seal, yes),
        Cmd::Redact {
            chat,
            author,
            sent_ms,
            yes,
        } => owner::redact(&cfg, j, &chat, &author, sent_ms, yes),
        Cmd::Purge { yes } => owner::purge(&cfg, j, yes),
        Cmd::Import {
            folder,
            check,
            past_breaker,
            signal_key_from,
        } => importer::import(
            &cfg,
            j,
            &importer::ImportArgs {
                folder: &folder,
                check,
                past_breaker,
                signal_key_from: signal_key_from.as_deref(),
            },
        ),
        Cmd::SignalKey(SignalKeyCmd::Derive { from, to }) => {
            importer::signal_key_derive(j, from.as_deref(), &to)
        }
        Cmd::Debug(DebugCmd::Changed) => importer::debug_changed(&cfg, j),
        Cmd::Operator(OperatorCmd::Invite {
            quota,
            days,
            note,
            to,
        }) => operator::invite(
            &cfg,
            j,
            quota.as_deref(),
            days,
            note.as_deref(),
            to.as_deref(),
        ),
        Cmd::Operator(OperatorCmd::Invites { cancel: None }) => operator::invites(&cfg, j),
        Cmd::Operator(OperatorCmd::Invites {
            cancel: Some(InvitesCmd::Cancel { id }),
        }) => operator::cancel(&cfg, j, &id),
        Cmd::Operator(OperatorCmd::Archives) => operator::archives(&cfg, j),
        Cmd::Operator(OperatorCmd::Quota { archive, size }) => {
            operator::quota(&cfg, j, &archive, &size)
        }
    }
}

/// No core dump of this process, no tracing by another process of the same
/// user, and its memory locked out of swap where the system allows. Cheap;
/// the guarantees do not rest on it.
fn harden() {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    let _ = setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    );
    let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    memory::lock();
}

fn main() -> ExitCode {
    harden();
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(Fail { code, message }) => {
            if json {
                println!(
                    "{}",
                    output::document(
                        "error",
                        serde_json::json!({"error": {"exit": code as u8, "code": code, "message": message}}),
                    )
                );
            }
            eprintln!("inkluse: {message}");
            ExitCode::from(code as u8)
        }
    }
}

/// The command tree, for tests that walk it.
#[cfg(test)]
fn command() -> clap::Command {
    <Cli as clap::CommandFactory>::command()
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_option_takes_a_key_itself() {
        fn walk(c: &clap::Command, path: &str) {
            for a in c.get_arguments() {
                let id = a.get_id().as_str();
                if id.contains("key") || id.contains("token") || id.contains("invite") {
                    assert!(
                        id.ends_with("_from") || id.ends_with("_to"),
                        "{path} --{id} would take a secret as its value"
                    );
                }
            }
            for s in c.get_subcommands() {
                walk(s, &format!("{path} {}", s.get_name()));
            }
        }
        walk(&super::command(), "inkluse");
    }
}
