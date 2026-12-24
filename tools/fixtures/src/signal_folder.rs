//! A synthetic `SignalBackups` folder, written by `inkluse-signal-backup`'s
//! writer half from a history built here with the generated types of
//! Signal's schema (`inkluse_model::signal`). Everything derives from the
//! profile's seed: the same profile writes the same bytes.
//!
//! A history is one account with one chat per contact and `messages`
//! messages spread over the chats, every third one sent by the account; one
//! message in `media_every` carries an attachment, three in four of those
//! downloaded (in the folder), the fourth only referenced, as a file Signal
//! has offloaded: its plaintext hash named, no local key. Night 1 writes
//! the history; night 2 writes it again the way Signal's next backup would:
//! every local number renumbered and the frames in another order, plus the
//! [`Changes`]: new messages, changed ones (a reaction added) and ones whose
//! only difference is a volatile field (`IncomingMessageDetails.read`).
//! Night 2 also gives every attachment a new local key, as a new phone or a
//! reinstalled Signal does (same content and plaintext hash, a new file
//! name), and has one attachment downloaded late: referenced but not on the
//! phone on night 1, in the folder on night 2. [`LateDownload`] says what
//! night 1 names it by.
//!
//! Every later night is the second night's history renumbered again, with
//! [`Changes::new`] more new messages each night, the first of them with a
//! photo, and the second night's files. A profile can add one large video, mostly zeros, to the first
//! night's last message, and [`SignalFolder::write_night_with`] changes
//! every chat item of one night, as a field Signal rewrites every night
//! would. A profile can also carry a voice note (an audio attachment with
//! the voice-message flag) and a message edited on a later night, which
//! from then on holds its original as a revision.

use std::path::Path;

use inkluse_model::signal::{
    self, account_data, chat_item, distribution_list, distribution_list_item, file_pointer, frame,
    recipient, send_status,
};
use inkluse_signal_backup::BackupKey;
use inkluse_signal_backup::write::{AttachmentFile, Writer, backup_id};
use prost::Message;

use crate::{Error, T0_MS, derive};

/// One day, the time between two nights.
pub const DAY_MS: u64 = 86_400_000;
/// The app version the synthetic backups name: iOS's form, four numbers.
pub const APP_VERSION: &str = "8.41.0.2075";

/// The shape of a history.
#[derive(Debug, Clone)]
pub struct Profile {
    pub seed: [u8; 32],
    pub chats: usize,
    pub messages: usize,
    /// One message in this many carries an attachment; 0 for none.
    pub media_every: usize,
    /// Attachment sizes grow with their number up to this many bytes.
    pub media_max: usize,
    pub late_download: LateDownload,
    /// The time the history is dated from: messages start 30 days before
    /// it, night `n` is backed up `n` times [`Profile::night_ms`] after it.
    pub epoch_ms: u64,
    /// The time between two nights.
    pub night_ms: u64,
    /// The size of the video on the first night's last message; 0 for none.
    pub video_bytes: usize,
    /// `(night, count)`: a busy night. That night and every later one also
    /// hold `count` messages received in the half hour before its backup,
    /// none of them with a file; numbered from [`BUSY_FIRST`].
    pub busy_night: Option<(u32, usize)>,
    /// A voice note on the first night's second-to-last message, and the
    /// first night's middle message edited from [`EDIT_NIGHT`] on.
    pub voice_and_edit: bool,
}

/// The number of a busy night's first message.
pub const BUSY_FIRST: usize = 1 << 24;

/// The night from which the edited message of a [`Profile::voice_and_edit`]
/// profile holds its edit.
pub const EDIT_NIGHT: u32 = 3;

/// The length of the voice note, in seconds.
pub const VOICE_SECONDS: f32 = 7.5;

/// The text of message `i` after its edit; its last word is no other
/// message's, and the unique word of [`signal_text`] stays in it.
pub fn edited_text(i: usize) -> String {
    format!("{} corrected", signal_text(i))
}

/// What the first night knows of the attachment downloaded late.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LateDownload {
    /// Downloaded once and offloaded since: Signal names its plaintext
    /// hash, without a local key, so the second night differs from the first
    /// in volatile fields only.
    Offloaded,
    /// Never downloaded: Signal knows no plaintext hash and names the file
    /// by its transit locator and the digest its sender sent
    /// (`encryptedDigest`), so the second night's frame, which names the
    /// plaintext hash, is a changed message.
    NeverDownloaded,
}

impl Profile {
    /// A few chats, a hundred messages, a handful of attachments.
    pub fn standard() -> Self {
        Profile {
            seed: *b"inkluse synthetic signal folder1",
            chats: 3,
            messages: 120,
            media_every: 20,
            media_max: 20_000,
            late_download: LateDownload::NeverDownloaded,
            epoch_ms: T0_MS as u64,
            night_ms: DAY_MS,
            video_bytes: 0,
            busy_night: None,
            voice_and_edit: false,
        }
    }

    /// Many messages over many chats with few attachments: what a long
    /// history looks like, for the costs that grow with `main`.
    pub fn large() -> Self {
        Profile {
            seed: *b"inkluse synthetic signal folder2",
            chats: 400,
            messages: 100_000,
            media_every: 5_000,
            media_max: 1 << 20,
            ..Profile::standard()
        }
    }

    /// What one person's phone holds after some years: tens of thousands
    /// of messages, hundreds of attachments and one large video, its nights
    /// an hour apart from `epoch_ms` on, so a history dated from shortly
    /// before now reads as fresh.
    pub fn person(epoch_ms: u64) -> Self {
        Profile {
            seed: *b"inkluse synthetic signal folder3",
            chats: 200,
            messages: 20_000,
            media_every: 60,
            media_max: 200_000,
            epoch_ms,
            night_ms: 3_600_000,
            video_bytes: 64 << 20,
            voice_and_edit: true,
            ..Profile::standard()
        }
    }

    /// The message carrying the video, when the profile has one.
    pub fn video_message(&self) -> Option<usize> {
        (self.video_bytes > 0 && self.messages > 0).then(|| self.messages - 1)
    }

    /// The message carrying the voice note, when the profile has one.
    pub fn voice_message(&self) -> Option<usize> {
        (self.voice_and_edit && self.messages > 1).then(|| self.messages - 2)
    }

    /// The message edited from [`EDIT_NIGHT`] on, when the profile has one.
    pub fn edited_message(&self) -> Option<usize> {
        (self.voice_and_edit && self.messages > 0).then(|| self.messages / 2 + 1)
    }
}

/// What the second night differs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Changes {
    /// Messages after the first night's last.
    pub new: usize,
    /// Messages of the first night that gain a reaction.
    pub changed: usize,
    /// Messages of the first night that differ only in having been read.
    pub volatile: usize,
}

/// How far Signal got with a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// Written through, its `files` manifest last.
    Complete,
    /// iOS while it writes attachments: `metadata` and `main`, no attachment
    /// file of this night and no manifest yet.
    IosWriting,
    /// Android while it writes: everything, under `signal-backup-<date>-tmp`.
    AndroidWriting,
}

/// An attachment as its message references it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRef {
    /// The message's number in the history.
    pub message: usize,
    pub plaintext_hash: [u8; 32],
    pub size: u64,
    /// Set when it was downloaded; only then is it in the folder.
    pub local_key: Option<[u8; 64]>,
}

/// One night as written.
#[derive(Debug, Clone)]
pub struct Night {
    /// The snapshot folder's name.
    pub snapshot: String,
    pub backup_time_ms: u64,
    /// Frames after the `BackupInfo`.
    pub frames: usize,
    pub messages: usize,
    pub attachments: Vec<AttachmentRef>,
    /// The messages that differ from night 1, by number: changed, volatile.
    pub changed: Vec<usize>,
    pub volatile: Vec<usize>,
    /// The message whose attachment is downloaded only by night 2.
    pub late_download: Option<usize>,
}

/// The folder and the secrets it was written under.
pub struct SignalFolder {
    profile: Profile,
    writer: Writer,
    /// As Signal shows it: 64 lowercase letters and digits.
    pub recovery_key: String,
    pub backup_key: [u8; 32],
    pub aci: [u8; 16],
}

const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

impl SignalFolder {
    /// Creates `<parent>/SignalBackups` for `profile`.
    pub fn new(parent: &Path, profile: Profile) -> Result<Self, Error> {
        let seed = &profile.seed;
        let pool: [u8; 64] = derive(seed, "signal/recovery-key");
        let recovery_key: String = pool
            .iter()
            .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
            .collect();
        let key = BackupKey::from_recovery_key(&recovery_key)?;
        let aci: [u8; 16] = derive(seed, "signal/aci");
        let id = backup_id(&key, &aci);
        let backup_key = *key.as_bytes();
        let writer = Writer::new(parent, key, id, derive(seed, "signal/writer"))?;
        Ok(SignalFolder {
            profile,
            writer,
            recovery_key,
            backup_key,
            aci,
        })
    }

    /// The `SignalBackups` folder.
    pub fn root(&self) -> &Path {
        self.writer.root()
    }

    /// The messages a second night with `changes` changes and makes volatile.
    fn picks(&self, changes: &Changes) -> (Vec<usize>, Vec<usize>) {
        let mut incoming: Vec<(u64, usize)> = (0..self.profile.messages)
            .filter(|i| !outgoing(*i))
            .map(|i| {
                let s: [u8; 8] = derive(&self.profile.seed, &format!("signal/pick/{i}"));
                (u64::from_be_bytes(s), i)
            })
            .collect();
        incoming.sort_unstable();
        let mut order = incoming.into_iter().map(|(_, i)| i);
        let mut changed: Vec<usize> = order.by_ref().take(changes.changed).collect();
        let mut volatile: Vec<usize> = order.take(changes.volatile).collect();
        changed.sort_unstable();
        volatile.sort_unstable();
        (changed, volatile)
    }

    /// The file of message `message`'s attachment as night `night` with
    /// `changes` names it, whether or not that night has it on the phone.
    pub fn attachment_file(
        &self,
        night: u32,
        changes: &Changes,
        message: usize,
    ) -> Option<AttachmentFile> {
        History {
            profile: &self.profile,
            night: night.max(1),
            messages: message + 1,
            new: changes.new,
            changed: &[],
            volatile: &[],
            edit: &|_| {},
        }
        .attachment(message)
    }

    /// Writes night `night` (from 1; `changes` applies from 2) in `shape`.
    pub fn write_night(&self, night: u32, changes: &Changes, shape: Shape) -> Result<Night, Error> {
        self.write_night_with(night, changes, shape, &|_| {})
    }

    /// Writes night `night` as [`SignalFolder::write_night`] does, every
    /// chat item through `edit` before it is written.
    pub fn write_night_with(
        &self,
        night: u32,
        changes: &Changes,
        shape: Shape,
        edit: &dyn Fn(&mut signal::ChatItem),
    ) -> Result<Night, Error> {
        if night == 0 {
            return Err("nights count from 1".into());
        }
        let second = night >= 2;
        let (changed, volatile) = self.picks(changes);
        let messages = self.profile.messages + changes.new * (night as usize - 1);
        let history = History {
            profile: &self.profile,
            night,
            messages,
            new: changes.new,
            changed: &changed,
            volatile: &volatile,
            edit,
        };
        let backup_time_ms = self.profile.epoch_ms + u64::from(night) * self.profile.night_ms;
        let mut snapshot = snapshot_name(backup_time_ms);
        if shape == Shape::AndroidWriting {
            snapshot.push_str("-tmp");
        }

        let mut attachments = Vec::new();
        let mut names = Vec::new();
        // A busy night's messages carry no file.
        for i in 0..messages {
            if let Some(file) = history.attachment(i) {
                attachments.push(AttachmentRef {
                    message: i,
                    plaintext_hash: file.plaintext_hash(),
                    size: file.plaintext.len() as u64,
                    local_key: history.downloaded(i).then_some(file.local_key),
                });
                if history.downloaded(i) {
                    if shape != Shape::IosWriting {
                        self.writer.attachment(&file)?;
                    }
                    names.push(file.name());
                }
            }
        }
        let frames = history.frames();
        let count = frames.len();
        let late_download = history.late();
        let all = std::iter::once(history.backup_info(backup_time_ms)).chain(frames);
        let manifest = (shape != Shape::IosWriting).then_some(names.as_slice());
        self.writer.snapshot(&snapshot, all, manifest)?;
        Ok(Night {
            snapshot,
            backup_time_ms,
            frames: count,
            messages: history.indices().count(),
            attachments,
            changed: if second { changed } else { Vec::new() },
            volatile: if second { volatile } else { Vec::new() },
            late_download,
        })
    }
}

/// `signal-backup-<yyyy-MM-dd-HH-mm-ss>` of a UTC time.
pub fn snapshot_name(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{}{y:04}-{m:02}-{d:02}-{:02}-{:02}-{:02}",
        inkluse_signal_backup::SNAPSHOT_PREFIX,
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// Every third message is the account's own.
fn outgoing(i: usize) -> bool {
    i % 3 == 0
}

/// The text of message `i`; its last word is unique and no prefix of
/// another's.
pub fn signal_text(i: usize) -> String {
    format!("synthetic signal message {i} s{i:07}")
}

struct History<'a> {
    profile: &'a Profile,
    night: u32,
    messages: usize,
    /// New messages each night after the first.
    new: usize,
    changed: &'a [usize],
    volatile: &'a [usize],
    edit: &'a dyn Fn(&mut signal::ChatItem),
}

/// Local numbers: the account, release notes, My Story, then one contact
/// per chat; chats by their own numbers.
const SELF: u64 = 1;
const RELEASE_NOTES: u64 = 2;
const MY_STORY: u64 = 3;
const FIRST_CONTACT: u64 = 10;

impl History<'_> {
    /// Every night after the first, the history Signal backs up after the
    /// first night's changes.
    fn second(&self) -> bool {
        self.night >= 2
    }

    /// Every night numbers everything anew.
    fn id(&self, n: u64) -> u64 {
        n + 1000 * u64::from(self.night - 1)
    }

    /// The local keys of the files: the first night's, or after Signal was
    /// reinstalled, the second night's from then on.
    fn install(&self) -> u32 {
        self.night.min(2)
    }

    fn seed(&self) -> &[u8; 32] {
        &self.profile.seed
    }

    fn backup_info(&self, time_ms: u64) -> Vec<u8> {
        signal::BackupInfo {
            version: 1,
            backup_time_ms: time_ms,
            media_root_backup_key: derive::<32>(self.seed(), "signal/media-root").to_vec(),
            current_app_version: APP_VERSION.into(),
            first_app_version: APP_VERSION.into(),
            ..Default::default()
        }
        .encode_to_vec()
    }

    fn attachment(&self, i: usize) -> Option<AttachmentFile> {
        if i >= BUSY_FIRST {
            return None;
        }
        if self.profile.video_message() == Some(i) {
            let pattern: [u8; 64] = derive(self.seed(), "signal/video");
            return Some(AttachmentFile {
                // One pattern per MiB in zeros: a large file that writes,
                // reads and compresses quickly.
                plaintext: (0..self.profile.video_bytes)
                    .map(|n| {
                        if n % (1 << 20) < 64 {
                            pattern[n % 64]
                        } else {
                            0
                        }
                    })
                    .collect(),
                local_key: derive(self.seed(), &format!("signal/video-key/{}", self.install())),
            });
        }
        if self.profile.voice_message() == Some(i) {
            let pattern: [u8; 64] = derive(self.seed(), "signal/voice");
            return Some(AttachmentFile {
                plaintext: (0..9000)
                    .map(|n| pattern[n % 64].wrapping_add((n / 64) as u8))
                    .collect(),
                local_key: derive(self.seed(), &format!("signal/voice-key/{}", self.install())),
            });
        }
        if self.later_photo(i) {
            let pattern: [u8; 64] = derive(self.seed(), &format!("signal/later-photo/{i}"));
            return Some(AttachmentFile {
                plaintext: (0..4096 + i % 4096).map(|n| pattern[n % 64]).collect(),
                local_key: derive(self.seed(), &format!("signal/later-photo-key/{i}")),
            });
        }
        let every = self.profile.media_every;
        if every == 0 || i % every != every / 2 {
            return None;
        }
        let k = i / every;
        let len = (541 + 977 * k * k).min(self.profile.media_max);
        let pattern: [u8; 64] = derive(self.seed(), &format!("signal/media/{k}"));
        Some(AttachmentFile {
            // Mostly zeros: cheap to write, and the content still differs.
            plaintext: (0..len)
                .map(|n| if n % 512 < 64 { pattern[n % 64] } else { 0 })
                .collect(),
            local_key: derive(
                self.seed(),
                &format!("signal/local-key/{k}/{}", self.install()),
            ),
        })
    }

    /// The first new message of every night after the second: it carries a
    /// photo.
    fn later_photo(&self, i: usize) -> bool {
        let first = self.profile.messages + self.new;
        self.new > 0 && (first..BUSY_FIRST).contains(&i) && (i - first) % self.new == 0
    }

    /// The numbers of the messages this night holds.
    fn indices(&self) -> impl Iterator<Item = usize> + '_ {
        let busy = match self.profile.busy_night {
            Some((night, count)) if self.night >= night => count,
            _ => 0,
        };
        (0..self.messages).chain(BUSY_FIRST..BUSY_FIRST + busy)
    }

    /// Three attachments in four are on the phone; the second is downloaded
    /// only by night 2. The video and the later nights' photos are on the
    /// phone, and so is the voice note.
    fn downloaded(&self, i: usize) -> bool {
        if self.profile.video_message() == Some(i)
            || self.profile.voice_message() == Some(i)
            || self.later_photo(i)
        {
            return true;
        }
        let every = self.profile.media_every;
        match i.checked_div(every) {
            None => false,
            Some(1) => self.second(),
            Some(k) => k % 4 != 3,
        }
    }

    /// The late download on a night that does not have it yet, never
    /// downloaded: no plaintext hash is known for it.
    fn never_downloaded(&self, i: usize) -> bool {
        self.profile.late_download == LateDownload::NeverDownloaded
            && !self.second()
            && self.late() == Some(i)
    }

    /// The message of the late download, when the history has one.
    fn late(&self) -> Option<usize> {
        let every = self.profile.media_every;
        let i = every + every / 2;
        (every > 0 && i < self.messages).then_some(i)
    }

    fn contact(&self, chat: usize) -> u64 {
        self.id(FIRST_CONTACT + chat as u64)
    }

    fn head(&self) -> Vec<u8> {
        frame(frame::Item::Account(signal::AccountData {
            profile_key: derive::<32>(self.seed(), "signal/profile-key").to_vec(),
            given_name: "Synthetic".into(),
            family_name: "Owner".into(),
            account_settings: Some(account_data::AccountSettings {
                phone_number_sharing_mode: account_data::PhoneNumberSharingMode::Nobody as i32,
                default_sent_media_quality: account_data::SentMediaQuality::Standard as i32,
                app_theme: account_data::AppTheme::System as i32,
                calls_use_less_data_setting: account_data::CallsUseLessDataSetting::MobileDataOnly
                    as i32,
                ..Default::default()
            }),
            ..Default::default()
        }))
    }

    fn recipients(&self) -> Vec<Vec<u8>> {
        let mut out = vec![
            frame(frame::Item::Recipient(signal::Recipient {
                id: self.id(SELF),
                destination: Some(recipient::Destination::Self_(Default::default())),
            })),
            frame(frame::Item::Recipient(signal::Recipient {
                id: self.id(RELEASE_NOTES),
                destination: Some(recipient::Destination::ReleaseNotes(Default::default())),
            })),
            frame(frame::Item::Recipient(signal::Recipient {
                id: self.id(MY_STORY),
                destination: Some(recipient::Destination::DistributionList(
                    signal::DistributionListItem {
                        distribution_id: vec![0; 16],
                        item: Some(distribution_list_item::Item::DistributionList(
                            signal::DistributionList {
                                name: "My Story".into(),
                                allow_replies: true,
                                privacy_mode: distribution_list::PrivacyMode::All as i32,
                                member_recipient_ids: Vec::new(),
                            },
                        )),
                    },
                )),
            })),
        ];
        for c in 0..self.profile.chats {
            out.push(frame(frame::Item::Recipient(signal::Recipient {
                id: self.contact(c),
                destination: Some(recipient::Destination::Contact(signal::Contact {
                    aci: Some(derive::<16>(self.seed(), &format!("signal/contact/{c}")).to_vec()),
                    profile_key: Some(
                        derive::<32>(self.seed(), &format!("signal/contact-key/{c}")).to_vec(),
                    ),
                    profile_sharing: true,
                    profile_given_name: Some(format!("Contact {c}")),
                    registration: Some(signal::contact::Registration::Registered(
                        Default::default(),
                    )),
                    ..Default::default()
                })),
            })));
        }
        out
    }

    fn chats(&self) -> Vec<Vec<u8>> {
        (0..self.profile.chats)
            .map(|c| {
                frame(frame::Item::Chat(signal::Chat {
                    id: self.id(100 + c as u64),
                    recipient_id: self.contact(c),
                    ..Default::default()
                }))
            })
            .collect()
    }

    fn item(&self, i: usize) -> Vec<u8> {
        let chat = i % self.profile.chats;
        let sent = match (i.checked_sub(BUSY_FIRST), self.profile.busy_night) {
            (Some(j), Some((night, _))) => {
                self.profile.epoch_ms + u64::from(night) * self.profile.night_ms
                    - self.profile.night_ms / 2
                    + j as u64 * 100
            }
            _ => self.profile.epoch_ms - 30 * DAY_MS + i as u64 * 60_000,
        };
        let changed = self.second() && self.changed.binary_search(&i).is_ok();
        let read = !(self.volatile.binary_search(&i).is_ok() && !self.second());
        let directional = if outgoing(i) {
            chat_item::DirectionalDetails::Outgoing(chat_item::OutgoingMessageDetails {
                send_status: vec![signal::SendStatus {
                    recipient_id: self.contact(chat),
                    timestamp: sent + 1000,
                    delivery_status: Some(send_status::DeliveryStatus::Sent(send_status::Sent {
                        sealed_sender: true,
                    })),
                }],
                ..Default::default()
            })
        } else {
            chat_item::DirectionalDetails::Incoming(chat_item::IncomingMessageDetails {
                date_received: sent + 2000,
                date_server_sent: Some(sent + 1000),
                read,
                sealed_sender: true,
            })
        };
        let attachments = self
            .attachment(i)
            .map(|file| {
                use file_pointer::locator_info::IntegrityCheck;
                let downloaded = self.downloaded(i);
                let (integrity, transit_cdn_key, transit_cdn_number) = if self.never_downloaded(i) {
                    (
                        IntegrityCheck::EncryptedDigest(
                            derive::<32>(self.seed(), &format!("signal/digest/{i}")).to_vec(),
                        ),
                        Some(format!("synthetic-transit-{i}")),
                        Some(3),
                    )
                } else {
                    (
                        IntegrityCheck::PlaintextHash(file.plaintext_hash().to_vec()),
                        None,
                        None,
                    )
                };
                let video = self.profile.video_message() == Some(i);
                let voice = self.profile.voice_message() == Some(i);
                let content_type = match (video, voice) {
                    (true, _) => "video/mp4",
                    (_, true) => "audio/aac",
                    _ => "image/jpeg",
                };
                vec![signal::MessageAttachment {
                    flag: if voice {
                        signal::message_attachment::Flag::VoiceMessage as i32
                    } else {
                        signal::message_attachment::Flag::None as i32
                    },
                    pointer: Some(signal::FilePointer {
                        content_type: Some(content_type.into()),
                        audio_duration_seconds: voice.then_some(VOICE_SECONDS),
                        locator_info: Some(file_pointer::LocatorInfo {
                            key: derive::<64>(self.seed(), &format!("signal/transit-key/{i}"))
                                .to_vec(),
                            size: file.plaintext.len() as u32,
                            local_key: downloaded.then(|| file.local_key.to_vec()),
                            integrity_check: Some(integrity),
                            transit_cdn_key,
                            transit_cdn_number,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    was_downloaded: downloaded,
                    ..Default::default()
                }]
            })
            .unwrap_or_default();
        let reactions = if changed {
            vec![signal::Reaction {
                emoji: "👍".into(),
                author_id: self.id(SELF),
                sent_timestamp: sent + DAY_MS,
                sort_order: 1,
            }]
        } else {
            Vec::new()
        };
        let mut item = signal::ChatItem {
            chat_id: self.id(100 + chat as u64),
            author_id: if outgoing(i) {
                self.id(SELF)
            } else {
                self.contact(chat)
            },
            date_sent: sent,
            directional_details: Some(directional),
            item: Some(chat_item::Item::StandardMessage(signal::StandardMessage {
                // Signal's voice messages carry no text.
                text: (self.profile.voice_message() != Some(i)).then(|| signal::Text {
                    body: signal_text(i),
                    ..Default::default()
                }),
                attachments,
                reactions,
                ..Default::default()
            })),
            ..Default::default()
        };
        if self.profile.edited_message() == Some(i) && self.night >= EDIT_NIGHT {
            // Signal keeps the original as the item's only revision and
            // dates the item itself by the edit.
            let mut original = item.clone();
            if let Some(chat_item::Item::StandardMessage(m)) = &mut original.item {
                m.reactions.clear();
            }
            if let Some(chat_item::Item::StandardMessage(m)) = &mut item.item {
                m.text = Some(signal::Text {
                    body: edited_text(i),
                    ..Default::default()
                });
            }
            item.date_sent = sent + DAY_MS;
            item.revisions = vec![original];
        }
        (self.edit)(&mut item);
        frame(frame::Item::ChatItem(item))
    }

    /// Every frame after the `BackupInfo`: even nights in reverse order
    /// within recipients, chats and chat items.
    fn frames(&self) -> Vec<Vec<u8>> {
        let mut recipients = self.recipients();
        let mut chats = self.chats();
        let mut items: Vec<Vec<u8>> = self.indices().map(|i| self.item(i)).collect();
        if self.night % 2 == 0 {
            recipients.reverse();
            chats.reverse();
            items.reverse();
        }
        std::iter::once(self.head())
            .chain(recipients)
            .chain(chats)
            .chain(items)
            .collect()
    }
}

fn frame(item: frame::Item) -> Vec<u8> {
    signal::Frame { item: Some(item) }.encode_to_vec()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Read;
    use std::path::Path;

    use futures::executor::block_on;
    use inkluse_model::signal::{self, chat_item, frame};
    use inkluse_signal_backup::{BackupKey, Folder, Limits, Opened, PathSource, Readiness};

    use super::{Changes, Night, Profile, Shape, SignalFolder, signal_text};
    use libsignal_account_keys::BackupKey as SignalBackupKey;
    use libsignal_core::Aci;
    use libsignal_message_backup::backup::Purpose;
    use libsignal_message_backup::frame::FileReaderFactory;
    use libsignal_message_backup::key::MessageBackupKey;
    use prost::Message;

    const LIMITS: Limits = Limits {
        frame_bytes: 16 << 20,
        decompressed_bytes: 1 << 34,
    };
    const CHANGES: Changes = Changes {
        new: 5,
        changed: 3,
        volatile: 4,
    };

    fn libsignal_validates(f: &SignalFolder, night: &Night) {
        let key: SignalBackupKey = SignalBackupKey(f.backup_key);
        let mbk = MessageBackupKey::derive(
            &key,
            &key.derive_backup_id(&Aci::from_uuid_bytes(f.aci)),
            None,
        );
        let main = f.root().join(&night.snapshot).join("main");
        let read = block_on(async {
            libsignal_message_backup::BackupReader::new_encrypted_compressed(
                &mbk,
                FileReaderFactory { path: &main },
                Purpose::RemoteBackup,
            )
            .await
            .unwrap()
            .read_all()
            .await
        });
        if let Err(e) = read.result {
            panic!("libsignal refuses {}: {e}", night.snapshot);
        }
    }

    /// The chat items of a snapshot by sent time, their local numbers made
    /// comparable across nights.
    fn items(parent: &Path, f: &SignalFolder, night: &Night) -> BTreeMap<u64, signal::ChatItem> {
        let folder = Folder::locate(PathSource::new(parent), LIMITS).unwrap();
        let key = BackupKey::from_recovery_key(&f.recovery_key).unwrap();
        let Opened::Ready(mut s) = folder.open(&night.snapshot, &key).unwrap() else {
            panic!("not ready");
        };
        assert_eq!(s.backup_time_ms(), night.backup_time_ms);
        let mut out = BTreeMap::new();
        let mut frames = 0;
        for b in s.frames().unwrap() {
            frames += 1;
            let Some(frame::Item::ChatItem(mut item)) =
                signal::Frame::decode(b.unwrap().as_slice()).unwrap().item
            else {
                continue;
            };
            item.chat_id %= 1000;
            item.author_id %= 1000;
            // Night 2 re-keys every attachment; the late download changes
            // whether it is on the phone. Both are compared on their own.
            if let Some(chat_item::Item::StandardMessage(m)) = &mut item.item {
                for r in &mut m.reactions {
                    r.author_id %= 1000;
                }
                for a in &mut m.attachments {
                    a.was_downloaded = false;
                    if let Some(l) = a.pointer.as_mut().and_then(|p| p.locator_info.as_mut()) {
                        l.local_key = None;
                    }
                }
            }
            if let Some(chat_item::DirectionalDetails::Outgoing(o)) = &mut item.directional_details
            {
                o.send_status
                    .iter_mut()
                    .for_each(|s| s.recipient_id %= 1000);
            }
            out.insert(item.date_sent, item);
        }
        assert_eq!(frames, night.frames);
        out
    }

    #[test]
    fn two_nights_are_valid_backups_differing_in_exactly_what_they_promise() {
        let dir = tempfile::tempdir().unwrap();
        let f = SignalFolder::new(dir.path(), Profile::standard()).unwrap();
        let one = f.write_night(1, &CHANGES, Shape::Complete).unwrap();
        let two = f.write_night(2, &CHANGES, Shape::Complete).unwrap();
        libsignal_validates(&f, &one);
        libsignal_validates(&f, &two);

        let (a, b) = (items(dir.path(), &f, &one), items(dir.path(), &f, &two));
        assert_eq!(a.len(), Profile::standard().messages);
        assert_eq!(b.len() - a.len(), CHANGES.new);
        let (mut changed, mut volatile) = (0, 0);
        for (sent, old) in &a {
            let new = &b[sent];
            if new == old {
                continue;
            }
            let mut read_alike = new.clone();
            if let Some(chat_item::DirectionalDetails::Incoming(d)) =
                &mut read_alike.directional_details
            {
                d.read = false;
            }
            if &read_alike == old {
                volatile += 1;
            } else {
                changed += 1;
            }
        }
        // The late download, never downloaded on night 1, is named by its
        // plaintext hash only on night 2: a changed message as well.
        assert_eq!((changed, volatile), (CHANGES.changed + 1, CHANGES.volatile));

        // Same content under new keys; one attachment only now on the phone.
        let late = two.late_download.unwrap();
        for (x, y) in one.attachments.iter().zip(&two.attachments) {
            assert_eq!((x.message, x.plaintext_hash), (y.message, y.plaintext_hash));
            if x.message == late {
                assert!(x.local_key.is_none() && y.local_key.is_some());
            } else if let (Some(kx), Some(ky)) = (x.local_key, y.local_key) {
                assert_ne!(kx, ky);
            }
        }

        // Every downloaded attachment reads back from the folder, by its hash.
        let folder = Folder::locate(PathSource::new(dir.path()), LIMITS).unwrap();
        let downloaded: Vec<_> = two
            .attachments
            .iter()
            .filter(|a| a.local_key.is_some())
            .collect();
        assert!(downloaded.len() >= 3 && downloaded.len() < two.attachments.len());
        for r in downloaded {
            let mut content = Vec::new();
            folder
                .attachment(&r.plaintext_hash, &r.local_key.unwrap(), r.size)
                .unwrap()
                .read_to_end(&mut content)
                .unwrap();
            assert_eq!(content.len() as u64, r.size);
        }
    }

    /// The `LocatorInfo` of message `message`'s attachment in `night`.
    fn locator(
        parent: &Path,
        f: &SignalFolder,
        night: &Night,
        message: usize,
    ) -> signal::file_pointer::LocatorInfo {
        let sent = crate::T0_MS as u64 - 30 * super::DAY_MS + message as u64 * 60_000;
        let folder = Folder::locate(PathSource::new(parent), LIMITS).unwrap();
        let key = BackupKey::from_recovery_key(&f.recovery_key).unwrap();
        let Opened::Ready(mut s) = folder.open(&night.snapshot, &key).unwrap() else {
            panic!("not ready");
        };
        s.frames()
            .unwrap()
            .find_map(
                |b| match signal::Frame::decode(b.unwrap().as_slice()).unwrap().item {
                    Some(frame::Item::ChatItem(i)) if i.date_sent == sent => match i.item {
                        Some(chat_item::Item::StandardMessage(m)) => m.attachments[0]
                            .pointer
                            .clone()
                            .and_then(|p| p.locator_info),
                        _ => None,
                    },
                    _ => None,
                },
            )
            .expect("the message's attachment")
    }

    #[test]
    fn a_file_never_downloaded_is_named_by_its_digest_until_it_is() {
        use signal::file_pointer::locator_info::IntegrityCheck;
        let dir = tempfile::tempdir().unwrap();
        let f = SignalFolder::new(
            dir.path(),
            Profile {
                late_download: super::LateDownload::NeverDownloaded,
                ..Profile::standard()
            },
        )
        .unwrap();
        let one = f.write_night(1, &CHANGES, Shape::Complete).unwrap();
        let two = f.write_night(2, &CHANGES, Shape::Complete).unwrap();
        libsignal_validates(&f, &one);
        libsignal_validates(&f, &two);
        let late = one.late_download.unwrap();
        let before = locator(dir.path(), &f, &one, late);
        assert!(matches!(
            before.integrity_check,
            Some(IntegrityCheck::EncryptedDigest(_))
        ));
        assert!(before.local_key.is_none() && before.transit_cdn_key.is_some());
        let after = locator(dir.path(), &f, &two, late);
        let hash = two.attachments.iter().find(|a| a.message == late).unwrap();
        assert_eq!(
            after.integrity_check,
            Some(IntegrityCheck::PlaintextHash(hash.plaintext_hash.to_vec()))
        );
        assert!(after.local_key.is_some());
        // Every other attachment is written as with an offloaded late one.
        let other = locator(dir.path(), &f, &one, late + Profile::standard().media_every);
        assert!(matches!(
            other.integrity_check,
            Some(IntegrityCheck::PlaintextHash(_))
        ));
    }

    #[test]
    fn later_nights_add_new_messages_and_the_video_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile {
            video_bytes: 3 << 20,
            night_ms: 3_600_000,
            busy_night: Some((4, 50)),
            ..Profile::standard()
        };
        let f = SignalFolder::new(dir.path(), profile.clone()).unwrap();
        let two = f.write_night(2, &CHANGES, Shape::Complete).unwrap();
        let three = f.write_night(3, &CHANGES, Shape::Complete).unwrap();
        libsignal_validates(&f, &three);
        assert_eq!(three.backup_time_ms - two.backup_time_ms, 3_600_000);
        let (b, c) = (items(dir.path(), &f, &two), items(dir.path(), &f, &three));
        assert_eq!(c.len(), profile.messages + 2 * CHANGES.new);
        assert!(b.iter().all(|(sent, item)| &c[sent] == item));
        // Night 3's first new message brings a photo; night 2's new ones none.
        let photo = profile.messages + CHANGES.new;
        assert!(
            three
                .attachments
                .iter()
                .any(|a| a.message == photo && a.local_key.is_some())
        );
        assert!(two.attachments.iter().all(|a| a.message < profile.messages));

        let video = profile.video_message().unwrap();
        let file = three
            .attachments
            .iter()
            .find(|a| a.message == video)
            .unwrap();
        assert_eq!(file.size, 3 << 20);
        let mut content = Vec::new();
        Folder::locate(PathSource::new(dir.path()), LIMITS)
            .unwrap()
            .attachment(&file.plaintext_hash, &file.local_key.unwrap(), file.size)
            .unwrap()
            .read_to_end(&mut content)
            .unwrap();
        assert_eq!(content.len(), 3 << 20);
        assert!(content[64..1 << 20].iter().all(|b| *b == 0));

        // A busy night, every chat item of it with a field changed.
        let four = f
            .write_night_with(4, &CHANGES, Shape::Complete, &|i| i.date_sent += 1)
            .unwrap();
        let d = items(dir.path(), &f, &four);
        assert_eq!(d.len(), c.len() + CHANGES.new + 50);
        assert_eq!(four.messages, d.len());
        assert!(c.keys().all(|sent| d.contains_key(&(sent + 1))));
    }

    #[test]
    fn snapshots_signal_is_still_writing_have_their_own_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let f = SignalFolder::new(dir.path(), Profile::standard()).unwrap();
        let one = f.write_night(1, &CHANGES, Shape::Complete).unwrap();
        let ios = f.write_night(2, &CHANGES, Shape::IosWriting).unwrap();
        let key = BackupKey::from_recovery_key(&f.recovery_key).unwrap();
        let folder = Folder::locate(PathSource::new(dir.path()), LIMITS).unwrap();
        let newest = folder.newest(&key).unwrap().unwrap();
        assert_eq!(newest.name(), ios.snapshot);
        assert_eq!(newest.readiness(), Readiness::MediaPending);
        drop(newest);
        std::fs::remove_dir_all(f.root().join(&ios.snapshot)).unwrap();

        let android = f.write_night(2, &CHANGES, Shape::AndroidWriting).unwrap();
        assert!(android.snapshot.ends_with("-tmp"));
        let names: Vec<_> = folder
            .snapshots()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, std::slice::from_ref(&one.snapshot));
        let newest = folder.newest(&key).unwrap().unwrap();
        assert_eq!(
            (newest.name(), newest.readiness()),
            (one.snapshot.as_str(), Readiness::Complete)
        );
    }

    /// Every chat item of a snapshot, as written.
    fn chat_items(parent: &Path, f: &SignalFolder, night: &Night) -> Vec<signal::ChatItem> {
        let folder = Folder::locate(PathSource::new(parent), LIMITS).unwrap();
        let key = BackupKey::from_recovery_key(&f.recovery_key).unwrap();
        let Opened::Ready(mut s) = folder.open(&night.snapshot, &key).unwrap() else {
            panic!("not ready");
        };
        s.frames()
            .unwrap()
            .filter_map(
                |b| match signal::Frame::decode(b.unwrap().as_slice()).unwrap().item {
                    Some(frame::Item::ChatItem(i)) => Some(i),
                    _ => None,
                },
            )
            .collect()
    }

    fn body(item: &signal::ChatItem) -> &str {
        match &item.item {
            Some(chat_item::Item::StandardMessage(m)) => {
                m.text.as_ref().map_or("", |t| t.body.as_str())
            }
            _ => "",
        }
    }

    #[test]
    fn a_voice_note_and_a_later_edit_are_written_as_signal_writes_them() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile {
            voice_and_edit: true,
            ..Profile::standard()
        };
        let f = SignalFolder::new(dir.path(), profile.clone()).unwrap();
        let (voice, edited) = (
            profile.voice_message().unwrap(),
            profile.edited_message().unwrap(),
        );
        let nights: Vec<Night> = (1..=3)
            .map(|n| f.write_night(n, &CHANGES, Shape::Complete).unwrap())
            .collect();
        for n in &nights {
            libsignal_validates(&f, n);
        }

        // The voice note: an audio file with the flag and its length, on the
        // phone every night, and readable from the folder.
        for night in &nights {
            let sent = crate::T0_MS as u64 - 30 * super::DAY_MS + voice as u64 * 60_000;
            let item = chat_items(dir.path(), &f, night)
                .into_iter()
                .find(|i| i.date_sent == sent)
                .expect("the voice message");
            assert_eq!(body(&item), "");
            let Some(chat_item::Item::StandardMessage(m)) = item.item else {
                panic!("not a standard message");
            };
            let a = &m.attachments[0];
            assert_eq!(
                a.flag,
                signal::message_attachment::Flag::VoiceMessage as i32
            );
            let pointer = a.pointer.as_ref().unwrap();
            assert_eq!(pointer.content_type.as_deref(), Some("audio/aac"));
            assert_eq!(pointer.audio_duration_seconds, Some(super::VOICE_SECONDS));
            assert!(a.was_downloaded);
            let r = night
                .attachments
                .iter()
                .find(|r| r.message == voice)
                .unwrap();
            let mut content = Vec::new();
            Folder::locate(PathSource::new(dir.path()), LIMITS)
                .unwrap()
                .attachment(&r.plaintext_hash, &r.local_key.unwrap(), r.size)
                .unwrap()
                .read_to_end(&mut content)
                .unwrap();
            assert_eq!(content.len() as u64, r.size);
        }

        // The edit: nights 1 and 2 hold the original alone; night 3 holds the
        // edit with the original as its revision, the same message by its
        // first revision's sent time.
        let original_sent = crate::T0_MS as u64 - 30 * super::DAY_MS + edited as u64 * 60_000;
        for night in &nights[..2] {
            let items = chat_items(dir.path(), &f, night);
            let item = items
                .iter()
                .find(|i| body(i) == signal_text(edited))
                .expect("the original");
            assert!(item.revisions.is_empty() && item.date_sent == original_sent);
            assert!(items.iter().all(|i| body(i) != super::edited_text(edited)));
        }
        let items = chat_items(dir.path(), &f, &nights[2]);
        assert!(items.iter().all(|i| body(i) != signal_text(edited)));
        let item = items
            .iter()
            .find(|i| body(i) == super::edited_text(edited))
            .expect("the edited message");
        assert!(item.date_sent > original_sent);
        assert_eq!(item.revisions.len(), 1);
        assert_eq!(body(&item.revisions[0]), signal_text(edited));
        assert_eq!(item.revisions[0].date_sent, original_sent);
    }

    /// Every file under `dir` by relative path.
    fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    todo.push(p);
                } else {
                    let rel = p.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
                    out.insert(rel, std::fs::read(&p).unwrap());
                }
            }
        }
        out
    }

    #[test]
    fn the_large_profile_and_the_second_night_write_the_same_bytes_from_the_same_seed() {
        let changes = Changes {
            new: 1000,
            changed: 200,
            volatile: 300,
        };
        let write = || {
            let dir = tempfile::tempdir().unwrap();
            let f = SignalFolder::new(dir.path(), Profile::large()).unwrap();
            let one = f.write_night(1, &changes, Shape::Complete).unwrap();
            let two = f.write_night(2, &changes, Shape::Complete).unwrap();
            (dir, f, one, two)
        };
        let (d1, f, one, two) = write();
        let (d2, ..) = write();
        let t1 = tree(d1.path());
        assert!(t1.len() > 10);
        assert!(t1 == tree(d2.path()), "two runs wrote different folders");
        libsignal_validates(&f, &two);
        assert_eq!(items(d1.path(), &f, &one).len(), Profile::large().messages);
        let d3 = tempfile::tempdir().unwrap();
        let other = SignalFolder::new(
            d3.path(),
            Profile {
                seed: [1; 32],
                ..Profile::standard()
            },
        )
        .unwrap();
        assert_ne!(other.recovery_key, f.recovery_key);
    }
}
