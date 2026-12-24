//! Projection of one `Observation` into rows. Reads `raw` and `refs` only,
//! never another snapshot's numbering; a local number missing from `refs`
//! becomes [`Ref::Unresolved`], never a guess.

use std::collections::HashMap;

use inkluse_core::proto::{LocalRefKind, Observation, RawKind, StableId};
use prost::Message;
use serde_json::{Value as Json, json};

use crate::signal::{self, chat_item, chat_update_message, frame, recipient};
use crate::{Error, stable, walker};

/// A reference to a person or chat as projected from one observation.
#[derive(Debug, Clone, PartialEq)]
pub enum Ref {
    Stable(StableId),
    /// A local number the observation's `refs` does not resolve. `scope` is
    /// the observation's identity in hex, so two snapshots' numbers never meet.
    Unresolved {
        kind: LocalRefKind,
        local_id: u64,
        scope: String,
    },
}

impl Ref {
    /// The key rows use: the stable identifier's text form, or
    /// `unresolved:<kind>:<local id>@<observation>`.
    pub fn key(&self) -> String {
        match self {
            Ref::Stable(s) => stable::text(s),
            Ref::Unresolved {
                kind,
                local_id,
                scope,
            } => format!("unresolved:{}:{local_id}@{scope}", kind_name(*kind)),
        }
    }
}

fn kind_name(k: LocalRefKind) -> &'static str {
    match k {
        LocalRefKind::Recipient => "recipient",
        LocalRefKind::Chat => "chat",
        LocalRefKind::CustomColor => "custom-color",
        LocalRefKind::Unspecified => "unknown",
    }
}

struct Refs {
    map: HashMap<(i32, u64), StableId>,
    scope: String,
}

impl Refs {
    fn new(obs: &Observation) -> Self {
        let map = obs
            .refs
            .iter()
            .filter_map(|r| Some(((r.kind, r.local_id), r.stable.clone()?)))
            .collect();
        Refs {
            map,
            scope: stable::hex(&obs.identity[..obs.identity.len().min(8)]),
        }
    }

    fn get(&self, kind: LocalRefKind, local_id: u64) -> Ref {
        match self.map.get(&(kind as i32, local_id)) {
            Some(s) => Ref::Stable(s.clone()),
            None => Ref::Unresolved {
                kind,
                local_id,
                scope: self.scope.clone(),
            },
        }
    }

    fn recipient(&self, id: u64) -> Ref {
        self.get(LocalRefKind::Recipient, id)
    }
}

/// What one observation projects to.
#[derive(Debug, Clone, PartialEq)]
pub enum Projection {
    /// The backup's leading message. Owner only: no read verb serves it.
    BackupInfo(BackupInfoRow),
    /// The account's own profile. Owner only: no read verb serves it.
    Account(AccountRow),
    Recipient(Box<RecipientRow>),
    Chat(ChatRow),
    Message(Box<MessageRow>),
    /// A frame kept as an observation but not projected into rows by this
    /// version: sticker packs, ad hoc calls, notification profiles, chat
    /// folders, favourite stickers.
    Other(&'static str),
    /// A frame with no item, or one this version's schema does not know.
    Empty,
}

impl Projection {
    /// Whether this projection belongs to the owner-only class.
    pub fn owner_only(&self) -> bool {
        matches!(self, Projection::BackupInfo(_) | Projection::Account(_))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BackupInfoRow {
    pub version: u64,
    pub backup_time_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AccountRow {
    pub username: Option<String>,
    pub given_name: String,
    pub family_name: String,
    pub bio_text: String,
    pub bio_emoji: String,
    pub avatar_url: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecipientRow {
    pub id: Ref,
    /// `contact`, `group`, `distribution_list`, `self`, `release_notes`,
    /// `call_link`, `deleted_contact`, `unknown`.
    pub kind: &'static str,
    pub aci: Option<String>,
    pub pni: Option<String>,
    pub e164: Option<String>,
    pub username: Option<String>,
    pub profile_given_name: Option<String>,
    pub profile_family_name: Option<String>,
    pub system_given_name: Option<String>,
    pub system_family_name: Option<String>,
    pub system_nickname: Option<String>,
    pub nickname_given: Option<String>,
    pub nickname_family: Option<String>,
    pub note: Option<String>,
    /// `Contact.blocked`, `Group.blocked`.
    pub blocked: bool,
    /// `Contact.visibility`: `visible`, `hidden`, `hidden_message_request`,
    /// `unknown`; `visible` for every other kind.
    pub visibility: &'static str,
    /// `Contact.profileSharing`: the account shares its profile with the
    /// contact.
    pub profile_sharing: bool,
    /// `Group.whitelisted`.
    pub whitelisted: bool,
    pub registered: bool,
    /// Group title, distribution list name or call link name.
    pub title: Option<String>,
    pub description: Option<String>,
    /// Group members by account id, with their role.
    pub members: Vec<MemberRow>,
    /// Distribution list members.
    pub list_members: Vec<Ref>,
    /// The name Signal would show: nickname, then system name, then profile
    /// name, then username, phone number or title.
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MemberRow {
    /// `aci:<uuid>`, the text form of the member's stable identifier.
    pub person: String,
    /// `default`, `administrator`, `unknown`.
    pub role: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChatRow {
    pub id: Ref,
    pub recipient: Ref,
    pub archived: bool,
    pub pinned_order: Option<u32>,
    pub expiration_timer_ms: Option<u64>,
    pub mute_until_ms: Option<u64>,
    pub marked_unread: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MessageRow {
    pub chat: Ref,
    pub author: Ref,
    /// The original's sent time: the oldest revision's, else the item's own.
    /// With chat and author, Signal's identity of the message.
    pub sent_ms: u64,
    /// The sent time of the newest revision (the item's own `dateSent`).
    pub date_sent_ms: u64,
    /// `Observation.message_ordinal`: which of the messages at one chat,
    /// author and sent time this is, 0 for one alone.
    pub ordinal: u32,
    /// `incoming`, `outgoing`, `directionless`, `unknown`.
    pub direction: &'static str,
    pub received_ms: Option<u64>,
    pub server_sent_ms: Option<u64>,
    /// `standard`, `contact`, `sticker`, `deleted_by_sender`, `update`,
    /// `payment`, `gift_badge`, `view_once`, `story_reply`, `poll`,
    /// `deleted_by_admin`, `unknown`.
    pub kind: &'static str,
    /// For `update`: `simple`, `group_change`, `expiration_timer`,
    /// `profile_change`, `thread_merge`, `session_switchover`,
    /// `individual_call`, `group_call`, `learned_profile`, `poll_terminate`,
    /// `pin_message`.
    pub update_kind: Option<&'static str>,
    pub body: Option<String>,
    /// Kind-specific fields as JSON (calls, timers, polls, payments, contacts).
    pub details: Option<Json>,
    pub quote: Option<QuoteRow>,
    pub expires_in_ms: Option<u64>,
    pub expire_start_ms: Option<u64>,
    pub sms: bool,
    pub pinned: bool,
    /// The text continues in an attachment (`long_text` in `attachments`).
    pub has_long_text: bool,
    /// Earlier versions, oldest first.
    pub revisions: Vec<RevisionRow>,
    pub reactions: Vec<ReactionRow>,
    pub attachments: Vec<AttachmentRow>,
    pub receipts: Vec<ReceiptRow>,
}

/// A message's key in the local store: its chat, author, original sent
/// time and ordinal, hashed to 16 bytes. Local state only, never part of the
/// archive.
pub type MessageKey = [u8; 16];

/// The [`MessageKey`] of `(chat, author, sent time, ordinal)`, keys in
/// stable-id text form ([`Ref::key`]). Ordinal 0, a message alone at its
/// time, hashes chat, author and sent time alone.
pub fn message_key(chat: &str, author: &str, sent_ms: u64, ordinal: u32) -> MessageKey {
    let mut b = Vec::with_capacity(chat.len() + author.len() + 28);
    for part in [chat.as_bytes(), author.as_bytes()] {
        b.extend_from_slice(&(part.len() as u64).to_be_bytes());
        b.extend_from_slice(part);
    }
    b.extend_from_slice(&sent_ms.to_be_bytes());
    if ordinal > 0 {
        b.extend_from_slice(&ordinal.to_be_bytes());
    }
    inkluse_core::h2t::<16>(&b)
}

impl MessageRow {
    /// [`message_key`] of this message.
    pub fn key(&self) -> MessageKey {
        message_key(
            &self.chat.key(),
            &self.author.key(),
            self.sent_ms,
            self.ordinal,
        )
    }

    /// The text full-text search indexes: body, quoted text excluded,
    /// attachment captions and file names, poll and contact text.
    pub fn search_text(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if let Some(b) = &self.body {
            parts.push(b);
        }
        for a in &self.attachments {
            parts.extend(a.caption.as_deref());
            parts.extend(a.file_name.as_deref());
        }
        if let Some(Json::Object(d)) = &self.details {
            for k in ["options", "name"] {
                match d.get(k) {
                    Some(Json::String(s)) => parts.push(s),
                    Some(Json::Array(a)) => parts.extend(a.iter().filter_map(Json::as_str)),
                    _ => {}
                }
            }
        }
        parts.join("\n")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct QuoteRow {
    pub target_sent_ms: Option<u64>,
    pub author: Ref,
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RevisionRow {
    pub sent_ms: u64,
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReactionRow {
    pub author: Ref,
    pub emoji: String,
    pub sent_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReceiptRow {
    pub recipient: Ref,
    /// `pending`, `sent`, `delivered`, `read`, `viewed`, `skipped`, `failed`.
    pub status: &'static str,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AttachmentRow {
    /// `attachment`, `voice_message`, `borderless`, `gif`, `sticker`,
    /// `long_text`, `view_once`, `link_preview`, `contact_avatar`.
    pub role: &'static str,
    pub content_type: Option<String>,
    pub file_name: Option<String>,
    pub caption: Option<String>,
    pub size: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_s: Option<f32>,
    /// Signal's `plaintextHash` of the file, when Signal has computed it:
    /// what the attachment links its file in the archive by.
    pub plaintext_hash: Option<Vec<u8>>,
    pub downloaded: bool,
}

/// Projects one observation.
pub fn project(obs: &Observation) -> Result<Projection, Error> {
    match RawKind::try_from(obs.raw_kind) {
        Ok(RawKind::BackupInfo) => {
            let clean = walker::decodable(RawKind::BackupInfo, &obs.raw)?;
            let b = signal::BackupInfo::decode(clean.as_slice())
                .map_err(|_| Error::Decode("BackupInfo"))?;
            Ok(Projection::BackupInfo(BackupInfoRow {
                version: b.version,
                backup_time_ms: b.backup_time_ms,
            }))
        }
        Ok(RawKind::BackupFrame) => {
            let clean = walker::decodable(RawKind::BackupFrame, &obs.raw)?;
            let f = signal::Frame::decode(clean.as_slice()).map_err(|_| Error::Decode("Frame"))?;
            let mut p = project_frame(f, &Refs::new(obs));
            if let Projection::Message(m) = &mut p {
                m.ordinal = obs.message_ordinal;
            }
            Ok(p)
        }
        _ => Err(Error::UnsupportedRawKind),
    }
}

fn project_frame(f: signal::Frame, refs: &Refs) -> Projection {
    use frame::Item;
    match f.item {
        Some(Item::Account(a)) => Projection::Account(AccountRow {
            username: a.username,
            given_name: a.given_name,
            family_name: a.family_name,
            bio_text: a.bio_text,
            bio_emoji: a.bio_emoji,
            avatar_url: if a.avatar_url.is_empty() {
                a.avatar_url_path
            } else {
                a.avatar_url
            },
        }),
        Some(Item::Recipient(r)) => Projection::Recipient(Box::new(recipient_row(r, refs))),
        Some(Item::Chat(c)) => Projection::Chat(ChatRow {
            id: refs.get(LocalRefKind::Chat, c.id),
            recipient: refs.recipient(c.recipient_id),
            archived: c.archived,
            pinned_order: c.pinned_order,
            expiration_timer_ms: c.expiration_timer_ms,
            mute_until_ms: c.mute_until_ms,
            marked_unread: c.marked_unread,
        }),
        Some(Item::ChatItem(i)) => Projection::Message(Box::new(message_row(i, refs))),
        Some(Item::InstalledStickerPack(_)) => Projection::Other("installed_sticker_pack"),
        Some(Item::HiddenStickerPack(_)) => Projection::Other("hidden_sticker_pack"),
        Some(Item::AdHocCall(_)) => Projection::Other("ad_hoc_call"),
        Some(Item::NotificationProfile(_)) => Projection::Other("notification_profile"),
        Some(Item::ChatFolder(_)) => Projection::Other("chat_folder"),
        Some(Item::FavoriteStickerList(_)) => Projection::Other("favorite_sticker_list"),
        None => Projection::Empty,
    }
}

fn some(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

fn join_names(a: &Option<String>, b: &Option<String>) -> Option<String> {
    let s = [a.as_deref(), b.as_deref()]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    some(s)
}

fn recipient_row(r: signal::Recipient, refs: &Refs) -> RecipientRow {
    use recipient::Destination;
    let mut row = RecipientRow {
        id: refs.recipient(r.id),
        kind: "unknown",
        aci: None,
        pni: None,
        e164: None,
        username: None,
        profile_given_name: None,
        profile_family_name: None,
        system_given_name: None,
        system_family_name: None,
        system_nickname: None,
        nickname_given: None,
        nickname_family: None,
        note: None,
        blocked: false,
        visibility: "visible",
        profile_sharing: false,
        whitelisted: false,
        registered: true,
        title: None,
        description: None,
        members: vec![],
        list_members: vec![],
        display_name: String::new(),
    };
    match r.destination {
        Some(Destination::Contact(c)) => {
            row.kind = "contact";
            row.aci = c.aci.as_deref().map(stable::uuid);
            row.pni = c.pni.as_deref().map(stable::uuid);
            row.e164 = c.e164.map(|n| format!("+{n}"));
            row.username = c.username.and_then(some);
            row.profile_given_name = c.profile_given_name.and_then(some);
            row.profile_family_name = c.profile_family_name.and_then(some);
            row.system_given_name = some(c.system_given_name);
            row.system_family_name = some(c.system_family_name);
            row.system_nickname = some(c.system_nickname);
            if let Some(n) = c.nickname {
                row.nickname_given = some(n.given);
                row.nickname_family = some(n.family);
            }
            row.note = some(c.note);
            row.blocked = c.blocked;
            row.visibility = match signal::contact::Visibility::try_from(c.visibility) {
                Ok(signal::contact::Visibility::Visible) => "visible",
                Ok(signal::contact::Visibility::Hidden) => "hidden",
                Ok(signal::contact::Visibility::HiddenMessageRequest) => "hidden_message_request",
                Err(_) => "unknown",
            };
            row.profile_sharing = c.profile_sharing;
            row.registered = !matches!(
                c.registration,
                Some(signal::contact::Registration::NotRegistered(_))
            );
        }
        Some(Destination::Group(g)) => {
            row.kind = "group";
            row.blocked = g.blocked;
            row.whitelisted = g.whitelisted;
            if let Some(s) = g.snapshot {
                use signal::group::group_attribute_blob::Content;
                row.title = s.title.and_then(|t| match t.content {
                    Some(Content::Title(t)) => some(t),
                    _ => None,
                });
                row.description = s.description.and_then(|t| match t.content {
                    Some(Content::DescriptionText(t)) => some(t),
                    _ => None,
                });
                row.members = s
                    .members
                    .iter()
                    .map(|m| MemberRow {
                        person: format!("aci:{}", stable::uuid(&m.user_id)),
                        role: match signal::group::member::Role::try_from(m.role) {
                            Ok(signal::group::member::Role::Administrator) => "administrator",
                            Ok(signal::group::member::Role::Default) => "default",
                            _ => "unknown",
                        },
                    })
                    .collect();
            }
        }
        Some(Destination::DistributionList(d)) => {
            row.kind = "distribution_list";
            if let Some(signal::distribution_list_item::Item::DistributionList(l)) = d.item {
                row.title = some(l.name);
                row.list_members = l
                    .member_recipient_ids
                    .iter()
                    .map(|id| refs.recipient(*id))
                    .collect();
            }
        }
        Some(Destination::Self_(_)) => row.kind = "self",
        Some(Destination::ReleaseNotes(_)) => row.kind = "release_notes",
        Some(Destination::CallLink(c)) => {
            row.kind = "call_link";
            row.title = some(c.name);
        }
        Some(Destination::DeletedContact(_)) => row.kind = "deleted_contact",
        None => {}
    }
    row.display_name = display_name(&row);
    row
}

fn display_name(r: &RecipientRow) -> String {
    let fallback = match r.kind {
        "self" => "Note to Self",
        "release_notes" => "Signal",
        "deleted_contact" => "Deleted contact",
        "group" => "Unnamed group",
        _ => "Unknown",
    };
    join_names(&r.nickname_given, &r.nickname_family)
        .or_else(|| join_names(&r.system_given_name, &r.system_family_name))
        .or_else(|| r.system_nickname.clone())
        .or_else(|| join_names(&r.profile_given_name, &r.profile_family_name))
        .or_else(|| r.username.clone())
        .or_else(|| r.e164.clone())
        .or_else(|| r.title.clone())
        .unwrap_or_else(|| fallback.to_owned())
}

fn text_body(t: &Option<signal::Text>) -> Option<String> {
    t.as_ref().and_then(|t| some(t.body.clone()))
}

fn message_row(i: signal::ChatItem, refs: &Refs) -> MessageRow {
    use chat_item::{DirectionalDetails, Item};
    let mut m = MessageRow {
        chat: refs.get(LocalRefKind::Chat, i.chat_id),
        author: refs.recipient(i.author_id),
        sent_ms: i.revisions.first().map_or(i.date_sent, |r| r.date_sent),
        date_sent_ms: i.date_sent,
        ordinal: 0,
        direction: "unknown",
        received_ms: None,
        server_sent_ms: None,
        kind: "unknown",
        update_kind: None,
        body: None,
        details: None,
        quote: None,
        expires_in_ms: i.expires_in_ms,
        expire_start_ms: i.expire_start_date,
        sms: i.sms,
        pinned: i.pin_details.is_some(),
        has_long_text: false,
        revisions: vec![],
        reactions: vec![],
        attachments: vec![],
        receipts: vec![],
    };
    match &i.directional_details {
        Some(DirectionalDetails::Incoming(d)) => {
            m.direction = "incoming";
            m.received_ms = Some(d.date_received);
            m.server_sent_ms = d.date_server_sent;
        }
        Some(DirectionalDetails::Outgoing(d)) => {
            m.direction = "outgoing";
            m.received_ms = Some(d.date_received);
            m.receipts = d.send_status.iter().map(|s| receipt(s, refs)).collect();
        }
        Some(DirectionalDetails::Directionless(_)) => m.direction = "directionless",
        None => {}
    }
    m.revisions = i
        .revisions
        .iter()
        .map(|r| RevisionRow {
            sent_ms: r.date_sent,
            body: match &r.item {
                Some(Item::StandardMessage(s)) => text_body(&s.text),
                _ => None,
            },
        })
        .collect();
    let reactions = |rs: &[signal::Reaction]| -> Vec<ReactionRow> {
        rs.iter()
            .map(|r| ReactionRow {
                author: refs.recipient(r.author_id),
                emoji: r.emoji.clone(),
                sent_ms: r.sent_timestamp,
            })
            .collect()
    };
    match i.item {
        Some(Item::StandardMessage(s)) => {
            m.kind = "standard";
            m.body = text_body(&s.text);
            m.quote = s.quote.map(|q| QuoteRow {
                target_sent_ms: q.target_sent_timestamp,
                author: refs.recipient(q.author_id),
                text: text_body(&q.text),
            });
            for a in &s.attachments {
                let role = match signal::message_attachment::Flag::try_from(a.flag) {
                    Ok(signal::message_attachment::Flag::VoiceMessage) => "voice_message",
                    Ok(signal::message_attachment::Flag::Borderless) => "borderless",
                    Ok(signal::message_attachment::Flag::Gif) => "gif",
                    _ => "attachment",
                };
                m.attachments
                    .extend(attachment(role, a.pointer.as_ref(), a.was_downloaded));
            }
            for p in &s.link_preview {
                m.attachments
                    .extend(attachment("link_preview", p.image.as_ref(), false));
            }
            if let Some(lt) = &s.long_text {
                m.has_long_text = true;
                m.attachments
                    .extend(attachment("long_text", Some(lt), false));
            }
            if !s.link_preview.is_empty() {
                let previews: Vec<Json> = s
                    .link_preview
                    .iter()
                    .map(|p| json!({"url": p.url, "title": p.title, "description": p.description}))
                    .collect();
                m.details = Some(json!({ "link_previews": previews }));
            }
            m.reactions = reactions(&s.reactions);
        }
        Some(Item::ContactMessage(c)) => {
            m.kind = "contact";
            if let Some(ca) = &c.contact {
                let name = ca.name.as_ref().map(|n| {
                    [&n.given_name, &n.middle_name, &n.family_name]
                        .iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(" ")
                });
                let numbers: Vec<&str> = ca.number.iter().map(|p| p.value.as_str()).collect();
                let emails: Vec<&str> = ca.email.iter().map(|p| p.value.as_str()).collect();
                m.body = name.clone().and_then(some);
                m.details = Some(json!({
                    "name": name,
                    "numbers": numbers,
                    "emails": emails,
                    "organization": some(ca.organization.clone()),
                }));
                m.attachments
                    .extend(attachment("contact_avatar", ca.avatar.as_ref(), false));
            }
            m.reactions = reactions(&c.reactions);
        }
        Some(Item::StickerMessage(s)) => {
            m.kind = "sticker";
            if let Some(st) = &s.sticker {
                m.body = st.emoji.clone().and_then(some);
                m.attachments
                    .extend(attachment("sticker", st.data.as_ref(), false));
            }
            m.reactions = reactions(&s.reactions);
        }
        Some(Item::RemoteDeletedMessage(_)) => m.kind = "deleted_by_sender",
        Some(Item::UpdateMessage(u)) => {
            m.kind = "update";
            let (kind, details) = update(u, refs);
            m.update_kind = kind;
            m.details = details;
        }
        Some(Item::PaymentNotification(p)) => {
            m.kind = "payment";
            m.body = p.note.clone().and_then(some);
            m.details = Some(json!({"amount_mob": p.amount_mob, "fee_mob": p.fee_mob}));
        }
        Some(Item::GiftBadge(_)) => m.kind = "gift_badge",
        Some(Item::ViewOnceMessage(v)) => {
            m.kind = "view_once";
            if let Some(a) = &v.attachment {
                m.attachments.extend(attachment(
                    "view_once",
                    a.pointer.as_ref(),
                    a.was_downloaded,
                ));
            }
            m.reactions = reactions(&v.reactions);
        }
        Some(Item::DirectStoryReplyMessage(s)) => {
            use signal::direct_story_reply_message::Reply;
            m.kind = "story_reply";
            m.body = match &s.reply {
                Some(Reply::TextReply(t)) => {
                    m.has_long_text = t.long_text.is_some();
                    text_body(&t.text)
                }
                Some(Reply::Emoji(e)) => some(e.clone()),
                None => None,
            };
            m.reactions = reactions(&s.reactions);
        }
        Some(Item::Poll(p)) => {
            m.kind = "poll";
            m.body = some(p.question.clone());
            let options: Vec<&str> = p.options.iter().map(|o| o.option.as_str()).collect();
            let votes: Vec<Json> = p
                .options
                .iter()
                .map(|o| {
                    json!(
                        o.votes
                            .iter()
                            .map(|v| refs.recipient(v.voter_id).key())
                            .collect::<Vec<_>>()
                    )
                })
                .collect();
            m.details = Some(json!({
                "options": options,
                "votes": votes,
                "allow_multiple": p.allow_multiple,
                "ended": p.has_ended,
            }));
            m.reactions = reactions(&p.reactions);
        }
        Some(Item::AdminDeletedMessage(a)) => {
            m.kind = "deleted_by_admin";
            m.details = Some(json!({"admin": refs.recipient(a.admin_id).key()}));
        }
        None => {}
    }
    m
}

fn receipt(s: &signal::SendStatus, refs: &Refs) -> ReceiptRow {
    use signal::send_status::DeliveryStatus;
    ReceiptRow {
        recipient: refs.recipient(s.recipient_id),
        status: match s.delivery_status {
            Some(DeliveryStatus::Pending(_)) | None => "pending",
            Some(DeliveryStatus::Sent(_)) => "sent",
            Some(DeliveryStatus::Delivered(_)) => "delivered",
            Some(DeliveryStatus::Read(_)) => "read",
            Some(DeliveryStatus::Viewed(_)) => "viewed",
            Some(DeliveryStatus::Skipped(_)) => "skipped",
            Some(DeliveryStatus::Failed(_)) => "failed",
        },
        updated_ms: s.timestamp,
    }
}

fn attachment(
    role: &'static str,
    p: Option<&signal::FilePointer>,
    downloaded: bool,
) -> Option<AttachmentRow> {
    use signal::file_pointer::locator_info::IntegrityCheck;
    let p = p?;
    let locator = p.locator_info.as_ref();
    let plaintext_hash = locator.and_then(|l| match &l.integrity_check {
        Some(IntegrityCheck::PlaintextHash(h)) if !h.is_empty() => Some(h.clone()),
        _ => None,
    });
    Some(AttachmentRow {
        role,
        content_type: p.content_type.clone().and_then(some),
        file_name: p.file_name.clone().and_then(some),
        caption: p.caption.clone().and_then(some),
        size: locator.map(|l| l.size),
        width: p.width,
        height: p.height,
        duration_s: p.audio_duration_seconds,
        plaintext_hash,
        downloaded,
    })
}

fn update(u: signal::ChatUpdateMessage, refs: &Refs) -> (Option<&'static str>, Option<Json>) {
    use chat_update_message::Update;
    let Some(update) = u.update else {
        return (None, None);
    };
    let enum_name = |n: Option<&str>| n.map(str::to_lowercase);
    match update {
        Update::SimpleUpdate(s) => (
            Some("simple"),
            Some(
                json!({"type": enum_name(signal::simple_chat_update::Type::try_from(s.r#type).ok().map(|t| t.as_str_name()))}),
            ),
        ),
        Update::GroupChange(g) => (
            Some("group_change"),
            Some(json!({"updates": g.updates.len()})),
        ),
        Update::ExpirationTimerChange(e) => (
            Some("expiration_timer"),
            Some(json!({"expires_in_ms": e.expires_in_ms})),
        ),
        Update::ProfileChange(p) => (
            Some("profile_change"),
            Some(json!({"previous_name": p.previous_name, "new_name": p.new_name})),
        ),
        Update::ThreadMerge(t) => (
            Some("thread_merge"),
            Some(json!({"previous_e164": format!("+{}", t.previous_e164)})),
        ),
        Update::SessionSwitchover(s) => (
            Some("session_switchover"),
            Some(json!({"e164": format!("+{}", s.e164)})),
        ),
        Update::IndividualCall(c) => (
            Some("individual_call"),
            Some(json!({
                "call_id": c.call_id,
                "type": enum_name(signal::individual_call::Type::try_from(c.r#type).ok().map(|t| t.as_str_name())),
                "direction": enum_name(signal::individual_call::Direction::try_from(c.direction).ok().map(|t| t.as_str_name())),
                "state": enum_name(signal::individual_call::State::try_from(c.state).ok().map(|t| t.as_str_name())),
                "started_ms": c.started_call_timestamp,
            })),
        ),
        Update::GroupCall(c) => (
            Some("group_call"),
            Some(json!({
                "call_id": c.call_id,
                "state": enum_name(signal::group_call::State::try_from(c.state).ok().map(|t| t.as_str_name())),
                "ringer": c.ringer_recipient_id.map(|id| refs.recipient(id).key()),
                "started_by": c.started_call_recipient_id.map(|id| refs.recipient(id).key()),
                "started_ms": c.started_call_timestamp,
                "ended_ms": c.ended_call_timestamp,
            })),
        ),
        Update::LearnedProfileChange(_) => (Some("learned_profile"), None),
        Update::PollTerminate(p) => (
            Some("poll_terminate"),
            Some(json!({"target_sent_ms": p.target_sent_timestamp})),
        ),
        Update::PinMessage(p) => (
            Some("pin_message"),
            Some(json!({
                "target_sent_ms": p.target_sent_timestamp,
                "target_author": refs.recipient(p.author_id).key(),
            })),
        ),
    }
}
