//! One history written under two numberings: the same observations, the same
//! people and chats on every message.

use std::collections::BTreeSet;

use inkluse_core::proto::{RawKind, StableId};
use inkluse_model::project::{Projection, project};
use inkluse_model::signal::{self as s, chat_item, frame, recipient, send_status};
use inkluse_model::{SnapshotBuilder, observation, observe, stable};
use prost::Message;

/// Local numbers of one backup file.
struct Numbering {
    self_: u64,
    alice: u64,
    bob: u64,
    carol: u64,
    group: u64,
    chat_alice: u64,
    chat_bob: u64,
    chat_carol: u64,
    chat_group: u64,
}

const A: Numbering = Numbering {
    self_: 1,
    alice: 2,
    bob: 3,
    carol: 4,
    group: 5,
    chat_alice: 1,
    chat_bob: 2,
    chat_carol: 3,
    chat_group: 4,
};
const B: Numbering = Numbering {
    self_: 40,
    alice: 13,
    bob: 7,
    carol: 99,
    group: 2,
    chat_alice: 8,
    chat_bob: 3,
    chat_carol: 5,
    chat_group: 1,
};

/// What differs between two backups of an unchanged history.
#[derive(Clone, Copy)]
struct Drift {
    read: bool,
    expire_start: u64,
    receipt_ms: u64,
    delivered: bool,
    sort_order: u64,
    downloaded: bool,
    /// Signal has the file's plaintext hash (else only the sender's digest).
    hashed: bool,
    /// The installation's local key for the file.
    local_key: u8,
    carol_has_aci: bool,
}

const ALICE: [u8; 16] = [0xa1; 16];
const BOB: [u8; 16] = [0xb0; 16];
const CAROL: [u8; 16] = [0xc4; 16];
const MASTER_KEY: [u8; 32] = [0x6b; 32];

fn frame(item: frame::Item) -> Vec<u8> {
    s::Frame { item: Some(item) }.encode_to_vec()
}

fn contact(id: u64, aci: Option<[u8; 16]>, e164: Option<u64>, name: &str) -> Vec<u8> {
    frame(frame::Item::Recipient(s::Recipient {
        id,
        destination: Some(recipient::Destination::Contact(s::Contact {
            aci: aci.map(|a| a.to_vec()),
            e164,
            profile_key: Some(vec![0x50; 32]),
            profile_given_name: Some(name.to_owned()),
            ..Default::default()
        })),
    }))
}

fn chat(id: u64, recipient_id: u64) -> Vec<u8> {
    frame(frame::Item::Chat(s::Chat {
        id,
        recipient_id,
        ..Default::default()
    }))
}

fn text(body: &str) -> Option<s::Text> {
    Some(s::Text {
        body: body.to_owned(),
        body_ranges: vec![],
    })
}

fn incoming(d: Drift) -> Option<chat_item::DirectionalDetails> {
    Some(chat_item::DirectionalDetails::Incoming(
        chat_item::IncomingMessageDetails {
            date_received: 5,
            date_server_sent: Some(4),
            read: d.read,
            sealed_sender: true,
        },
    ))
}

fn history(n: &Numbering, d: Drift) -> Vec<Vec<u8>> {
    let carol_aci = d.carol_has_aci.then_some(CAROL);
    let attachment = s::MessageAttachment {
        pointer: Some(s::FilePointer {
            content_type: Some("image/jpeg".into()),
            file_name: Some("Urlaub.jpg".into()),
            locator_info: Some(s::file_pointer::LocatorInfo {
                key: vec![0x4b; 64],
                size: 1234,
                // once downloaded Signal knows the plaintext hash; before, the digest
                integrity_check: Some(if d.hashed {
                    s::file_pointer::locator_info::IntegrityCheck::PlaintextHash(vec![0x48; 32])
                } else {
                    s::file_pointer::locator_info::IntegrityCheck::EncryptedDigest(vec![0x44; 32])
                }),
                media_tier_cdn_number: d.downloaded.then_some(3),
                transit_cdn_key: Some(format!("cdn-{}", d.receipt_ms)),
                local_key: d.downloaded.then(|| vec![d.local_key; 64]),
                ..Default::default()
            }),
            ..Default::default()
        }),
        flag: 0,
        was_downloaded: d.downloaded,
        client_uuid: None,
    };
    let mut frames = vec![
        frame(frame::Item::Recipient(s::Recipient {
            id: n.self_,
            destination: Some(recipient::Destination::Self_(s::Self_ {
                avatar_color: None,
            })),
        })),
        contact(n.alice, Some(ALICE), None, "Alice"),
        contact(n.bob, Some(BOB), Some(4915100000002), "Bob"),
        contact(n.carol, carol_aci, Some(4915100000003), "Carol"),
        frame(frame::Item::Recipient(s::Recipient {
            id: n.group,
            destination: Some(recipient::Destination::Group(s::Group {
                master_key: MASTER_KEY.to_vec(),
                snapshot: Some(s::group::GroupSnapshot {
                    title: Some(s::group::GroupAttributeBlob {
                        content: Some(s::group::group_attribute_blob::Content::Title(
                            "Wandergruppe".into(),
                        )),
                    }),
                    invite_link_password: vec![0x70; 16],
                    members: vec![s::group::Member {
                        user_id: ALICE.to_vec(),
                        role: 2,
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })),
    ];
    // chats come in another order than recipients, and differently per numbering
    let mut chats = vec![
        chat(n.chat_alice, n.alice),
        chat(n.chat_bob, n.bob),
        chat(n.chat_carol, n.carol),
        chat(n.chat_group, n.group),
    ];
    chats.sort();
    frames.extend(chats);
    frames.extend([
        frame(frame::Item::ChatItem(s::ChatItem {
            chat_id: n.chat_alice,
            author_id: n.alice,
            date_sent: 3000,
            expire_start_date: Some(d.expire_start),
            expires_in_ms: Some(86_400_000),
            revisions: vec![s::ChatItem {
                chat_id: n.chat_alice,
                author_id: n.alice,
                date_sent: 1000,
                directional_details: incoming(d),
                item: Some(chat_item::Item::StandardMessage(s::StandardMessage {
                    text: text("Hallo, Wanderung am Samstag?"),
                    ..Default::default()
                })),
                ..Default::default()
            }],
            directional_details: incoming(d),
            item: Some(chat_item::Item::StandardMessage(s::StandardMessage {
                text: text("Hallo, Wanderung am Sonntag?"),
                attachments: vec![attachment],
                reactions: vec![s::Reaction {
                    emoji: "👍".into(),
                    author_id: n.self_,
                    sent_timestamp: 3500,
                    sort_order: d.sort_order,
                }],
                ..Default::default()
            })),
            ..Default::default()
        })),
        frame(frame::Item::ChatItem(s::ChatItem {
            chat_id: n.chat_bob,
            author_id: n.self_,
            date_sent: 4000,
            directional_details: Some(chat_item::DirectionalDetails::Outgoing(
                chat_item::OutgoingMessageDetails {
                    send_status: vec![s::SendStatus {
                        recipient_id: n.bob,
                        timestamp: d.receipt_ms,
                        delivery_status: Some(if d.delivered {
                            send_status::DeliveryStatus::Delivered(send_status::Delivered {
                                sealed_sender: true,
                            })
                        } else {
                            send_status::DeliveryStatus::Sent(send_status::Sent {
                                sealed_sender: true,
                            })
                        }),
                    }],
                    date_received: 4000,
                },
            )),
            item: Some(chat_item::Item::StandardMessage(s::StandardMessage {
                text: text("Krankenversicherungskarte liegt im Auto"),
                ..Default::default()
            })),
            ..Default::default()
        })),
        frame(frame::Item::ChatItem(s::ChatItem {
            chat_id: n.chat_group,
            author_id: n.bob,
            date_sent: 5000,
            directional_details: incoming(d),
            item: Some(chat_item::Item::StandardMessage(s::StandardMessage {
                quote: Some(s::Quote {
                    target_sent_timestamp: Some(1000),
                    author_id: n.alice,
                    text: text("Hallo"),
                    ..Default::default()
                }),
                text: text("Ich bin dabei"),
                ..Default::default()
            })),
            ..Default::default()
        })),
        frame(frame::Item::ChatItem(s::ChatItem {
            chat_id: n.chat_carol,
            author_id: n.carol,
            date_sent: 6000,
            directional_details: incoming(d),
            item: Some(chat_item::Item::Poll(s::Poll {
                question: "Wann?".into(),
                options: vec![s::poll::PollOption {
                    option: "Samstag".into(),
                    votes: vec![s::poll::poll_option::PollVote {
                        voter_id: n.self_,
                        vote_count: 1,
                    }],
                }],
                ..Default::default()
            })),
            ..Default::default()
        })),
    ]);
    frames
}

const STEADY: Drift = Drift {
    read: false,
    expire_start: 0,
    receipt_ms: 4100,
    delivered: false,
    sort_order: 1,
    downloaded: false,
    hashed: true,
    local_key: 1,
    carol_has_aci: false,
};

struct Imported {
    identities: BTreeSet<Vec<u8>>,
    /// (chat, author, sent) of every message, plus every person's key.
    keys: BTreeSet<String>,
}

fn import(frames: &[Vec<u8>], known: &mut dyn FnMut(&[StableId]) -> Option<StableId>) -> Imported {
    let mut b = SnapshotBuilder::new();
    for f in frames {
        b.add_frame(f).unwrap();
    }
    let snap = b.finish(known);
    let mut out = Imported {
        identities: BTreeSet::new(),
        keys: BTreeSet::new(),
    };
    for f in frames {
        let o = observe(RawKind::BackupFrame, f, &snap).unwrap();
        out.identities.insert(o.identity.to_vec());
        let obs = observation(RawKind::BackupFrame, o, [0x11; 16], 0, "s");
        match project(&obs).unwrap() {
            Projection::Message(m) => {
                out.keys
                    .insert(format!("{} {} {}", m.chat.key(), m.author.key(), m.sent_ms));
                for r in &m.reactions {
                    out.keys.insert(format!("reaction {}", r.author.key()));
                }
                if let Some(q) = &m.quote {
                    out.keys.insert(format!("quote {}", q.author.key()));
                }
            }
            Projection::Recipient(r) => {
                out.keys.insert(format!("person {}", r.id.key()));
            }
            Projection::Chat(c) => {
                out.keys
                    .insert(format!("chat {} {}", c.id.key(), c.recipient.key()));
            }
            _ => {}
        }
    }
    out
}

#[test]
fn two_numberings_are_one_history() {
    let a = import(&history(&A, STEADY), &mut |_| None);
    let b = import(&history(&B, STEADY), &mut |_| None);
    assert_eq!(a.identities, b.identities);
    assert_eq!(a.keys, b.keys);
    // the edited message is keyed by the original's sent time
    assert!(
        a.keys
            .iter()
            .any(|k| k.starts_with("aci:a1a1") && k.ends_with(" 1000")),
        "{:?}",
        a.keys
    );
    assert!(a.keys.contains("reaction self"));
}

#[test]
fn delivery_state_read_flags_and_attachment_moves_are_not_a_new_message() {
    let a = import(&history(&A, STEADY), &mut |_| None);
    let drifted = Drift {
        read: true,
        expire_start: 3600,
        receipt_ms: 9999,
        delivered: true,
        sort_order: 7,
        downloaded: true,
        local_key: 2,
        ..STEADY
    };
    let b = import(&history(&B, drifted), &mut |_| None);
    assert_eq!(a.identities, b.identities);
    // a new installation's local key for the same file
    let rekeyed = import(
        &history(
            &A,
            Drift {
                local_key: 9,
                ..drifted
            },
        ),
        &mut |_| None,
    );
    assert_eq!(b.identities, rekeyed.identities);
}

#[test]
fn an_attachment_downloaded_later_changes_its_message_once() {
    let before = Drift {
        hashed: false,
        ..STEADY
    };
    let a = import(&history(&A, before), &mut |_| None);
    let downloaded = Drift {
        hashed: true,
        downloaded: true,
        ..STEADY
    };
    let b = import(&history(&B, downloaded), &mut |_| None);
    assert_eq!(a.identities.difference(&b.identities).count(), 1);
    assert_eq!(b.identities.difference(&a.identities).count(), 1);
}

#[test]
fn a_changed_message_is_a_new_observation() {
    let mut frames = history(&A, STEADY);
    let a = import(&frames, &mut |_| None);
    let last = frames.len() - 1;
    let mut f = s::Frame::decode(frames[last].as_slice()).unwrap();
    if let Some(frame::Item::ChatItem(i)) = &mut f.item {
        i.date_sent += 1;
    }
    frames[last] = f.encode_to_vec();
    let b = import(&frames, &mut |_| None);
    assert_eq!(a.identities.difference(&b.identities).count(), 1);
}

#[test]
fn a_contact_keeps_its_first_identifier() {
    let carol_e164 = stable::e164(4915100000003);
    let before = import(&history(&A, STEADY), &mut |_| None);
    assert!(before.keys.contains("person e164:+4915100000003"));
    // Carol gained an account id; the importer knew her by her number.
    let later = Drift {
        carol_has_aci: true,
        ..STEADY
    };
    let mut known = |c: &[StableId]| c.contains(&carol_e164).then(|| carol_e164.clone());
    let after = import(&history(&B, later), &mut known);
    let carol = |i: &Imported| -> BTreeSet<String> {
        i.keys
            .iter()
            .filter(|k| k.contains("e164:+4915100000003"))
            .cloned()
            .collect()
    };
    assert_eq!(carol(&before), carol(&after));
    assert!(!carol(&before).is_empty());
}
