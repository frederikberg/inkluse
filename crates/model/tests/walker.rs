//! The walker against libsignal's own test cases and against frames built to
//! smuggle stripped fields past it.

mod common;

use inkluse_core::proto::{LocalRefKind, RawKind};
use inkluse_model::project::{Projection, project};
use inkluse_model::{
    Error, SnapshotBuilder, descriptor, observation, observe, table, walker, wire,
};
use prost::Message;
use prost_reflect::Kind;

fn snapshot_of(frames: &[Vec<u8>]) -> inkluse_model::Snapshot {
    let mut b = SnapshotBuilder::new();
    for f in frames {
        b.add_frame(f).unwrap();
    }
    b.finish(&mut |_| None)
}

/// Observes a whole backup (BackupInfo first) and returns each observation.
fn observe_all(msgs: &[Vec<u8>]) -> Vec<inkluse_core::proto::Observation> {
    let snap = snapshot_of(&msgs[1..]);
    msgs.iter()
        .enumerate()
        .map(|(i, m)| {
            let kind = if i == 0 {
                RawKind::BackupInfo
            } else {
                RawKind::BackupFrame
            };
            let o = observe(kind, m, &snap).unwrap_or_else(|e| panic!("message {i}: {e}"));
            observation(kind, o, [0x11; 16], 1_700_000_000_000, "signal-backup-test")
        })
        .collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn every_table_names_its_descriptor() {
    for t in std::iter::once(table::current()).chain(table::earlier().iter().copied()) {
        let check = |m: &str, n: u32, name: &str| {
            let md = t.message(m);
            let fd = md
                .get_field(n)
                .unwrap_or_else(|| panic!("table {}: {m} has no field {n}", t.version));
            assert_eq!(fd.name(), name, "table {}: {m}.{n}", t.version);
            fd
        };
        for (m, keep) in t.allow {
            for (n, name) in *keep {
                check(m, *n, name);
            }
        }
        for (m, n, name) in t.strip {
            check(m, *n, name);
        }
        for (m, n, name, _) in t.refs {
            assert_eq!(
                check(m, *n, name).kind(),
                Kind::Uint64,
                "{m}.{name} is a local number"
            );
        }
        for (m, n, name) in t.volatile {
            check(m, *n, name);
        }
    }
    // versions only grow, newest first
    let versions: Vec<u32> = std::iter::once(table::current())
        .chain(table::earlier().iter().copied())
        .map(|t| t.version)
        .collect();
    assert!(versions.windows(2).all(|w| w[0] > w[1]), "{versions:?}");
}

/// Every integer field named like a local id is either a reference or one of
/// the fields known not to be. A newer backup.proto that adds a reference
/// fails here instead of archiving local numbers as if they were stable.
#[test]
fn every_local_id_field_is_classified() {
    let not_refs = [
        "AdHocCall.callId",
        "IndividualCall.callId",
        "GroupCall.callId",
        "Sticker.stickerId",
        "FavoriteStickerList.FavoriteSticker.stickerId",
        "AccountData.IAPSubscriberData.originalTransactionId",
    ];
    let mut seen = 0;
    for md in descriptor::pool().all_messages() {
        let m = descriptor::short_name(&md).to_owned();
        if !md.full_name().starts_with("signal.backup.") || m.starts_with("test.") {
            continue;
        }
        for fd in md.fields() {
            let name = fd.name();
            let id_like = name == "id"
                || name.ends_with("Id")
                || name.ends_with("Ids")
                || name == "allowedMembers";
            if !id_like || !matches!(fd.kind(), Kind::Uint64 | Kind::Uint32 | Kind::Int64) {
                continue;
            }
            seen += 1;
            let path = format!("{m}.{name}");
            assert!(
                table::current().ref_kind(&m, fd.number()).is_some()
                    || not_refs.contains(&path.as_str()),
                "{path} looks like a local number but the table does not classify it"
            );
        }
    }
    assert!(seen >= 21, "scanned {seen} id-like fields");
}

#[test]
fn every_libsignal_case_observes_and_projects() {
    for (name, msgs) in common::cases() {
        let obs = observe_all(&msgs);
        for o in &obs {
            let p = project(o).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!matches!(p, Projection::Empty), "{name}: empty projection");
        }
    }
}

#[test]
fn account_data_case_loses_every_secret() {
    let (_, msgs) = common::cases()
        .into_iter()
        .find(|(n, _)| n == "account-data.jsonproto")
        .unwrap();
    let info = walker::strip(RawKind::BackupInfo, &msgs[0]).unwrap();
    assert_eq!(info.stripped, ["BackupInfo.mediaRootBackupKey"]);
    assert!(!contains(&info.raw, &[0xab; 32]));
    let account = walker::strip(RawKind::BackupFrame, &msgs[1]).unwrap();
    for path in [
        "AccountData.profileKey",
        "AccountData.usernameLink",
        "AccountData.donationSubscriberData",
        "AccountData.androidSpecificSettings",
    ] {
        assert!(
            account.stripped.iter().any(|s| s == path),
            "{path} in {:?}",
            account.stripped
        );
    }
    let a = inkluse_model::signal::Frame::decode(msgs[1].as_slice()).unwrap();
    let Some(inkluse_model::signal::frame::Item::Account(a)) = a.item else {
        panic!("account frame")
    };
    let link = a.username_link.unwrap();
    for secret in [
        a.profile_key.as_slice(),
        link.entropy.as_slice(),
        a.donation_subscriber_data.unwrap().subscriber_id.as_slice(),
    ] {
        assert!(!contains(&account.raw, secret));
    }
    assert!(contains(&account.raw, b"Boba"));
    assert!(contains(&account.raw, b"boba_fett.66"));
}

/// Every field value the strip list names, in a libsignal-encoded backup.
fn stripped_values(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    use inkluse_model::signal::{frame, recipient};
    let mut out = Vec::new();
    for f in frames {
        let Ok(f) = inkluse_model::signal::Frame::decode(f.as_slice()) else {
            continue;
        };
        match f.item {
            Some(frame::Item::Recipient(r)) => match r.destination {
                Some(recipient::Destination::Contact(c)) => out.extend(c.profile_key),
                Some(recipient::Destination::Group(g)) => {
                    out.push(g.master_key);
                    out.extend(g.snapshot.map(|s| s.invite_link_password));
                }
                Some(recipient::Destination::CallLink(c)) => {
                    out.push(c.root_key);
                    out.extend(c.admin_key);
                }
                _ => {}
            },
            Some(frame::Item::Account(a)) => {
                out.push(a.profile_key);
                out.push(a.svr_pin.into_bytes());
            }
            _ => {}
        }
    }
    out.retain(|v| v.len() >= 8);
    out
}

#[test]
fn libsignal_backups_keep_no_stripped_value() {
    let mut backups: Vec<Vec<Vec<u8>>> = common::cases().into_iter().map(|(_, m)| m).collect();
    backups.push(common::canonical_backup());
    let mut checked = 0;
    for msgs in backups {
        let secrets = stripped_values(&msgs[1..]);
        let snap = snapshot_of(&msgs[1..]);
        for (i, m) in msgs.iter().enumerate().skip(1) {
            let o = observe(RawKind::BackupFrame, m, &snap).unwrap();
            let refs: Vec<u8> = o.refs.iter().flat_map(|r| r.encode_to_vec()).collect();
            for s in &secrets {
                assert!(
                    !contains(&o.raw, s) && !contains(&refs, s),
                    "frame {i} keeps a stripped value"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 100, "{checked} checks");
}

/// One hash over every observation's identity and the message key of every
/// message that is alone at its chat, author and sent time, in frame order.
fn identities_and_keys(msgs: &[Vec<u8>]) -> String {
    let obs = observe_all(msgs);
    let triple = |o: &inkluse_core::proto::Observation| match project(o) {
        Ok(Projection::Message(m)) => Some((m.chat.key(), m.author.key(), m.sent_ms)),
        _ => None,
    };
    let mut at = std::collections::BTreeMap::new();
    for o in &obs {
        *at.entry(triple(o)).or_insert(0) += 1;
    }
    let mut all = Vec::new();
    for o in &obs {
        all.extend_from_slice(&o.identity);
        let t = triple(o);
        if t.is_some() && at[&t] == 1 {
            all.extend_from_slice(&inkluse_model::message_key(o).unwrap().unwrap());
        }
    }
    inkluse_model::stable::hex(&inkluse_core::h2t::<32>(&all))
}

#[test]
fn identities_and_message_keys_of_libsignal_backups_stay_as_archived() {
    let mut got = vec![identities_and_keys(&common::canonical_backup())];
    got.extend(common::cases().iter().map(|(_, m)| identities_and_keys(m)));
    let all = inkluse_model::stable::hex(&inkluse_core::h2t::<32>(got.concat().as_bytes()));
    // what archives and indexes hold: a change here writes all of it again
    assert_eq!(
        (got.len(), all.as_str()),
        (
            21,
            "381a221b45b9e7fbb25d4848c5f5002867eac44384b8a9d400ff81e56c7a062d"
        )
    );
}

#[test]
fn canonical_backup_from_libsignal_observes() {
    let msgs = common::canonical_backup();
    assert!(msgs.len() > 5);
    let obs = observe_all(&msgs);
    let people = obs
        .iter()
        .filter(|o| matches!(project(o), Ok(Projection::Recipient(_))))
        .count();
    assert!(people > 0);
}

// Frames built by hand, to put stripped fields where a decoder would not.

fn tag(out: &mut Vec<u8>, n: u32, w: u8) {
    wire::put_tag(out, n, w);
}
fn len(n: u32, content: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    wire::put_len(&mut o, n, content);
    o
}
fn varint(n: u32, v: u64) -> Vec<u8> {
    let mut o = Vec::new();
    tag(&mut o, n, wire::VARINT);
    wire::put_varint(&mut o, v);
    o
}
fn fixed64(n: u32, b: [u8; 8]) -> Vec<u8> {
    let mut o = Vec::new();
    tag(&mut o, n, wire::FIXED64);
    o.extend_from_slice(&b);
    o
}
/// A length-delimited field whose length is encoded in `pad` extra bytes.
fn len_padded(n: u32, content: &[u8], pad: usize) -> Vec<u8> {
    let mut o = Vec::new();
    tag(&mut o, n, wire::LEN);
    let mut l = content.len() as u64;
    for _ in 0..pad {
        o.push((l as u8 & 0x7f) | 0x80);
        l >>= 7;
    }
    wire::put_varint(&mut o, l);
    o.extend_from_slice(content);
    o
}
fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

#[test]
fn malformed_frames_fail() {
    let contact = |inner: Vec<u8>| len(2, &cat(&[varint(1, 1), len(2, &inner)]));
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("group inside a known message", contact(vec![0x0b, 0x0c])),
        ("wire type 6", contact(vec![0x0e])),
        ("wire type 7", contact(vec![0x0f])),
        ("field 0", contact(vec![0x00, 0x00])),
        ("overrun", contact(vec![0x0a, 0x10, 1])),
        (
            "varint of 11 bytes",
            contact([vec![0x08], vec![0x80; 10], vec![0x00]].concat()),
        ),
        ("top-level overrun", vec![0x12, 0x05, 0x08]),
    ];
    for (what, f) in cases {
        let err = walker::strip(RawKind::BackupFrame, &f).unwrap_err();
        assert!(matches!(err, Error::Wire { .. }), "{what}: {err}");
    }
    // An unknown field is removed unread, whatever it holds.
    let opaque = len(2, &cat(&[varint(1, 1), len(99, &[0x0b, 0x0e, 0xff])]));
    let s = walker::strip(RawKind::BackupFrame, &opaque).unwrap();
    assert_eq!(s.raw, len(2, &varint(1, 1)));
    assert_eq!(s.stripped, ["Recipient.99"]);
}

#[test]
fn canonical_form_ignores_encoding_choices() {
    let snap = snapshot_of(&[]);
    let identity = |f: &[u8]| observe(RawKind::BackupFrame, f, &snap).unwrap().identity;
    // NotificationProfile.scheduleDaysEnabled (11), a repeated enum, packed and not
    let profile = |days: Vec<u8>| len(7, &cat(&[len(1, b"Arbeit"), days]));
    let unpacked = profile(cat(&[varint(11, 1), varint(11, 5)]));
    let packed = profile(len(11, &[1, 5]));
    assert_eq!(identity(&unpacked), identity(&packed));
    assert_ne!(identity(&unpacked), identity(&profile(len(11, &[1, 6]))));
    // NotificationProfile.createdAtMs (4) with an over-long varint
    let minimal = len(7, &varint(4, 5));
    let overlong = len(7, &[0x20, 0x85, 0x80, 0x00]);
    assert_eq!(identity(&minimal), identity(&overlong));
}

#[test]
fn unresolved_and_ambiguous_references_fail_the_frame() {
    let chat = |id: u64, recipient: u64| len(3, &cat(&[varint(1, id), varint(2, recipient)]));
    let item = len(4, &cat(&[varint(1, 7), varint(2, 1), varint(3, 1000)]));
    let snap = snapshot_of(&[chat(7, 1)]);
    // the chat's recipient is not in the snapshot, so neither is the chat
    let err = observe(RawKind::BackupFrame, &item, &snap).unwrap_err();
    assert!(matches!(err, Error::UnresolvedRef { .. }), "{err}");
    let self_recipient = len(2, &cat(&[varint(1, 1), len(5, &[])]));
    let other_self = len(2, &cat(&[varint(1, 1), len(6, &[])]));
    let snap = snapshot_of(&[self_recipient, other_self, chat(7, 1)]);
    let err = observe(RawKind::BackupFrame, &item, &snap).unwrap_err();
    assert!(matches!(err, Error::AmbiguousRef { .. }), "{err}");
}

#[test]
fn packed_and_unpacked_references_resolve_alike() {
    let recipient = |id: u64, aci: u8| len(2, &cat(&[varint(1, id), len(2, &len(1, &[aci; 16]))]));
    let list = |members: Vec<u8>| {
        let dl = cat(&[len(1, b"friends"), members]);
        len(
            2,
            &cat(&[varint(1, 9), len(4, &cat(&[len(1, &[5; 16]), len(3, &dl)]))]),
        )
    };
    let unpacked = list(cat(&[varint(4, 1), varint(4, 2)]));
    let packed = list(len(4, &[1, 2]));
    let frames = [recipient(1, 0xa1), recipient(2, 0xa2), unpacked.clone()];
    let snap = snapshot_of(&frames);
    let a = observe(RawKind::BackupFrame, &unpacked, &snap).unwrap();
    let b = observe(RawKind::BackupFrame, &packed, &snap).unwrap();
    assert_eq!(a.refs, b.refs);
    assert_eq!(a.refs.len(), 3); // the list's own id and both members
    assert_eq!(a.refs[0].kind, LocalRefKind::Recipient as i32);
    let ra = project(&observation(RawKind::BackupFrame, a, [0; 16], 0, "s")).unwrap();
    let rb = project(&observation(RawKind::BackupFrame, b, [0; 16], 0, "s")).unwrap();
    assert_eq!(ra, rb);
}

mod adversarial {
    use super::*;
    use proptest::prelude::*;

    /// Where a secret goes: (description, frame bytes, secret bytes).
    type Planted = (Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>);

    fn secret(n: usize) -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(any::<u8>(), n..n + 24)
    }

    /// An AccountData frame carrying secrets in every field the allow-list
    /// drops, unknown fields at both levels, a kept field arriving with the
    /// wrong wire type, repeated occurrences and non-minimal lengths; and
    /// kept fields whose bytes must survive exactly.
    fn account() -> impl Strategy<Value = Planted> {
        (
            secret(16),
            secret(16),
            secret(16),
            secret(16),
            any::<[u8; 8]>(),
            100u32..10_000,
            0usize..3,
            proptest::bool::ANY,
        )
            .prop_map(|(pin, pk, entropy, unknown, fixed, n, pad, twice)| {
                let kept_name = len(4, b"Given-KEEP");
                let kept_bio = len(13, b"Bio-KEEP-text");
                let settings_kept = varint(1, 1);
                let settings = cat(&[
                    settings_kept.clone(),
                    len(n, &unknown),  // unknown inside a kept sub-message
                    fixed64(3, fixed), // bool field arriving as fixed64
                ]);
                let mut fields = vec![
                    len(1, &pk),
                    kept_name.clone(),
                    len(3, &len(1, &entropy)),
                    len(11, &pin),
                    len_padded(9, &settings, pad),
                    kept_bio.clone(),
                    len(n + 1, &unknown), // unknown at the top of AccountData
                    fixed64(5, fixed),    // familyName arriving as fixed64
                ];
                if twice {
                    fields.push(len(11, &pin));
                    fields.push(len_padded(9, &settings, pad));
                }
                let frame = len(1, &cat(&fields));
                (
                    frame,
                    vec![kept_name, kept_bio, settings_kept],
                    vec![pin, pk, entropy, unknown, fixed.to_vec()],
                )
            })
    }

    /// Contact, group and call link frames with their keys, repeated, nested
    /// inside a repeated group snapshot, beside unknown fields that stay.
    fn recipients() -> impl Strategy<Value = Planted> {
        (
            secret(32),
            secret(32),
            secret(16),
            secret(32),
            secret(32),
            0usize..3,
            1usize..4,
        )
            .prop_map(|(pk, mk, invite, root, admin, pad, reps)| {
                let unknown = len(77, &root);
                let mut contact = vec![len(1, &[0xc1; 16]), unknown];
                for _ in 0..reps {
                    contact.push(len(9, &pk));
                }
                contact.push(varint(9, 12345678901234)); // the key's number with another wire type
                let c = len(2, &cat(&[varint(1, 1), len_padded(2, &cat(&contact), pad)]));
                let snapshot = cat(&[len(10, &invite), len(2, &len(1, b"Title-KEEP"))]);
                let mut group = vec![len(1, &mk)];
                for _ in 0..reps {
                    group.push(len_padded(5, &snapshot, pad));
                }
                let g = len(2, &cat(&[varint(1, 2), len(3, &cat(&group))]));
                let link = cat(&[len(1, &root), len(2, &admin), len(3, b"Link-KEEP")]);
                let l = len(2, &cat(&[varint(1, 3), len(7, &link)]));
                // a field Signal might add, wrapping a known message with a key in it
                let wrapped = len(
                    2,
                    &cat(&[
                        varint(1, 4),
                        len(2, &len(1, &[0xc2; 16])),
                        len(42, &cat(&[len(1, &mk), len(5, &snapshot)])),
                    ]),
                );
                let frame = [c, g, l, wrapped].concat();
                (
                    frame,
                    vec![len(1, b"Title-KEEP"), len(3, b"Link-KEEP")],
                    vec![pk, mk, invite, root, admin],
                )
            })
    }

    fn split_frames(b: &[u8]) -> Vec<Vec<u8>> {
        wire::parse(b)
            .unwrap()
            .iter()
            .map(|f| f.whole.to_vec())
            .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn account_data_keeps_only_its_allow_list((frame, kept, secrets) in account()) {
            let s = walker::strip(RawKind::BackupFrame, &frame).unwrap();
            let o = observe(RawKind::BackupFrame, &frame, &snapshot_of(std::slice::from_ref(&frame))).unwrap();
            for secret in &secrets {
                prop_assert!(!contains(&s.raw, secret));
                prop_assert!(!contains(&o.raw, secret));
            }
            for k in &kept {
                prop_assert!(contains(&s.raw, k));
            }
            prop_assert!(s.stripped.iter().any(|p| p == "AccountData.svrPin"));
            // stripping is idempotent: nothing left to remove
            let again = walker::strip(RawKind::BackupFrame, &s.raw).unwrap();
            prop_assert_eq!(again.raw, s.raw);
            prop_assert!(again.stripped.is_empty());
        }

        #[test]
        fn recipient_keys_never_survive((frames, kept, secrets) in recipients()) {
            let frames = split_frames(&frames);
            let snap = snapshot_of(&frames);
            for f in &frames {
                let o = observe(RawKind::BackupFrame, f, &snap).unwrap();
                let refs: Vec<u8> = o.refs.iter().flat_map(|r| r.encode_to_vec()).collect();
                for secret in &secrets {
                    prop_assert!(!contains(&o.raw, secret));
                    prop_assert!(!contains(&refs, secret));
                }
            }
            let all: Vec<u8> = frames
                .iter()
                .flat_map(|f| walker::strip(RawKind::BackupFrame, f).unwrap().raw)
                .collect();
            for k in &kept {
                prop_assert!(contains(&all, k));
            }
        }

        /// Any bytes at all: the walker either refuses them or returns a
        /// frame that, walked again, has nothing left to strip.
        #[test]
        fn arbitrary_bytes_strip_to_a_fixed_point(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            if let Ok(s) = walker::strip(RawKind::BackupFrame, &bytes) {
                let again = walker::strip(RawKind::BackupFrame, &s.raw).unwrap();
                prop_assert_eq!(again.raw, s.raw);
            }
        }
    }
}

#[test]
fn the_app_version_is_returned_as_written_and_refuses_nothing() {
    let info = |v: &str| {
        cat(&[
            varint(1, 1),
            varint(2, 1_700_000_000_000),
            len(4, v.as_bytes()),
        ])
    };
    for v in ["8.41.0.2075", "Signal iOS 99.1.0", "no version at all", ""] {
        assert_eq!(inkluse_model::app_version(&info(v)).unwrap(), v);
    }
    // a BackupInfo without the field, as Signal Android writes it
    let none = cat(&[varint(1, 1), varint(2, 1_700_000_000_000)]);
    assert_eq!(inkluse_model::app_version(&none).unwrap(), "");
}
