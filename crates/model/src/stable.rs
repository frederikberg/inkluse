//! Stable identifiers (spec/field-table.md, Stable identifiers) and their text
//! form, the key the replica and its outputs use for people and chats.

use inkluse_core::proto::StableId;
use inkluse_core::proto::stable_id::Id;
use inkluse_core::{Label, h2t};
use prost::bytes::Bytes;

pub fn of(id: Id) -> StableId {
    StableId { id: Some(id) }
}

/// `H2t(Label("group", masterKey), 32)`.
pub fn group(master_key: &[u8]) -> StableId {
    of(Id::Group(Bytes::copy_from_slice(&h2t::<32>(
        Label::new("group").field(master_key).as_bytes(),
    ))))
}

/// `H2t(Label("call-link", rootKey), 32)`.
pub fn call_link(root_key: &[u8]) -> StableId {
    of(Id::CallLink(Bytes::copy_from_slice(&h2t::<32>(
        Label::new("call-link").field(root_key).as_bytes(),
    ))))
}

/// `H2t(Label("custom-color", c), 32)`, `c` the canonical color without its id.
pub fn custom_color(canonical: &[u8]) -> StableId {
    of(Id::CustomColor(Bytes::copy_from_slice(&h2t::<32>(
        Label::new("custom-color").field(canonical).as_bytes(),
    ))))
}

/// A phone number as `StableId.e164`: `+` and its digits.
pub fn e164(number: u64) -> StableId {
    of(Id::E164(format!("+{number}")))
}

/// The text form: `aci:<uuid>`, `pni:<uuid>`, `e164:+<digits>`,
/// `username:<name>`, `group:<hex>`, `list:<uuid>`, `call-link:<hex>`,
/// `color:<hex>`, `self`, `release-notes`, `deleted-contact`; `unknown` for a
/// variant this version does not know.
pub fn text(s: &StableId) -> String {
    match &s.id {
        Some(Id::Aci(b)) => format!("aci:{}", uuid(b)),
        Some(Id::Pni(b)) => format!("pni:{}", uuid(b)),
        Some(Id::E164(e)) => format!("e164:{e}"),
        Some(Id::Username(u)) => format!("username:{u}"),
        Some(Id::Group(b)) => format!("group:{}", hex(b)),
        Some(Id::DistributionList(b)) => format!("list:{}", uuid(b)),
        Some(Id::CallLink(b)) => format!("call-link:{}", hex(b)),
        Some(Id::CustomColor(b)) => format!("color:{}", hex(b)),
        Some(Id::Self_(_)) => "self".to_owned(),
        Some(Id::ReleaseNotes(_)) => "release-notes".to_owned(),
        Some(Id::DeletedContact(_)) => "deleted-contact".to_owned(),
        None => "unknown".to_owned(),
    }
}

/// The identifier a text form names; `None` for a text no variant has.
pub fn parse(text: &str) -> Option<StableId> {
    let bytes = |h: &str| inkluse_core::text::hex_decode(h).ok().map(Bytes::from);
    let uuid = |u: &str| {
        let h: String = u.split('-').collect();
        (u.len() == 36 && h.len() == 32)
            .then(|| bytes(&h))
            .flatten()
    };
    let (kind, rest) = text.split_once(':').unwrap_or((text, ""));
    Some(of(match (kind, rest) {
        ("aci", u) => Id::Aci(uuid(u)?),
        ("pni", u) => Id::Pni(uuid(u)?),
        ("e164", e) if e.starts_with('+') => Id::E164(e.to_owned()),
        ("username", u) if !u.is_empty() => Id::Username(u.to_owned()),
        ("group", h) => Id::Group(bytes(h)?),
        ("list", u) => Id::DistributionList(uuid(u)?),
        ("call-link", h) => Id::CallLink(bytes(h)?),
        ("color", h) => Id::CustomColor(bytes(h)?),
        ("self", "") => Id::Self_(true),
        ("release-notes", "") => Id::ReleaseNotes(true),
        ("deleted-contact", "") => Id::DeletedContact(true),
        _ => return None,
    }))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A 16-byte identifier as a hyphenated lowercase UUID; other lengths as hex.
pub fn uuid(b: &[u8]) -> String {
    if b.len() != 16 {
        return hex(b);
    }
    let h = hex(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_forms() {
        assert_eq!(
            text(&of(Id::Aci(Bytes::from_static(&[0x11; 16])))),
            "aci:11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(text(&e164(4915112345678)), "e164:+4915112345678");
        assert_eq!(text(&of(Id::Self_(true))), "self");
        assert_eq!(text(&StableId { id: None }), "unknown");
        assert!(text(&group(&[1; 32])).starts_with("group:"));
        assert_ne!(group(&[1; 32]), call_link(&[1; 32]));
    }

    #[test]
    fn parse_reads_back_every_text_form() {
        let b16 = Bytes::from_static(&[0xa5; 16]);
        for id in [
            of(Id::Aci(b16.clone())),
            of(Id::Pni(b16.clone())),
            e164(4915112345678),
            of(Id::Username("someone.42".into())),
            group(&[1; 32]),
            of(Id::DistributionList(b16)),
            call_link(&[2; 32]),
            custom_color(b"c"),
            of(Id::Self_(true)),
            of(Id::ReleaseNotes(true)),
            of(Id::DeletedContact(true)),
        ] {
            assert_eq!(parse(&text(&id)), Some(id.clone()), "{}", text(&id));
        }
        assert_eq!(parse("unknown"), None);
        assert_eq!(parse("aci:not-a-uuid"), None);
    }
}
