//! Owner statements and the sealed redaction note (spec/format.md §8, §9.1,
//! §9.2).

use crate::entry::{derive_salt, record_keys};
use crate::keys::{KeySet, ReaderKey, TenantId};
use crate::pad::{frame, unframe};
use crate::primitives::{Label, open_layers, os_random, prf2_key, seal_layers};
use crate::proto;
use crate::record::Pin;
use crate::sig::{self, Signer};
use crate::{Error, decode_canonical, h2};
use zeroize::Zeroizing;

pub const DIRECTORY: &str = "directory";
pub const REDACTION: &str = "redaction";
pub const PURGE: &str = "purge";
pub const CLAIM: &str = "claim";
/// A purge is valid for at most 7 days after its wall time.
pub const MAX_PURGE_WINDOW_MS: i64 = 7 * 24 * 3600 * 1000;

/// `Label("statement", tenant, class, name, u64(version), H2(body))`.
pub fn statement_input(
    tenant: &TenantId,
    class: &str,
    name: &str,
    version: u64,
    body: &[u8],
) -> Label {
    Label::new("statement")
        .field(tenant)
        .field(class.as_bytes())
        .field(name.as_bytes())
        .u64(version)
        .field(&h2(body))
}

/// Class, name and version rules of §9.1 and §9.2.
pub fn check_envelope(class: &str, name: &str, version: u64) -> Result<(), Error> {
    let ident_ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !ident_ok(class) || !ident_ok(name) {
        return Err(Error::Malformed(
            "statement class or name outside [a-z0-9-]",
        ));
    }
    let ok = match class {
        DIRECTORY => name == "main" && version >= 1,
        REDACTION => redaction_number(name).is_some() && version == 1,
        PURGE => name == "main" && version == 1,
        CLAIM => name == "main" && version == 0,
        _ => return Err(Error::Rule("unknown statement class")),
    };
    if !ok {
        return Err(Error::Rule(
            "statement name or version not allowed for its class",
        ));
    }
    Ok(())
}

/// The number of a redaction statement name: decimal, from 1, no leading zero.
pub fn redaction_number(name: &str) -> Option<u64> {
    if name.starts_with('0') || name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    name.parse().ok()
}

/// Signs a statement with the owner's triple signature.
pub fn sign_statement(
    owner: &Signer,
    tenant: &TenantId,
    class: &str,
    name: &str,
    version: u64,
    body: Vec<u8>,
    deterministic: bool,
) -> Result<proto::Statement, Error> {
    check_envelope(class, name, version)?;
    let m = statement_input(tenant, class, name, version, &body);
    let signature = if deterministic {
        owner.sign_triple_deterministic(m.as_bytes())
    } else {
        owner.sign_triple(m.as_bytes())
    };
    Ok(proto::Statement {
        tenant: tenant.to_vec().into(),
        statement_class: class.to_string(),
        name: name.to_string(),
        version,
        body: body.into(),
        signature: signature.into(),
    })
}

/// Verifies a statement for `tenant` under the owner's keys: envelope rules
/// and all three signatures, or only Ed25519 (what the vault checks).
pub fn verify_statement(
    st: &proto::Statement,
    owner: &KeySet,
    tenant: &TenantId,
    ed25519_only: bool,
) -> Result<(), Error> {
    if st.tenant.as_ref() != tenant {
        return Err(Error::Rule("statement names another tenant"));
    }
    check_envelope(&st.statement_class, &st.name, st.version)?;
    let m = statement_input(tenant, &st.statement_class, &st.name, st.version, &st.body);
    if ed25519_only {
        if st.signature.len() != sig::TRIPLE_LEN {
            return Err(Error::BadSignature("triple signature is not 32 512 bytes"));
        }
        sig::verify_ed25519(
            &owner.ed25519,
            m.as_bytes(),
            &st.signature[..sig::ED25519_LEN],
        )
    } else {
        sig::verify_triple(owner, m.as_bytes(), &st.signature)
    }
}

/// Parses a `Statement` envelope, which must be canonical protobuf (§1). The
/// body is decoded by the caller, canonically as well
/// ([`crate::decode_canonical`]).
pub fn parse_statement(b: &[u8]) -> Result<proto::Statement, Error> {
    decode_canonical(b, "statement is not canonical protobuf")
}

/// A directory statement's pin `(version, H2(body))`.
pub fn pin_of(st: &proto::Statement) -> Pin {
    Pin {
        version: st.version,
        body_hash: h2(&st.body),
    }
}

fn note_key(rk: &ReaderKey, name: &str) -> crate::Key {
    prf2_key(
        rk.key(),
        &Label::new("redaction-note").field(name.as_bytes()),
    )
}

fn note_aad(tenant: &TenantId, name: &str) -> Label {
    Label::new("redaction-note-aad")
        .field(tenant)
        .field(name.as_bytes())
}

/// Seals a `RedactionNote` for redaction statement `name` under `RK[note_gen]`.
pub fn seal_note(
    rk: &ReaderKey,
    tenant: &TenantId,
    name: &str,
    note: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_note_with(rk, tenant, name, note, &os_random())
}

/// [`seal_note`] with an explicit `r`, for test vectors.
pub fn seal_note_with(
    rk: &ReaderKey,
    tenant: &TenantId,
    name: &str,
    note: &[u8],
    r: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let nk = note_key(rk, name);
    let aad = note_aad(tenant, name);
    let p = Zeroizing::new(frame(note)?);
    let salt = derive_salt(&nk, r, aad.as_bytes(), &p);
    let mut out = salt.to_vec();
    out.extend_from_slice(&seal_layers(&record_keys(&nk, &salt), aad.as_bytes(), &p));
    Ok(out)
}

/// Opens a sealed note and returns the encoded `RedactionNote`.
pub fn open_note(
    rk: &ReaderKey,
    tenant: &TenantId,
    name: &str,
    sealed: &[u8],
) -> Result<Vec<u8>, Error> {
    if sealed.len() < 32 {
        return Err(Error::Malformed("sealed note shorter than its salt"));
    }
    let nk = note_key(rk, name);
    let salt: [u8; 32] = sealed[..32].try_into().expect("32 bytes");
    let p = Zeroizing::new(open_layers(
        &record_keys(&nk, &salt),
        note_aad(tenant, name).as_bytes(),
        &sealed[32..],
    )?);
    Ok(unframe(&p)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ArchiveKey;

    #[test]
    fn envelope_rules() {
        assert!(check_envelope("directory", "main", 1).is_ok());
        assert!(check_envelope("directory", "main", 0).is_err());
        assert!(check_envelope("redaction", "1", 1).is_ok());
        assert!(check_envelope("redaction", "12", 1).is_ok());
        assert!(check_envelope("redaction", "01", 1).is_err());
        assert!(check_envelope("redaction", "0", 1).is_err());
        assert!(check_envelope("redaction", "1", 2).is_err());
        assert!(check_envelope("purge", "main", 1).is_ok());
        assert!(check_envelope("claim", "main", 0).is_ok());
        assert!(check_envelope("claim", "main", 1).is_err());
        assert!(check_envelope("Directory", "main", 1).is_err());
        assert!(check_envelope("policy", "main", 1).is_err());
    }

    #[test]
    fn one_weakened_layer_still_protects_notes() {
        use crate::primitives::weaken::{self, Weaken};
        let rk = ArchiveKey::from_bytes([1; 64]).reader_key(1).unwrap();
        let other = ArchiveKey::from_bytes([2; 64]).reader_key(1).unwrap();
        let note = b"a recognisable redaction note that must stay hidden";
        for w in [
            Weaken {
                chacha_identity: true,
                ..Default::default()
            },
            Weaken {
                aes_identity: true,
                ..Default::default()
            },
            Weaken {
                hmac_sha512_constant: true,
                ..Default::default()
            },
            Weaken {
                hmac_sha3_512_constant: true,
                ..Default::default()
            },
        ] {
            weaken::with(w, || {
                let sealed = seal_note_with(&rk, &[1; 16], "3", note, &[9; 32]).unwrap();
                assert!(!sealed.windows(16).any(|s| note.windows(16).any(|p| p == s)));
                assert_eq!(open_note(&rk, &[1; 16], "3", &sealed).unwrap(), note);
                assert!(open_note(&other, &[1; 16], "3", &sealed).is_err());
                assert!(open_note(&rk, &[1; 16], "4", &sealed).is_err());
                for i in (0..sealed.len()).step_by(5) {
                    let mut bad = sealed.clone();
                    bad[i] ^= 1;
                    assert!(open_note(&rk, &[1; 16], "3", &bad).is_err(), "byte {i}");
                }
            });
        }
    }

    #[test]
    fn note_round_trip_is_bound_to_name_and_tenant() {
        let rk = ArchiveKey::from_bytes([1; 64]).reader_key(1).unwrap();
        let sealed = seal_note(&rk, &[1; 16], "3", b"note").unwrap();
        assert_eq!(open_note(&rk, &[1; 16], "3", &sealed).unwrap(), b"note");
        assert!(open_note(&rk, &[1; 16], "4", &sealed).is_err());
        assert!(open_note(&rk, &[2; 16], "3", &sealed).is_err());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open_note(&rk, &[1; 16], "3", &bad).is_err(), "byte {i}");
        }
    }
}
