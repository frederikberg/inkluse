//! Local seals (spec/format.md §10.5): small secrets a client keeps in its
//! own state directory, sealed under a key of the read key with both ciphers,
//! as entries and redaction notes are.

use zeroize::Zeroizing;

use crate::Error;
use crate::entry::{derive_salt, record_keys};
use crate::keys::ReaderKey;
use crate::primitives::{Key, Label, open_layers, os_random, prf2_key, seal_layers};

/// The blob secret `BS` of an unfinished upload, with the blob id as context.
pub const BLOB_SECRET: &str = "blob-secret";
/// The import's counts per chat, with no context.
pub const IMPORT_CHATS: &str = "import-chats";

/// `LS = PRF2(RK[g], Label("local-seal", use), 64)`.
fn local_seal_key(rk: &ReaderKey, use_: &str) -> Key {
    prf2_key(rk.key(), &Label::new("local-seal").field(use_.as_bytes()))
}

fn aad(use_: &str, context: &[u8]) -> Label {
    Label::new("local-seal-aad")
        .field(use_.as_bytes())
        .field(context)
}

/// Seals `p` for `use_` (one of the names above) under `rk`.
pub fn seal_local(rk: &ReaderKey, use_: &str, context: &[u8], p: &[u8]) -> Vec<u8> {
    let ls = local_seal_key(rk, use_);
    let aad = aad(use_, context);
    let salt = derive_salt(&ls, &os_random(), aad.as_bytes(), p);
    let mut out = salt.to_vec();
    out.extend_from_slice(&seal_layers(&record_keys(&ls, &salt), aad.as_bytes(), p));
    out
}

/// Opens what [`seal_local`] sealed; [`Error::Unreadable`] under another key,
/// use or context.
pub fn open_local(
    rk: &ReaderKey,
    use_: &str,
    context: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (salt, c) = sealed
        .split_first_chunk::<32>()
        .ok_or(Error::Malformed("local seal shorter than its salt"))?;
    let ls = local_seal_key(rk, use_);
    Ok(Zeroizing::new(open_layers(
        &record_keys(&ls, salt),
        aad(use_, context).as_bytes(),
        c,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::weaken::{self, Weaken};

    fn rk(g: u32) -> ReaderKey {
        ReaderKey::from_bytes(g, [g as u8; 64]).unwrap()
    }

    #[test]
    fn a_local_seal_opens_only_under_its_key_use_and_context() {
        let sealed = seal_local(&rk(1), BLOB_SECRET, b"id", b"secret");
        assert_eq!(
            open_local(&rk(1), BLOB_SECRET, b"id", &sealed)
                .unwrap()
                .as_slice(),
            b"secret"
        );
        assert!(open_local(&rk(2), BLOB_SECRET, b"id", &sealed).is_err());
        assert!(open_local(&rk(1), IMPORT_CHATS, b"id", &sealed).is_err());
        assert!(open_local(&rk(1), BLOB_SECRET, b"other", &sealed).is_err());
        assert!(open_local(&rk(1), BLOB_SECRET, b"id", &sealed[..31]).is_err());
        // Equal inputs under fresh randomness never seal alike.
        assert_ne!(sealed, seal_local(&rk(1), BLOB_SECRET, b"id", b"secret"));
    }

    #[test]
    fn each_cipher_alone_keeps_a_local_seal_secret() {
        for w in [
            Weaken {
                chacha_identity: true,
                ..Weaken::default()
            },
            Weaken {
                aes_identity: true,
                ..Weaken::default()
            },
        ] {
            let sealed = weaken::with(w, || seal_local(&rk(1), IMPORT_CHATS, b"", b"in clear?"));
            assert!(!sealed.windows(9).any(|x| x == b"in clear?"));
        }
    }
}
