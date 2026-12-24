//! The Inkluse format as specified in `spec/format.md`. No I/O: every function
//! takes bytes and returns bytes or a verdict. Randomness comes from the
//! operating system at the moment of use; functions ending in `_with` take
//! those random inputs explicitly, for test vectors.

pub mod blob;
pub mod chain;
pub mod directory;
pub mod entry;
pub mod health;
pub mod keys;
pub mod local;
pub mod pad;
pub mod primitives;
pub mod record;
pub mod sig;
pub mod statement;
pub mod stream;
pub mod text;
pub mod writer;

#[cfg(test)]
mod vectors;

/// Protobuf messages of `spec/proto/inkluse/v1`, generated at build time.
/// Messages that carry keys or plaintext print only their name in `Debug`.
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/inkluse.v1.rs"));

    macro_rules! opaque_debug {
        ($($t:ty),*) => {$(
            impl std::fmt::Debug for $t {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str(concat!(stringify!($t), "(..)"))
                }
            }
        )*};
    }
    opaque_debug!(
        ReadKey,
        GenerationKey,
        BlobRef,
        Media,
        Entry,
        Observation,
        ImportReport,
        RedactionNote
    );
}

pub use primitives::{Key, Label, h2, h2t};

/// Decodes a message that must be canonically encoded (spec/format.md §1):
/// parsed, encoded again and refused unless that gives back the input.
pub fn decode_canonical<M: prost::Message + Default>(
    b: &[u8],
    what: &'static str,
) -> Result<M, Error> {
    let m = M::decode(b).map_err(|_| Error::Malformed(what))?;
    // The re-encoding is wiped: some of these messages carry keys.
    if m.encoded_len() != b.len() || *zeroize::Zeroizing::new(m.encode_to_vec()) != b {
        return Err(Error::Malformed(what));
    }
    Ok(m)
}

/// Wipes a byte field of a message that held a key, once it is no longer
/// needed. A field whose buffer is shared is left to its other holder.
pub fn wipe(b: prost::bytes::Bytes) {
    use zeroize::Zeroize;
    if let Ok(mut m) = b.try_into_mut() {
        m.as_mut().zeroize();
    }
}

/// Why bytes were refused. The variants name the rule, never secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The bytes do not have the layout the format defines.
    Malformed(&'static str),
    /// An AEAD layer did not authenticate: wrong key, or altered bytes.
    Unreadable,
    /// A signature did not verify, or its key is not acceptable.
    BadSignature(&'static str),
    /// The bytes are well-formed but break a stream, chain or statement rule.
    Rule(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Malformed(what) => write!(f, "malformed: {what}"),
            Error::Unreadable => f.write_str("sealed but unreadable"),
            Error::BadSignature(what) => write!(f, "signature refused: {what}"),
            Error::Rule(what) => write!(f, "refused: {what}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_names_secret_messages_only() {
        let secret = vec![0xabu8; 64];
        let shown = [
            format!(
                "{:?}",
                proto::ReadKey {
                    keys: vec![proto::GenerationKey {
                        generation: 1,
                        reader_key: secret.clone().into(),
                    }],
                    ..Default::default()
                }
            ),
            format!(
                "{:?}",
                proto::Entry {
                    kind: Some(proto::entry::Kind::Media(proto::Media {
                        blob: Some(proto::BlobRef {
                            secret: secret.clone().into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    })),
                }
            ),
            format!(
                "{:?}",
                proto::RedactionNote {
                    identities: vec![secret.clone().into()],
                    ..Default::default()
                }
            ),
        ];
        for s in shown {
            assert!(!s.contains("171") && !s.contains("ab"), "{s}");
        }
    }

    #[test]
    fn decoding_refuses_what_does_not_encode_back() {
        let open = proto::Open {
            wall_time_ms: 5,
            ..Default::default()
        };
        let good = prost::Message::encode_to_vec(&open);
        assert!(decode_canonical::<proto::Open>(&good, "open").is_ok());
        for bad in [
            [&good[..], &good[..]].concat(),               // a field twice
            vec![0x08, 0x85, 0x00],                        // a varint longer than needed
            vec![0x08, 0x00],                              // a default value
            [&good[..], &[0xa0, 0x01, 0x01][..]].concat(), // an unknown field
        ] {
            assert!(
                decode_canonical::<proto::Open>(&bad, "open").is_err(),
                "{bad:?}"
            );
        }
    }
}
