//! Fetching and verifying a tenant's directory chain from a store.

use inkluse_core::directory::VerifiedDirectory;
use inkluse_core::keys::OwnerAnchor;
use inkluse_core::statement::DIRECTORY;

use crate::error::{Error, Result};
use crate::store::Store;
use crate::store::folder::decode_statement;

/// The current directory version the store lists; `None` if it lists none.
pub fn current_version(store: &dyn Store) -> Result<Option<u64>> {
    Ok(store
        .list_statements(DIRECTORY)?
        .into_iter()
        .find(|s| s.name == "main")
        .map(|s| s.version))
}

/// Fetches and verifies versions `after + 1 ..= upto`, each against `oa`
/// with all three owner signatures and as the successor of the one before
/// (`prev` is version `after`, if any). Returns each with its stored bytes.
pub fn fetch_versions(
    store: &dyn Store,
    oa: &OwnerAnchor,
    prev: Option<&VerifiedDirectory>,
    after: u64,
    upto: u64,
) -> Result<Vec<(VerifiedDirectory, Vec<u8>)>> {
    let mut out: Vec<(VerifiedDirectory, Vec<u8>)> = Vec::new();
    for v in after + 1..=upto {
        let bytes = store
            .get_statement(DIRECTORY, "main", Some(v))?
            .ok_or_else(|| {
                Error::Alarm(format!(
                    "directory version {v} is withheld: the store lists version {upto} but \
                     does not serve {v}"
                ))
            })?;
        let st = decode_statement(&bytes)?;
        if st.version != v {
            return Err(Error::Alarm(format!(
                "asked for directory version {v}, the store served version {}",
                st.version
            )));
        }
        let d = VerifiedDirectory::verify(&st, oa).map_err(|e| {
            Error::Alarm(format!(
                "directory version {v} does not verify against the owner anchor: {e}"
            ))
        })?;
        let before = out.last().map(|(d, _)| d).or(prev);
        if let Some(p) = before {
            p.check_successor(&d).map_err(|e| {
                Error::Alarm(format!(
                    "directory version {v} does not follow version {}: {e}",
                    v - 1
                ))
            })?;
        }
        out.push((d, bytes));
    }
    Ok(out)
}
