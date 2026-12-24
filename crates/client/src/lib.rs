//! The library every Inkluse tool uses to talk to a vault or to a folder
//! vault: the import run writes through [`writer::DeviceWriter`], the command
//! line reads through [`reader::Reader`], the owner's acts on the archive key
//! are [`owner`]; [`mirror`], [`status`] and [`blobs`] need no reader key.
//!
//! A vault is untrusted. Everything it answers is judged here: a writer
//! resumes only from a head in its own outbox history, a reader applies only
//! what the stream rules verify and reports what a store withholds, replays,
//! reorders, rolls back or forks.

pub mod blobs;
pub mod cancel;
pub mod clocks;
pub mod directory;
pub mod error;
pub mod mirror;
#[cfg(feature = "mock-vault")]
pub mod mock;
pub mod owner;
pub mod read_key;
pub mod reader;
pub(crate) mod rules;
pub mod status;
pub mod store;
pub mod writer;

pub use error::{Error, Result};
pub use rules::{iso, now_ms};
