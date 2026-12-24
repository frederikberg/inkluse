//! The pinned `backup.proto` descriptor (crates/model/libsignal).

use std::sync::OnceLock;

use prost_reflect::{DescriptorPool, MessageDescriptor};

const PACKAGE: &str = "signal.backup.";

pub fn pool() -> &'static DescriptorPool {
    static POOL: OnceLock<DescriptorPool> = OnceLock::new();
    POOL.get_or_init(|| {
        DescriptorPool::decode(include_bytes!(concat!(env!("OUT_DIR"), "/backup.fds")).as_ref())
            .expect("the descriptor compiled by build.rs decodes")
    })
}

/// A message of the pinned descriptor by its path without the package,
/// `Group.GroupSnapshot`.
pub fn message(name: &str) -> MessageDescriptor {
    message_in(pool(), name)
}

/// A message of `pool` by its path without the package.
pub fn message_in(pool: &DescriptorPool, name: &str) -> MessageDescriptor {
    pool.get_message_by_name(&format!("{PACKAGE}{name}"))
        .unwrap_or_else(|| panic!("backup.proto defines {name}"))
}

/// The path of a message without the package.
pub fn short_name(md: &MessageDescriptor) -> &str {
    md.full_name()
        .strip_prefix(PACKAGE)
        .unwrap_or(md.full_name())
}
