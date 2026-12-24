//! The canonical field table (spec/field-table.md). Every released version
//! is kept: an observation's identity is a hash of its content alone, and a
//! frame whose identity under the current table is unknown is checked under
//! each earlier one ([`crate::walker::earlier_identities`]).
//!
//! Messages are named by their path in `backup.proto` without the package;
//! every entry carries the field's name as well, and a test checks both
//! against the table's descriptor.

use inkluse_core::proto::LocalRefKind;
use prost_reflect::{DescriptorPool, MessageDescriptor};

use crate::descriptor;

/// One version of the field table: the descriptor it binds field numbers of,
/// and its rules.
#[derive(Debug)]
pub struct Table {
    /// `Observation.canonical_table` of everything produced under it.
    pub version: u32,
    /// The pinned `backup.proto` the table was checked against.
    pub descriptor: fn() -> &'static DescriptorPool,
    /// Messages that keep only the fields named; everything else is removed.
    pub allow: &'static [(&'static str, &'static [(u32, &'static str)])],
    /// Fields removed wherever their message occurs, whatever their wire type.
    pub strip: &'static [(&'static str, u32, &'static str)],
    /// Fields holding a number local to one backup file.
    pub refs: &'static [(&'static str, u32, &'static str, LocalRefKind)],
    /// Fields left out of the canonical form only.
    pub volatile: &'static [(&'static str, u32, &'static str)],
}

/// Version 1, the current table.
pub static V1: Table = Table {
    version: 1,
    descriptor: descriptor::pool,
    allow: &[
        ("BackupInfo", &[(1, "version"), (2, "backupTimeMs")]),
        (
            "AccountData",
            &[
                (2, "username"),
                (4, "givenName"),
                (5, "familyName"),
                (6, "avatarUrlPath"),
                (9, "accountSettings"),
                (13, "bioText"),
                (14, "bioEmoji"),
                (17, "avatarUrl"),
            ],
        ),
    ],
    strip: &[
        ("Contact", 9, "profileKey"),
        ("Group", 1, "masterKey"),
        ("Group.GroupSnapshot", 10, "inviteLinkPassword"),
        ("CallLink", 1, "rootKey"),
        ("CallLink", 2, "adminKey"),
        ("GiftBadge", 1, "receiptCredentialPresentation"),
    ],
    refs: {
        use LocalRefKind::{Chat, CustomColor, Recipient};
        &[
            ("Recipient", 1, "id", Recipient),
            ("Chat", 2, "recipientId", Recipient),
            ("ChatItem", 2, "authorId", Recipient),
            ("SendStatus", 1, "recipientId", Recipient),
            ("Quote", 2, "authorId", Recipient),
            ("Quote", 7, "privateReplyGroupRecipientId", Recipient),
            ("Reaction", 2, "authorId", Recipient),
            ("PinMessageUpdate", 2, "authorId", Recipient),
            ("Poll.PollOption.PollVote", 1, "voterId", Recipient),
            ("AdminDeletedMessage", 1, "adminId", Recipient),
            ("GroupCall", 3, "ringerRecipientId", Recipient),
            ("GroupCall", 4, "startedCallRecipientId", Recipient),
            ("AdHocCall", 2, "recipientId", Recipient),
            ("DistributionList", 4, "memberRecipientIds", Recipient),
            ("NotificationProfile", 7, "allowedMembers", Recipient),
            ("ChatFolder", 7, "includedRecipientIds", Recipient),
            ("ChatFolder", 8, "excludedRecipientIds", Recipient),
            ("Chat", 1, "id", Chat),
            ("ChatItem", 1, "chatId", Chat),
            ("ChatStyle.CustomChatColor", 1, "id", CustomColor),
            ("ChatStyle", 5, "customColorId", CustomColor),
        ]
    },
    volatile: &[
        ("ChatItem", 4, "expireStartDate"),
        ("ChatItem.IncomingMessageDetails", 3, "read"),
        ("SendStatus", 2, "timestamp"),
        ("SendStatus", 3, "pending"),
        ("SendStatus", 4, "sent"),
        ("SendStatus", 5, "delivered"),
        ("SendStatus", 6, "read"),
        ("SendStatus", 7, "viewed"),
        ("SendStatus", 8, "skipped"),
        ("SendStatus", 9, "failed"),
        ("Reaction", 4, "sortOrder"),
        ("MessageAttachment", 3, "wasDownloaded"),
        ("FilePointer.LocatorInfo", 4, "transitCdnKey"),
        ("FilePointer.LocatorInfo", 5, "transitCdnNumber"),
        ("FilePointer.LocatorInfo", 6, "transitTierUploadTimestamp"),
        ("FilePointer.LocatorInfo", 7, "mediaTierCdnNumber"),
        ("FilePointer.LocatorInfo", 9, "localKey"),
        ("FilePointer.LocatorInfo", 11, "encryptedDigest"),
        ("IndividualCall", 6, "read"),
        ("GroupCall", 7, "read"),
    ],
};

/// The table the importer observes under.
pub fn current() -> &'static Table {
    &V1
}

/// Every released version before [`current`], newest first. Version 1 has
/// not been released, so none.
pub fn earlier() -> &'static [&'static Table] {
    &[]
}

impl Table {
    /// A message of the table's descriptor by its path without the package.
    pub fn message(&self, name: &str) -> MessageDescriptor {
        descriptor::message_in((self.descriptor)(), name)
    }

    pub fn allow_list(&self, message: &str) -> Option<&'static [(u32, &'static str)]> {
        self.allow
            .iter()
            .find(|(m, _)| *m == message)
            .map(|(_, keep)| *keep)
    }

    pub fn is_stripped(&self, message: &str, number: u32) -> bool {
        self.strip
            .iter()
            .any(|(m, n, _)| *m == message && *n == number)
    }

    pub fn ref_kind(&self, message: &str, number: u32) -> Option<LocalRefKind> {
        self.refs
            .iter()
            .find(|(m, n, _, _)| *m == message && *n == number)
            .map(|(_, _, _, k)| *k)
    }

    pub fn is_volatile(&self, message: &str, number: u32) -> bool {
        self.volatile
            .iter()
            .any(|(m, n, _)| *m == message && *n == number)
    }
}
