# Field table

How the importer turns one message of Signal's backup into an `Observation`
([`entry.proto`](proto/inkluse/v1/entry.proto)): what it removes from Signal's bytes before sealing
(**strip**), which numbers in it are local to one backup file (**reference**), and what it leaves out
when it decides whether it has seen the message before (**volatile**). Only the importer applies the
table, but everything it produced stays in the archive, so the table is versioned: each observation
records the version it was made under (`Observation.canonical_table`), a released version never
changes, and the importer keeps every released version (Identity, below).

The field names below are those of Signal's `backup.proto` as shipped in libsignal
(`rust/message-backup/src/proto/backup.proto`). Field numbers are what the table binds; names are
for reading. Version 1 was checked against libsignal at commit
`8e12b1526f34313ca1d5a59dcea355e47caecde8`.

The Signal app version that wrote a backup (`BackupInfo.currentAppVersion`) is recorded in the
import report as written, empty when the backup states none. It refuses nothing.

The source account of every observation and media entry (`account_id`) is Signal's backup id, the
16 bytes the snapshot's `metadata` carries ([signal-backup.md](signal-backup.md)).

## The walker

The importer works on protobuf wire format, navigated by the descriptor of the pinned
`backup.proto`: a field the descriptor names as a message is descended into, every other field is a
value. It never decodes into generated types and re-encodes.

- Wire types 0, 1, 2 and 5 are read. Groups (wire types 3, 4), wire types 6 and 7, a varint longer
  than 10 bytes, a length running past its enclosing message, and a field number of 0 make the frame
  fail with an error. A failed frame is reported in the import report and never written.
- A message field may occur several times (protobuf merges them); each occurrence is walked and
  treated alike.
- A repeated scalar field may be packed (one length-delimited field holding varints) or not; both
  forms are read, and both are treated alike.
- A field the descriptor declares with one wire type but that arrives with another is an unknown
  field. Unknown fields are removed, at any depth, in every message (Strip).

### Strip

Stripping produces `raw`. Every listed field is removed wherever it occurs, every occurrence of it,
whatever wire type it arrives with.
Fields that remain keep their tag and content bytes exactly; an enclosing message whose content
shrank gets its length rewritten as a minimal varint. Each removed field's path (message name and
field name, `Contact.profileKey`; the number for an unknown field, `Contact.99`) is listed once in
`Observation.stripped`, and the import report counts unknown fields removed.

**Unknown fields** — numbers the pinned descriptor does not define in their message, or fields
arriving with another wire type than it declares — are removed at any depth, inside every message.
A field Signal adds after the pinned commit therefore never enters the archive under this table, and
a known message nested in an unknown field goes with it. A later table that names such a field
imports again exactly the frames that carry it, in full (Identity, below).

**Allow-listed messages** keep only the fields named; everything else is removed. Kept sub-messages
of an allow-listed message are walked like any other message, at any depth
(`accountSettings → defaultChatStyle → wallpaperPhoto`).

| message | keep |
|---|---|
| `BackupInfo` (the leading message, not a `Frame`) | `version` (1), `backupTimeMs` (2) |
| `AccountData` | `username` (2), `givenName` (4), `familyName` (5), `avatarUrlPath` (6), `accountSettings` (9), `bioText` (13), `bioEmoji` (14), `avatarUrl` (17) |

So `BackupInfo.mediaRootBackupKey`, `AccountData.profileKey`, `usernameLink`,
`donationSubscriberData`, `backupsSubscriberData`, `svrPin` and every field Signal adds later never
enter the archive.

**Strip list** (all other messages):

| field | number | why |
|---|---|---|
| `Contact.profileKey` | 9 | decrypts the contact's profile |
| `Group.masterKey` | 1 | the group's key; its hash is the group's stable identifier |
| `Group.GroupSnapshot.inviteLinkPassword` | 10 | lets anyone holding it join the group |
| `CallLink.rootKey` | 1 | the call link's key; its hash is its stable identifier |
| `CallLink.adminKey` | 2 | administers the call link |
| `GiftBadge.receiptCredentialPresentation` | 1 | redeems an unopened gift badge |

Not stripped, deliberately: attachment locators and their keys (`FilePointer.LocatorInfo`, `key`
and `localKey`), which the archive needs to describe its media; public keys (`Contact.identityKey`);
sticker pack keys, which Signal shares in public links.

### References

A reference field holds a number that means something only inside one backup file. The importer
resolves every occurrence, the frame's own id included, and records it in `Observation.refs` as
`(kind, local id, stable id)`, each distinct `(kind, local id)` once, sorted by kind and then local
id. A frame with a reference the importer cannot resolve, or one whose number the backup defines
twice, fails.

| kind | field | number |
|---|---|---|
| recipient | `Recipient.id` | 1 |
| recipient | `Chat.recipientId` | 2 |
| recipient | `ChatItem.authorId` | 2 |
| recipient | `SendStatus.recipientId` | 1 |
| recipient | `Quote.authorId` | 2 |
| recipient | `Quote.privateReplyGroupRecipientId` | 7 |
| recipient | `Reaction.authorId` | 2 |
| recipient | `PinMessageUpdate.authorId` | 2 |
| recipient | `Poll.PollOption.PollVote.voterId` | 1 |
| recipient | `AdminDeletedMessage.adminId` | 1 |
| recipient | `GroupCall.ringerRecipientId` | 3 |
| recipient | `GroupCall.startedCallRecipientId` | 4 |
| recipient | `AdHocCall.recipientId` | 2 |
| recipient | `DistributionList.memberRecipientIds` | 4 |
| recipient | `NotificationProfile.allowedMembers` | 7 |
| recipient | `ChatFolder.includedRecipientIds` | 7 |
| recipient | `ChatFolder.excludedRecipientIds` | 8 |
| chat | `Chat.id` | 1 |
| chat | `ChatItem.chatId` | 1 |
| custom color | `ChatStyle.CustomChatColor.id` | 1 |
| custom color | `ChatStyle.customColorId` | 5 |

`callId` fields are Signal's own call identifiers, not local numbers. Member and actor fields of
groups (`userId`, `updaterAci` and the like) carry service ids already.

**Stable identifiers** (`StableId`):

- A recipient keeps the stable identifier under which the importer first knew any of its
  identifiers (account id, PNI, phone number, username). A recipient never seen before gets its
  account id, else its PNI, else its phone number, else its username. A phone number
  (`Contact.e164`) is `StableId.e164` as `+` followed by its decimal digits.
- A group: `H2t(Label("group", masterKey), 32)`. A call link: `H2t(Label("call-link", rootKey), 32)`.
  A distribution list: its distribution id. `Self`, `ReleaseNotes` and `DeletedContact` have their
  own markers.
- A chat is identified by the stable identifier of its recipient.
- A redaction note ([format.md](format.md) §8) names a message by every identifier of its chat and
  of its author known when it is written: one `MessageIdentity` per combination. A message is
  suppressed when any of them matches, by sent time and by any identifier the reader knows for the
  chat and for the author. A stable identifier depends on what the importer knew first, so a rebuilt
  importer may choose another one; matching on every identifier keeps the message suppressed.
- A custom chat color: `H2t(Label("custom-color", c), 32)`, `c` the canonical form (below) of the
  `CustomChatColor` message with its `id` removed.

`Label` and `H2t` are those of [format.md](format.md) §2.

### Volatile

Removed from the canonical form only; `raw` keeps them. They change between two backups of the same
message without the message changing.

| field | number |
|---|---|
| `ChatItem.expireStartDate` | 4 |
| `ChatItem.IncomingMessageDetails.read` | 3 |
| `SendStatus.timestamp` and the delivery status (`pending` … `failed`) | 2–9 |
| `Reaction.sortOrder` | 4 |
| `MessageAttachment.wasDownloaded` | 3 |
| `FilePointer.LocatorInfo.transitCdnKey`, `transitCdnNumber`, `transitTierUploadTimestamp`, `mediaTierCdnNumber` | 4–7 |
| `FilePointer.LocatorInfo.localKey` | 9 |
| `FilePointer.LocatorInfo.encryptedDigest` | 11 |
| `IndividualCall.read` | 6 |
| `GroupCall.read` | 7 |

`ChatItem.revisions` are chat items and take the same rules.

`localKey` is made at random by each installation of Signal, so a reinstalled Signal or a new phone
names the same file under a new key. `plaintextHash` (10), the other side of the `integrityCheck`
choice, is not volatile: it is how an attachment finds its file in the archive, so a message whose
attachment Signal downloads after the message was archived (`encryptedDigest` replaced by
`plaintextHash`) is observed again once, and the new observation names the file.

## Identity

```
identity = H2t(Label("identity", canonical(raw)), 64)
```

`canonical(raw)` is `raw` with volatile fields removed and every reference field replaced by a
length-delimited field of the same number whose content is the `StableId` message bytes (each
element of a packed list becomes one such field). The kept fields are re-encoded with their original
wire types, sorted by field number, equal numbers in their original order, message fields
canonicalised recursively. Tags, varint values and lengths are re-encoded as minimal varints, so an
over-long varint hashes like its minimal form. A packed repeated scalar becomes one field per
element, as if it had arrived unpacked, so both forms hash alike.

The identity is of the content alone; the table version is recorded beside it, not hashed. A later
table that names a field earlier ones removed as unknown therefore changes the identity of exactly
the frames that carry the field.

A later table that changes a rule (the volatile list, a reference) changes the canonical form of
frames whose content did not change. So a frame whose identity under the current table is unknown is
also observed under each earlier released table: when its identity under one of them is known **and**
that table's strip leaves the same `raw` as the current one, the message is known, and the importer
notes the new identity beside the old in its local store. Only a frame whose `raw` differs under the
new table is written again.

The importer writes an observation only if its local store knows the identity by neither rule and no
redaction note names it ([format.md](format.md) §8).

### Messages at one sent time

Readers key a message by its chat, its author and the original's sent time (the `dateSent` of its
oldest revision, else its own). Signal does not keep that key unique: one backup can hold several
chat items sharing it, a timer change beside the message that carried it, two updates of one moment.
The importer numbers the chat items of one snapshot that share chat, author and sent time
(`ChatItem.chatId`, `authorId` as local numbers) in the order the backup holds them: the first is 0,
each later one whose bytes differ from every earlier one's takes the next number, a repetition of
earlier bytes takes that one's. The number is `Observation.message_ordinal`; it is not part of the
identity. A reader keeps the messages of one key apart by it, so a message alone at its time keeps
its key with ordinal 0.

## Properties the importer's tests hold

- One history written under two numberings, imported twice, yields no new observations, and every
  message is attributed to the same person and chat both times.
- A frame carrying any stripped field, in any position, any number of times, packed or not, yields a
  `raw` without it; a kept field's bytes are unchanged.
- An `AccountData` or `BackupInfo` with a field the table does not name loses that field.
- A field the pinned descriptor does not define, at any depth of any message, is removed, and a
  stripped field inside it goes with it.
- An attachment re-uploaded, moved between tiers or given a new local key leaves its message's
  identity as it was; one downloaded after it was archived changes it once.
- A table that names a field earlier ones removed changes the identity of the frames carrying the
  field and no other; a table that changes only a volatile rule makes no frame new.
