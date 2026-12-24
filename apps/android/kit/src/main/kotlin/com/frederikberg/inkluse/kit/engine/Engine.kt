package com.frederikberg.inkluse.kit.engine

/**
 * Everything the app asks of the import library: keys, setup and owner acts, and runs. The library
 * does all cryptography and all HTTP to the vault; the app owns sign-in, storage of the secrets it
 * is handed, and when to call. Two implementations exist: [FakeEngine], scripted for tests and
 * fixture mode, and the adapter over the generated bindings.
 *
 * Every call blocks and may take seconds (network, a whole run); call from a worker, never from the
 * main thread. A failure is an [EngineException]. Secret arguments are used for the call only.
 */
interface Engine {
    // Keys: pure, no I/O.

    /** A new archive key in its text form. */
    fun newArchiveKey(): String

    /** Checks an archive key's text and names the archive it belongs to. */
    fun parseArchiveKey(text: String): ArchiveKeyInfo

    /** Whether two texts are the same archive key; the paste-back check. */
    fun sameArchiveKey(
        a: String,
        b: String,
    ): Boolean

    /** Signal's backup key, derived from the recovery key Signal shows. */
    fun signalBackupKey(recoveryKeyText: String): ByteArray

    /** This device's signing keys, made before anything is signed. */
    fun newDevice(): DeviceKeys

    // Setup and owner acts: network.

    /** The archives this sign-in belongs to. */
    fun myArchives(
        vaultUrl: String,
        tokens: TokenProvider,
    ): List<ArchiveSummary>

    /** What the vault holds for the archive of [archiveKey], verified. */
    fun look(
        vaultUrl: String,
        archiveKey: String,
        tokens: TokenProvider,
    ): ArchiveState

    /**
     * Enrols this device: creates the archive when none exists, signs this device into the device
     * list and applies the answers for the other devices. A device already listed is left as it is;
     * any [OtherDeviceAction.REVOKE] starts a new key generation.
     */
    fun enrol(
        request: EnrolRequest,
        tokens: TokenProvider,
    ): Enrolled

    /** A read key for the current generation; signs nothing. */
    fun issueReadKey(
        vaultUrl: String,
        archiveKey: String,
        stateDir: String,
        tokens: TokenProvider,
    ): String

    /** Starts a new key generation and returns its read key. */
    fun rotate(
        vaultUrl: String,
        archiveKey: String,
        stateDir: String,
        tokens: TokenProvider,
    ): String

    /** Stops watching or revokes another device. */
    fun retire(
        vaultUrl: String,
        archiveKey: String,
        stateDir: String,
        device: String,
        action: OtherDeviceAction,
        tokens: TokenProvider,
    ): ArchiveState

    // Runs.

    /**
     * The import runner over [stateDir]. [software] names this app and its version in the device's
     * records, as the device list shows it ("Inkluse for Android 0.1.0"). One per state directory in
     * the process: a second concurrent run on it fails as [EngineErrorKind.BUSY].
     */
    fun importer(
        stateDir: String,
        software: String,
    ): Importer
}

/** One import runner. One run at a time; [cancel] may be called from any thread. */
interface Importer {
    /** One run, blocking until it closes. */
    fun run(
        keys: RunKeys,
        source: Source,
        tokens: TokenProvider,
        listener: RunListener,
        mode: RunMode,
    ): RunOutcome

    /** Ends the run in progress soon: the connection in use is closed and the run closes with a mark. */
    fun cancel()

    /**
     * [cancel] because the system ended the time it granted (a stopped background job). Runs ended so
     * before they got any further end, after a few in a row, with [RunReason.BUDGET_TOO_SHORT].
     */
    fun expire()

    /** What the state directory says, with no key and no network. */
    fun status(nowMs: Long): LocalStatus

    /**
     * Remembers a run the app did not start because of [reason], which it found itself (no key in its
     * store, no sign-in, the folder permission gone): the status then says it, and notifies, as after a
     * run that failed so. [detail] names no content. Fails as [EngineErrorKind.BUSY] during a run.
     */
    fun rememberFailure(
        reason: RunReason,
        detail: String,
    )

    /**
     * Forgets what the runs kept for the device they wrote as (its writer, the index, the run state),
     * keeping the memory of the device list; for a phone set up again under a new device key. Fails as
     * [EngineErrorKind.BUSY] during a run.
     */
    fun forgetDevice()
}

/** Supplied by the app: the access token of the current sign-in. */
fun interface TokenProvider {
    /** [forceRefresh] after the vault refused the last token. Throws [EngineException] when signed out. */
    fun token(forceRefresh: Boolean): String
}

/** Supplied by the app: where a run reports its progress. Called on the run's thread. */
fun interface RunListener {
    fun progress(
        phase: RunPhase,
        done: Long,
        total: Long,
        bytesSent: Long,
        bytesTotal: Long,
    )
}

/**
 * Supplied by the app: Signal's backup folder, read-only. Paths are relative to the folder the person
 * chose, `/`-separated, the empty path being that folder itself.
 */
interface Source {
    fun list(dir: String): List<SourceEntry>

    /**
     * A detached read-only file descriptor; the library adopts and closes it. A missing file throws
     * [java.io.FileNotFoundException], access refused for now [SecurityException], a withdrawn
     * permission to the folder [FolderAccessWithdrawn], anything else an [java.io.IOException]; none
     * of them may name the path.
     */
    fun open(path: String): Int
}

/** The permission to read Signal's folder was withdrawn; the run ends [RunReason.FOLDER_ACCESS_LOST]. */
class FolderAccessWithdrawn : SecurityException("access withdrawn")

data class SourceEntry(
    val name: String,
    val size: Long,
    val isDir: Boolean,
)

class EngineException(
    val kind: EngineErrorKind,
    message: String,
) : Exception(message)

/** What kind of failure a call ended in; the message names the rule, never content. */
enum class EngineErrorKind {
    /** A key's text is malformed or fails its check value. */
    KEY_INVALID,

    /** Signal's recovery key is malformed. */
    RECOVERY_KEY_INVALID,

    /** The vault refused the sign-in for good. */
    SIGNED_OUT,

    /** The vault could not be reached or answered with an outage. */
    NETWORK,

    /** The vault answered something that does not verify. */
    VAULT_REFUSED,

    /** The archive was given a new key generation elsewhere. */
    ROTATED_ELSEWHERE,

    /** The state directory cannot be read or written, or holds another archive's state. */
    STORAGE,

    /** A run of this importer is in progress; try again later. */
    BUSY,

    /** The vault's address is not https, nor plain http to this phone itself. */
    INVALID_ADDRESS,

    /** Anything else: a defect. */
    OTHER,
}

data class ArchiveKeyInfo(
    /** The archive's owner anchor, lowercase hex. */
    val anchor: String,
)

class DeviceKeys(
    val deviceSecret: ByteArray,
    val deviceId: String,
)

data class ArchiveSummary(
    val anchor: String,
    val role: String,
    /** Null when the vault does not say. */
    val createdAtMs: Long?,
)

data class ArchiveState(
    val exists: Boolean,
    val directoryVersion: Long,
    val generation: Long,
    val devices: List<DeviceInfo>,
)

data class DeviceInfo(
    val id: String,
    /** What the device said it runs, such as "Inkluse for Android 0.1.0"; null when unknown. */
    val software: String?,
    val enrolledAtMs: Long,
    val watched: Boolean,
    /** Marked lost: its records after its last seal no longer count. */
    val revoked: Boolean,
    val lastCheckpointAtMs: Long?,
    val lastSealAtMs: Long?,
    /** Null when the vault's view does not tell. */
    val recordsAfterLastSeal: Long?,
)

enum class OtherDeviceAction {
    STOP_WATCHING,
    REVOKE,
}

data class OtherDevice(
    val device: String,
    val action: OtherDeviceAction,
)

class EnrolRequest(
    val vaultUrl: String,
    val archiveKey: String,
    val deviceSecret: ByteArray,
    val stateDir: String,
    val others: List<OtherDevice>,
    /** The vault's invite, needed to create an archive by a sign-in that is not the vault's operator. */
    val inviteCode: String? = null,
)

data class Enrolled(
    val readKey: String,
    val deviceId: String,
    val directoryVersion: Long,
    val generation: Long,
)

class RunKeys(
    val readKey: String,
    val deviceSecret: ByteArray,
    val signalBackupKey: ByteArray,
)

sealed interface RunMode {
    /** Scan and report; uploads nothing. */
    data object Check : RunMode

    data class Import(
        val meteredOk: Boolean,
        /** Seconds the run may take, closing checkpoint included; null for no limit. */
        val budgetSeconds: Long?,
        /** Run once past a tripped breaker, for the snapshot it tripped on. */
        val pastBreaker: Boolean,
        /** Leave out messages with a disappearing-message timer instead of keeping them. */
        val skipDisappearing: Boolean = false,
    ) : RunMode
}

enum class RunPhase {
    RESUME,
    LEARN,
    PICK,
    AUTHENTICATE,
    SCAN,
    TEXT,
    MEDIA,
    CLOSE,
}

enum class RunResult {
    /** Everything the snapshot holds that this phone can archive is archived. */
    OK,

    /** The text is archived; media waits, for what the reason says. */
    OK_MEDIA_WAITING,

    /** Nothing to import yet: no readable snapshot. */
    WAITING,

    /** Ended with work left, by cancel or on its budget; the next run continues. */
    UNFINISHED,

    /** Ended on what the reason names. */
    FAILED,
}

/** Why a run ended as it did, when that needs saying. */
enum class RunReason {
    /** Signal has not written a backup into the folder. */
    NO_BACKUP,

    /** The newest snapshot has no manifest yet: Signal is still writing it. */
    SIGNAL_STILL_WRITING,

    /** Media waits for an unmetered network. */
    METERED_NETWORK,

    /** Cancelled; the next run continues. */
    CANCELLED,

    /** The time budget ran out; the next run continues. */
    BUDGET_SPENT,

    /** More known messages would change than the import accepts without asking. */
    BREAKER,

    /** Another device started a new key generation. */
    ROTATED_ELSEWHERE,

    /** This device is revoked in the archive's device list. */
    REVOKED,

    /** Signal's folder is gone or cannot be listed. */
    CANNOT_READ_FOLDER,

    /** Files exist but cannot be read while the phone is locked. */
    CANNOT_READ_WHILE_LOCKED,

    /** Signal's backup does not open with the stored backup key. */
    WRONG_SIGNAL_KEY,

    /** The vault refused the sign-in. */
    SIGNED_OUT,

    /** The vault could not be reached. */
    VAULT_UNREACHABLE,

    /** The vault refused a write or answered something that does not verify. */
    VAULT_REFUSED,

    /** A snapshot or file changed or disappeared during the run. */
    SOURCE_CHANGED,

    /** The backup broke a rule of the reader; the diagnostic says which. */
    UNREADABLE_BACKUP,

    /**
     * The run archived what it could read and left out what the reader refused
     * ([LocalStatus.framesLeftOut]); an update of the app reads it from Signal's next backup.
     */
    FRAMES_LEFT_OUT,

    /** Runs in the background end before getting any further: a run while the app is open goes on from there. */
    BUDGET_TOO_SHORT,

    /** The run could not write its files on this phone (storage full); the diagnostic says what failed. */
    STORAGE_FAILED,

    /** A key the app handed over does not hold together or is of another archive. */
    INVALID_KEY,

    /** The permission to read Signal's folder was withdrawn. */
    FOLDER_ACCESS_LOST,

    /** The archive is full at the vault, by its quota or its own storage ([LocalStatus.archiveFull]). */
    ARCHIVE_FULL,
}

data class RunOutcome(
    val result: RunResult,
    val reason: RunReason?,
    val report: RunReport?,
    /** A content-free diagnostic to share, when the run produced one. */
    val diagnostic: String?,
)

sealed interface RunReport {
    /** What a check found in the newest complete snapshot. */
    data class FirstLook(
        val messages: Long,
        val chats: Long,
        /** Null when the snapshot holds no message. */
        val firstMessageAtMs: Long?,
        val lastMessageAtMs: Long?,
        val attachments: Long,
        val mediaBytes: Long,
        /** Attachments the backup names that are not on this phone. */
        val attachmentsNotOnPhone: Long,
        val signalBackupBytes: Long,
        val disappearingChats: Long,
        val disappearingMessages: Long,
        /** The Signal version that wrote the backup; null when Signal did not state it. */
        val signalVersion: String?,
        /** What the archive stores at the vault against its quota; null when the vault states no quota. */
        val archiveRoom: ArchiveRoom? = null,
    ) : RunReport

    /** What an import read and wrote; counts are of this run. */
    data class Imported(
        val newMessages: Long,
        val changedMessages: Long,
        val mediaUploaded: Long,
        val bytesSent: Long,
        /** Attachments with no copy on this phone (never downloaded, or offloaded by Signal). */
        val mediaNotOnPhone: Long = 0,
        /** Attachments of a snapshot Signal is still writing. */
        val mediaWaitingForSignal: Long = 0,
        /** Attachments of a complete snapshot whose file is absent. */
        val mediaMissing: Long = 0,
        /** Attachments whose file fails Signal's check or its hash. */
        val mediaDamaged: Long = 0,
        /** Kinds of fields this version does not know and left out. */
        val unknownFieldKinds: Long = 0,
        /** The backup belongs to another Signal account than the last run's. */
        val accountChanged: Boolean = false,
        /** Parts of Signal's backup the reader refused: none of them is archived. */
        val framesRefused: Long = 0,
        /** Attachments the vault refused; the next run tries them again. */
        val mediaRefused: Long = 0,
    ) : RunReport
}

data class LocalStatus(
    /** Time of this device's newest checkpoint. */
    val phoneClockMs: Long?,
    /** When Signal wrote the newest backup whose text is archived. */
    val sourceClockMs: Long?,
    val lastResult: RunResult?,
    val reason: RunReason?,
    val waiting: Waiting,
    /** Set while a tripped breaker stands. */
    val breaker: Breaker?,
    val notify: NotifyTimes,
    /** Parts of the last backup read through that the reader refused, so the archive lacks them. */
    val framesLeftOut: Long = 0,
    /** The newest diagnostic a run made, kept across app starts until a run ends ok with nothing left out. */
    val diagnostic: String? = null,
    /** Each clock against the judge's thresholds; null before the first run. */
    val phoneClockLevel: ClockLevel? = null,
    val sourceClockLevel: ClockLevel? = null,
    /** Set while [reason] is [RunReason.ARCHIVE_FULL]. */
    val archiveFull: ArchiveFull? = null,
)

/** An archive's stored bytes against its quota at the vault. */
data class ArchiveRoom(
    val usedBytes: Long,
    val quotaBytes: Long,
)

/** What the vault said when a run ended [RunReason.ARCHIVE_FULL]. */
data class ArchiveFull(
    /** `quota_exceeded` (the archive's quota) or `storage_full` (the vault's own storage). */
    val code: String,
    /** The archive's numbers, when the vault could be asked for them. */
    val room: ArchiveRoom?,
)

/** A clock's age against the judge's thresholds. */
enum class ClockLevel {
    FRESH,

    /** Older than the warning threshold. */
    WARNING,

    /** Older than the alarm threshold: its notification is due. */
    ALARM,
}

data class Waiting(
    val messages: Long,
    val mediaBytes: Long,
    /** Of [mediaBytes], what waits for Signal to finish its backup. */
    val forSignal: Long,
)

data class Breaker(
    val known: Long,
    val changed: Long,
)

/**
 * When each status notification is due, as the library's judge computes it: at its time and again
 * every [repeatEveryMs] for as long as the status names it; a time already past is due now.
 */
data class NotifyTimes(
    val sourceStaleAtMs: Long?,
    val notRunningAtMs: Long?,
    val needsYou: RunReason?,
    /** Which text the source-stale notification carries. */
    val sourceStale: SourceStale = SourceStale.NO_NEW_BACKUP,
    /** When [needsYou] began to stand. */
    val needsYouAtMs: Long? = null,
    val repeatEveryMs: Long = 0,
    /** How long after the newest setup step a setup left before *Start import* is reminded of. */
    val setupReminderAfterMs: Long = 0,
)

/** Why the archived backup may grow old. */
enum class SourceStale {
    /** The last run found no newer backup: Signal is not making backups. */
    NO_NEW_BACKUP,

    /** The last run did not get through the newest backup: the import is behind. */
    IMPORT_BEHIND,
}
