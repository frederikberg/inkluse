import Foundation
import InkluseKit

/// Where things rest on the phone.
///
/// Signal writes its backup into the folder the person chooses in Signal: *On My iPhone →
/// Inkluse*, which is this app's Documents folder, exposed in Files by `UIFileSharingEnabled` and
/// `LSSupportsOpeningDocumentsInPlace`. Signal creates `SignalBackups` inside it, and the app reads
/// that with no picker and nothing to lose access to. A folder elsewhere is chosen once and kept as
/// a security-scoped bookmark.
///
/// The nightly run reads on a locked phone, so the Documents folder is "until first unlock" and is
/// set so at every start; files Signal creates inherit it. The engine's state, the setup progress
/// and the fixture's files are in Application Support, excluded from device backups.
@MainActor
final class AppFolders {
    static let placeholderName = "Signal's backup goes here.txt"
    static let signalFolderName = "SignalBackups"
    private static let bookmarkKey = "otherFolderBookmark"

    let documents: URL
    let support: URL
    let stateDir: URL
    let progressFile: URL
    /// The folder chosen elsewhere, while its security scope is open.
    private(set) var otherFolder: URL?
    /// The protection class asked for on Documents at this start, and why the system refused it.
    /// A simulator's file system keeps no protection class, so only the request is visible there.
    private(set) var protectionRequested: FileProtectionType?
    private(set) var protectionRequestError: String?

    init(fixture: Bool) {
        let manager = FileManager.default
        documents = manager.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let library = manager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        support = library.appendingPathComponent(fixture ? "InkluseFixture" : "Inkluse", isDirectory: true)
        stateDir = support.appendingPathComponent("state", isDirectory: true)
        progressFile = support.appendingPathComponent("setup.json")
    }

    /// At every start: the folders exist, Documents carries the protection class the nightly read
    /// needs and stays out of device backups, the placeholder makes the folder show in Files, and a
    /// folder chosen elsewhere is reopened.
    func prepare() {
        let manager = FileManager.default
        for url in [documents, support, stateDir] {
            try? manager.createDirectory(at: url, withIntermediateDirectories: true)
        }
        let protection = FileProtectionType.completeUntilFirstUserAuthentication
        do {
            try manager.setAttributes([.protectionKey: protection], ofItemAtPath: documents.path)
            protectionRequested = protection
            protectionRequestError = nil
        } catch {
            protectionRequestError = error.localizedDescription
        }
        excludeFromBackup(documents)
        excludeFromBackup(support)
        let placeholder = documents.appendingPathComponent(Self.placeholderName)
        if !manager.fileExists(atPath: placeholder.path) {
            let text =
                "In Signal, choose On My iPhone → Inkluse as the backup folder. Signal writes its backup into this folder, and Inkluse reads it from here.\n"
            try? Data(text.utf8).write(
                to: placeholder, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        reopenOtherFolder()
    }

    /// The folder the engine reads Signal's backup from.
    var sourceRoot: URL {
        let base = otherFolder ?? documents
        return base.lastPathComponent == Self.signalFolderName
            ? base : base.appendingPathComponent(Self.signalFolderName)
    }

    /// What Signal's backup takes on this phone, `nil` when there is none.
    nonisolated static func size(of folder: URL) -> UInt64? {
        guard let enumerator = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: [.fileSizeKey])
        else {
            return nil
        }
        var total: UInt64 = 0
        for case let url as URL in enumerator {
            total += UInt64((try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
        }
        return total
    }

    /// "Choose another folder": keeps a bookmark and opens its scope for the app's lifetime.
    func useOtherFolder(_ url: URL) -> Bool {
        guard url.startAccessingSecurityScopedResource() else { return false }
        guard let bookmark = try? url.bookmarkData(options: [], includingResourceValuesForKeys: nil, relativeTo: nil)
        else {
            url.stopAccessingSecurityScopedResource()
            return false
        }
        otherFolder?.stopAccessingSecurityScopedResource()
        UserDefaults.standard.set(bookmark, forKey: Self.bookmarkKey)
        otherFolder = url
        return true
    }

    /// The chosen folder's name, `nil` while the app reads its own Documents folder.
    var otherFolderName: String? { otherFolder?.lastPathComponent }

    /// Said when a folder chosen elsewhere cannot be opened.
    static let notOpened =
        "Inkluse could not open that folder. Choose it again, or use On My iPhone → Inkluse in Signal."

    func useOwnFolder() {
        otherFolder?.stopAccessingSecurityScopedResource()
        otherFolder = nil
        UserDefaults.standard.removeObject(forKey: Self.bookmarkKey)
    }

    private func reopenOtherFolder() {
        guard otherFolder == nil, let bookmark = UserDefaults.standard.data(forKey: Self.bookmarkKey) else { return }
        var stale = false
        guard
            let url = try? URL(
                resolvingBookmarkData: bookmark, options: [], relativeTo: nil, bookmarkDataIsStale: &stale),
            url.startAccessingSecurityScopedResource()
        else { return }
        otherFolder = url
        if stale, let fresh = try? url.bookmarkData(options: [], includingResourceValuesForKeys: nil, relativeTo: nil) {
            UserDefaults.standard.set(fresh, forKey: Self.bookmarkKey)
        }
    }

    private func excludeFromBackup(_ url: URL) {
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var target = url
        try? target.setResourceValues(values)
    }

    /// For the debug bridge: the Documents folder as the system sees it.
    func documentsFacts() -> [String: String] {
        let attributes = (try? FileManager.default.attributesOfItem(atPath: documents.path)) ?? [:]
        let protection = (attributes[.protectionKey] as? FileProtectionType)?.rawValue ?? "none"
        let excluded = (try? documents.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup) ?? nil
        let info = Bundle.main.infoDictionary ?? [:]
        return [
            "protection": protection,
            "protectionRequested": protectionRequested?.rawValue ?? "none",
            "protectionRequestError": protectionRequestError ?? "none",
            "excludedFromBackup": String(describing: excluded ?? false),
            "placeholder": String(
                FileManager.default.fileExists(atPath: documents.appendingPathComponent(Self.placeholderName).path)),
            "fileSharing": String(describing: info["UIFileSharingEnabled"] ?? "missing"),
            "openInPlace": String(describing: info["LSSupportsOpeningDocumentsInPlace"] ?? "missing"),
            "sourceRoot": sourceRoot.path,
        ]
    }
}
