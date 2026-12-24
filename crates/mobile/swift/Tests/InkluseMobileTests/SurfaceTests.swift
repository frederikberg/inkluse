import Foundation
import InkluseMobile
import XCTest

// What an app writes against the generated surface: its own sign-in, progress listener and folder
// source, each a conformance the Swift 6 compiler has to accept, handed to the library.

final class StaticTokens: TokenProvider {
    func token(forceRefresh: Bool) throws -> String { "token" }
    func deviceName() -> String { "iPhone" }
}

final class SignedOut: TokenProvider {
    func token(forceRefresh: Bool) throws -> String { throw MobileError.SignedOut }
    func deviceName() -> String { "iPhone" }
}

final class CountingListener: RunListener, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0

    func progress(phase: RunPhase, done: UInt64, total: UInt64, bytesSent: UInt64, bytesTotal: UInt64) {
        lock.withLock { calls += 1 }
    }
}

final class EmptySource: Source {
    func list(dir: String) throws -> [SourceEntry] { [] }
    func openFd(path: String) throws -> Int32 { throw SourceError.NotFound }
}

final class SurfaceTests: XCTestCase {
    func testArchiveKeysAreMadeCheckedAndCompared() throws {
        let key = try newArchiveKey()
        XCTAssertEqual(try parseArchiveKey(text: key).anchor.count, 128)
        XCTAssertTrue(try sameArchiveKey(a: key, b: " \(key)\n"))
        XCTAssertFalse(try sameArchiveKey(a: key, b: try newArchiveKey()))
        XCTAssertThrowsError(try parseArchiveKey(text: String(key.dropLast()))) { error in
            guard case MobileError.InvalidKey = error else { return XCTFail("\(error)") }
        }
        XCTAssertThrowsError(try signalBackupKey(recoveryKeyText: "too short")) { error in
            guard case MobileError.InvalidRecoveryKey = error else { return XCTFail("\(error)") }
        }
    }

    func testANewStateDirectoryHasNoStatusAndRefusesAnInvalidReadKey() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let importer = try Importer(stateDir: dir.path, software: "Inkluse Swift test")
        let status = try importer.status(now: Date())
        XCTAssertNil(status.lastResult)
        XCTAssertNil(status.notify.notRunningAt)
        let keys = RunKeys(readKey: "not a read key", deviceSecret: Data(), signalBackupKey: Data(count: 32))
        let mode = RunMode.import(meteredOk: false, budgetSeconds: 600, pastBreaker: false, skipDisappearing: false)
        XCTAssertThrowsError(
            try importer.run(
                keys: keys, source: EmptySource(), tokens: StaticTokens(), listener: CountingListener(), mode: mode)
        ) { error in
            guard case MobileError.InvalidKey = error else { return XCTFail("\(error)") }
        }
        importer.cancel()
        _ = SignedOut()
    }

    func testPathSourceListsAndOpens() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try Data("four".utf8).write(to: dir.appendingPathComponent("main"))

        let source = pathSource(root: dir.path)
        XCTAssertEqual(try source.list(dir: ""), [SourceEntry(name: "main", size: 4, isDir: false)])
        let fd = try source.openFd(path: "main")
        XCTAssertGreaterThanOrEqual(fd, 0)
        close(fd)
        XCTAssertThrowsError(try source.openFd(path: "absent")) { error in
            XCTAssertEqual(error as? SourceError, .NotFound)
        }
    }
}
