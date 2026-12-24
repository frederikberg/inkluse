import Foundation
import InkluseKit

/// The one place that decides which `Engine` the app runs on: the import library, except in a
/// fixture run of a debug build, which plays a script on the fake.
enum EngineChoice {
    #if DEBUG
        static func make(fixture: FakeScript?, vaultDirectory: URL) -> any Engine {
            if let fixture { return FakeEngine(script: fixture, vaultDirectory: vaultDirectory) }
            return make()
        }
    #endif

    static func make() -> any Engine {
        LibraryEngine(deviceName: BuildInfo.deviceModel)
    }
}
