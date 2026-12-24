import Foundation

/// The library's state directory, as far as the app has to know it: which file there is the
/// device-list memory (the newest device list and seals this phone verified, below which no
/// vault may go), so that a phone set up into another archive starts that one's memory afresh.
public enum StateDirectory {
    /// The name the import library gives the memory in the state directory.
    public static let memoryFile = "memory.json"

    /// Removes the memory, for a phone set up into another archive than the one it remembers.
    public static func forgetMemory(_ path: String) {
        try? FileManager.default.removeItem(atPath: (path as NSString).appendingPathComponent(memoryFile))
    }
}
