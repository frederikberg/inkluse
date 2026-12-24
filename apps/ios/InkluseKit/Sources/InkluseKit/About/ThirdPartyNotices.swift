import Foundation

/// What the app is published under and where its source is: the About screen names both.
public enum AppLicence {
    public static let name = "GNU Affero General Public License, version 3 only"
    public static let identifier = "AGPL-3.0-only"
    public static let source = URL(string: "https://github.com/frederikberg/inkluse")!
}

/// The crates the import library links, with their licences: the file
/// `scripts/third_party_notices.py` writes into the app.
public struct ThirdPartyNotices: Decodable, Sendable, Equatable {
    public struct Package: Decodable, Sendable, Equatable, Identifiable {
        public var name: String
        /// The licence expression the crate states, such as "MIT OR Apache-2.0".
        public var license: String
        public var repository: String
        /// Indices into `texts`.
        public var texts: [Int]

        public var id: String { name }
    }

    public var format: String
    public var packages: [Package]
    /// Each licence or notice text once.
    public var texts: [String]

    public static let expectedFormat = "inkluse-third-party-notices-1"

    /// The notices in `data`; `nil` for a file of another format or one whose indices do not hold.
    public static func read(_ data: Data) -> ThirdPartyNotices? {
        guard let notices = try? JSONDecoder().decode(ThirdPartyNotices.self, from: data),
            notices.format == expectedFormat,
            notices.packages.allSatisfy({ $0.texts.allSatisfy(notices.texts.indices.contains) })
        else { return nil }
        return notices
    }

    /// The texts of one package, in the order its source holds them.
    public func texts(of package: Package) -> [String] { package.texts.map { texts[$0] } }
}
