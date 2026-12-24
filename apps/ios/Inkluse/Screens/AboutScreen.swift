import InkluseKit
import SwiftUI

/// The app's licence and the address of its source, and the notices of the libraries the import
/// library links (`ThirdPartyNotices.json`, written by scripts/third_party_notices.py).
struct AboutScreen: View {
    private let notices = AboutScreen.loadNotices()

    var body: some View {
        List {
            Section {
                Text(
                    "Inkluse is free software under the \(AppLicence.name) (\(AppLicence.identifier)). You may use, change and pass it on under its terms; its source is public."
                )
                Link(AppLicence.source.absoluteString, destination: AppLicence.source)
                    .accessibilityIdentifier("source-address")
                LabeledContent("Version", value: Self.version)
            }
            Section {
                if let notices {
                    ForEach(notices.packages) { package in
                        NavigationLink {
                            NoticeScreen(package: package, texts: notices.texts(of: package))
                        } label: {
                            LabeledContent(package.name, value: package.license)
                        }
                    }
                } else {
                    Text("The notices could not be read from this build of the app.")
                }
            } header: {
                Text("Libraries Inkluse is built with")
            }
            .accessibilityIdentifier("third-party-notices")
        }
        .navigationTitle("Licence and source")
    }

    static func loadNotices() -> ThirdPartyNotices? {
        Bundle.main.url(forResource: "ThirdPartyNotices", withExtension: "json")
            .flatMap { try? Data(contentsOf: $0) }
            .flatMap(ThirdPartyNotices.read)
    }

    private static var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "unknown"
    }
}

/// One library's licence expression, its repository and the licence texts its source ships.
private struct NoticeScreen: View {
    let package: ThirdPartyNotices.Package
    let texts: [String]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text(package.license).font(.headline)
                if let url = URL(string: package.repository), !package.repository.isEmpty {
                    Link(package.repository, destination: url).font(.footnote)
                }
                if texts.isEmpty {
                    Text("Its source ships no licence file; the licence named above applies.")
                        .foregroundStyle(.secondary)
                }
                ForEach(texts, id: \.self) { text in
                    Text(text)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle(package.name)
    }
}
