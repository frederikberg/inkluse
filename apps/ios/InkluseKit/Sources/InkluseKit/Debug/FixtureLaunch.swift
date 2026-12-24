#if DEBUG

    import Foundation

    /// Reads the launch arguments of a fixture run: the app on invented data, with the fake
    /// engine playing a named script, the sign-in answered without a browser, and device
    /// authentication answered yes.
    ///
    /// `xcrun simctl launch <bundle> <args…>` appends its trailing arguments to the process's own
    /// `argv`, so they arrive in `ProcessInfo.arguments` exactly as passed.
    ///
    ///     -InkluseFixture <script>    fixture mode with that `FakeScript`
    ///     -InkluseFixtureReset YES    start from nothing: wipes the fixture's files and secrets
    ///     -InkluseFixtureStepped YES  the fake's checks wait for `POST /checks/step`, one each, and
    ///                                 each import waits part-way for `POST /import/release`
    ///     -InkluseFixtureSignedInDaysAgo <n>  the sign-in is recorded as made n days ago
    ///     -InkluseLibrary <token>     the import library instead of the fake, against a vault on
    ///                                 this machine that accepts `token` (the end-to-end walk's
    ///                                 mock vault); folders, secrets and answers as in fixture mode
    ///     -InkluseHoldMedia YES       with the library: the first run to reach its media waits
    ///                                 there until `POST /import/release` or the app is ended
    ///     -InkluseNetworkUnknown YES  the system's network answer is kept out: the network stays
    ///                                 unknown until `POST /network` says what it is
    ///     -InkluseNotificationsUnasked YES  setup does not ask for notification permission
    ///     -InkluseBuildDate <seconds> the build date the app takes as its own
    public enum FixtureLaunch {
        static let scriptFlag = "-InkluseFixture"
        static let resetFlag = "-InkluseFixtureReset"
        static let steppedFlag = "-InkluseFixtureStepped"
        static let signedInDaysAgoFlag = "-InkluseFixtureSignedInDaysAgo"
        static let libraryFlag = "-InkluseLibrary"
        static let holdMediaFlag = "-InkluseHoldMedia"
        static let networkUnknownFlag = "-InkluseNetworkUnknown"
        static let notificationsUnaskedFlag = "-InkluseNotificationsUnasked"
        static let buildDateFlag = "-InkluseBuildDate"

        private static func value(_ flag: String, _ arguments: [String]) -> String? {
            guard let index = arguments.firstIndex(of: flag), index + 1 < arguments.count else { return nil }
            return arguments[index + 1]
        }

        /// The token the library run's sign-in answers with, `nil` outside such a run.
        public static func libraryToken(arguments: [String] = ProcessInfo.processInfo.arguments) -> String? {
            value(libraryFlag, arguments)
        }

        public static func signedInDaysAgo(arguments: [String] = ProcessInfo.processInfo.arguments) -> Int? {
            value(signedInDaysAgoFlag, arguments).flatMap(Int.init)
        }

        public static func wantsMediaHeld(arguments: [String] = ProcessInfo.processInfo.arguments) -> Bool {
            arguments.contains(holdMediaFlag)
        }

        public static func wantsNetworkUnknown(arguments: [String] = ProcessInfo.processInfo.arguments) -> Bool {
            arguments.contains(networkUnknownFlag)
        }

        public static func wantsNotificationsUnasked(arguments: [String] = ProcessInfo.processInfo.arguments) -> Bool {
            arguments.contains(notificationsUnaskedFlag)
        }

        public static func buildDate(arguments: [String] = ProcessInfo.processInfo.arguments) -> TimeInterval? {
            value(buildDateFlag, arguments).flatMap(TimeInterval.init)
        }

        public static func script(arguments: [String] = ProcessInfo.processInfo.arguments) -> FakeScript? {
            value(scriptFlag, arguments).flatMap(FakeScript.named)
        }

        public static func isEnabled(arguments: [String] = ProcessInfo.processInfo.arguments) -> Bool {
            script(arguments: arguments) != nil
        }

        public static func wantsReset(arguments: [String] = ProcessInfo.processInfo.arguments) -> Bool {
            arguments.contains(resetFlag)
        }

        public static func wantsSteppedChecks(arguments: [String] = ProcessInfo.processInfo.arguments) -> Bool {
            arguments.contains(steppedFlag)
        }
    }

#endif
