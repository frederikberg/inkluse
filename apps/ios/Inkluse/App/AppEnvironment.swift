import Foundation
import InkluseKit
import Observation
import UIKit

/// Which screen is in front and what the import screen needs to keep the display on.
@MainActor
@Observable
final class ScreenState {
    enum Screen: String {
        case server, archive, signal, importStatus, keys
    }

    var current: Screen = .server
    var showingKeys = false
    var showingHelp = false
    /// The licence and notices, pushed inside the help sheet.
    var showingAbout = false
    /// The act the Keys screen opens with, when a status button led there.
    var keysAct: String?
    var appActive = true
    /// The secret field on screen: the paste control and the debug bridge both hand it text.
    @ObservationIgnored var pasteHandler: (@MainActor (String) async -> Bool)?
    @ObservationIgnored var pasteHandlerOwner: UUID?

    /// The import screen is in front: setup is through and nothing covers it.
    var importScreenVisible: Bool { current == .importStatus && !showingKeys && !showingHelp }
}

/// Everything the app is made of, built once.
@MainActor
final class AppEnvironment {
    static let shared = AppEnvironment()

    #if DEBUG
        /// The fake engine's script in a fixture run.
        let fixture: FakeScript?
        /// The token of a debug run on the import library against a vault on this machine.
        let libraryToken: String?
    #endif
    /// A run on invented data: the fake, or the library against a mock vault. Sign-in, device
    /// authentication and the notification prompt are answered without a person.
    let isFixtureRun: Bool
    let folders: AppFolders
    let secrets: any SecretStore
    /// "keychain", or "file" for a fixture run of an unsigned simulator build.
    let secretBackend: String
    let progress: FileProgressStore
    let engine: any Engine
    let tokenHolder: OidcTokenHolder
    let tokens: any TokenProvider
    let setup: SetupModel
    let runs: RunController
    let keys: KeysModel
    let signalStep: SignalStep
    let notifications = NotificationScheduler()
    let network: NetworkWatch
    let background: BackgroundRuns
    let screen = ScreenState()
    private let signInCoordinator: SignInCoordinator

    private init() {
        #if DEBUG
            let libraryToken = FixtureLaunch.libraryToken()
            let fixture = libraryToken == nil ? FixtureLaunch.script() : nil
            let hasFixture = fixture != nil
            let reset = FixtureLaunch.wantsReset()
            let signedInDaysAgo = FixtureLaunch.signedInDaysAgo() ?? 0
            let networkKnown = !FixtureLaunch.wantsNetworkUnknown()
        #else
            let libraryToken: String? = nil
            let hasFixture = false
            let reset = false
            let networkKnown = true
        #endif
        let invented = libraryToken != nil || hasFixture
        let folders = AppFolders(fixture: invented)
        if reset { try? FileManager.default.removeItem(at: folders.support) }
        folders.prepare()

        let keychain = KeychainSecretStore(service: "com.frederikberg.inkluse" + (invented ? ".fixture" : ""))
        let secrets: any SecretStore
        if invented, !keychain.isUsable() {
            secrets = FileSecretStore(url: folders.support.appendingPathComponent("fixture-secrets.json"))
            secretBackend = "file"
        } else {
            secrets = keychain
            secretBackend = "keychain"
        }
        if reset { secrets.wipeAll() }

        let progress = FileProgressStore(url: folders.progressFile)
        #if DEBUG
            let engine = EngineChoice.make(
                fixture: fixture, vaultDirectory: folders.support.appendingPathComponent("fake-vault"))
            if FixtureLaunch.wantsSteppedChecks() { (engine as? FakeEngine)?.checkGate.arm() }
            if FixtureLaunch.wantsMediaHeld() { (engine as? LibraryEngine)?.mediaHold.arm() }
        #else
            let engine = EngineChoice.make()
        #endif

        let holder = OidcTokenHolder(
            secrets.readJSON(OidcTokens.self, .signIn), reload: { secrets.readJSON(OidcTokens.self, .signIn) })
        let coordinator = SignInCoordinator()
        // Each closure gets its type where it is written: a ternary between two closure literals
        // infers them in this main-actor context first, and they are not Sendable then.
        var tokens: any TokenProvider = BlockingTokenProvider(
            refresher: TokenRefresher(holder: holder, persist: { _ = secrets.writeJSON($0, for: .signIn) }))
        var signIn: @Sendable (URL) async throws -> SignInResult? = { @Sendable url in
            try await coordinator.signIn(vaultURL: url)
        }
        var authenticate: @Sendable (String) async -> Bool = { @Sendable reason in
            await DeviceAuthentication.authenticate(reason: reason)
        }
        #if DEBUG
            if invented {
                tokens = BlockingTokenProvider { _ in
                    guard let token = holder.tokens?.accessToken else { throw EngineError.signedOut }
                    return token
                }
                let accessToken = libraryToken ?? "fixture-token"
                signIn = { @Sendable _ in
                    SignInResult(
                        tokens: OidcTokens(
                            accessToken: accessToken, refreshToken: "fixture-refresh",
                            expiresAt: Date().addingTimeInterval(43_200), issuer: "https://id.example.org",
                            clientId: "fixture"),
                        signedInAt: Date().addingTimeInterval(-86_400 * Double(signedInDaysAgo)), signInDays: 180)
                }
                authenticate = { @Sendable _ in true }
            }
        #endif

        let stateDir = folders.stateDir.path
        let network = NetworkWatch(start: networkKnown)
        let runs = RunController(
            engine: engine, secrets: secrets, progress: progress, tokens: tokens, stateDir: stateDir,
            software: BuildInfo.software, sourceRoot: { folders.sourceRoot.path },
            networkIsMetered: { network.isMetered })
        #if DEBUG
            self.fixture = fixture
            self.libraryToken = libraryToken
        #endif
        isFixtureRun = invented
        self.network = network
        self.folders = folders
        self.secrets = secrets
        self.progress = progress
        self.engine = engine
        self.tokenHolder = holder
        self.tokens = tokens
        self.signInCoordinator = coordinator
        self.runs = runs
        let setup = SetupModel(
            environment: SetupEnvironment(
                engine: engine, secrets: secrets, progress: progress, tokens: tokens, tokenHolder: holder,
                stateDir: stateDir, signIn: signIn, ownCopyOnClipboard: { Pasteboard.ownCopyIsCurrent }))
        self.setup = setup
        keys = KeysModel(
            engine: engine, secrets: secrets, progress: progress, tokens: tokens, stateDir: stateDir,
            authenticate: authenticate, runActive: { runs.activity != .idle })
        signalStep = SignalStep(check: {
            let outcome = await runs.check()
            // A backup in the folder, complete or being written, is Signal writing where Inkluse
            // reads: that step of setup is done.
            if let outcome, outcome.result == .ok || outcome.reason == .signalStillWriting {
                setup.signalFolderInUse()
            }
            return outcome
        })
        background = BackgroundRuns(runs: runs, readyForRuns: { progress.load()?.isComplete == true })

        runs.onRunEnded = { [weak self] outcome, _ in
            self?.afterRun(outcome)
        }
        runs.onImportStarted = { [weak self] _ in
            self?.importStarted()
        }
        network.onChange { runs.networkChanged() }
        setup.onStepDone = { [weak self] done in self?.stepDone(done) }
    }

    /// After each setup step the reminder is planned anew from it. At sign-in the notification
    /// permission is asked for, so the reminder can be shown from then on; the system answers when
    /// it does (a person at a prompt, minutes on a freshly started system), and the plan follows
    /// the answer.
    private func stepDone(_ done: SetupModel.StepDone) {
        runs.refreshStatus()
        Task { await applyNotifications() }
        if done == .signIn {
            Task {
                await askForNotifications()
                await applyNotifications()
            }
        }
    }

    /// The permission prompt, at sign-in. A fixture run asks quietly (provisional), so no system
    /// alert covers the screen; one launched as if never answered leaves it unasked.
    private func askForNotifications() async {
        #if DEBUG
            if FixtureLaunch.wantsNotificationsUnasked() {
                await notifications.refreshAllowed()
                return
            }
        #endif
        await notifications.requestAuthorization(quietly: isFixtureRun)
    }

    /// After every run: notifications from the status, the nightly task submitted again, and a
    /// sign-in the vault refused sends the person back to the server screen.
    private func afterRun(_ outcome: RunOutcome) {
        Task {
            await applyNotifications()
            if outcome.reason == .signedOut { await setup.signedOut() }
        }
        background.submitNightly()
    }

    /// An import is under way and the library has noted it: the notifications and the nightly task
    /// are planned from that status, so an app ended before the run closes (swiped away, a crash)
    /// still notifies and still gets its nightly run.
    private func importStarted() {
        Task { await applyNotifications() }
        background.submitNightly()
    }

    /// The notifications the status, the sign-in, the build and an unfinished setup call for now.
    func applyNotifications() async {
        let progress = setup.progress
        await notifications.apply(
            status: runs.status, now: Date(), buildDate: BuildInfo.buildDate, signInEndsAt: progress.signInEndsAt,
            setupStepAt: progress.unfinishedSince)
    }

    /// At every launch, by the person or by the system for a background task: an update's build
    /// replaces the old build's notice, and a phone that is set up, or whose setup was begun, gets
    /// its notifications planned.
    func launchedByAnyone() async {
        await notifications.forgetOtherBuild(BuildInfo.buildDate)
        guard let progress = self.progress.load(), progress.isComplete || progress.unfinishedSince != nil else {
            return
        }
        runs.refreshStatus()
        await applyNotifications()
    }

    /// The status screen as it stands now.
    func statusScreen(signalBackupBytes: UInt64? = nil, storageBytes: UInt64? = nil) -> StatusScreen {
        StatusScreen.make(
            status: runs.status, lastOutcome: runs.lastOutcome, signalBackupBytes: signalBackupBytes,
            storageBytes: storageBytes, signInEndsAt: setup.progress.signInEndsAt, buildDate: BuildInfo.buildDate,
            notificationsAllowed: notifications.allowed, now: Date(), calendar: .current)
    }

    /// The app is in front at home with no run active, and the state the status is in asks for a
    /// run when the app is opened (an old clock, an import that stopped): start one. It holds no
    /// continued task, which only a tap asks for, so leaving the app stops it cleanly.
    func runIfOpeningAsks() {
        guard setup.step == .home, runs.activity == .idle,
            UIApplication.shared.applicationState != .background
        else { return }
        runs.refreshStatus()
        guard statusScreen().runsOnOpen else { return }
        runs.startImport(trigger: .foreground)
    }

    /// "Set up this phone again" after this phone was marked lost, once the person said yes: the
    /// run state of the old device goes, and setup continues at the archive step under a new
    /// device key.
    func startOver() async {
        let runs = self.runs
        guard await setup.startOver(discardRunState: { runs.discardState() }) else { return }
        signalStep.again()
    }

    /// Starts an import from a tap, with a continued-processing task asked for beside it.
    func startImportFromTap(pastBreaker: Bool = false) {
        guard runs.startImport(trigger: .foreground, pastBreaker: pastBreaker) else { return }
        background.submitContinued()
    }

    /// A launch by the system for a background task erases nothing at start; the next time the
    /// app comes to the front does (`cameToFront`).
    func launch() async {
        await setup.resume(mayErase: UIApplication.shared.applicationState != .background)
        runs.refreshStatus()
        if setup.step == .home { background.submitNightly() }
        await applyNotifications()
        #if DEBUG
            DebugRoutes.start(environment: self)
        #endif
        launched = true
        runIfOpeningAsks()
    }

    /// `launch` has run: the setup step is known.
    private var launched = false

    /// The app is in front again: what a background launch left to put right is put right, the
    /// notifications follow a permission changed meanwhile, and a run starts if the status asks.
    func cameToFront() async {
        runs.refreshStatus()
        guard launched else { return }
        if setup.putRightLater { await setup.resume() }
        await applyNotifications()
        runIfOpeningAsks()
    }

    /// The app left the front: keys on screen are forgotten.
    func leftFront() {
        keys.appLeftFront()
    }

    /// A key is on screen: the window is covered whenever the app is not in front, so the app
    /// switcher's picture of it shows no key.
    var keyOnScreen: Bool { setup.showsArchiveKey || keys.revealedReadKey != nil }

    /// The display stays on exactly while an import runs with its screen in front.
    func applyIdleTimer() {
        UIApplication.shared.isIdleTimerDisabled = SchedulePolicy.keepsScreenOn(
            importing: runs.isImporting, screenVisible: screen.importScreenVisible, appActive: screen.appActive)
    }
}
