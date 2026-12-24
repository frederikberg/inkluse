#if DEBUG

    import Foundation
    import InkluseKit
    import UIKit

    /// The debug bridge's routes. Each one calls the code the screens call, so a walk through the
    /// bridge exercises the real flows: the setup steps, the paste handler of the field on screen,
    /// the run controller, the background handlers.
    @MainActor
    enum DebugRoutes {
        private static var bridge: DebugBridge?
        private static var lastStandIn: StandInTask?
        private static let history = RunHistory()
        /// Archive key text → anchor: the library derives an anchor in seconds, and `/state` is
        /// read often.
        private static var anchors: [String: String] = [:]

        static func start(environment env: AppEnvironment) {
            guard bridge == nil else { return }
            let previous = env.runs.onRunEnded
            env.runs.onRunEnded = { outcome, trigger in
                history.append(kind: trigger?.rawValue ?? "check", outcome: outcome)
                previous?(outcome, trigger)
            }
            var router = DebugRouter()
            let read: @Sendable (@escaping @MainActor @Sendable () -> DebugJSON) -> DebugRouter.Handler = { body in
                { _ in .json(onMain(body)) }
            }

            router.register("GET", "/health") { _ in .json(["status": "ok"]) }
            router.register("GET", "/logs") { request in
                let level = request.query["level"].flatMap(DebugLogBuffer.Level.init(rawValue:)) ?? .debug
                let limit = request.query["limit"].flatMap(Int.init) ?? 200
                return .encoding(DebugLogBuffer.shared.snapshot(minimumLevel: level, limit: limit))
            }
            router.register("GET", "/state", handler: read { state(env) })
            router.register(
                "GET", "/screen/current",
                handler: read {
                    [
                        "screen": .string(env.screen.current.rawValue),
                        "importVisible": .bool(env.screen.importScreenVisible),
                        "fixture": .text(env.fixture?.name),
                        "library": .bool(env.libraryToken != nil),
                        "pasteField": .bool(env.screen.pasteHandler != nil),
                    ]
                })
            router.register("GET", "/import/state", handler: read { importState(env) })
            // Every run that has ended since launch, in order: the record a walk reads instead of
            // sampling `lastOutcome`.
            router.register("GET", "/runs/history", handler: read { history.json })
            // With stepped checks (`-InkluseFixtureStepped YES`): lets the next check run and
            // answers with the history once it has ended.
            router.register("POST", "/checks/step") { _ in .json(onMainAsync { await stepCheck(env) }) }
            // With stepped checks: an import stays active at a fixed step until this releases it;
            // answers once no run is active.
            router.register("POST", "/import/release") { _ in .json(onMainAsync { await releaseImport(env) }) }
            // The status screen's lines and sentence as the person sees them.
            router.register("GET", "/status/screen", handler: read { statusScreen(env) })
            router.register(
                "GET", "/status",
                handler: read {
                    env.runs.refreshStatus()
                    return env.runs.status.debugJSON
                })
            router.register(
                "GET", "/folder",
                handler: read {
                    .object(env.folders.documentsFacts().mapValues { .string($0) })
                })
            // The fake's fixed keys, so a walk never repeats their text: the existing archive's,
            // and a well-formed key of no archive. Fixture mode only.
            router.register(
                "GET", "/fixture/keys",
                handler: read {
                    guard env.fixture != nil else { return ["error": "not a fixture run"] }
                    return [
                        "existing": .string(FakeEngine.existingArchiveKey),
                        "foreign": .string(FakeEngine.foreignArchiveKey),
                        "invite": .string(FakeScript.sampleInviteCode),
                    ]
                })
            router.register(
                "GET", "/keys/state",
                handler: read {
                    [
                        "revealed": .bool(env.keys.revealedReadKey != nil),
                        "authenticationRequests": .number(Double(env.keys.authenticationRequests)),
                        "authenticationsGranted": .number(Double(env.keys.authenticationsGranted)),
                        "done": .text(env.keys.done), "message": .text(env.keys.message),
                        "offersNewGeneration": .bool(env.keys.offersNewGeneration),
                        "pendingAnswer": .text(env.keys.pendingAnswer.map { "\($0.action):\($0.device.id)" }),
                    ]
                })
            router.register(
                "GET", "/pasteboard/last-copy",
                handler: read {
                    guard let copy = Pasteboard.lastCopy else { return ["copied": false] }
                    return [
                        "copied": true, "localOnly": .bool(copy.localOnly),
                        "expiresInSeconds": .number(copy.expiresAt.timeIntervalSince(copy.at)),
                    ]
                })
            router.register("GET", "/background/last", handler: read { backgroundRecord(env) })
            router.register("GET", "/notifications/pending") { _ in
                .json(onMainAsync { notificationsJSON(await env.notifications.pending()) })
            }
            router.register("GET", "/notifications/delivered") { _ in
                .json(onMainAsync { notificationsJSON(await env.notifications.delivered()) })
            }
            // When permission was asked for and how long the system took to answer.
            router.register(
                "GET", "/notifications/authorization",
                handler: read {
                    [
                        "askedAt": .date(env.notifications.authorizationAskedAt),
                        "answeredAfterSeconds": env.notifications.authorizationSeconds.map { .number($0) } ?? .null,
                        "allowed": .bool(env.notifications.allowed), "undecided": .bool(env.notifications.undecided),
                    ]
                })
            // What the network watch answers, and an answer played as the system's: the network
            // turning metered or not (`?metered=true|false`).
            router.register("GET", "/network", handler: read { networkJSON(env) })
            router.register("POST", "/network") { request in
                let metered = request.query["metered"] == "true"
                return .json(
                    onMainAsync {
                        env.network.set(metered: metered)
                        // The change reaches the run controller on a task of its own.
                        try? await Task.sleep(for: .milliseconds(300))
                        return networkJSON(env)
                    })
            }
            router.register("POST", "/paste") { request in
                let text = String(decoding: request.body, as: UTF8.self)
                return .json(
                    onMainAsync {
                        guard let handler = env.screen.pasteHandler else { return ["accepted": false, "field": false] }
                        let accepted = await handler(text)
                        return [
                            "accepted": .bool(accepted), "field": true,
                            "message": .text(env.setup.message ?? env.keys.message),
                        ]
                    })
            }
            router.register("POST", "/action") { request in
                let name = request.query["name"] ?? ""
                return .json(onMainAsync { await action(name, query: request.query, env: env) })
            }
            // `inFront=false` plays the expiration as if the app were not in front.
            router.register("POST", "/background/continued") { request in
                let after = request.query["expireAfter"].flatMap(Double.init) ?? 2
                let inFront = request.query["inFront"] != "false"
                return .json(onMainAsync { await playContinued(env, expireAfter: after, inFront: inFront) })
            }
            router.register("POST", "/background/nightly") { request in
                let after = request.query["expireAfter"].flatMap(Double.init)
                let inFront = request.query["inFront"] != "false"
                return .json(onMainAsync { await playNightly(env, expireAfter: after, inFront: inFront) })
            }
            // The licence screen's facts: what it names and the notices the build carries.
            router.register(
                "GET", "/about",
                handler: read {
                    let notices = AboutScreen.loadNotices()
                    return [
                        "licence": .string(AppLicence.identifier), "source": .string(AppLicence.source.absoluteString),
                        "notices": notices.map { .number(Double($0.packages.count)) } ?? .null,
                        "showing": .bool(env.screen.showingAbout),
                    ]
                })
            router.register("GET", "/routes") { [router] _ in .json(.array(router.registeredRoutes.map { .string($0) }))
            }

            let bridge = DebugBridge(router: router)
            bridge.start()
            self.bridge = bridge
        }

        // MARK: Reports

        private static func state(_ env: AppEnvironment) -> DebugJSON {
            let setup = env.setup
            let progress = setup.progress
            var secrets: [String: DebugJSON] = [:]
            for item in SecretItem.allCases { secrets[item.rawValue] = .bool(env.secrets.read(item) != nil) }
            // Fixture keys are invented, so reporting the interim key leaks nothing; outside fixture
            // mode the bridge never touches a key.
            var interimAnchor: DebugJSON = .null
            var interimText: DebugJSON = .null
            if env.isFixtureRun, let key = env.secrets.readString(.interimArchiveKey) {
                if anchors[key] == nil { anchors[key] = try? env.engine.parseArchiveKey(key).anchor }
                interimAnchor = .text(anchors[key])
                interimText = .string(key)
            }
            return [
                "fixture": .text(env.fixture?.name), "library": .bool(env.libraryToken != nil),
                "secretBackend": .string(env.secretBackend), "buildDate": .date(BuildInfo.buildDate),
                "step": .string(String(describing: setup.step)), "archivePhase": .string(phaseName(setup)),
                "busy": .bool(setup.busy), "message": .text(setup.message),
                "inviteCode": .bool(!setup.inviteCode.isEmpty),
                "deviceId": .text(setup.deviceId), "interimKeyAnchor": interimAnchor, "interimKeyText": interimText,
                "progress": [
                    "vaultURL": .text(progress.vaultURL), "choice": .text(progress.choice?.rawValue),
                    "keyConfirmed": .bool(progress.keyConfirmed), "previousDeviceId": .text(progress.previousDeviceId),
                    "enrolledAnchor": .text(progress.enrolled?.anchor),
                    "enrolledDevice": .text(progress.enrolled?.deviceId),
                    "generation": progress.enrolled.map { .number(Double($0.generation)) } ?? .null,
                    "firstImportStarted": .bool(progress.firstImportStarted),
                    "unfinishedSince": .date(progress.unfinishedSince),
                    "signedInAt": .date(progress.signedInAt), "signInEndsAt": .date(progress.signInEndsAt),
                ],
                "secrets": .object(secrets),
                "keychainLastFailure": KeychainSecretStore.lastFailure.map { .number(Double($0)) } ?? .null,
                "signal": signalJSON(env.signalStep),
                "keyOnScreen": .bool(env.keyOnScreen),
                "putRightLater": .bool(setup.putRightLater),
                "checkWaiting": .bool((env.engine as? FakeEngine)?.checkGate.checkIsWaiting ?? false),
                "stateFiles": .array(
                    ((try? FileManager.default.contentsOfDirectory(atPath: env.folders.stateDir.path)) ?? []).sorted()
                        .map { .string($0) }),
            ]
        }

        /// The Signal step's live line as the screen draws it.
        private static func signalJSON(_ signal: SignalStep) -> DebugJSON {
            [
                "text": .text(signal.line.map { _ in signal.text }), "attempt": .number(Double(signal.attempt)),
                "stoppedOnFailure": .bool(signal.stoppedOnFailure),
                "offersAnotherRecoveryKey": .bool(signal.offersAnotherRecoveryKey),
                "diagnostic": .bool(signal.diagnostic != nil),
                "recoveryKeyFailed": .bool(signal.recoveryKeyFailed),
                "firstLookRoom": firstLookRoom(signal.line),
            ]
        }

        /// The first look's line on the room at the server: its text and whether it is short.
        private static func firstLookRoom(_ line: SignalLine?) -> DebugJSON {
            guard case .firstLook(let look)? = line, let room = FirstLookText.room(look) else { return .null }
            return ["text": .string(room.text), "short": .bool(room.short)]
        }

        private static func phaseName(_ setup: SetupModel) -> String {
            switch setup.archivePhase {
            case .loading: "loading"
            case .choose(let found): "choose:\(found.count)"
            case .lookupFailed: "lookupFailed"
            case .confirmAnother: "confirmAnother"
            case .newKey: "newKey"
            case .pasteKey: "pasteKey"
            case .devices(let state): "devices:\(setup.reviewHeadline(state))"
            }
        }

        private static func networkJSON(_ env: AppEnvironment) -> DebugJSON {
            [
                "known": .bool(env.network.isKnown), "metered": .bool(env.network.isMetered),
                "mediaOnMobileData": .bool(env.setup.progress.mediaOnMobileData),
                "restartsForNetwork": .number(Double(env.runs.restartsForNetwork)),
            ]
        }

        private static func importState(_ env: AppEnvironment) -> DebugJSON {
            var progress: DebugJSON = .null
            if case .importing(_, let current) = env.runs.activity, let current {
                progress = ["fraction": .number(current.fraction), "line": .string(ProgressText.line(current))]
            }
            let screen = env.statusScreen()
            return [
                "activity": .string(String(describing: env.runs.activity).components(separatedBy: "(").first ?? ""),
                "importing": .bool(env.runs.isImporting), "importScreenVisible": .bool(env.screen.importScreenVisible),
                "appActive": .bool(env.screen.appActive),
                "idleTimerDisabled": .bool(UIApplication.shared.isIdleTimerDisabled),
                "progress": progress,
                "lastResult": .text(env.runs.lastOutcome?.result.rawValue),
                "lastReason": .text(env.runs.lastOutcome?.reason?.rawValue),
                "lastCancelSeconds": env.runs.lastCancelSeconds.map { .number($0) } ?? .null,
                "state": .string(screen.shown.state.rawValue), "sentence": .text(screen.sentence),
                "buttons": .array(screen.buttons.map { .string($0.rawValue) }),
                "continuedAttached": .bool(env.background.continued != nil),
                "nightlyAttached": .bool(env.background.nightly != nil),
                "restartsForNetwork": .number(Double(env.runs.restartsForNetwork)),
                "nightlySubmittedFor": .date(env.background.nightlySubmitted),
                "submitError": .text(env.background.lastSubmitError),
                "heldAtMedia": .bool((env.engine as? LibraryEngine)?.mediaHold.isHolding ?? false),
            ]
        }

        /// What the status screen shows: its lines, the state with its sentence and buttons, the
        /// app's states below it, and whether opening the app starts a run.
        private static func statusScreen(_ env: AppEnvironment) -> DebugJSON {
            let screen = env.statusScreen(
                signalBackupBytes: AppFolders.size(of: env.folders.sourceRoot),
                storageBytes: AppFolders.size(of: env.folders.stateDir))
            func notice(_ notice: StatusScreen.Notice) -> DebugJSON {
                [
                    "state": .string(notice.state.rawValue), "sentence": .text(notice.sentence),
                    "buttons": .array(notice.buttons.map { .string($0.rawValue) }),
                ]
            }
            return [
                "lines": .array(screen.lines.map { ["label": .string($0.label), "value": .string($0.value)] }),
                "state": .string(screen.shown.state.rawValue), "sentence": .text(screen.sentence),
                "buttons": .array(screen.buttons.map { .string($0.rawValue) }),
                "shown": notice(screen.shown), "below": .array(screen.below.map(notice)),
                "runsOnOpen": .bool(screen.runsOnOpen),
                "diagnostic": .bool(env.runs.diagnostic != nil),
            ]
        }

        private static func notificationsJSON(_ list: [NotificationScheduler.Pending]) -> DebugJSON {
            .array(
                list.map {
                    [
                        "id": .string($0.id), "fireAt": .date($0.fireAt), "title": .string($0.title),
                        "body": .string($0.body),
                    ]
                })
        }

        private static func backgroundRecord(_ env: AppEnvironment) -> DebugJSON {
            guard let record = env.background.lastRecord else { return .null }
            return [
                "kind": .string(record.kind), "started": .bool(record.started), "expired": .bool(record.expired),
                "completedSuccess": record.completedSuccess.map { .bool($0) } ?? .null,
                "cancelSeconds": record.cancelSeconds.map { .number($0) } ?? .null, "result": .text(record.result),
                "keptInFront": .bool(record.keptInFront),
            ]
        }

        // MARK: Acts, as the buttons do them

        private static func action(_ name: String, query: [String: String], env: AppEnvironment) async -> DebugJSON {
            let setup = env.setup
            switch name {
            case "signIn":
                if let address = query["address"] { setup.addressText = address }
                await setup.signIn()
            case "create": await setup.chooseCreate()
            case "confirmAnother": await setup.confirmCreateAnother()
            case "existing":
                // Without an anchor: the archive the screen leads with, as its first button does.
                var anchor = query["anchor"]
                if anchor == nil, case .choose(let found) = setup.archivePhase { anchor = found.first?.anchor }
                await setup.chooseExisting(anchor: anchor)
            case "back": await setup.backToChoice()
            case "retryArchives": await setup.retryLoadingArchives()
            case "answer":
                guard let device = query["device"],
                    let answer = query["answer"].flatMap(SetupModel.DeviceAnswer.init(rawValue:))
                else { return ["error": "device and answer needed"] }
                setup.answers[device] = answer
            case "enrol": await setup.enrol()
            case "startImport":
                setup.startFirstImport()
                env.startImportFromTap()
            case "continueImport", "archiveNow": env.startImportFromTap()
            case "setMobileData":
                env.setup.setMediaOnMobileData(query["on"] == "true")
                env.runs.networkChanged()
            case "turnOnNotifications":
                await env.notifications.turnOn(quietly: true)
                await env.applyNotifications()
            // What coming to the front does, without leaving it first.
            case "cameToFront": await env.cameToFront()
            case "importAnyway": env.startImportFromTap(pastBreaker: true)
            case "cancelRun": env.runs.cancel()
            case "waitIdle": _ = await env.runs.waitUntilIdle()
            case "openKeys":
                env.screen.keysAct = query["act"]
                env.screen.showingKeys = true
            case "closeKeys": env.screen.showingKeys = false
            case "openHelp": env.screen.showingHelp = true
            case "closeHelp":
                env.screen.showingAbout = false
                env.screen.showingHelp = false
            case "openAbout":
                env.screen.showingHelp = true
                env.screen.showingAbout = true
            // What the person types into the invite field.
            case "invite": setup.inviteCode = query["code"] ?? ""
            case "revealReadKey": await env.keys.revealReadKey()
            case "copyReadKey":
                guard let key = env.keys.revealedReadKey else { return ["error": "read key not shown"] }
                Pasteboard.copySecret(key)
            case "copyArchiveKey":
                guard case .newKey(let key) = setup.archivePhase else { return ["error": "no new key on screen"] }
                Pasteboard.copySecret(key)
            case "background": env.background.appWentToBackground()
            // What the app does as it leaves the front, without leaving it.
            case "leftFront": env.leftFront()
            case "checkAgain": env.signalStep.again()
            case "resume": await setup.resume()
            // As the button does without the dialog's yes: nothing happens.
            case "startOver": await env.startOver()
            // The dialog's yes.
            case "confirmStartOver":
                setup.confirmStartOver()
                await env.startOver()
            default:
                return ["error": .string("no action \(name)")]
            }
            return state(env)
        }

        private static func stepCheck(_ env: AppEnvironment) async -> DebugJSON {
            guard let gate = (env.engine as? FakeEngine)?.checkGate, gate.isArmed else {
                return ["error": "checks are not stepped in this launch"]
            }
            let wanted = history.count + 1
            gate.release()
            await history.wait(forCount: wanted)
            return history.json
        }

        private static func releaseImport(_ env: AppEnvironment) async -> DebugJSON {
            if let gate = (env.engine as? FakeEngine)?.checkGate, gate.isArmed {
                gate.releaseImport()
            } else if let hold = (env.engine as? LibraryEngine)?.mediaHold, hold.isArmed {
                hold.release()
            } else {
                return ["error": "runs are not held in this launch"]
            }
            _ = await env.runs.waitUntilIdle()
            return importState(env)
        }

        // MARK: Background handlers, called directly

        /// Plays the system's continued task on the run in progress: attaches the handler, lets it
        /// run, then expires it the way the system does when resources run out or the person stops
        /// it.
        /// In front, the run goes on past the expiration and the play answers once the task is
        /// finished; out of the front, it answers once the run has stopped.
        private static func playContinued(_ env: AppEnvironment, expireAfter: Double, inFront: Bool) async
            -> DebugJSON
        {
            let task = StandInTask()
            lastStandIn = task
            env.background.handleContinued(task)
            try? await Task.sleep(for: .seconds(expireAfter))
            let expiredAt = Date()
            await expire(task, env: env, inFront: inFront)
            if !inFront { _ = await env.runs.waitUntilIdle() }
            return await settle(task, env: env, since: expiredAt)
        }

        /// Plays the nightly task: the handler starts a run; with `expireAfter`, the system ends it.
        private static func playNightly(_ env: AppEnvironment, expireAfter: Double?, inFront: Bool) async
            -> DebugJSON
        {
            let task = StandInTask()
            lastStandIn = task
            env.background.handleNightly(task)
            var expiredAt: Date?
            if let expireAfter {
                try? await Task.sleep(for: .seconds(expireAfter))
                expiredAt = Date()
                await expire(task, env: env, inFront: inFront)
            }
            let since = expiredAt ?? Date()
            // The handler starts its run on a task of its own; its completion is what ends the play.
            return await settle(task, env: env, since: since, seconds: 900)
        }

        /// The system's expiration, with the app taken as in front or not while the handler runs.
        private static func expire(_ task: StandInTask, env: AppEnvironment, inFront: Bool) async {
            let actual = env.background.appIsActive
            if !inFront { env.background.appIsActive = { false } }
            task.expire()
            // The handler hops to the main actor on a task of its own.
            try? await Task.sleep(for: .milliseconds(200))
            env.background.appIsActive = actual
        }

        private static func settle(_ task: StandInTask, env: AppEnvironment, since: Date, seconds: Double = 5) async
            -> DebugJSON
        {
            let deadline = Date().addingTimeInterval(seconds)
            while task.completed == nil, Date() < deadline { try? await Task.sleep(for: .milliseconds(100)) }
            return [
                "completed": task.completed.map { .bool($0) } ?? .null,
                "secondsToComplete": .number(Date().timeIntervalSince(since)),
                "progressReports": .number(Double(task.reports)),
                "record": backgroundRecord(env),
                "status": env.runs.status.debugJSON,
            ]
        }
    }

    /// What each ended run found, in order, and whoever waits for the next one.
    @MainActor
    private final class RunHistory {
        private struct Waiter {
            let count: Int
            let continuation: CheckedContinuation<Void, Never>
        }

        private var entries: [DebugJSON] = []
        private var waiters: [Waiter] = []

        var count: Int { entries.count }
        var json: DebugJSON { .array(entries) }

        func append(kind: String, outcome: RunOutcome) {
            entries.append([
                "kind": .string(kind), "result": .string(outcome.result.rawValue),
                "reason": .text(outcome.reason?.rawValue),
            ])
            let ready = waiters.filter { $0.count <= entries.count }
            waiters.removeAll { $0.count <= entries.count }
            for waiter in ready { waiter.continuation.resume() }
        }

        func wait(forCount count: Int) async {
            if entries.count >= count { return }
            await withCheckedContinuation { waiters.append(Waiter(count: count, continuation: $0)) }
        }
    }

    /// Runs `body` on the main actor and waits for it; the bridge answers on its own queue.
    private func onMain(_ body: @escaping @MainActor @Sendable () -> DebugJSON) -> DebugJSON {
        DispatchQueue.main.sync { MainActor.assumeIsolated { body() } }
    }

    private func onMainAsync(_ body: @escaping @MainActor @Sendable () async -> DebugJSON) -> DebugJSON {
        let semaphore = DispatchSemaphore(value: 0)
        let box = Box()
        Task { @MainActor in
            box.value = await body()
            semaphore.signal()
        }
        semaphore.wait()
        return box.value
    }

    private final class Box: @unchecked Sendable {
        var value: DebugJSON = .null
    }

#endif
