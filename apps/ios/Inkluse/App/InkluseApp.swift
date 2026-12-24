import InkluseKit
import SwiftUI
import UIKit
import UserNotifications

final class AppDelegate: NSObject, UIApplicationDelegate {
    /// The notification center holds its delegate weakly.
    private let presenter = NotificationPresenter()

    /// Background task handlers are registered before launch finishes, or the system never calls
    /// them; the notification delegate is set there too, so no notification arrives before it.
    /// Every launch, a background one too, replans the notifications, so an update's build never
    /// keeps the old build's notice.
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = presenter
        MainActor.assumeIsolated {
            let environment = AppEnvironment.shared
            environment.background.registerAtLaunch()
            Task { await environment.launchedByAnyone() }
        }
        return true
    }
}

@main
struct InkluseApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView(environment: AppEnvironment.shared)
        }
        .onChange(of: scenePhase) { _, phase in
            let environment = AppEnvironment.shared
            environment.screen.appActive = phase == .active
            environment.applyIdleTimer()
            switch phase {
            case .background:
                environment.leftFront()
                environment.background.appWentToBackground()
            case .active:
                Task { await environment.cameToFront() }
            default:
                break
            }
        }
    }
}

struct RootView: View {
    let environment: AppEnvironment
    @State private var launched = false

    private var setup: SetupModel { environment.setup }

    var body: some View {
        Group {
            if !launched {
                ProgressView()
            } else {
                switch setup.step {
                case .server: ServerScreen(environment: environment)
                case .archive: ArchiveScreen(environment: environment)
                case .signal: SignalScreen(environment: environment)
                case .home: HomeScreen(environment: environment)
                }
            }
        }
        .task {
            guard !launched else { return }
            await environment.launch()
            launched = true
            environment.screen.current = currentScreen
            environment.applyIdleTimer()
        }
        .onChange(of: currentScreen) { _, screen in
            environment.screen.current = screen
            environment.applyIdleTimer()
        }
        .onChange(of: idleTimerInputs) { _, _ in environment.applyIdleTimer() }
        // The app switcher shows a picture of the window taken as the app leaves the front.
        .overlay {
            if environment.keyOnScreen && !environment.screen.appActive { KeyCover() }
        }
    }

    private var currentScreen: ScreenState.Screen {
        switch setup.step {
        case .server: .server
        case .archive: .archive
        case .signal: .signal
        case .home: .importStatus
        }
    }

    /// Everything the idle timer depends on, so any change re-applies it.
    private var idleTimerInputs: String {
        "\(environment.runs.isImporting)-\(environment.screen.importScreenVisible)-\(environment.screen.appActive)"
    }
}

/// What the window shows instead of a key while the app is not in front.
private struct KeyCover: View {
    var body: some View {
        ZStack {
            Rectangle().fill(.background)
            Label("Inkluse", systemImage: "lock.fill")
                .font(.title2)
                .foregroundStyle(.secondary)
        }
        .ignoresSafeArea()
        .accessibilityIdentifier("key-cover")
    }
}
