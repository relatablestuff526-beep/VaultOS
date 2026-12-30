import SwiftUI
import SwiftData

@main
public struct VaultOSApp: App {
    @StateObject private var session = VaultSessionManager()
    @StateObject private var settings = AppSettingsStore.shared
    @Environment(\.scenePhase) private var scenePhase

    private let modelContainer: ModelContainer

    public init() {
        let schema = Schema(versionedSchema: VaultOSSchemaV1.self)
        let config = ModelConfiguration(schema: schema, isStoredInMemoryOnly: false)
        do {
            self.modelContainer = try ModelContainer(
                for: schema,
                migrationPlan: VaultOSMigrationPlan.self,
                configurations: [config]
            )
            // Apply iOS complete file protection to the SwiftData store directory
            let storeURL = config.url
            try? FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.complete],
                ofItemAtPath: storeURL.deletingLastPathComponent().path
            )
        } catch {
            fatalError("Failed to initialize VaultOS encrypted ModelContainer: \(error)")
        }
    }

    public var body: some Scene {
        WindowGroup {
            ZStack {
                if !session.isSetupComplete {
                    OnboardingView(session: session, settings: settings)
                } else if !session.isUnlocked {
                    LockScreenView(session: session, settings: settings)
                } else {
                    MainShellView(session: session, settings: settings)
                }

                if session.isPrivacyCurtainVisible && session.isUnlocked {
                    PrivacyCurtainOverlay()
                }
            }
            .preferredColorScheme(settings.themeMode.colorScheme)
            .tint(settings.accentColor)
            .onAppear {
                session.autoLockIntervalSeconds = TimeInterval(settings.autoLockSeconds)
            }
            .onChange(of: settings.autoLockSeconds) { _, newValue in
                session.autoLockIntervalSeconds = TimeInterval(newValue)
            }
            .onChange(of: scenePhase) { _, newPhase in
                session.handleScenePhase(newPhase, lockOnBackground: settings.lockOnBackground)
            }
        }
        .modelContainer(modelContainer)
    }
}
