import SwiftUI
import SwiftData

public enum VaultModuleRoute: String, CaseIterable, Identifiable, Hashable {
    case commandCenter = "Command Center"
    case secureVault = "Secure Vault"
    case authenticator = "Authenticator"
    case passwordGenerator = "Password Generator"
    case cryptoLab = "Cryptography Lab"
    case fileFortress = "File Fortress"
    case securityCenter = "Security Center"
    case identityLab = "Identity Lab"
    case privacyToolkit = "Privacy Toolkit"
    case secureWorkspace = "Secure Workspace"
    case devToolkit = "Developer Toolkit"
    case backupRecovery = "Backup & Recovery"
    case settings = "Settings"

    public var id: String { rawValue }

    public var subtitle: String {
        switch self {
        case .commandCenter: return "Live security dashboard & quick actions"
        case .secureVault: return "Multi-vault encrypted passwords & records"
        case .authenticator: return "Local RFC 6238 TOTP & RFC 4226 HOTP"
        case .passwordGenerator: return "CSPRNG passwords, passphrases & tokens"
        case .cryptoLab: return "SHA-2/SHA-3, AES-GCM, HMAC, KDF & signatures"
        case .fileFortress: return "Encrypted files, archives & integrity checks"
        case .securityCenter: return "Real local vault auditing & remediation"
        case .identityLab: return "Identities, Vision OCR scanner, PDF & emergency card"
        case .privacyToolkit: return "EXIF/PDF stripping, link inspector & checklist"
        case .secureWorkspace: return "Encrypted notes, journal, tasks & recovery plans"
        case .devToolkit: return "JSON, XML, JWT, PEM/X.509, QR & diff tools"
        case .backupRecovery: return "Versioned encrypted backups & recovery key"
        case .settings: return "Themes, auto-lock, biometrics, PIN & diagnostics"
        }
    }

    public var icon: String {
        switch self {
        case .commandCenter: return "gauge.with.dots.needle.67percent"
        case .secureVault: return "lock.shield.fill"
        case .authenticator: return "qrcode.viewfinder"
        case .passwordGenerator: return "wand.and.stars"
        case .cryptoLab: return "cpu.fill"
        case .fileFortress: return "folder.badge.gearshape"
        case .securityCenter: return "checkmark.shield.fill"
        case .identityLab: return "person.text.rectangle.fill"
        case .privacyToolkit: return "hand.raised.shield.fill"
        case .secureWorkspace: return "note.text"
        case .devToolkit: return "terminal.fill"
        case .backupRecovery: return "externaldrive.badge.checkmark"
        case .settings: return "gearshape.fill"
        }
    }
}

public enum PrimaryTab: Hashable {
    case command
    case vault
    case authenticator
    case files
    case modules
}

public struct MainShellView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext

    @State private var selectedTab: PrimaryTab = .command
    @State private var activeSheetModule: VaultModuleRoute?
    @State private var showGlobalSearch: Bool = false

    public var body: some View {
        ZStack(alignment: .bottom) {
            TabView(selection: $selectedTab) {
                NavigationStack {
                    CommandCenterView(
                        session: session,
                        settings: settings,
                        onOpenModule: { route in navigate(to: route) },
                        onOpenSearch: { showGlobalSearch = true }
                    )
                }
                .tabItem { Label("Command", systemImage: "gauge.with.dots.needle.67percent") }
                .tag(PrimaryTab.command)

                NavigationStack {
                    SecureVaultView(session: session, settings: settings)
                }
                .tabItem { Label("Vault", systemImage: "lock.shield.fill") }
                .tag(PrimaryTab.vault)

                NavigationStack {
                    AuthenticatorView(session: session, settings: settings)
                }
                .tabItem { Label("Auth", systemImage: "qrcode.viewfinder") }
                .tag(PrimaryTab.authenticator)

                NavigationStack {
                    FileFortressView(session: session, settings: settings)
                }
                .tabItem { Label("Fortress", systemImage: "folder.fill") }
                .tag(PrimaryTab.files)

                NavigationStack {
                    ModulesDirectoryView(session: session, settings: settings)
                }
                .tabItem { Label("Modules", systemImage: "square.grid.2x2.fill") }
                .tag(PrimaryTab.modules)
            }
            .tint(settings.accentColor)

            if let toast = session.lastClipboardCopyMessage {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(settings.accentColor)
                    Text(toast)
                        .font(.caption.weight(.medium))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(.ultraThinMaterial, in: Capsule())
                .padding(.bottom, 64)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .sheet(isPresented: $showGlobalSearch) {
            NavigationStack {
                GlobalSearchView(session: session, settings: settings)
            }
        }
        .sheet(item: $activeSheetModule) { route in
            NavigationStack {
                moduleDestination(route)
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            Button("Close") { activeSheetModule = nil }
                        }
                    }
            }
        }
        .onAppear {
            let repo = VaultRepository(context: modelContext, session: session)
            _ = try? repo.ensureDefaultVault()
            repo.syncWidgetSnapshot()
        }
    }

    private func navigate(to route: VaultModuleRoute) {
        switch route {
        case .commandCenter: selectedTab = .command
        case .secureVault: selectedTab = .vault
        case .authenticator: selectedTab = .authenticator
        case .fileFortress: selectedTab = .files
        default: activeSheetModule = route
        }
    }

    @ViewBuilder
    public func moduleDestination(_ route: VaultModuleRoute) -> some View {
        switch route {
        case .commandCenter:
            CommandCenterView(session: session, settings: settings, onOpenModule: navigate, onOpenSearch: { showGlobalSearch = true })
        case .secureVault:
            SecureVaultView(session: session, settings: settings)
        case .authenticator:
            AuthenticatorView(session: session, settings: settings)
        case .passwordGenerator:
            PasswordGeneratorView(session: session, settings: settings)
        case .cryptoLab:
            CryptoLabView(session: session, settings: settings)
        case .fileFortress:
            FileFortressView(session: session, settings: settings)
        case .securityCenter:
            SecurityCenterView(session: session, settings: settings)
        case .identityLab:
            IdentityLabView(session: session, settings: settings)
        case .privacyToolkit:
            PrivacyToolkitView(session: session, settings: settings)
        case .secureWorkspace:
            SecureWorkspaceView(session: session, settings: settings)
        case .devToolkit:
            DevToolkitView(session: session, settings: settings)
        case .backupRecovery:
            BackupRecoveryView(session: session, settings: settings)
        case .settings:
            SettingsView(session: session, settings: settings)
        }
    }
}

public struct ModulesDirectoryView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore

    private let hubModules: [VaultModuleRoute] = [
        .passwordGenerator,
        .cryptoLab,
        .securityCenter,
        .identityLab,
        .privacyToolkit,
        .secureWorkspace,
        .devToolkit,
        .backupRecovery,
        .settings
    ]

    public var body: some View {
        List {
            Section("Security & Productivity Suites") {
                ForEach(hubModules) { route in
                    NavigationLink(value: route) {
                        HStack(spacing: 14) {
                            Image(systemName: route.icon)
                                .font(.title3)
                                .foregroundStyle(settings.accentColor)
                                .frame(width: 36, height: 36)
                                .background(settings.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(route.rawValue)
                                    .font(.headline)
                                Text(route.subtitle)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                    .accessibilityIdentifier("module_row_\(route.rawValue)")
                }
            }
        }
        .navigationTitle("All Modules")
        .navigationDestination(for: VaultModuleRoute.self) { route in
            switch route {
            case .passwordGenerator: PasswordGeneratorView(session: session, settings: settings)
            case .cryptoLab: CryptoLabView(session: session, settings: settings)
            case .securityCenter: SecurityCenterView(session: session, settings: settings)
            case .identityLab: IdentityLabView(session: session, settings: settings)
            case .privacyToolkit: PrivacyToolkitView(session: session, settings: settings)
            case .secureWorkspace: SecureWorkspaceView(session: session, settings: settings)
            case .devToolkit: DevToolkitView(session: session, settings: settings)
            case .backupRecovery: BackupRecoveryView(session: session, settings: settings)
            case .settings: SettingsView(session: session, settings: settings)
            default: EmptyView()
            }
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    session.lock()
                    Haptics.impact(.medium)
                } label: {
                    Label("Lock", systemImage: "lock.fill")
                }
            }
        }
    }
}
