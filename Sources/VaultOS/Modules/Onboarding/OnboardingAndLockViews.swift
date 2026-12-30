import SwiftUI

public struct OnboardingView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore

    @State private var step: Int = 0
    @State private var masterPassword: String = ""
    @State private var confirmPassword: String = ""
    @State private var recoveryKey: String = ""
    @State private var confirmedRecoverySaved: Bool = false
    @State private var enableBiometrics: Bool = false
    @State private var errorMessage: String?

    private var analysis: PasswordAnalysis {
        PasswordEngine.analyze(masterPassword)
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 24) {
                    VStack(spacing: 10) {
                        Image(systemName: "lock.shield.fill")
                            .font(.system(size: 54))
                            .foregroundStyle(settings.accentColor)
                            .padding(20)
                            .background(settings.accentColor.opacity(0.14), in: Circle())
                        Text("VaultOS")
                            .font(.largeTitle.weight(.bold))
                        Text("Local-First iOS Security & Encryption Workstation")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .padding(.top, 20)

                    if step == 0 {
                        welcomeStep
                    } else if step == 1 {
                        masterPasswordStep
                    } else {
                        recoveryKeyStep
                    }
                }
                .padding()
            }
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private var welcomeStep: some View {
        VStack(spacing: 16) {
            VaultCard {
                VStack(alignment: .leading, spacing: 12) {
                    featureRow(icon: "key.fill", title: "Master-Key Encryption", desc: "PBKDF2-HMAC-SHA256 + HKDF + AES-256-GCM protects a random Data Encryption Key.")
                    featureRow(icon: "wifi.slash", title: "Zero API Keys & Offline-First", desc: "No mandatory cloud accounts, no remote servers, and no external API tokens.")
                    featureRow(icon: "shield.lefthalf.filled", title: "13 Integrated Security Modules", desc: "Vault, Authenticator, Generator, Crypto Lab, File Fortress, Security Center, Identity, Privacy, Workspace, Dev Toolkit & Backups.")
                }
            }

            Button {
                withAnimation { step = 1 }
            } label: {
                Text("Create Encrypted Vault")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
            }
            .buttonStyle(.borderedProminent)
            .tint(settings.accentColor)
            .accessibilityIdentifier("onboarding_begin_button")
        }
    }

    private var masterPasswordStep: some View {
        VStack(spacing: 16) {
            VaultCard {
                VStack(alignment: .leading, spacing: 14) {
                    Text("Set Your Master Password")
                        .font(.headline)
                    Text("Your master password derives the Key-Encryption Key locally on this iPhone. Minimum 10 characters.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    SecureField("Master Password", text: $masterPassword)
                        .textFieldStyle(.roundedBorder)
                        .textContentType(.newPassword)
                        .accessibilityIdentifier("onboarding_master_password")

                    SecureField("Confirm Master Password", text: $confirmPassword)
                        .textFieldStyle(.roundedBorder)
                        .textContentType(.newPassword)
                        .accessibilityIdentifier("onboarding_confirm_password")

                    if !masterPassword.isEmpty {
                        StrengthMeterBar(analysis: analysis)
                    }

                    if BiometricAuthService.shared.isBiometricAvailable {
                        Toggle("Enable \(BiometricAuthService.shared.availableBiometricType().rawValue) Unlock", isOn: $enableBiometrics)
                            .tint(settings.accentColor)
                    }

                    if let errorMessage {
                        Text(errorMessage)
                            .font(.caption)
                            .foregroundStyle(VaultPalette.critical)
                    }
                }
            }

            Button {
                createMasterVault()
            } label: {
                Text("Initialize Cryptographic Keys")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
            }
            .buttonStyle(.borderedProminent)
            .tint(settings.accentColor)
            .disabled(masterPassword.count < 10 || masterPassword != confirmPassword)
            .accessibilityIdentifier("onboarding_create_button")
        }
    }

    private var recoveryKeyStep: some View {
        VStack(spacing: 16) {
            VaultCard {
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(VaultPalette.medium)
                        Text("Save Your Offline Recovery Key")
                            .font(.headline)
                    }
                    Text("VaultOS has no company server to reset your password. If you lose both your master password and this recovery key, encrypted data cannot be recovered.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Text(recoveryKey)
                        .font(.footnote.monospaced().weight(.semibold))
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                        .textSelection(.enabled)

                    Button {
                        session.copySensitive(recoveryKey, label: "Recovery Key", expireAfterSeconds: 90)
                        Haptics.notify(.success)
                    } label: {
                        Label("Copy Recovery Key", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)

                    Toggle("I have securely recorded my Recovery Key offline", isOn: $confirmedRecoverySaved)
                        .tint(settings.accentColor)
                        .font(.subheadline)
                }
            }

            Button {
                if confirmedRecoverySaved {
                    session.markRecoveryKeyVerified()
                }
                Haptics.notify(.success)
            } label: {
                Text("Enter VaultOS")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
            }
            .buttonStyle(.borderedProminent)
            .tint(settings.accentColor)
            .accessibilityIdentifier("onboarding_finish_button")
        }
    }

    private func featureRow(icon: String, title: String, desc: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(settings.accentColor)
                .frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.semibold))
                Text(desc).font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func createMasterVault() {
        errorMessage = nil
        guard masterPassword == confirmPassword else {
            errorMessage = "Passwords do not match."
            return
        }
        do {
            let key = try session.initializeVault(masterPassword: masterPassword)
            if enableBiometrics {
                try? session.setBiometricUnlock(enabled: true)
            }
            recoveryKey = key
            Haptics.notify(.success)
            withAnimation { step = 2 }
        } catch {
            errorMessage = error.localizedDescription
            Haptics.notify(.error)
        }
    }
}

public struct LockScreenView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore

    @State private var unlockMode: UnlockMode = .password
    @State private var passwordInput: String = ""
    @State private var pinInput: String = ""
    @State private var recoveryInput: String = ""
    @State private var errorMessage: String?
    @State private var isAuthenticating: Bool = false

    enum UnlockMode: String, CaseIterable, Identifiable {
        case password = "Master Password"
        case pin = "PIN"
        case recovery = "Recovery Key"
        var id: String { rawValue }
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 24) {
                    Spacer(minLength: 24)
                    VStack(spacing: 10) {
                        Image(systemName: "lock.shield.fill")
                            .font(.system(size: 54))
                            .foregroundStyle(settings.accentColor)
                            .padding(20)
                            .background(settings.accentColor.opacity(0.14), in: Circle())
                        Text("VaultOS Locked")
                            .font(.title.weight(.bold))
                        Text("Authenticate to decrypt your local vault")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    Picker("Unlock Method", selection: $unlockMode) {
                        Text("Password").tag(UnlockMode.password)
                        if session.isPINEnabled {
                            Text("PIN").tag(UnlockMode.pin)
                        }
                        Text("Recovery Key").tag(UnlockMode.recovery)
                    }
                    .pickerStyle(.segmented)

                    VaultCard {
                        VStack(alignment: .leading, spacing: 14) {
                            switch unlockMode {
                            case .password:
                                SecureField("Master Password", text: $passwordInput)
                                    .textFieldStyle(.roundedBorder)
                                    .onSubmit { performUnlock() }
                                    .accessibilityIdentifier("lock_master_password_field")
                            case .pin:
                                SecureField("Enter PIN", text: $pinInput)
                                    .keyboardType(.numberPad)
                                    .textFieldStyle(.roundedBorder)
                                    .onSubmit { performUnlock() }
                            case .recovery:
                                TextField("VOS-XXXX-XXXX-...", text: $recoveryInput)
                                    .textInputAutocapitalization(.characters)
                                    .autocorrectionDisabled()
                                    .font(.footnote.monospaced())
                                    .textFieldStyle(.roundedBorder)
                            }

                            if let errorMessage {
                                Text(errorMessage)
                                    .font(.caption)
                                    .foregroundStyle(VaultPalette.critical)
                            }

                            Button {
                                performUnlock()
                            } label: {
                                Text("Unlock Vault")
                                    .font(.headline)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 12)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(settings.accentColor)
                            .disabled(isAuthenticating)
                            .accessibilityIdentifier("lock_unlock_button")
                        }
                    }

                    if session.isBiometricUnlockEnabled && BiometricAuthService.shared.isBiometricAvailable {
                        Button {
                            Task { await performBiometricUnlock() }
                        } label: {
                            Label(
                                "Unlock with \(BiometricAuthService.shared.availableBiometricType().rawValue)",
                                systemImage: BiometricAuthService.shared.availableBiometricType().systemImage
                            )
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                        }
                        .buttonStyle(.bordered)
                        .tint(settings.accentColor)
                    }
                }
                .padding()
            }
        }
    }

    private func performUnlock() {
        errorMessage = nil
        do {
            switch unlockMode {
            case .password:
                try session.unlock(masterPassword: passwordInput)
                passwordInput = ""
            case .pin:
                try session.unlock(pin: pinInput)
                pinInput = ""
            case .recovery:
                try session.unlock(recoveryKey: recoveryInput)
                recoveryInput = ""
            }
            Haptics.notify(.success)
        } catch {
            errorMessage = error.localizedDescription
            Haptics.notify(.error)
        }
    }

    private func performBiometricUnlock() async {
        isAuthenticating = true
        defer { isAuthenticating = false }
        do {
            try await session.unlockWithBiometrics()
            Haptics.notify(.success)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
