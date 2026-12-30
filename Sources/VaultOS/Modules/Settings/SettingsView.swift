import SwiftUI
import SwiftData

/// Module M: Settings & Personalization — themes, accents, auto-lock, biometrics, PIN, password rotation, diagnostics, privacy & wipe.
public struct SettingsView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext

    @State private var showChangePasswordSheet = false
    @State private var showPINSetupSheet = false
    @State private var showDiagnosticsSheet = false
    @State private var showSecurityDocs = false
    @State private var showWipeConfirm1 = false
    @State private var showWipeConfirm2 = false
    @State private var statusMessage: String?

    public var body: some View {
        Form {
            if let statusMessage {
                Section {
                    Text(statusMessage).font(.caption).foregroundStyle(settings.accentColor)
                }
            }

            Section("Appearance & Personalization") {
                Picker("Theme", selection: $settings.themeMode) {
                    ForEach(AppThemeMode.allCases) { mode in Text(mode.rawValue).tag(mode) }
                }
                Picker("Accent Color", selection: $settings.accentOption) {
                    ForEach(AccentThemeOption.allCases) { opt in
                        HStack {
                            Circle().fill(opt.color).frame(width: 12, height: 12)
                            Text(opt.rawValue)
                        }
                        .tag(opt)
                    }
                }
                Toggle("Haptic Feedback", isOn: $settings.hapticsEnabled).tint(settings.accentColor)
            }

            Section("Authentication & App Lock") {
                Picker("Auto-Lock Timeout", selection: $settings.autoLockSeconds) {
                    Text("30 Seconds").tag(30)
                    Text("1 Minute").tag(60)
                    Text("5 Minutes").tag(300)
                    Text("15 Minutes").tag(900)
                    Text("Never (Not Recommended)").tag(0)
                }
                Toggle("Lock Immediately When Backgrounded", isOn: $settings.lockOnBackground)
                    .tint(settings.accentColor)

                if BiometricAuthService.shared.isBiometricAvailable {
                    Toggle(
                        "\(BiometricAuthService.shared.availableBiometricType().rawValue) Unlock",
                        isOn: Binding(
                            get: { session.isBiometricUnlockEnabled },
                            set: { enabled in
                                do {
                                    try session.setBiometricUnlock(enabled: enabled)
                                    statusMessage = enabled ? "Biometric unlock enabled." : "Biometric unlock disabled."
                                } catch {
                                    statusMessage = error.localizedDescription
                                }
                            }
                        )
                    )
                    .tint(settings.accentColor)
                }

                Button(session.isPINEnabled ? "Change or Disable Quick PIN" : "Configure Quick PIN") {
                    showPINSetupSheet = true
                }

                Button("Change Master Password (Re-Wrap DEK)") {
                    showChangePasswordSheet = true
                }
            }

            Section("Privacy, Clipboard & Exports") {
                Picker("Clipboard Auto-Clear", selection: $settings.clipboardClearSeconds) {
                    Text("15 Seconds").tag(15)
                    Text("30 Seconds").tag(30)
                    Text("45 Seconds").tag(45)
                    Text("90 Seconds").tag(90)
                }
                Toggle("Mask Sensitive Fields by Default", isOn: $settings.maskSensitiveByDefault)
                    .tint(settings.accentColor)
                Toggle("Warn Before Unencrypted Exports", isOn: $settings.warnOnPlaintextExport)
                    .tint(settings.accentColor)
                Toggle("Hide Sensitive Notification Previews", isOn: $settings.hideNotificationPreviews)
                    .tint(settings.accentColor)
            }

            Section("Diagnostics, Security & About") {
                Button("Safe Application Diagnostics (Zero Secrets)") {
                    showDiagnosticsSheet = true
                }
                Button("Security Architecture & Privacy Policy") {
                    showSecurityDocs = true
                }
                LabeledContent("Version", value: "1.0.0")
                LabeledContent("Encryption", value: "AES-256-GCM + PBKDF2 + HKDF")
                LabeledContent("External API Keys", value: "0 (100% Local-First)")
            }

            Section("Data Retention & Emergency Wipe") {
                Button(role: .destructive) {
                    showWipeConfirm1 = true
                } label: {
                    Label("Erase All Local VaultOS Data", systemImage: "trash.fill")
                }
                Text("Note: Solid-state flash storage wear-leveling means no iOS app can guarantee physical overwrite of flash sectors. Deleting the Keychain master key renders encrypted data cryptographically unreadable.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("Settings")
        .sheet(isPresented: $showChangePasswordSheet) {
            NavigationStack { ChangeMasterPasswordSheet(session: session, settings: settings) }
        }
        .sheet(isPresented: $showPINSetupSheet) {
            NavigationStack { PINConfigurationSheet(session: session, settings: settings) }
        }
        .sheet(isPresented: $showDiagnosticsSheet) {
            NavigationStack {
                ScrollView {
                    Text(session.safeDiagnosticReport())
                        .font(.footnote.monospaced())
                        .textSelection(.enabled)
                        .padding()
                }
                .navigationTitle("Safe Diagnostics")
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) { Button("Done") { showDiagnosticsSheet = false } }
                }
            }
        }
        .sheet(isPresented: $showSecurityDocs) {
            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        Text("VaultOS Security & Privacy Architecture").font(.title3.bold())
                        Text("1. Master-Key Separation: Your master password derives a 256-bit Key-Encryption Key (KEK) via PBKDF2-HMAC-SHA256 (310,000 iterations) + HKDF. The KEK wraps a random 256-bit Data Encryption Key (DEK). Changing your master password re-wraps the DEK without re-encrypting every record.")
                        Text("2. Authenticated Encryption: Every vault record, OTP secret, workspace item, file blob, and backup uses AES-256-GCM with domain-separated HKDF subkeys and Associated Authenticated Data (AAD).")
                        Text("3. Zero API Keys & Offline-First: VaultOS collects zero telemetry, requires zero accounts, and uses zero external API keys.")
                        Text("4. iOS Platform Protections: Local files use FileProtectionType.complete; Keychain entries use kSecAttrAccessibleWhenUnlockedThisDeviceOnly; clipboard entries are marked localOnly with expiration.")
                    }
                    .font(.subheadline)
                    .padding()
                }
                .navigationTitle("Security & Privacy")
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) { Button("Done") { showSecurityDocs = false } }
                }
            }
        }
        .confirmationDialog("Erase ALL local VaultOS vaults, files, OTP accounts, and keys?", isPresented: $showWipeConfirm1, titleVisibility: .visible) {
            Button("Continue to Final Confirmation", role: .destructive) { showWipeConfirm2 = true }
        }
        .confirmationDialog("FINAL WARNING: This cannot be undone without an offline backup.", isPresented: $showWipeConfirm2, titleVisibility: .visible) {
            Button("Permanently Erase Everything", role: .destructive) { eraseAllLocalData() }
        }
    }

    private func eraseAllLocalData() {
        try? modelContext.delete(model: VaultItemModel.self)
        try? modelContext.delete(model: VaultRevisionModel.self)
        try? modelContext.delete(model: VaultModel.self)
        try? modelContext.delete(model: AuthenticatorEntryModel.self)
        try? modelContext.delete(model: EncryptedFileModel.self)
        try? modelContext.delete(model: EncryptedFolderModel.self)
        try? modelContext.delete(model: BackupRecordModel.self)
        try? modelContext.delete(model: SecurityAuditModel.self)
        try? modelContext.delete(model: SecurityFindingModel.self)
        try? modelContext.delete(model: WorkspaceItemModel.self)
        try? modelContext.delete(model: ActivityEventModel.self)
        try? modelContext.save()
        try? session.resetAllCredentials()
    }
}

private struct ChangeMasterPasswordSheet: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.dismiss) private var dismiss

    @State private var currentPassword = ""
    @State private var newPassword = ""
    @State private var confirmPassword = ""
    @State private var errorMessage: String?

    var body: some View {
        Form {
            Section("Re-Wrap Data Encryption Key") {
                SecureField("Current Master Password", text: $currentPassword)
                SecureField("New Master Password (min 10 chars)", text: $newPassword)
                SecureField("Confirm New Master Password", text: $confirmPassword)
                if !newPassword.isEmpty {
                    StrengthMeterBar(analysis: PasswordEngine.analyze(newPassword))
                }
            }
            if let errorMessage {
                Section { Text(errorMessage).foregroundStyle(VaultPalette.critical) }
            }
        }
        .navigationTitle("Change Master Password")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .topBarTrailing) {
                Button("Update") {
                    guard newPassword == confirmPassword else {
                        errorMessage = "New passwords do not match."
                        return
                    }
                    do {
                        try session.changeMasterPassword(currentPassword: currentPassword, newPassword: newPassword)
                        Haptics.notify(.success)
                        dismiss()
                    } catch {
                        errorMessage = error.localizedDescription
                    }
                }
                .disabled(currentPassword.isEmpty || newPassword.count < 10)
            }
        }
    }
}

private struct PINConfigurationSheet: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.dismiss) private var dismiss

    @State private var pin = ""
    @State private var confirmPin = ""
    @State private var errorMessage: String?

    var body: some View {
        Form {
            Section("Quick Unlock PIN (4–10 Digits)") {
                SecureField("New PIN", text: $pin).keyboardType(.numberPad)
                SecureField("Confirm PIN", text: $confirmPin).keyboardType(.numberPad)
                Button("Save PIN") {
                    guard pin == confirmPin else { errorMessage = "PINs do not match."; return }
                    do {
                        try session.configurePIN(pin)
                        Haptics.notify(.success)
                        dismiss()
                    } catch {
                        errorMessage = error.localizedDescription
                    }
                }
                .disabled(pin.count < 4)
            }
            if session.isPINEnabled {
                Section {
                    Button("Disable PIN Unlock", role: .destructive) {
                        try? session.disablePIN()
                        dismiss()
                    }
                }
            }
            if let errorMessage {
                Section { Text(errorMessage).foregroundStyle(VaultPalette.critical) }
            }
        }
        .navigationTitle("Quick PIN")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { Button("Done") { dismiss() } }
        }
    }
}
