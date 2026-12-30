import SwiftUI
import SwiftData

/// Module D: Password & Secret Generation Laboratory (CSPRNG-backed).
public struct PasswordGeneratorView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext
    @Query(sort: \VaultModel.createdAt) private var vaults: [VaultModel]

    enum Mode: String, CaseIterable, Identifiable {
        case password = "Password"
        case passphrase = "Passphrase"
        case pin = "PIN"
        case hex = "Hex"
        case token = "Token"
        case uuid = "UUID"
        var id: String { rawValue }
    }

    @State private var mode: Mode = .password
    @State private var options = PasswordGeneratorOptions()
    @State private var passphraseOptions = PassphraseOptions()
    @State private var pinDigits: Int = 6
    @State private var byteLength: Int = 32
    @State private var bulkCount: Int = 10

    @State private var currentSecret: String = ""
    @State private var history: [String] = []
    @State private var bulkResults: [String] = []
    @State private var showSaveToVault: Bool = false

    private var analysis: PasswordAnalysis {
        PasswordEngine.analyze(currentSecret)
    }

    public var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Picker("Mode", selection: $mode) {
                    ForEach(Mode.allCases) { m in Text(m.rawValue).tag(m) }
                }
                .pickerStyle(.segmented)
                .onChange(of: mode) { _, _ in regenerate() }

                VaultCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(currentSecret)
                            .font(.system(.title3, design: .monospaced).weight(.semibold))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(12)
                            .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                            .accessibilityIdentifier("generator_output_text")

                        StrengthMeterBar(analysis: analysis)

                        if !analysis.warnings.isEmpty {
                            ForEach(analysis.warnings, id: \.self) { warning in
                                Label(warning, systemImage: "exclamationmark.triangle.fill")
                                    .font(.caption2)
                                    .foregroundStyle(VaultPalette.medium)
                            }
                        }

                        HStack(spacing: 10) {
                            Button {
                                regenerate()
                                Haptics.impact(.light)
                            } label: {
                                Label("Generate", systemImage: "arrow.clockwise")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(settings.accentColor)
                            .accessibilityIdentifier("generator_regenerate_button")

                            Button {
                                session.copySensitive(currentSecret, label: mode.rawValue, expireAfterSeconds: TimeInterval(settings.clipboardClearSeconds))
                                Haptics.notify(.success)
                            } label: {
                                Label("Copy", systemImage: "doc.on.doc")
                            }
                            .buttonStyle(.bordered)

                            Button {
                                showSaveToVault = true
                            } label: {
                                Label("Save", systemImage: "lock.shield")
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Configuration").font(.headline)
                        switch mode {
                        case .password:
                            Stepper("Length: \(options.length)", value: $options.length, in: 6...128)
                                .onChange(of: options.length) { _, _ in regenerate() }
                            Toggle("Uppercase (A–Z)", isOn: $options.includeUppercase).onChange(of: options.includeUppercase) { _, _ in regenerate() }
                            Toggle("Lowercase (a–z)", isOn: $options.includeLowercase).onChange(of: options.includeLowercase) { _, _ in regenerate() }
                            Toggle("Numbers (0–9)", isOn: $options.includeNumbers).onChange(of: options.includeNumbers) { _, _ in regenerate() }
                            Toggle("Symbols (!@#$...)", isOn: $options.includeSymbols).onChange(of: options.includeSymbols) { _, _ in regenerate() }
                            Toggle("Exclude Ambiguous (Il1O0)", isOn: $options.excludeAmbiguous).onChange(of: options.excludeAmbiguous) { _, _ in regenerate() }
                            TextField("Exclude specific characters", text: $options.excludedCharacters)
                                .textFieldStyle(.roundedBorder)
                                .autocorrectionDisabled()
                            TextField("Custom character set (overrides above)", text: $options.customCharset)
                                .textFieldStyle(.roundedBorder)
                                .autocorrectionDisabled()
                        case .passphrase:
                            Stepper("Words: \(passphraseOptions.wordCount)", value: $passphraseOptions.wordCount, in: 3...12)
                                .onChange(of: passphraseOptions.wordCount) { _, _ in regenerate() }
                            TextField("Separator", text: $passphraseOptions.separator)
                                .textFieldStyle(.roundedBorder)
                            Toggle("Capitalize Words", isOn: $passphraseOptions.capitalizeWords)
                                .onChange(of: passphraseOptions.capitalizeWords) { _, _ in regenerate() }
                            Toggle("Include Random Number", isOn: $passphraseOptions.includeNumber)
                                .onChange(of: passphraseOptions.includeNumber) { _, _ in regenerate() }
                            Text("Uses embedded offline \(PasswordEngine.offlineWordlist.count)-word list with SecRandomCopyBytes.")
                                .font(.caption2).foregroundStyle(.secondary)
                        case .pin:
                            Stepper("Digits: \(pinDigits)", value: $pinDigits, in: 4...16)
                                .onChange(of: pinDigits) { _, _ in regenerate() }
                        case .hex, .token:
                            Stepper("Entropy Bytes: \(byteLength) (\(byteLength * 8) bits)", value: $byteLength, in: 8...128, step: 4)
                                .onChange(of: byteLength) { _, _ in regenerate() }
                        case .uuid:
                            Text("Generates RFC 4122 Version 4 UUIDs using Apple CSPRNG.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Bulk Generation").font(.headline)
                            Spacer()
                            Stepper("\(bulkCount)", value: $bulkCount, in: 5...50, step: 5).labelsHidden()
                            Text("\(bulkCount) items").font(.caption.monospacedDigit())
                        }
                        Button("Generate \(bulkCount) Secrets") {
                            bulkResults = (try? PasswordEngine.generateBulk(count: bulkCount) { try generateOne() }) ?? []
                        }
                        .buttonStyle(.bordered)
                        if !bulkResults.isEmpty {
                            ForEach(bulkResults, id: \.self) { secret in
                                HStack {
                                    Text(secret).font(.caption.monospaced()).lineLimit(1)
                                    Spacer()
                                    Button {
                                        session.copySensitive(secret, label: "Secret", expireAfterSeconds: TimeInterval(settings.clipboardClearSeconds))
                                    } label: {
                                        Image(systemName: "doc.on.doc").font(.caption)
                                    }
                                }
                            }
                        }
                    }
                }

                if !history.isEmpty {
                    VaultCard {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text("Session History").font(.headline)
                                Spacer()
                                Button("Clear") { history.removeAll() }.font(.caption)
                            }
                            ForEach(history.prefix(8), id: \.self) { item in
                                HStack {
                                    Text(item).font(.caption.monospaced()).lineLimit(1)
                                    Spacer()
                                    Button {
                                        session.copySensitive(item, label: "Secret", expireAfterSeconds: TimeInterval(settings.clipboardClearSeconds))
                                    } label: {
                                        Image(systemName: "doc.on.doc").font(.caption)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .padding()
        }
        .navigationTitle("Password Generator")
        .onAppear {
            if currentSecret.isEmpty { regenerate() }
        }
        .sheet(isPresented: $showSaveToVault) {
            if let vault = vaults.first {
                NavigationStack {
                    VaultItemEditorView(vaultID: vault.id, existingItem: nil, prefilledPassword: currentSecret, session: session, settings: settings)
                }
            }
        }
    }

    private func generateOne() throws -> String {
        switch mode {
        case .password: return try PasswordEngine.generatePassword(options: options)
        case .passphrase: return try PasswordEngine.generatePassphrase(options: passphraseOptions)
        case .pin: return try PasswordEngine.generatePIN(digits: pinDigits)
        case .hex: return try PasswordEngine.generateHex(byteCount: byteLength)
        case .token: return try PasswordEngine.generateToken(byteCount: byteLength)
        case .uuid: return PasswordEngine.generateUUID()
        }
    }

    private func regenerate() {
        if let generated = try? generateOne() {
            currentSecret = generated
            history.insert(generated, at: 0)
            history = Array(history.prefix(25))
        }
    }
}
