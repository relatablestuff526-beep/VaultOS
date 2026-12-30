import SwiftUI
import SwiftData
import UniformTypeIdentifiers

/// Module L: Backup & Recovery — versioned encrypted `.vaultosbackup` packages, integrity verification, restore preview, and recovery key workflow.
public struct BackupRecoveryView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext

    @Query(sort: \BackupRecordModel.createdAt, order: .reverse) private var backups: [BackupRecordModel]

    @State private var scope = BackupScopeOptions()
    @State private var backupPassword: String = ""
    @State private var confirmBackupPassword: String = ""
    @State private var restorePassword: String = ""
    @State private var importedBackupData: Data?
    @State private var restorePreview: BackupRestorePreview?
    @State private var showImportPicker = false
    @State private var showExportPicker = false
    @State private var exportDoc: BinaryExportDocument?
    @State private var exportFileName: String = "VaultOS.vaultosbackup"
    @State private var showConfirmRestore = false
    @State private var statusMessage: String?
    @State private var errorMessage: String?

    private let backupService = BackupService()

    public var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                VaultCard {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Image(systemName: "key.viewfinder")
                                .foregroundStyle(session.isRecoveryKeyVerified ? VaultPalette.emerald : VaultPalette.high)
                            Text("Offline Recovery Key Status")
                                .font(.headline)
                            Spacer()
                            SecurityBadge(session.isRecoveryKeyVerified ? "Verified" : "Action Needed", color: session.isRecoveryKeyVerified ? VaultPalette.emerald : VaultPalette.high)
                        }
                        Text("VaultOS is 100% local and has no company server to reset your password. Losing BOTH your Master Password and your Recovery Key results in permanent, unrecoverable data loss.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        if !session.isRecoveryKeyVerified {
                            Button("Confirm I Have Stored My Recovery Key Offline") {
                                session.markRecoveryKeyVerified()
                                Haptics.notify(.success)
                            }
                            .buttonStyle(.bordered)
                            .tint(settings.accentColor)
                        }
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Create Encrypted Backup (.vaultosbackup)").font(.headline)
                        Toggle("Include Secure Vaults & Passwords", isOn: $scope.includeVaultItems).tint(settings.accentColor)
                        Toggle("Include Authenticator Accounts", isOn: $scope.includeAuthenticators).tint(settings.accentColor)
                        Toggle("Include Secure Workspace", isOn: $scope.includeWorkspace).tint(settings.accentColor)

                        SecureField("Backup Encryption Password (min 8 chars)", text: $backupPassword)
                            .textFieldStyle(.roundedBorder)
                        SecureField("Confirm Backup Password", text: $confirmBackupPassword)
                            .textFieldStyle(.roundedBorder)

                        Button {
                            createBackup()
                        } label: {
                            Label("Create & Export Encrypted Backup", systemImage: "externaldrive.badge.plus")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(settings.accentColor)
                        .disabled(backupPassword.count < 8 || backupPassword != confirmBackupPassword)
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Restore From Encrypted Backup").font(.headline)
                        Button {
                            showImportPicker = true
                        } label: {
                            Label("Select .vaultosbackup File from Files", systemImage: "tray.and.arrow.down")
                        }
                        .buttonStyle(.bordered)

                        if importedBackupData != nil {
                            SecureField("Enter Backup Decryption Password", text: $restorePassword)
                                .textFieldStyle(.roundedBorder)
                            Button("Inspect & Preview Backup") {
                                inspectImportedBackup()
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(settings.accentColor)
                            .disabled(restorePassword.isEmpty)
                        }

                        if let preview = restorePreview {
                            Divider()
                            Text("Restore Preview (v\(preview.formatVersion))").font(.subheadline.bold())
                            LabeledContent("Created", value: preview.createdAt.formatted()).font(.caption)
                            LabeledContent("Scope", value: preview.scopeSummary).font(.caption)
                            LabeledContent("Vaults / Items", value: "\(preview.vaultCount) vault(s), \(preview.vaultItemCount) item(s)").font(.caption)
                            LabeledContent("Authenticators", value: "\(preview.authenticatorCount)").font(.caption)
                            LabeledContent("Workspace Items", value: "\(preview.workspaceCount)").font(.caption)

                            Button("Confirm & Restore Encrypted Data") {
                                showConfirmRestore = true
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(VaultPalette.emerald)
                        }
                    }
                }

                if let statusMessage {
                    Text(statusMessage).font(.caption).foregroundStyle(VaultPalette.emerald)
                }
                if let errorMessage {
                    Text(errorMessage).font(.caption).foregroundStyle(VaultPalette.critical)
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Local Backup History (\(backups.count))").font(.headline)
                        if backups.isEmpty {
                            Text("No encrypted backups created on this device yet.")
                                .font(.caption).foregroundStyle(.secondary)
                        } else {
                            ForEach(backups) { rec in
                                VStack(alignment: .leading, spacing: 6) {
                                    HStack {
                                        Text(rec.fileName).font(.subheadline.weight(.semibold)).lineLimit(1)
                                        Spacer()
                                        Text(formatBytes(rec.byteSize)).font(.caption2.monospacedDigit()).foregroundStyle(.secondary)
                                    }
                                    Text("\(rec.scopeSummary) • \(rec.itemCount) items • SHA-256 \(rec.sha256Checksum.prefix(10))…")
                                        .font(.caption2).foregroundStyle(.secondary)
                                    HStack {
                                        Button("Verify Integrity") {
                                            let ok = backupService.verifyBackupIntegrity(record: rec, context: modelContext)
                                            statusMessage = ok ? "Backup SHA-256 & envelope verified." : nil
                                            errorMessage = ok ? nil : "Backup verification FAILED!"
                                        }
                                        .font(.caption)
                                        .buttonStyle(.bordered)

                                        Button("Export") {
                                            let url = backupService.backupFileURL(fileName: rec.fileName)
                                            if let data = try? Data(contentsOf: url) {
                                                exportDoc = BinaryExportDocument(data: data)
                                                exportFileName = rec.fileName
                                                showExportPicker = true
                                            }
                                        }
                                        .font(.caption)
                                        .buttonStyle(.bordered)

                                        Spacer()

                                        Button(role: .destructive) {
                                            try? backupService.deleteBackup(rec, context: modelContext)
                                        } label: {
                                            Image(systemName: "trash").font(.caption)
                                        }
                                        .buttonStyle(.borderless)
                                    }
                                }
                                Divider()
                            }
                        }
                    }
                }
            }
            .padding()
        }
        .navigationTitle("Backup & Recovery")
        .fileImporter(isPresented: $showImportPicker, allowedContentTypes: [.data]) { result in
            if case .success(let url) = result {
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                importedBackupData = try? Data(contentsOf: url)
                restorePreview = nil
                statusMessage = "Backup file loaded. Enter password to preview."
                errorMessage = nil
            }
        }
        .fileExporter(isPresented: $showExportPicker, document: exportDoc, contentType: .data, defaultFilename: exportFileName) { _ in }
        .confirmationDialog("Restore records from this backup?", isPresented: $showConfirmRestore, titleVisibility: .visible) {
            Button("Restore Now") {
                if let preview = restorePreview {
                    let repo = VaultRepository(context: modelContext, session: session)
                    do {
                        let count = try backupService.applyRestore(preview: preview, repository: repo)
                        statusMessage = "Successfully restored \(count) encrypted record(s)."
                        errorMessage = nil
                        restorePreview = nil
                        importedBackupData = nil
                        restorePassword = ""
                        Haptics.notify(.success)
                    } catch {
                        errorMessage = error.localizedDescription
                    }
                }
            }
        }
    }

    private func createBackup() {
        errorMessage = nil
        statusMessage = nil
        let repo = VaultRepository(context: modelContext, session: session)
        do {
            let result = try backupService.createBackup(repository: repo, backupPassword: backupPassword, scope: scope)
            exportDoc = BinaryExportDocument(data: result.data)
            exportFileName = result.record.fileName
            showExportPicker = true
            backupPassword = ""
            confirmBackupPassword = ""
            statusMessage = "Created encrypted backup (\(result.record.itemCount) items, SHA-256 verified)."
            Haptics.notify(.success)
        } catch {
            errorMessage = error.localizedDescription
            Haptics.notify(.error)
        }
    }

    private func inspectImportedBackup() {
        guard let data = importedBackupData else { return }
        errorMessage = nil
        do {
            restorePreview = try backupService.inspectBackup(data: data, backupPassword: restorePassword)
            statusMessage = "Backup decrypted & verified. Review preview before confirming restore."
        } catch {
            restorePreview = nil
            errorMessage = error.localizedDescription
        }
    }
}
