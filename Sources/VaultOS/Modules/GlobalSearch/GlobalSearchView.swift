import SwiftUI
import SwiftData

public struct GlobalSearchView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.dismiss) private var dismiss

    @Query(sort: \VaultItemModel.updatedAt, order: .reverse) private var vaultItems: [VaultItemModel]
    @Query(sort: \AuthenticatorEntryModel.issuer) private var authEntries: [AuthenticatorEntryModel]
    @Query(sort: \EncryptedFileModel.updatedAt, order: .reverse) private var files: [EncryptedFileModel]
    @Query(sort: \WorkspaceItemModel.updatedAt, order: .reverse) private var workspaceItems: [WorkspaceItemModel]

    @State private var query: String = ""

    private var q: String { query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }

    private var matchedVaultItems: [VaultItemModel] {
        guard !q.isEmpty else { return Array(vaultItems.prefix(5)) }
        return vaultItems.filter {
            $0.title.lowercased().contains(q) ||
            $0.subtitle.lowercased().contains(q) ||
            $0.categoryName.lowercased().contains(q) ||
            $0.tagsCSV.lowercased().contains(q)
        }
    }

    private var matchedAuths: [AuthenticatorEntryModel] {
        guard !q.isEmpty else { return [] }
        return authEntries.filter {
            $0.issuer.lowercased().contains(q) ||
            $0.accountName.lowercased().contains(q) ||
            $0.categoryName.lowercased().contains(q)
        }
    }

    private var matchedFiles: [EncryptedFileModel] {
        guard !q.isEmpty else { return [] }
        return files.filter {
            $0.displayName.lowercased().contains(q) ||
            $0.categoryName.lowercased().contains(q) ||
            $0.originalExtension.lowercased().contains(q)
        }
    }

    private var matchedWorkspace: [WorkspaceItemModel] {
        guard !q.isEmpty else { return [] }
        return workspaceItems.filter {
            $0.title.lowercased().contains(q) ||
            $0.categoryName.lowercased().contains(q) ||
            $0.tagsCSV.lowercased().contains(q)
        }
    }

    public var body: some View {
        List {
            if !session.isUnlocked {
                Text("Unlock VaultOS to search your records.")
                    .foregroundStyle(.secondary)
            } else {
                if !matchedVaultItems.isEmpty {
                    Section("Secure Vault (\(matchedVaultItems.count))") {
                        ForEach(matchedVaultItems) { item in
                            NavigationLink {
                                VaultItemDetailView(item: item, session: session, settings: settings)
                            } label: {
                                Label {
                                    VStack(alignment: .leading) {
                                        Text(item.title).font(.headline)
                                        Text("\(item.recordType.rawValue) • \(item.categoryName)").font(.caption).foregroundStyle(.secondary)
                                    }
                                } icon: {
                                    Image(systemName: item.recordType.systemImage).foregroundStyle(settings.accentColor)
                                }
                            }
                        }
                    }
                }

                if !matchedAuths.isEmpty {
                    Section("Authenticator (\(matchedAuths.count))") {
                        ForEach(matchedAuths) { entry in
                            VStack(alignment: .leading) {
                                Text(entry.issuer).font(.headline)
                                Text(entry.accountName).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if !matchedFiles.isEmpty {
                    Section("File Fortress (\(matchedFiles.count))") {
                        ForEach(matchedFiles) { file in
                            VStack(alignment: .leading) {
                                Text(file.displayName).font(.headline)
                                Text("\(file.categoryName) • \(formatBytes(file.originalByteSize))").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if !matchedWorkspace.isEmpty {
                    Section("Secure Workspace (\(matchedWorkspace.count))") {
                        ForEach(matchedWorkspace) { ws in
                            Label {
                                VStack(alignment: .leading) {
                                    Text(ws.title).font(.headline)
                                    Text(ws.kind.rawValue).font(.caption).foregroundStyle(.secondary)
                                }
                            } icon: {
                                Image(systemName: ws.kind.systemImage).foregroundStyle(settings.accentColor)
                            }
                        }
                    }
                }

                if !q.isEmpty && matchedVaultItems.isEmpty && matchedAuths.isEmpty && matchedFiles.isEmpty && matchedWorkspace.isEmpty {
                    EmptyModuleState(
                        icon: "magnifyingglass",
                        title: "No Matching Records",
                        subtitle: "Try searching by title, issuer, category, tag, or filename."
                    )
                }
            }
        }
        .searchable(text: $query, prompt: "Search vaults, OTP, files, notes, tags...")
        .navigationTitle("Global Search")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Done") { dismiss() }
            }
        }
    }
}
