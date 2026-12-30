import SwiftUI
import SwiftData

/// Module A: Command Center — real-time local security dashboard reflecting actual vault, file, audit, and backup data.
public struct CommandCenterView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    public let onOpenModule: (VaultModuleRoute) -> Void
    public let onOpenSearch: () -> Void

    @Environment(\.modelContext) private var modelContext
    @Query(sort: \VaultModel.createdAt) private var vaults: [VaultModel]
    @Query(sort: \VaultItemModel.accessedAt, order: .reverse) private var vaultItems: [VaultItemModel]
    @Query(sort: \AuthenticatorEntryModel.issuer) private var authEntries: [AuthenticatorEntryModel]
    @Query(sort: \EncryptedFileModel.updatedAt, order: .reverse) private var encryptedFiles: [EncryptedFileModel]
    @Query(sort: \BackupRecordModel.createdAt, order: .reverse) private var backups: [BackupRecordModel]
    @Query(sort: \SecurityAuditModel.createdAt, order: .reverse) private var audits: [SecurityAuditModel]
    @Query(sort: \ActivityEventModel.createdAt, order: .reverse) private var activities: [ActivityEventModel]

    @State private var showCustomizeDashboard = false

    private var totalEncryptedBytes: Int64 {
        encryptedFiles.reduce(0) { $0 + $1.encryptedByteSize }
    }

    private var latestAudit: SecurityAuditModel? { audits.first }
    private var favorites: [VaultItemModel] { vaultItems.filter(\.isFavorite) }
    private var recentlyModified: [VaultItemModel] {
        vaultItems.sorted(by: { $0.updatedAt > $1.updatedAt }).prefix(4).map { $0 }
    }

    public var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                ForEach(settings.dashboardSections) { section in
                    if settings.isSectionVisible(section) {
                        dashboardSectionView(section)
                    }
                }
            }
            .padding()
        }
        .navigationTitle("Command Center")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    onOpenSearch()
                } label: {
                    Image(systemName: "magnifyingglass")
                }
                .accessibilityLabel("Global Search")
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    showCustomizeDashboard = true
                } label: {
                    Image(systemName: "slider.horizontal.3")
                }
                .accessibilityLabel("Customize Dashboard")

                Button {
                    session.lock()
                    Haptics.impact(.medium)
                } label: {
                    Image(systemName: "lock.fill")
                }
                .accessibilityLabel("Lock Vault")
            }
        }
        .sheet(isPresented: $showCustomizeDashboard) {
            NavigationStack {
                DashboardCustomizationSheet(settings: settings)
            }
        }
    }

    @ViewBuilder
    private func dashboardSectionView(_ section: DashboardSectionID) -> some View {
        switch section {
        case .securityOverview:
            securityOverviewCard
        case .quickActions:
            quickActionsCard
        case .metricsGrid:
            metricsGrid
        case .recommendations:
            recommendationsCard
        case .favorites:
            if !favorites.isEmpty { favoritesCard }
        case .recentItems:
            recentActivityCard
        case .backupStatus:
            backupStatusCard
        }
    }

    private var securityOverviewCard: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Circle()
                                .fill(settings.accentColor)
                                .frame(width: 9, height: 9)
                            Text("VAULTOS ACTIVE • LOCAL ENCRYPTED")
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(settings.accentColor)
                        }
                        Text("Security Posture")
                            .font(.title3.weight(.bold))
                    }
                    Spacer()
                    if let audit = latestAudit {
                        VStack(alignment: .trailing) {
                            Text("\(audit.score)")
                                .font(.system(size: 32, weight: .bold, design: .rounded).monospacedDigit())
                                .foregroundStyle(audit.score >= 80 ? VaultPalette.emerald : (audit.score >= 55 ? VaultPalette.medium : VaultPalette.critical))
                            Text("Audit Score")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        Button("Run Audit") {
                            onOpenModule(.securityCenter)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(settings.accentColor)
                    }
                }

                Divider()

                HStack(spacing: 12) {
                    SecurityBadge(session.isBiometricUnlockEnabled ? "Biometrics On" : "Biometrics Off", color: session.isBiometricUnlockEnabled ? VaultPalette.emerald : .secondary)
                    SecurityBadge(session.isRecoveryKeyVerified ? "Recovery Saved" : "Recovery Unverified", color: session.isRecoveryKeyVerified ? VaultPalette.emerald : VaultPalette.medium)
                    SecurityBadge("AES-256-GCM", color: settings.accentColor)
                }
            }
        }
    }

    private var quickActionsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Quick Actions")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 10) {
                    quickActionButton(icon: "lock.fill", title: "Lock Now", tint: VaultPalette.critical) {
                        session.lock()
                        Haptics.impact(.medium)
                    }
                    quickActionButton(icon: "wand.and.stars", title: "Generate PW", tint: settings.accentColor) {
                        onOpenModule(.passwordGenerator)
                    }
                    quickActionButton(icon: "qrcode.viewfinder", title: "Authenticator", tint: VaultPalette.low) {
                        onOpenModule(.authenticator)
                    }
                    quickActionButton(icon: "folder.badge.plus", title: "Encrypt File", tint: VaultPalette.medium) {
                        onOpenModule(.fileFortress)
                    }
                    quickActionButton(icon: "cpu.fill", title: "Crypto Lab", tint: .purple) {
                        onOpenModule(.cryptoLab)
                    }
                    quickActionButton(icon: "terminal.fill", title: "Dev Tools", tint: .cyan) {
                        onOpenModule(.devToolkit)
                    }
                }
            }
        }
    }

    private func quickActionButton(icon: String, title: String, tint: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 8) {
                Image(systemName: icon)
                    .font(.headline)
                    .foregroundStyle(tint)
                    .frame(width: 38, height: 38)
                    .background(tint.opacity(0.15), in: RoundedRectangle(cornerRadius: 10))
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.primary)
            }
            .frame(width: 86)
            .padding(.vertical, 10)
            .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
        }
        .buttonStyle(.plain)
    }

    private var metricsGrid: some View {
        LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 12) {
            MetricTile(
                title: "Vault Records",
                value: "\(vaultItems.count)",
                subtitle: "\(vaults.count) vault(s)",
                icon: "lock.shield.fill",
                tint: settings.accentColor
            )
            MetricTile(
                title: "Authenticator",
                value: "\(authEntries.count)",
                subtitle: "Local TOTP / HOTP",
                icon: "qrcode.viewfinder",
                tint: VaultPalette.low
            )
            MetricTile(
                title: "File Fortress",
                value: formatBytes(totalEncryptedBytes),
                subtitle: "\(encryptedFiles.count) encrypted file(s)",
                icon: "folder.fill",
                tint: VaultPalette.medium
            )
            MetricTile(
                title: "Backups",
                value: "\(backups.count)",
                subtitle: backups.first.map { $0.createdAt.formatted(date: .abbreviated, time: .omitted) } ?? "None yet",
                icon: "externaldrive.badge.checkmark",
                tint: backups.isEmpty ? VaultPalette.high : VaultPalette.emerald
            )
        }
    }

    private var recommendationsCard: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Security Recommendations")
                        .font(.headline)
                    Spacer()
                    Button("Open Center") { onOpenModule(.securityCenter) }
                        .font(.caption.weight(.semibold))
                }

                if !session.isRecoveryKeyVerified {
                    recommendationRow(icon: "exclamationmark.triangle.fill", color: VaultPalette.high, text: "Verify and store your offline Recovery Key.") {
                        onOpenModule(.backupRecovery)
                    }
                }
                if backups.isEmpty {
                    recommendationRow(icon: "externaldrive.badge.exclamationmark", color: VaultPalette.medium, text: "Create your first encrypted offline backup.") {
                        onOpenModule(.backupRecovery)
                    }
                }
                if latestAudit == nil {
                    recommendationRow(icon: "checkmark.shield", color: settings.accentColor, text: "Run a local Security Center audit to scan for weak or reused passwords.") {
                        onOpenModule(.securityCenter)
                    }
                } else if let audit = latestAudit, audit.criticalCount + audit.highCount > 0 {
                    recommendationRow(icon: "shield.slash.fill", color: VaultPalette.critical, text: "\(audit.criticalCount) critical and \(audit.highCount) high severity findings need attention.") {
                        onOpenModule(.securityCenter)
                    }
                } else {
                    Label("No urgent local configuration issues detected.", systemImage: "checkmark.circle.fill")
                        .font(.subheadline)
                        .foregroundStyle(VaultPalette.emerald)
                }
            }
        }
    }

    private func recommendationRow(icon: String, color: Color, text: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: icon).foregroundStyle(color)
                Text(text).font(.caption).foregroundStyle(.primary).multilineTextAlignment(.leading)
                Spacer()
                Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.secondary)
            }
            .padding(10)
            .background(color.opacity(0.09), in: RoundedRectangle(cornerRadius: 10))
        }
        .buttonStyle(.plain)
    }

    private var favoritesCard: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("Favorite Items")
                    .font(.headline)
                ForEach(favorites.prefix(4)) { item in
                    NavigationLink {
                        VaultItemDetailView(item: item, session: session, settings: settings)
                    } label: {
                        HStack {
                            Image(systemName: item.recordType.systemImage)
                                .foregroundStyle(settings.accentColor)
                            VStack(alignment: .leading) {
                                Text(item.title).font(.subheadline.weight(.semibold))
                                Text(item.subtitle.isEmpty ? item.recordType.rawValue : item.subtitle)
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "star.fill").font(.caption).foregroundStyle(.yellow)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var recentActivityCard: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("Recent Activity")
                    .font(.headline)
                if recentlyModified.isEmpty && activities.isEmpty {
                    Text("No recent activity yet. Add a vault item, OTP account, or encrypted file to get started.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(activities.prefix(5)) { event in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(event.actionSummary).font(.caption.weight(.medium))
                                Text(event.moduleName).font(.caption2).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(event.createdAt.formatted(date: .omitted, time: .shortened))
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.tertiary)
                        }
                    }
                }
            }
        }
    }

    private var backupStatusCard: some View {
        VaultCard {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Encrypted Backup Status")
                        .font(.headline)
                    if let last = backups.first {
                        Text("Last backup: \(last.createdAt.formatted(date: .abbreviated, time: .shortened)) • \(last.itemCount) items")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("No local encrypted backup created yet.")
                            .font(.caption)
                            .foregroundStyle(VaultPalette.high)
                    }
                }
                Spacer()
                Button("Manage") {
                    onOpenModule(.backupRecovery)
                }
                .buttonStyle(.bordered)
                .tint(settings.accentColor)
            }
        }
    }
}

private struct DashboardCustomizationSheet: View {
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            Section("Show, Hide & Reorder Sections") {
                ForEach(settings.dashboardSections) { section in
                    HStack {
                        Toggle(section.rawValue, isOn: Binding(
                            get: { settings.isSectionVisible(section) },
                            set: { _ in settings.toggleSection(section) }
                        ))
                        .tint(settings.accentColor)
                    }
                }
                .onMove { from, to in
                    settings.dashboardSections.move(fromOffsets: from, toOffset: to)
                }
            }
        }
        .environment(\.editMode, .constant(.active))
        .navigationTitle("Customize Dashboard")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Done") { dismiss() }
            }
        }
    }
}
