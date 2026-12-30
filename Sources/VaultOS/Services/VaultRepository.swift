import Foundation
import SwiftData
import CryptoKit

/// Encrypted data-access layer bridging SwiftData models and the active VaultSessionManager subkeys.
@MainActor
public final class VaultRepository {
    public let context: ModelContext
    public let session: VaultSessionManager

    public init(context: ModelContext, session: VaultSessionManager) {
        self.context = context
        self.session = session
    }

    // MARK: - Default Vault Bootstrap

    @discardableResult
    public func ensureDefaultVault() throws -> VaultModel {
        let descriptor = FetchDescriptor<VaultModel>(sortBy: [SortDescriptor(\.createdAt)])
        let existing = try context.fetch(descriptor)
        if let first = existing.first {
            return first
        }
        let personal = VaultModel(
            name: "Personal Vault",
            iconName: "lock.shield.fill",
            colorHex: "#10B981",
            vaultDescription: "Primary encrypted vault for logins, credentials, identities, and notes.",
            isDefault: true
        )
        context.insert(personal)
        try context.save()
        return personal
    }

    public func createVault(name: String, iconName: String = "lock.shield.fill", description: String = "") throws -> VaultModel {
        let vault = VaultModel(name: name, iconName: iconName, vaultDescription: description)
        context.insert(vault)
        logActivity(module: "Secure Vault", summary: "Created vault \"\(name)\"")
        try context.save()
        return vault
    }

    public func deleteVault(_ vault: VaultModel) throws {
        let targetID = vault.id
        let itemDesc = FetchDescriptor<VaultItemModel>(predicate: #Predicate { $0.vaultID == targetID })
        let items = try context.fetch(itemDesc)
        for item in items {
            context.delete(item)
        }
        logActivity(module: "Secure Vault", summary: "Deleted vault \"\(vault.name)\" (\(items.count) items)")
        context.delete(vault)
        try context.save()
    }

    // MARK: - Vault Items (Encrypted Payloads + Revision History)

    public func saveVaultItem(
        existing: VaultItemModel? = nil,
        vaultID: UUID,
        recordType: VaultRecordType,
        title: String,
        subtitle: String,
        categoryName: String,
        folderName: String = "",
        tags: [String] = [],
        isFavorite: Bool = false,
        isIndividuallyLocked: Bool = false,
        expiresAt: Date? = nil,
        payload: VaultItemPayload
    ) throws -> VaultItemModel {
        let key = try session.requireSubkey(for: .vaultItems)
        let itemID = existing?.id ?? UUID()
        let aad = Data("VaultItem.\(itemID.uuidString)".utf8)

        var mutablePayload = payload
        if let existing, let previous = try? decryptVaultItemPayload(existing) {
            if let oldPW = previous.primaryPassword,
               let newPW = payload.primaryPassword,
               oldPW != newPW {
                var history = mutablePayload.passwordHistory
                history.insert(PasswordHistoryEntry(password: oldPW, changedAt: Date()), at: 0)
                mutablePayload.passwordHistory = Array(history.prefix(20))
            }
            // Save encrypted revision snapshot
            let revDesc = FetchDescriptor<VaultRevisionModel>(predicate: #Predicate { $0.itemID == itemID })
            let existingRevs = (try? context.fetch(revDesc)) ?? []
            let rev = VaultRevisionModel(
                itemID: itemID,
                revisionNumber: existingRevs.count + 1,
                summary: "Updated \(title)",
                encryptedPayload: existing.encryptedPayload
            )
            context.insert(rev)
        }

        let ciphertext = try CryptoEngine.encryptCodable(mutablePayload, using: key, authenticating: aad)

        if let existing {
            existing.vaultID = vaultID
            existing.recordType = recordType
            existing.title = title
            existing.subtitle = subtitle
            existing.categoryName = categoryName
            existing.folderName = folderName
            existing.tags = tags
            existing.isFavorite = isFavorite
            existing.isIndividuallyLocked = isIndividuallyLocked
            existing.expiresAt = expiresAt
            existing.encryptedPayload = ciphertext
            existing.updatedAt = Date()
            existing.accessedAt = Date()
            logActivity(module: "Secure Vault", summary: "Updated \(recordType.rawValue) record")
            try context.save()
            return existing
        } else {
            let model = VaultItemModel(
                id: itemID,
                vaultID: vaultID,
                recordType: recordType,
                title: title,
                subtitle: subtitle,
                categoryName: categoryName,
                folderName: folderName,
                tags: tags,
                isFavorite: isFavorite,
                isIndividuallyLocked: isIndividuallyLocked,
                encryptedPayload: ciphertext,
                expiresAt: expiresAt
            )
            context.insert(model)
            logActivity(module: "Secure Vault", summary: "Created \(recordType.rawValue) record")
            try context.save()
            return model
        }
    }

    public func decryptVaultItemPayload(_ item: VaultItemModel) throws -> VaultItemPayload {
        let key = try session.requireSubkey(for: .vaultItems)
        let aad = Data("VaultItem.\(item.id.uuidString)".utf8)
        return try CryptoEngine.decryptCodable(VaultItemPayload.self, from: item.encryptedPayload, using: key, authenticating: aad)
    }

    public func decryptRevisionPayload(_ revision: VaultRevisionModel) throws -> VaultItemPayload {
        let key = try session.requireSubkey(for: .vaultItems)
        let aad = Data("VaultItem.\(revision.itemID.uuidString)".utf8)
        return try CryptoEngine.decryptCodable(VaultItemPayload.self, from: revision.encryptedPayload, using: key, authenticating: aad)
    }

    public func deleteVaultItem(_ item: VaultItemModel) throws {
        let targetID = item.id
        let revDesc = FetchDescriptor<VaultRevisionModel>(predicate: #Predicate { $0.itemID == targetID })
        for rev in (try? context.fetch(revDesc)) ?? [] {
            context.delete(rev)
        }
        context.delete(item)
        logActivity(module: "Secure Vault", summary: "Deleted \(item.recordType.rawValue) record")
        try context.save()
    }

    // MARK: - Authenticator Entries

    public func saveAuthenticatorEntry(
        existing: AuthenticatorEntryModel? = nil,
        issuer: String,
        accountName: String,
        otpType: OTPType,
        algorithm: OTPAlgorithm,
        digits: Int,
        period: Int,
        counter: UInt64,
        categoryName: String = "General",
        isFavorite: Bool = false,
        payload: AuthenticatorPayload
    ) throws -> AuthenticatorEntryModel {
        guard OTPGenerator.decodeBase32(payload.secretBase32) != nil else {
            throw OTPError.invalidBase32Secret
        }
        let key = try session.requireSubkey(for: .authenticator)
        let entryID = existing?.id ?? UUID()
        let aad = Data("Authenticator.\(entryID.uuidString)".utf8)
        let ciphertext = try CryptoEngine.encryptCodable(payload, using: key, authenticating: aad)

        if let existing {
            existing.issuer = issuer
            existing.accountName = accountName
            existing.otpType = otpType
            existing.algorithm = algorithm
            existing.digits = digits
            existing.period = period
            existing.counter = counter
            existing.categoryName = categoryName
            existing.isFavorite = isFavorite
            existing.encryptedPayload = ciphertext
            existing.updatedAt = Date()
            logActivity(module: "Authenticator", summary: "Updated \(issuer) OTP account")
            try context.save()
            return existing
        } else {
            let model = AuthenticatorEntryModel(
                id: entryID,
                issuer: issuer,
                accountName: accountName,
                otpType: otpType,
                algorithm: algorithm,
                digits: digits,
                period: period,
                counter: counter,
                categoryName: categoryName,
                isFavorite: isFavorite,
                encryptedPayload: ciphertext
            )
            context.insert(model)
            logActivity(module: "Authenticator", summary: "Enrolled \(issuer) OTP account")
            try context.save()
            return model
        }
    }

    public func decryptAuthenticatorPayload(_ entry: AuthenticatorEntryModel) throws -> AuthenticatorPayload {
        let key = try session.requireSubkey(for: .authenticator)
        let aad = Data("Authenticator.\(entry.id.uuidString)".utf8)
        return try CryptoEngine.decryptCodable(AuthenticatorPayload.self, from: entry.encryptedPayload, using: key, authenticating: aad)
    }

    public func incrementHOTPCounter(_ entry: AuthenticatorEntryModel) throws {
        entry.counter += 1
        entry.updatedAt = Date()
        try context.save()
    }

    // MARK: - Secure Workspace Items

    public func saveWorkspaceItem(
        existing: WorkspaceItemModel? = nil,
        kind: WorkspaceItemKind,
        title: String,
        categoryName: String,
        tags: [String],
        isFavorite: Bool,
        reminderDate: Date?,
        payload: WorkspaceItemPayload
    ) throws -> WorkspaceItemModel {
        let key = try session.requireSubkey(for: .workspace)
        let itemID = existing?.id ?? UUID()
        let aad = Data("Workspace.\(itemID.uuidString)".utf8)

        var updatedPayload = payload
        if let existing, let prev = try? decryptWorkspacePayload(existing), prev.body != payload.body, !prev.body.isEmpty {
            updatedPayload.revisionSnapshots.insert(prev.body, at: 0)
            updatedPayload.revisionSnapshots = Array(updatedPayload.revisionSnapshots.prefix(10))
        }

        let ciphertext = try CryptoEngine.encryptCodable(updatedPayload, using: key, authenticating: aad)

        if let existing {
            existing.kind = kind
            existing.title = title
            existing.categoryName = categoryName
            existing.tags = tags
            existing.isFavorite = isFavorite
            existing.reminderDate = reminderDate
            existing.encryptedPayload = ciphertext
            existing.updatedAt = Date()
            logActivity(module: "Secure Workspace", summary: "Updated \(kind.rawValue)")
            try context.save()
            return existing
        } else {
            let model = WorkspaceItemModel(
                id: itemID,
                kind: kind,
                title: title,
                categoryName: categoryName,
                tags: tags,
                isFavorite: isFavorite,
                encryptedPayload: ciphertext,
                reminderDate: reminderDate
            )
            context.insert(model)
            logActivity(module: "Secure Workspace", summary: "Created \(kind.rawValue)")
            try context.save()
            return model
        }
    }

    public func decryptWorkspacePayload(_ item: WorkspaceItemModel) throws -> WorkspaceItemPayload {
        let key = try session.requireSubkey(for: .workspace)
        let aad = Data("Workspace.\(item.id.uuidString)".utf8)
        return try CryptoEngine.decryptCodable(WorkspaceItemPayload.self, from: item.encryptedPayload, using: key, authenticating: aad)
    }

    // MARK: - Metadata-Only Activity Logging (Never Logs Secrets)

    public func logActivity(module: String, summary: String) {
        let event = ActivityEventModel(moduleName: module, actionSummary: summary)
        context.insert(event)
    }

    public func syncWidgetSnapshot() {
        let itemCount = (try? context.fetchCount(FetchDescriptor<VaultItemModel>())) ?? 0
        let authCount = (try? context.fetchCount(FetchDescriptor<AuthenticatorEntryModel>())) ?? 0
        let latestAudit = (try? context.fetch(FetchDescriptor<SecurityAuditModel>(sortBy: [SortDescriptor(\.createdAt, order: .reverse)])))?.first
        let latestBackup = (try? context.fetch(FetchDescriptor<BackupRecordModel>(sortBy: [SortDescriptor(\.createdAt, order: .reverse)])))?.first

        WidgetSnapshotStore.save(WidgetSafeSnapshot(
            isLocked: !session.isUnlocked,
            securityScore: latestAudit?.score ?? 0,
            vaultItemCount: itemCount,
            authenticatorCount: authCount,
            lastBackupDate: latestBackup?.createdAt,
            updatedAt: Date()
        ))
    }
}
