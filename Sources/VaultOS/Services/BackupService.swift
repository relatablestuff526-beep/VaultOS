import Foundation
import SwiftData
import CryptoKit

public struct BackupScopeOptions: Equatable, Sendable {
    public var includeVaultItems: Bool = true
    public var includeAuthenticators: Bool = true
    public var includeWorkspace: Bool = true

    public init(includeVaultItems: Bool = true, includeAuthenticators: Bool = true, includeWorkspace: Bool = true) {
        self.includeVaultItems = includeVaultItems
        self.includeAuthenticators = includeAuthenticators
        self.includeWorkspace = includeWorkspace
    }

    public var isSelective: Bool {
        !(includeVaultItems && includeAuthenticators && includeWorkspace)
    }

    public var summary: String {
        var parts: [String] = []
        if includeVaultItems { parts.append("Vaults") }
        if includeAuthenticators { parts.append("Authenticator") }
        if includeWorkspace { parts.append("Workspace") }
        return parts.isEmpty ? "Empty" : parts.joined(separator: ", ")
    }
}

public struct BackupVaultDTO: Codable, Sendable {
    public let id: UUID
    public let name: String
    public let iconName: String
    public let colorHex: String
    public let vaultDescription: String
    public let isDefault: Bool
}

public struct BackupVaultItemDTO: Codable, Sendable {
    public let id: UUID
    public let vaultID: UUID
    public let recordType: VaultRecordType
    public let title: String
    public let subtitle: String
    public let categoryName: String
    public let folderName: String
    public let tags: [String]
    public let isFavorite: Bool
    public let isIndividuallyLocked: Bool
    public let expiresAt: Date?
    public let payload: VaultItemPayload
}

public struct BackupAuthenticatorDTO: Codable, Sendable {
    public let id: UUID
    public let issuer: String
    public let accountName: String
    public let otpType: OTPType
    public let algorithm: OTPAlgorithm
    public let digits: Int
    public let period: Int
    public let counter: UInt64
    public let categoryName: String
    public let isFavorite: Bool
    public let payload: AuthenticatorPayload
}

public struct BackupWorkspaceDTO: Codable, Sendable {
    public let id: UUID
    public let kind: WorkspaceItemKind
    public let title: String
    public let categoryName: String
    public let tags: [String]
    public let isFavorite: Bool
    public let reminderDate: Date?
    public let payload: WorkspaceItemPayload
}

public struct BackupPayloadDocument: Codable, Sendable {
    public let formatVersion: Int
    public let createdAt: Date
    public let scopeSummary: String
    public let vaults: [BackupVaultDTO]
    public let vaultItems: [BackupVaultItemDTO]
    public let authenticators: [BackupAuthenticatorDTO]
    public let workspaceItems: [BackupWorkspaceDTO]
}

public struct EncryptedBackupEnvelope: Codable, Sendable {
    public static let currentVersion = 1
    public let magic: String
    public let version: Int
    public let createdAt: Date
    public let kdfIterations: UInt32
    public let salt: Data
    public let sealedPayload: Data
    public let envelopeSHA256: String
}

public struct BackupRestorePreview: Sendable {
    public let formatVersion: Int
    public let createdAt: Date
    public let scopeSummary: String
    public let vaultCount: Int
    public let vaultItemCount: Int
    public let authenticatorCount: Int
    public let workspaceCount: Int
    public let document: BackupPayloadDocument
}

public enum BackupError: LocalizedError {
    case weakBackupPassword
    case corruptedBackup
    case invalidPasswordOrTampered
    case backupFileNotFound

    public var errorDescription: String? {
        switch self {
        case .weakBackupPassword:
            return "Backup password must be at least 8 characters."
        case .corruptedBackup:
            return "Backup package structure or SHA-256 integrity checksum is invalid."
        case .invalidPasswordOrTampered:
            return "Could not decrypt backup. Verify the backup password or check for file corruption."
        case .backupFileNotFound:
            return "Backup file could not be found in local storage."
        }
    }
}

/// Manages versioned, authenticated, atomically written `.vaultosbackup` encrypted backups and restores.
@MainActor
public final class BackupService {
    private let fileManager = FileManager.default
    private let backupRoot: URL
    private let kdfIterations: UInt32

    public init(backupRoot: URL? = nil, kdfIterations: UInt32 = 200_000) {
        if let backupRoot {
            self.backupRoot = backupRoot
        } else {
            let docs = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            self.backupRoot = docs.appendingPathComponent("VaultOS_Backups", isDirectory: true)
        }
        self.kdfIterations = kdfIterations
        if !fileManager.fileExists(atPath: self.backupRoot.path) {
            try? fileManager.createDirectory(at: self.backupRoot, withIntermediateDirectories: true)
        }
        try? fileManager.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: self.backupRoot.path)
    }

    public func backupFileURL(fileName: String) -> URL {
        backupRoot.appendingPathComponent(fileName)
    }

    public func createBackup(
        repository: VaultRepository,
        backupPassword: String,
        scope: BackupScopeOptions = BackupScopeOptions()
    ) throws -> (record: BackupRecordModel, data: Data, url: URL) {
        guard backupPassword.count >= 8 else { throw BackupError.weakBackupPassword }
        guard repository.session.isUnlocked else { throw SessionError.vaultLocked }

        let context = repository.context
        var vaultsDTO: [BackupVaultDTO] = []
        var itemsDTO: [BackupVaultItemDTO] = []
        var authDTO: [BackupAuthenticatorDTO] = []
        var workspaceDTO: [BackupWorkspaceDTO] = []

        if scope.includeVaultItems {
            let vaults = try context.fetch(FetchDescriptor<VaultModel>())
            vaultsDTO = vaults.map {
                BackupVaultDTO(id: $0.id, name: $0.name, iconName: $0.iconName, colorHex: $0.colorHex, vaultDescription: $0.vaultDescription, isDefault: $0.isDefault)
            }
            let items = try context.fetch(FetchDescriptor<VaultItemModel>())
            for item in items {
                let payload = try repository.decryptVaultItemPayload(item)
                itemsDTO.append(BackupVaultItemDTO(
                    id: item.id,
                    vaultID: item.vaultID,
                    recordType: item.recordType,
                    title: item.title,
                    subtitle: item.subtitle,
                    categoryName: item.categoryName,
                    folderName: item.folderName,
                    tags: item.tags,
                    isFavorite: item.isFavorite,
                    isIndividuallyLocked: item.isIndividuallyLocked,
                    expiresAt: item.expiresAt,
                    payload: payload
                ))
            }
        }

        if scope.includeAuthenticators {
            let entries = try context.fetch(FetchDescriptor<AuthenticatorEntryModel>())
            for entry in entries {
                let payload = try repository.decryptAuthenticatorPayload(entry)
                authDTO.append(BackupAuthenticatorDTO(
                    id: entry.id,
                    issuer: entry.issuer,
                    accountName: entry.accountName,
                    otpType: entry.otpType,
                    algorithm: entry.algorithm,
                    digits: entry.digits,
                    period: entry.period,
                    counter: entry.counter,
                    categoryName: entry.categoryName,
                    isFavorite: entry.isFavorite,
                    payload: payload
                ))
            }
        }

        if scope.includeWorkspace {
            let wsItems = try context.fetch(FetchDescriptor<WorkspaceItemModel>())
            for ws in wsItems {
                let payload = try repository.decryptWorkspacePayload(ws)
                workspaceDTO.append(BackupWorkspaceDTO(
                    id: ws.id,
                    kind: ws.kind,
                    title: ws.title,
                    categoryName: ws.categoryName,
                    tags: ws.tags,
                    isFavorite: ws.isFavorite,
                    reminderDate: ws.reminderDate,
                    payload: payload
                ))
            }
        }

        let doc = BackupPayloadDocument(
            formatVersion: EncryptedBackupEnvelope.currentVersion,
            createdAt: Date(),
            scopeSummary: scope.summary,
            vaults: vaultsDTO,
            vaultItems: itemsDTO,
            authenticators: authDTO,
            workspaceItems: workspaceDTO
        )

        var docJSON = try JSONEncoder().encode(doc)
        defer { CryptoEngine.secureZero(&docJSON) }

        let salt = try CryptoEngine.randomBytes(count: 32)
        var derived = try CryptoEngine.pbkdf2(password: backupPassword, salt: salt, iterations: kdfIterations, keyByteCount: 32)
        defer { CryptoEngine.secureZero(&derived) }
        let backupKey = CryptoEngine.deriveSubkey(from: SymmetricKey(data: derived), purpose: .backup)

        let sealed = try CryptoEngine.encryptAESGCM(
            docJSON,
            using: backupKey,
            authenticating: Data("VaultOS.Backup.v1".utf8)
        )
        let checksum = CryptoEngine.hashHex(sealed, algorithm: .sha256)

        let envelope = EncryptedBackupEnvelope(
            magic: "VAULTOS_BACKUP_V1",
            version: EncryptedBackupEnvelope.currentVersion,
            createdAt: doc.createdAt,
            kdfIterations: kdfIterations,
            salt: salt,
            sealedPayload: sealed,
            envelopeSHA256: checksum
        )
        let envelopeData = try JSONEncoder().encode(envelope)
        let fullSHA256 = CryptoEngine.hashHex(envelopeData, algorithm: .sha256)

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withYear, .withMonth, .withDay, .withTime]
        let stamp = formatter.string(from: doc.createdAt).replacingOccurrences(of: ":", with: "-")
        let fileName = "VaultOS-\(stamp).vaultosbackup"
        let finalURL = backupFileURL(fileName: fileName)
        let tempURL = backupRoot.appendingPathComponent("\(UUID().uuidString).partial")

        // Atomic write: never leave a partial backup presented as valid
        try envelopeData.write(to: tempURL, options: [.atomic, .completeFileProtection])
        if fileManager.fileExists(atPath: finalURL.path) {
            try fileManager.removeItem(at: finalURL)
        }
        try fileManager.moveItem(at: tempURL, to: finalURL)

        let totalItems = itemsDTO.count + authDTO.count + workspaceDTO.count
        let record = BackupRecordModel(
            fileName: fileName,
            formatVersion: EncryptedBackupEnvelope.currentVersion,
            isSelective: scope.isSelective,
            scopeSummary: scope.summary,
            itemCount: totalItems,
            byteSize: Int64(envelopeData.count),
            sha256Checksum: fullSHA256,
            createdAt: doc.createdAt,
            lastVerifiedAt: Date()
        )
        context.insert(record)
        repository.logActivity(module: "Backup & Recovery", summary: "Created encrypted backup (\(totalItems) items)")
        try context.save()
        repository.syncWidgetSnapshot()

        return (record, envelopeData, finalURL)
    }

    public func verifyBackupIntegrity(record: BackupRecordModel, context: ModelContext) -> Bool {
        let url = backupFileURL(fileName: record.fileName)
        guard let data = try? Data(contentsOf: url) else { return false }
        let hash = CryptoEngine.hashHex(data, algorithm: .sha256)
        guard hash == record.sha256Checksum,
              let envelope = try? JSONDecoder().decode(EncryptedBackupEnvelope.self, from: data),
              envelope.magic == "VAULTOS_BACKUP_V1",
              CryptoEngine.hashHex(envelope.sealedPayload, algorithm: .sha256) == envelope.envelopeSHA256
        else { return false }
        record.lastVerifiedAt = Date()
        try? context.save()
        return true
    }

    public func inspectBackup(data: Data, backupPassword: String) throws -> BackupRestorePreview {
        guard let envelope = try? JSONDecoder().decode(EncryptedBackupEnvelope.self, from: data),
              envelope.magic == "VAULTOS_BACKUP_V1",
              CryptoEngine.hashHex(envelope.sealedPayload, algorithm: .sha256) == envelope.envelopeSHA256
        else {
            throw BackupError.corruptedBackup
        }

        var derived = try CryptoEngine.pbkdf2(
            password: backupPassword,
            salt: envelope.salt,
            iterations: envelope.kdfIterations,
            keyByteCount: 32
        )
        defer { CryptoEngine.secureZero(&derived) }
        let backupKey = CryptoEngine.deriveSubkey(from: SymmetricKey(data: derived), purpose: .backup)

        var plainJSON: Data
        do {
            plainJSON = try CryptoEngine.decryptAESGCM(
                envelope.sealedPayload,
                using: backupKey,
                authenticating: Data("VaultOS.Backup.v1".utf8)
            )
        } catch {
            throw BackupError.invalidPasswordOrTampered
        }
        defer { CryptoEngine.secureZero(&plainJSON) }

        let doc = try JSONDecoder().decode(BackupPayloadDocument.self, from: plainJSON)
        return BackupRestorePreview(
            formatVersion: doc.formatVersion,
            createdAt: doc.createdAt,
            scopeSummary: doc.scopeSummary,
            vaultCount: doc.vaults.count,
            vaultItemCount: doc.vaultItems.count,
            authenticatorCount: doc.authenticators.count,
            workspaceCount: doc.workspaceItems.count,
            document: doc
        )
    }

    public func applyRestore(preview: BackupRestorePreview, repository: VaultRepository) throws -> Int {
        guard repository.session.isUnlocked else { throw SessionError.vaultLocked }
        let context = repository.context
        let doc = preview.document
        var restoredCount = 0

        let existingVaults = try context.fetch(FetchDescriptor<VaultModel>())
        var vaultIDMap = Set(existingVaults.map(\.id))

        for v in doc.vaults where !vaultIDMap.contains(v.id) {
            let model = VaultModel(id: v.id, name: v.name, iconName: v.iconName, colorHex: v.colorHex, vaultDescription: v.vaultDescription, isDefault: v.isDefault)
            context.insert(model)
            vaultIDMap.insert(v.id)
        }
        try context.save()

        let existingItems = try context.fetch(FetchDescriptor<VaultItemModel>())
        let existingItemIDs = Set(existingItems.map(\.id))
        let fallbackVault = try repository.ensureDefaultVault()

        for dto in doc.vaultItems {
            let targetVaultID = vaultIDMap.contains(dto.vaultID) ? dto.vaultID : fallbackVault.id
            let existing = existingItemIDs.contains(dto.id) ? existingItems.first(where: { $0.id == dto.id }) : nil
            _ = try repository.saveVaultItem(
                existing: existing,
                vaultID: targetVaultID,
                recordType: dto.recordType,
                title: dto.title,
                subtitle: dto.subtitle,
                categoryName: dto.categoryName,
                folderName: dto.folderName,
                tags: dto.tags,
                isFavorite: dto.isFavorite,
                isIndividuallyLocked: dto.isIndividuallyLocked,
                expiresAt: dto.expiresAt,
                payload: dto.payload
            )
            restoredCount += 1
        }

        let existingAuths = try context.fetch(FetchDescriptor<AuthenticatorEntryModel>())
        for dto in doc.authenticators {
            let existing = existingAuths.first(where: { $0.id == dto.id })
            _ = try repository.saveAuthenticatorEntry(
                existing: existing,
                issuer: dto.issuer,
                accountName: dto.accountName,
                otpType: dto.otpType,
                algorithm: dto.algorithm,
                digits: dto.digits,
                period: dto.period,
                counter: dto.counter,
                categoryName: dto.categoryName,
                isFavorite: dto.isFavorite,
                payload: dto.payload
            )
            restoredCount += 1
        }

        let existingWS = try context.fetch(FetchDescriptor<WorkspaceItemModel>())
        for dto in doc.workspaceItems {
            let existing = existingWS.first(where: { $0.id == dto.id })
            _ = try repository.saveWorkspaceItem(
                existing: existing,
                kind: dto.kind,
                title: dto.title,
                categoryName: dto.categoryName,
                tags: dto.tags,
                isFavorite: dto.isFavorite,
                reminderDate: dto.reminderDate,
                payload: dto.payload
            )
            restoredCount += 1
        }

        repository.logActivity(module: "Backup & Recovery", summary: "Restored \(restoredCount) encrypted records")
        try context.save()
        repository.syncWidgetSnapshot()
        return restoredCount
    }

    public func deleteBackup(_ record: BackupRecordModel, context: ModelContext) throws {
        let url = backupFileURL(fileName: record.fileName)
        if fileManager.fileExists(atPath: url.path) {
            try fileManager.removeItem(at: url)
        }
        context.delete(record)
        try context.save()
    }
}
