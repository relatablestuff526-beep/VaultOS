import Foundation
import SwiftData

/// Versioned SwiftData schema (V1) separating non-sensitive metadata from AES-GCM encrypted payload blobs.
public enum VaultOSSchemaV1: VersionedSchema {
    public static var versionIdentifier = Schema.Version(1, 0, 0)

    public static var models: [any PersistentModel.Type] {
        [
            VaultModel.self,
            VaultItemModel.self,
            VaultRevisionModel.self,
            AuthenticatorEntryModel.self,
            EncryptedFolderModel.self,
            EncryptedFileModel.self,
            BackupRecordModel.self,
            SecurityAuditModel.self,
            SecurityFindingModel.self,
            WorkspaceItemModel.self,
            CategoryModel.self,
            TagModel.self,
            ActivityEventModel.self
        ]
    }
}

public enum VaultOSMigrationPlan: SchemaMigrationPlan {
    public static var schemas: [any VersionedSchema.Type] {
        [VaultOSSchemaV1.self]
    }

    public static var stages: [MigrationStage] {
        []
    }
}

// MARK: - SwiftData Entities

@Model
public final class VaultModel {
    @Attribute(.unique) public var id: UUID
    public var name: String
    public var iconName: String
    public var colorHex: String
    public var vaultDescription: String
    public var isLockedIndividually: Bool
    public var isDefault: Bool
    public var createdAt: Date
    public var updatedAt: Date

    public init(
        id: UUID = UUID(),
        name: String,
        iconName: String = "lock.shield.fill",
        colorHex: String = "#10B981",
        vaultDescription: String = "",
        isLockedIndividually: Bool = false,
        isDefault: Bool = false,
        createdAt: Date = Date(),
        updatedAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.iconName = iconName
        self.colorHex = colorHex
        self.vaultDescription = vaultDescription
        self.isLockedIndividually = isLockedIndividually
        self.isDefault = isDefault
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

@Model
public final class VaultItemModel {
    @Attribute(.unique) public var id: UUID
    public var vaultID: UUID
    public var recordTypeRaw: String
    public var title: String
    public var subtitle: String
    public var categoryName: String
    public var folderName: String
    public var tagsCSV: String
    public var isFavorite: Bool
    public var isIndividuallyLocked: Bool
    public var encryptedPayload: Data
    public var createdAt: Date
    public var updatedAt: Date
    public var accessedAt: Date
    public var expiresAt: Date?

    public var recordType: VaultRecordType {
        get { VaultRecordType(rawValue: recordTypeRaw) ?? .custom }
        set { recordTypeRaw = newValue.rawValue }
    }

    public var tags: [String] {
        get {
            tagsCSV.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        }
        set {
            tagsCSV = newValue.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }.joined(separator: ",")
        }
    }

    public init(
        id: UUID = UUID(),
        vaultID: UUID,
        recordType: VaultRecordType,
        title: String,
        subtitle: String = "",
        categoryName: String = "General",
        folderName: String = "",
        tags: [String] = [],
        isFavorite: Bool = false,
        isIndividuallyLocked: Bool = false,
        encryptedPayload: Data,
        createdAt: Date = Date(),
        updatedAt: Date = Date(),
        accessedAt: Date = Date(),
        expiresAt: Date? = nil
    ) {
        self.id = id
        self.vaultID = vaultID
        self.recordTypeRaw = recordType.rawValue
        self.title = title
        self.subtitle = subtitle
        self.categoryName = categoryName
        self.folderName = folderName
        self.tagsCSV = tags.joined(separator: ",")
        self.isFavorite = isFavorite
        self.isIndividuallyLocked = isIndividuallyLocked
        self.encryptedPayload = encryptedPayload
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.accessedAt = accessedAt
        self.expiresAt = expiresAt
    }
}

@Model
public final class VaultRevisionModel {
    @Attribute(.unique) public var id: UUID
    public var itemID: UUID
    public var revisionNumber: Int
    public var summary: String
    public var encryptedPayload: Data
    public var createdAt: Date

    public init(
        id: UUID = UUID(),
        itemID: UUID,
        revisionNumber: Int,
        summary: String,
        encryptedPayload: Data,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.itemID = itemID
        self.revisionNumber = revisionNumber
        self.summary = summary
        self.encryptedPayload = encryptedPayload
        self.createdAt = createdAt
    }
}

@Model
public final class AuthenticatorEntryModel {
    @Attribute(.unique) public var id: UUID
    public var issuer: String
    public var accountName: String
    public var otpTypeRaw: String
    public var algorithmRaw: String
    public var digits: Int
    public var period: Int
    public var counter: UInt64
    public var categoryName: String
    public var isFavorite: Bool
    public var encryptedPayload: Data
    public var createdAt: Date
    public var updatedAt: Date

    public var otpType: OTPType {
        get { OTPType(rawValue: otpTypeRaw) ?? .totp }
        set { otpTypeRaw = newValue.rawValue }
    }

    public var algorithm: OTPAlgorithm {
        get { OTPAlgorithm(rawValue: algorithmRaw) ?? .sha1 }
        set { algorithmRaw = newValue.rawValue }
    }

    public init(
        id: UUID = UUID(),
        issuer: String,
        accountName: String,
        otpType: OTPType = .totp,
        algorithm: OTPAlgorithm = .sha1,
        digits: Int = 6,
        period: Int = 30,
        counter: UInt64 = 0,
        categoryName: String = "General",
        isFavorite: Bool = false,
        encryptedPayload: Data,
        createdAt: Date = Date(),
        updatedAt: Date = Date()
    ) {
        self.id = id
        self.issuer = issuer
        self.accountName = accountName
        self.otpTypeRaw = otpType.rawValue
        self.algorithmRaw = algorithm.rawValue
        self.digits = digits
        self.period = period
        self.counter = counter
        self.categoryName = categoryName
        self.isFavorite = isFavorite
        self.encryptedPayload = encryptedPayload
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

@Model
public final class EncryptedFolderModel {
    @Attribute(.unique) public var id: UUID
    public var name: String
    public var parentFolderID: UUID?
    public var createdAt: Date

    public init(id: UUID = UUID(), name: String, parentFolderID: UUID? = nil, createdAt: Date = Date()) {
        self.id = id
        self.name = name
        self.parentFolderID = parentFolderID
        self.createdAt = createdAt
    }
}

@Model
public final class EncryptedFileModel {
    @Attribute(.unique) public var id: UUID
    public var folderID: UUID?
    public var displayName: String
    public var originalExtension: String
    public var mimeType: String
    public var categoryName: String
    public var storedFileName: String
    public var originalByteSize: Int64
    public var encryptedByteSize: Int64
    public var plaintextSHA256: String
    public var encryptedSHA256: String
    public var isFavorite: Bool
    public var createdAt: Date
    public var updatedAt: Date
    public var expiresAt: Date?

    public init(
        id: UUID = UUID(),
        folderID: UUID? = nil,
        displayName: String,
        originalExtension: String,
        mimeType: String,
        categoryName: String = "Documents",
        storedFileName: String,
        originalByteSize: Int64,
        encryptedByteSize: Int64,
        plaintextSHA256: String,
        encryptedSHA256: String,
        isFavorite: Bool = false,
        createdAt: Date = Date(),
        updatedAt: Date = Date(),
        expiresAt: Date? = nil
    ) {
        self.id = id
        self.folderID = folderID
        self.displayName = displayName
        self.originalExtension = originalExtension
        self.mimeType = mimeType
        self.categoryName = categoryName
        self.storedFileName = storedFileName
        self.originalByteSize = originalByteSize
        self.encryptedByteSize = encryptedByteSize
        self.plaintextSHA256 = plaintextSHA256
        self.encryptedSHA256 = encryptedSHA256
        self.isFavorite = isFavorite
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.expiresAt = expiresAt
    }
}

@Model
public final class BackupRecordModel {
    @Attribute(.unique) public var id: UUID
    public var fileName: String
    public var formatVersion: Int
    public var isSelective: Bool
    public var scopeSummary: String
    public var itemCount: Int
    public var byteSize: Int64
    public var sha256Checksum: String
    public var createdAt: Date
    public var lastVerifiedAt: Date?

    public init(
        id: UUID = UUID(),
        fileName: String,
        formatVersion: Int = 1,
        isSelective: Bool = false,
        scopeSummary: String,
        itemCount: Int,
        byteSize: Int64,
        sha256Checksum: String,
        createdAt: Date = Date(),
        lastVerifiedAt: Date? = nil
    ) {
        self.id = id
        self.fileName = fileName
        self.formatVersion = formatVersion
        self.isSelective = isSelective
        self.scopeSummary = scopeSummary
        self.itemCount = itemCount
        self.byteSize = byteSize
        self.sha256Checksum = sha256Checksum
        self.createdAt = createdAt
        self.lastVerifiedAt = lastVerifiedAt
    }
}

@Model
public final class SecurityAuditModel {
    @Attribute(.unique) public var id: UUID
    public var score: Int
    public var totalItemsScanned: Int
    public var criticalCount: Int
    public var highCount: Int
    public var mediumCount: Int
    public var lowCount: Int
    public var createdAt: Date

    public init(
        id: UUID = UUID(),
        score: Int,
        totalItemsScanned: Int,
        criticalCount: Int,
        highCount: Int,
        mediumCount: Int,
        lowCount: Int,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.score = score
        self.totalItemsScanned = totalItemsScanned
        self.criticalCount = criticalCount
        self.highCount = highCount
        self.mediumCount = mediumCount
        self.lowCount = lowCount
        self.createdAt = createdAt
    }
}

@Model
public final class SecurityFindingModel {
    @Attribute(.unique) public var id: UUID
    public var auditID: UUID
    public var severityRaw: String
    public var category: String
    public var title: String
    public var detail: String
    public var remediation: String
    public var relatedItemID: UUID?
    public var createdAt: Date

    public var severity: AuditSeverity {
        get { AuditSeverity(rawValue: severityRaw) ?? .medium }
        set { severityRaw = newValue.rawValue }
    }

    public init(
        id: UUID = UUID(),
        auditID: UUID,
        severity: AuditSeverity,
        category: String,
        title: String,
        detail: String,
        remediation: String,
        relatedItemID: UUID? = nil,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.auditID = auditID
        self.severityRaw = severity.rawValue
        self.category = category
        self.title = title
        self.detail = detail
        self.remediation = remediation
        self.relatedItemID = relatedItemID
        self.createdAt = createdAt
    }
}

@Model
public final class WorkspaceItemModel {
    @Attribute(.unique) public var id: UUID
    public var kindRaw: String
    public var title: String
    public var categoryName: String
    public var tagsCSV: String
    public var isFavorite: Bool
    public var encryptedPayload: Data
    public var reminderDate: Date?
    public var createdAt: Date
    public var updatedAt: Date

    public var kind: WorkspaceItemKind {
        get { WorkspaceItemKind(rawValue: kindRaw) ?? .note }
        set { kindRaw = newValue.rawValue }
    }

    public var tags: [String] {
        get { tagsCSV.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
        set { tagsCSV = newValue.joined(separator: ",") }
    }

    public init(
        id: UUID = UUID(),
        kind: WorkspaceItemKind,
        title: String,
        categoryName: String = "Personal",
        tags: [String] = [],
        isFavorite: Bool = false,
        encryptedPayload: Data,
        reminderDate: Date? = nil,
        createdAt: Date = Date(),
        updatedAt: Date = Date()
    ) {
        self.id = id
        self.kindRaw = kind.rawValue
        self.title = title
        self.categoryName = categoryName
        self.tagsCSV = tags.joined(separator: ",")
        self.isFavorite = isFavorite
        self.encryptedPayload = encryptedPayload
        self.reminderDate = reminderDate
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

@Model
public final class CategoryModel {
    @Attribute(.unique) public var id: UUID
    public var name: String
    public var iconName: String
    public var scope: String // "vault", "authenticator", "workspace", "files"
    public var createdAt: Date

    public init(id: UUID = UUID(), name: String, iconName: String = "folder.fill", scope: String = "vault", createdAt: Date = Date()) {
        self.id = id
        self.name = name
        self.iconName = iconName
        self.scope = scope
        self.createdAt = createdAt
    }
}

@Model
public final class TagModel {
    @Attribute(.unique) public var id: UUID
    public var name: String
    public var createdAt: Date

    public init(id: UUID = UUID(), name: String, createdAt: Date = Date()) {
        self.id = id
        self.name = name
        self.createdAt = createdAt
    }
}

@Model
public final class ActivityEventModel {
    @Attribute(.unique) public var id: UUID
    public var moduleName: String
    public var actionSummary: String
    public var createdAt: Date

    public init(id: UUID = UUID(), moduleName: String, actionSummary: String, createdAt: Date = Date()) {
        self.id = id
        self.moduleName = moduleName
        self.actionSummary = actionSummary
        self.createdAt = createdAt
    }
}
