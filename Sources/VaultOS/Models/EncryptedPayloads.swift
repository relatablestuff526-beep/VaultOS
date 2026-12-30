import Foundation
import SwiftData

// MARK: - Encrypted Payload Types (Decrypted Only In-Memory When Unlocked)

public enum VaultRecordType: String, Codable, CaseIterable, Identifiable, Sendable {
    case login = "Login"
    case password = "Password"
    case email = "Email Account"
    case softwareLicense = "Software License"
    case serialNumber = "Serial Number"
    case creditCard = "Credit Card"
    case payment = "Payment Account"
    case identity = "Identity"
    case address = "Address"
    case membership = "Membership"
    case secureNote = "Secure Note"
    case recoveryInfo = "Recovery Info"
    case custom = "Custom Record"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .login: return "person.badge.key.fill"
        case .password: return "key.fill"
        case .email: return "envelope.badge.shield.half.filled"
        case .softwareLicense: return "doc.badge.gearshape.fill"
        case .serialNumber: return "barcode.viewfinder"
        case .creditCard: return "creditcard.fill"
        case .payment: return "building.columns.fill"
        case .identity: return "person.text.rectangle.fill"
        case .address: return "house.fill"
        case .membership: return "person.crop.rectangle.stack.fill"
        case .secureNote: return "note.text"
        case .recoveryInfo: return "lifepreserver.fill"
        case .custom: return "square.grid.2x2.fill"
        }
    }
}

public enum CustomFieldKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case text = "Text"
    case secret = "Hidden Secret"
    case url = "URL"
    case email = "Email"
    case date = "Date"
    case number = "Number"
    public var id: String { rawValue }
}

public struct CustomField: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var label: String
    public var value: String
    public var kind: CustomFieldKind

    public init(id: UUID = UUID(), label: String, value: String, kind: CustomFieldKind = .text) {
        self.id = id
        self.label = label
        self.value = value
        self.kind = kind
    }
}

public struct AttachmentMetadata: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var fileName: String
    public var mimeType: String
    public var byteSize: Int64
    public var sha256: String
    public var encryptedFileID: UUID?

    public init(
        id: UUID = UUID(),
        fileName: String,
        mimeType: String = "application/octet-stream",
        byteSize: Int64 = 0,
        sha256: String = "",
        encryptedFileID: UUID? = nil
    ) {
        self.id = id
        self.fileName = fileName
        self.mimeType = mimeType
        self.byteSize = byteSize
        self.sha256 = sha256
        self.encryptedFileID = encryptedFileID
    }
}

public struct PasswordHistoryEntry: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var password: String
    public var changedAt: Date

    public init(id: UUID = UUID(), password: String, changedAt: Date = Date()) {
        self.id = id
        self.password = password
        self.changedAt = changedAt
    }
}

public struct LoginRecord: Codable, Equatable, Sendable {
    public var username: String = ""
    public var email: String = ""
    public var password: String = ""
    public var websiteURL: String = ""
    public var hasTOTPConfigured: Bool = false
    public var totpAccountID: UUID?
    public var passwordUpdatedAt: Date = Date()
    public init() {}
}

public struct PasswordRecord: Codable, Equatable, Sendable {
    public var password: String = ""
    public var hint: String = ""
    public var scope: String = ""
    public var passwordUpdatedAt: Date = Date()
    public init() {}
}

public struct SecureNoteRecord: Codable, Equatable, Sendable {
    public var body: String = ""
    public var isMarkdown: Bool = true
    public init() {}
}

public struct PaymentRecord: Codable, Equatable, Sendable {
    public var cardholderName: String = ""
    public var cardNumber: String = ""
    public var expirationMonth: String = ""
    public var expirationYear: String = ""
    public var cvv: String = ""
    public var billingZIP: String = ""
    public var bankName: String = ""
    public var routingNumber: String = ""
    public var accountNumber: String = ""
    public var pin: String = ""
    public init() {}
}

public struct IdentityRecord: Codable, Equatable, Sendable {
    public var fullName: String = ""
    public var dateOfBirth: String = ""
    public var email: String = ""
    public var phone: String = ""
    public var addressLine1: String = ""
    public var addressLine2: String = ""
    public var city: String = ""
    public var stateRegion: String = ""
    public var postalCode: String = ""
    public var country: String = ""
    public var governmentIDNumber: String = ""
    public var passportNumber: String = ""
    public var driverLicenseNumber: String = ""
    public var emergencyContactName: String = ""
    public var emergencyContactPhone: String = ""
    public var bloodType: String = ""
    public var medicalNotes: String = ""
    public init() {}
}

public struct LicenseRecord: Codable, Equatable, Sendable {
    public var productName: String = ""
    public var licenseKey: String = ""
    public var serialNumber: String = ""
    public var registeredEmail: String = ""
    public var vendorURL: String = ""
    public var purchaseDate: String = ""
    public init() {}
}

public struct MembershipRecord: Codable, Equatable, Sendable {
    public var organization: String = ""
    public var memberID: String = ""
    public var tier: String = ""
    public var phone: String = ""
    public var websiteURL: String = ""
    public var pin: String = ""
    public init() {}
}

public struct RecoveryInfoRecord: Codable, Equatable, Sendable {
    public var serviceName: String = ""
    public var recoveryCodes: [String] = []
    public var backupEmail: String = ""
    public var recoveryInstructions: String = ""
    public init() {}
}

/// Complete sensitive payload encrypted as a single AES-GCM blob per VaultItemModel.
public struct VaultItemPayload: Codable, Equatable, Sendable {
    public var login: LoginRecord?
    public var passwordRecord: PasswordRecord?
    public var secureNote: SecureNoteRecord?
    public var payment: PaymentRecord?
    public var identity: IdentityRecord?
    public var license: LicenseRecord?
    public var membership: MembershipRecord?
    public var recoveryInfo: RecoveryInfoRecord?
    public var notes: String = ""
    public var customFields: [CustomField] = []
    public var attachments: [AttachmentMetadata] = []
    public var passwordHistory: [PasswordHistoryEntry] = []

    public init() {}

    public var primaryPassword: String? {
        if let pw = login?.password, !pw.isEmpty { return pw }
        if let pw = passwordRecord?.password, !pw.isEmpty { return pw }
        return nil
    }

    public var primaryPasswordUpdatedAt: Date? {
        login?.passwordUpdatedAt ?? passwordRecord?.passwordUpdatedAt
    }
}

public struct RecoveryCode: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var code: String
    public var isUsed: Bool

    public init(id: UUID = UUID(), code: String, isUsed: Bool = false) {
        self.id = id
        self.code = code
        self.isUsed = isUsed
    }
}

public struct AuthenticatorPayload: Codable, Equatable, Sendable {
    public var secretBase32: String
    public var recoveryCodes: [RecoveryCode]
    public var notes: String

    public init(secretBase32: String, recoveryCodes: [RecoveryCode] = [], notes: String = "") {
        self.secretBase32 = secretBase32
        self.recoveryCodes = recoveryCodes
        self.notes = notes
    }
}

public enum WorkspaceItemKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case note = "Encrypted Note"
    case journal = "Private Journal"
    case bookmark = "Secure Bookmark"
    case snippet = "Code Snippet"
    case taskList = "Private Task List"
    case recoveryPlan = "Recovery Plan"
    case emergencyInfo = "Emergency Access"

    public var id: String { rawValue }
    public var systemImage: String {
        switch self {
        case .note: return "doc.text.fill"
        case .journal: return "book.closed.fill"
        case .bookmark: return "bookmark.fill"
        case .snippet: return "chevron.left.forwardslash.chevron.right"
        case .taskList: return "checklist"
        case .recoveryPlan: return "lifepreserver.fill"
        case .emergencyInfo: return "cross.case.fill"
        }
    }
}

public struct ChecklistItem: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var title: String
    public var isCompleted: Bool

    public init(id: UUID = UUID(), title: String, isCompleted: Bool = false) {
        self.id = id
        self.title = title
        self.isCompleted = isCompleted
    }
}

public struct WorkspaceItemPayload: Codable, Equatable, Sendable {
    public var body: String = ""
    public var url: String = ""
    public var language: String = "swift"
    public var mood: String = ""
    public var checklist: [ChecklistItem] = []
    public var attachments: [AttachmentMetadata] = []
    public var revisionSnapshots: [String] = []
    public init() {}
}

public enum AuditSeverity: String, Codable, CaseIterable, Identifiable, Sendable {
    case critical = "Critical"
    case high = "High"
    case medium = "Medium"
    case low = "Low"
    case info = "Info"

    public var id: String { rawValue }
    public var sortRank: Int {
        switch self {
        case .critical: return 0
        case .high: return 1
        case .medium: return 2
        case .low: return 3
        case .info: return 4
        }
    }
}
