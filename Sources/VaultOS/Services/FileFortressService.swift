import Foundation
import SwiftData
import CryptoKit

public struct EncryptedArchiveEntry: Codable, Sendable {
    public let displayName: String
    public let originalExtension: String
    public let mimeType: String
    public let categoryName: String
    public let plaintextSHA256: String
    public let encryptedContentBase64: String
}

public struct EncryptedArchivePackage: Codable, Sendable {
    public static let formatVersion = 1
    public let version: Int
    public let createdAt: Date
    public let entries: [EncryptedArchiveEntry]
    public let manifestSHA256: String
}

public enum FileFortressError: LocalizedError {
    case storageDirectoryUnavailable
    case fileMissingOnDisk
    case integrityCheckFailed
    case archiveCorrupted

    public var errorDescription: String? {
        switch self {
        case .storageDirectoryUnavailable: return "Encrypted file storage directory could not be created."
        case .fileMissingOnDisk: return "The encrypted file blob could not be found on disk."
        case .integrityCheckFailed: return "SHA-256 integrity verification failed. The file may be corrupted or modified."
        case .archiveCorrupted: return "Encrypted archive verification failed."
        }
    }
}

/// Manages AES-GCM encrypted file blobs on disk with `FileProtectionType.complete`, SHA-256 integrity, and archive export/import.
@MainActor
public final class FileFortressService {
    private let fileManager = FileManager.default
    private let storageRoot: URL

    public init(storageRoot: URL? = nil) {
        if let storageRoot {
            self.storageRoot = storageRoot
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            self.storageRoot = appSupport.appendingPathComponent("VaultOS_FileFortress", isDirectory: true)
        }
        ensureStorageDirectory()
    }

    private func ensureStorageDirectory() {
        if !fileManager.fileExists(atPath: storageRoot.path) {
            try? fileManager.createDirectory(at: storageRoot, withIntermediateDirectories: true)
        }
        try? fileManager.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: storageRoot.path)
    }

    public func fileURL(for storedFileName: String) -> URL {
        storageRoot.appendingPathComponent(storedFileName)
    }

    public func importAndEncrypt(
        data: Data,
        displayName: String,
        originalExtension: String,
        mimeType: String,
        categoryName: String = "Documents",
        folderID: UUID? = nil,
        session: VaultSessionManager,
        context: ModelContext
    ) throws -> EncryptedFileModel {
        let key = try session.requireSubkey(for: .files)
        let fileID = UUID()
        let aad = Data("FileFortress.\(fileID.uuidString)".utf8)

        let plaintextHash = CryptoEngine.hashHex(data, algorithm: .sha256)
        let encryptedData = try CryptoEngine.encryptAESGCM(data, using: key, authenticating: aad)
        let encryptedHash = CryptoEngine.hashHex(encryptedData, algorithm: .sha256)

        let storedName = "\(fileID.uuidString).vosenc"
        let destination = fileURL(for: storedName)
        let tempURL = storageRoot.appendingPathComponent("\(fileID.uuidString).tmp")

        // Atomic write so interrupted operations never leave a corrupt file
        try encryptedData.write(to: tempURL, options: [.atomic, .completeFileProtection])
        if fileManager.fileExists(atPath: destination.path) {
            try fileManager.removeItem(at: destination)
        }
        try fileManager.moveItem(at: tempURL, to: destination)

        let model = EncryptedFileModel(
            id: fileID,
            folderID: folderID,
            displayName: displayName,
            originalExtension: originalExtension,
            mimeType: mimeType,
            categoryName: categoryName,
            storedFileName: storedName,
            originalByteSize: Int64(data.count),
            encryptedByteSize: Int64(encryptedData.count),
            plaintextSHA256: plaintextHash,
            encryptedSHA256: encryptedHash
        )
        context.insert(model)
        try context.save()
        return model
    }

    public func decryptFile(_ file: EncryptedFileModel, session: VaultSessionManager) throws -> Data {
        let key = try session.requireSubkey(for: .files)
        let url = fileURL(for: file.storedFileName)
        guard fileManager.fileExists(atPath: url.path) else {
            throw FileFortressError.fileMissingOnDisk
        }
        let encryptedData = try Data(contentsOf: url)
        let currentEncHash = CryptoEngine.hashHex(encryptedData, algorithm: .sha256)
        guard currentEncHash == file.encryptedSHA256 else {
            throw FileFortressError.integrityCheckFailed
        }
        let aad = Data("FileFortress.\(file.id.uuidString)".utf8)
        let plaintext = try CryptoEngine.decryptAESGCM(encryptedData, using: key, authenticating: aad)
        let plainHash = CryptoEngine.hashHex(plaintext, algorithm: .sha256)
        guard plainHash == file.plaintextSHA256 else {
            throw FileFortressError.integrityCheckFailed
        }
        return plaintext
    }

    public func verifyIntegrity(of file: EncryptedFileModel) -> Bool {
        let url = fileURL(for: file.storedFileName)
        guard let encryptedData = try? Data(contentsOf: url) else { return false }
        return CryptoEngine.hashHex(encryptedData, algorithm: .sha256) == file.encryptedSHA256
    }

    public func deleteFile(_ file: EncryptedFileModel, context: ModelContext) throws {
        let url = fileURL(for: file.storedFileName)
        if fileManager.fileExists(atPath: url.path) {
            try fileManager.removeItem(at: url)
        }
        context.delete(file)
        try context.save()
    }

    /// Creates a password-protected encrypted archive containing selected files with authenticated metadata.
    public func createEncryptedArchive(
        files: [EncryptedFileModel],
        archivePassword: String,
        session: VaultSessionManager
    ) throws -> Data {
        let salt = try CryptoEngine.randomBytes(count: 32)
        var derived = try CryptoEngine.pbkdf2(password: archivePassword, salt: salt, iterations: 150_000, keyByteCount: 32)
        defer { CryptoEngine.secureZero(&derived) }
        let archiveKey = SymmetricKey(data: derived)

        var entries: [EncryptedArchiveEntry] = []
        for file in files {
            var plain = try decryptFile(file, session: session)
            defer { CryptoEngine.secureZero(&plain) }
            let enc = try CryptoEngine.encryptAESGCM(plain, using: archiveKey, authenticating: Data(file.plaintextSHA256.utf8))
            entries.append(EncryptedArchiveEntry(
                displayName: file.displayName,
                originalExtension: file.originalExtension,
                mimeType: file.mimeType,
                categoryName: file.categoryName,
                plaintextSHA256: file.plaintextSHA256,
                encryptedContentBase64: enc.base64EncodedString()
            ))
        }

        let entriesData = try JSONEncoder().encode(entries)
        let manifestHash = CryptoEngine.hashHex(entriesData, algorithm: .sha256)
        let pkg = EncryptedArchivePackage(
            version: EncryptedArchivePackage.formatVersion,
            createdAt: Date(),
            entries: entries,
            manifestSHA256: manifestHash
        )
        let pkgData = try JSONEncoder().encode(pkg)
        let sealedOuter = try CryptoEngine.encryptAESGCM(pkgData, using: archiveKey, authenticating: Data("VaultOS.FileArchive.v1".utf8))

        // Envelope: magic(8) + salt(32) + sealedOuter
        var result = Data("VOSARCH1".utf8)
        result.append(salt)
        result.append(sealedOuter)
        return result
    }

    public func restoreEncryptedArchive(
        archiveData: Data,
        archivePassword: String,
        session: VaultSessionManager,
        context: ModelContext
    ) throws -> Int {
        let magic = Data("VOSARCH1".utf8)
        guard archiveData.count > 40, archiveData.prefix(8) == magic else {
            throw FileFortressError.archiveCorrupted
        }
        let salt = archiveData[8..<40]
        let sealedOuter = archiveData[40...]
        var derived = try CryptoEngine.pbkdf2(password: archivePassword, salt: Data(salt), iterations: 150_000, keyByteCount: 32)
        defer { CryptoEngine.secureZero(&derived) }
        let archiveKey = SymmetricKey(data: derived)

        let pkgData = try CryptoEngine.decryptAESGCM(Data(sealedOuter), using: archiveKey, authenticating: Data("VaultOS.FileArchive.v1".utf8))
        let pkg = try JSONDecoder().decode(EncryptedArchivePackage.self, from: pkgData)
        let recomputedHash = CryptoEngine.hashHex(try JSONEncoder().encode(pkg.entries), algorithm: .sha256)
        guard recomputedHash == pkg.manifestSHA256 else {
            throw FileFortressError.integrityCheckFailed
        }

        var restored = 0
        for entry in pkg.entries {
            guard let encData = Data(base64Encoded: entry.encryptedContentBase64) else {
                throw FileFortressError.archiveCorrupted
            }
            var plain = try CryptoEngine.decryptAESGCM(encData, using: archiveKey, authenticating: Data(entry.plaintextSHA256.utf8))
            defer { CryptoEngine.secureZero(&plain) }
            _ = try importAndEncrypt(
                data: plain,
                displayName: entry.displayName,
                originalExtension: entry.originalExtension,
                mimeType: entry.mimeType,
                categoryName: entry.categoryName,
                session: session,
                context: context
            )
            restored += 1
        }
        return restored
    }

    public func findDuplicateGroups(in files: [EncryptedFileModel]) -> [[EncryptedFileModel]] {
        Dictionary(grouping: files, by: \.plaintextSHA256)
            .values
            .filter { $0.count > 1 }
    }
}
