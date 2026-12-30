import XCTest
import CryptoKit
import SwiftData
@testable import VaultOS

@MainActor
final class SecurityTests: XCTestCase {
    private func makeSession() -> VaultSessionManager {
        VaultSessionManager(
            keychain: InMemoryKeychainService(),
            pbkdf2Iterations: 10_000 // fast iterations for test execution
        )
    }

    func testIncorrectMasterPasswordAndRecoveryKeyRejected() throws {
        let session = makeSession()
        let recoveryKey = try session.initializeVault(masterPassword: "CorrectMasterPassword!2026")
        session.lock()
        XCTAssertFalse(session.isUnlocked)

        XCTAssertThrowsError(try session.unlock(masterPassword: "WrongMasterPassword!2026")) { err in
            XCTAssertEqual(err as? SessionError, .invalidMasterPassword)
        }
        XCTAssertFalse(session.isUnlocked)

        XCTAssertThrowsError(try session.unlock(recoveryKey: "VOS-0000-0000-0000")) { err in
            XCTAssertEqual(err as? SessionError, .invalidRecoveryKey)
        }

        // Valid recovery key succeeds
        try session.unlock(recoveryKey: recoveryKey)
        XCTAssertTrue(session.isUnlocked)
    }

    func testTamperedCiphertextAndInvalidAADRejected() throws {
        let key = SymmetricKey(size: .bits256)
        let aad = Data("VaultItem.123".utf8)
        var ciphertext = try CryptoEngine.encryptAESGCM(Data("TopSecret".utf8), using: key, authenticating: aad)

        // Flip a bit in the authentication tag / ciphertext
        ciphertext[ciphertext.count - 1] ^= 0xFF
        XCTAssertThrowsError(try CryptoEngine.decryptAESGCM(ciphertext, using: key, authenticating: aad)) { err in
            XCTAssertTrue(err as? CryptoError == .authenticationFailed || err as? CryptoError == .decryptionFailed)
        }

        // Wrong AAD must fail
        let validCipher = try CryptoEngine.encryptAESGCM(Data("TopSecret".utf8), using: key, authenticating: aad)
        XCTAssertThrowsError(try CryptoEngine.decryptAESGCM(validCipher, using: key, authenticating: Data("WrongAAD".utf8)))
    }

    func testMasterPasswordRotationRewrapsDEKWithoutLosingRecords() throws {
        let session = makeSession()
        _ = try session.initializeVault(masterPassword: "InitialMasterPassword#1")
        let keyBefore = try session.requireSubkey(for: .vaultItems)
        let sealed = try CryptoEngine.encryptAESGCM(Data("PersistentSecret".utf8), using: keyBefore)

        try session.changeMasterPassword(
            currentPassword: "InitialMasterPassword#1",
            newPassword: "RotatedMasterPassword#2"
        )
        session.lock()

        // Old password must fail now
        XCTAssertThrowsError(try session.unlock(masterPassword: "InitialMasterPassword#1"))

        // New password unwraps the exact same DEK
        try session.unlock(masterPassword: "RotatedMasterPassword#2")
        let keyAfter = try session.requireSubkey(for: .vaultItems)
        let opened = try CryptoEngine.decryptAESGCM(sealed, using: keyAfter)
        XCTAssertEqual(String(data: opened, encoding: .utf8), "PersistentSecret")
    }

    func testUnauthorizedAccessWhileLockedThrows() throws {
        let session = makeSession()
        _ = try session.initializeVault(masterPassword: "SecureMasterPass!99")
        session.lock()

        XCTAssertThrowsError(try session.requireSubkey(for: .vaultItems)) { err in
            XCTAssertEqual(err as? SessionError, .vaultLocked)
        }
    }

    func testCorruptedBackupRejected() throws {
        let backupService = BackupService(
            backupRoot: FileManager.default.temporaryDirectory.appendingPathComponent("VaultOS_CorruptTest_\(UUID().uuidString)"),
            kdfIterations: 10_000
        )
        let corrupted = Data("NOT_A_VALID_BACKUP_PAYLOAD".utf8)
        XCTAssertThrowsError(try backupService.inspectBackup(data: corrupted, backupPassword: "Password123!"))
    }

    func testDiagnosticsNeverLeakSecrets() throws {
        let session = makeSession()
        let masterPW = "UltraSecretMasterPass!7788"
        let recoveryKey = try session.initializeVault(masterPassword: masterPW)
        let report = session.safeDiagnosticReport()

        XCTAssertFalse(report.contains(masterPW))
        XCTAssertFalse(report.contains(recoveryKey))
        XCTAssertTrue(report.contains("Zero-Secret Output"))
    }
}
