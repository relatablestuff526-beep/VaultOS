import XCTest
import SwiftData
@testable import VaultOS

@MainActor
final class IntegrationTests: XCTestCase {
    func testFullEndToEndVaultLifecycle() throws {
        let schema = Schema(versionedSchema: VaultOSSchemaV1.self)
        let config = ModelConfiguration(schema: schema, isStoredInMemoryOnly: true)
        let container = try ModelContainer(for: schema, configurations: [config])
        let context = container.mainContext

        let session = VaultSessionManager(
            keychain: InMemoryKeychainService(),
            pbkdf2Iterations: 10_000
        )
        let repo = VaultRepository(context: context, session: session)

        // 1. Initialize & Unlock
        _ = try session.initializeVault(masterPassword: "IntegrationMasterPass!2026")
        XCTAssertTrue(session.isUnlocked)

        // 2. Create Vault & Add Login
        let vault = try repo.ensureDefaultVault()
        let generatedPW = try PasswordEngine.generatePassword(options: PasswordGeneratorOptions(length: 20))
        var loginPayload = VaultItemPayload()
        var login = LoginRecord()
        login.username = "alice"
        login.email = "alice@example.com"
        login.password = generatedPW
        login.websiteURL = "https://github.com"
        loginPayload.login = login

        let savedItem = try repo.saveVaultItem(
            vaultID: vault.id,
            recordType: .login,
            title: "GitHub",
            subtitle: "alice",
            categoryName: "Developer",
            tags: ["code", "primary"],
            payload: loginPayload
        )

        // 3. Edit Login & Verify Password History + Revision Snapshot
        let rotatedPW = try PasswordEngine.generatePassword(options: PasswordGeneratorOptions(length: 24))
        loginPayload.login?.password = rotatedPW
        _ = try repo.saveVaultItem(
            existing: savedItem,
            vaultID: vault.id,
            recordType: .login,
            title: "GitHub",
            subtitle: "alice",
            categoryName: "Developer",
            tags: ["code", "primary"],
            payload: loginPayload
        )
        let decryptedAfterEdit = try repo.decryptVaultItemPayload(savedItem)
        XCTAssertEqual(decryptedAfterEdit.login?.password, rotatedPW)
        XCTAssertEqual(decryptedAfterEdit.passwordHistory.first?.password, generatedPW)

        // 4. Add Authenticator & Generate TOTP
        let authEntry = try repo.saveAuthenticatorEntry(
            issuer: "GitHub",
            accountName: "alice@example.com",
            otpType: .totp,
            algorithm: .sha1,
            digits: 6,
            period: 30,
            counter: 0,
            payload: AuthenticatorPayload(secretBase32: "JBSWY3DPEHPK3PXP")
        )
        let authPayload = try repo.decryptAuthenticatorPayload(authEntry)
        let totp = try OTPGenerator.generateTOTP(base32Secret: authPayload.secretBase32)
        XCTAssertEqual(totp.count, 6)

        // 5. Encrypt & Decrypt File in File Fortress
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("VaultOS_FF_\(UUID().uuidString)")
        let fileService = FileFortressService(storageRoot: tempDir)
        let sampleData = Data("Confidential VaultOS document content.".utf8)
        let encryptedFile = try fileService.importAndEncrypt(
            data: sampleData,
            displayName: "secret.txt",
            originalExtension: "txt",
            mimeType: "text/plain",
            session: session,
            context: context
        )
        XCTAssertTrue(fileService.verifyIntegrity(of: encryptedFile))
        let decryptedFile = try fileService.decryptFile(encryptedFile, session: session)
        XCTAssertEqual(decryptedFile, sampleData)

        // 6. Run Security Center Audit
        let settings = AppSettingsStore(defaults: UserDefaults(suiteName: "VaultOS.Test.\(UUID().uuidString)") ?? .standard)
        let audit = try SecurityAuditService.runAudit(repository: repo, settings: settings, persist: true)
        XCTAssertEqual(audit.totalItemsScanned, 1)

        // 7. Create Encrypted Backup & Restore into a Fresh Container
        let backupDir = FileManager.default.temporaryDirectory.appendingPathComponent("VaultOS_BK_\(UUID().uuidString)")
        let backupService = BackupService(backupRoot: backupDir, kdfIterations: 10_000)
        let backupResult = try backupService.createBackup(repository: repo, backupPassword: "BackupStrongPass!2026")
        XCTAssertTrue(backupService.verifyBackupIntegrity(record: backupResult.record, context: context))

        let preview = try backupService.inspectBackup(data: backupResult.data, backupPassword: "BackupStrongPass!2026")
        XCTAssertEqual(preview.vaultItemCount, 1)
        XCTAssertEqual(preview.authenticatorCount, 1)

        let freshContainer = try ModelContainer(for: schema, configurations: [ModelConfiguration(schema: schema, isStoredInMemoryOnly: true)])
        let freshRepo = VaultRepository(context: freshContainer.mainContext, session: session)
        let restored = try backupService.applyRestore(preview: preview, repository: freshRepo)
        XCTAssertEqual(restored, 2)

        // 8. Lock Vault & Confirm Protected Data Cannot Be Decrypted
        session.lock()
        XCTAssertFalse(session.isUnlocked)
        XCTAssertThrowsError(try repo.decryptVaultItemPayload(savedItem))
        XCTAssertThrowsError(try fileService.decryptFile(encryptedFile, session: session))
    }
}
