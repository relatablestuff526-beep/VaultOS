import Foundation
import CryptoKit
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

public enum SessionError: LocalizedError, Equatable {
    case notInitialized
    case vaultLocked
    case invalidMasterPassword
    case invalidRecoveryKey
    case invalidPIN
    case lockedOut(TimeInterval)
    case biometricUnavailable(String)
    case weakMasterPassword

    public var errorDescription: String? {
        switch self {
        case .notInitialized:
            return "VaultOS has not been initialized yet."
        case .vaultLocked:
            return "VaultOS is locked. Authenticate to access protected data."
        case .invalidMasterPassword:
            return "Incorrect master password."
        case .invalidRecoveryKey:
            return "Invalid recovery key. Please verify every group of characters."
        case .invalidPIN:
            return "Incorrect PIN."
        case .lockedOut(let remaining):
            return "Too many failed attempts. Try again in \(Int(ceil(remaining))) seconds."
        case .biometricUnavailable(let reason):
            return reason
        case .weakMasterPassword:
            return "Master password must be at least 10 characters."
        }
    }
}

/// Central security session controller managing the in-memory DEK, locking, auto-lock, PIN, biometrics, and safe clipboard.
@MainActor
public final class VaultSessionManager: ObservableObject {
    private enum KeychainKeys {
        static let masterEnvelope = "vaultos.master.envelope.v1"
        static let biometricWrappedDEK = "vaultos.biometric.dek.v1"
        static let pinSalt = "vaultos.pin.salt.v1"
        static let pinHash = "vaultos.pin.hash.v1"
        static let pinWrappedDEK = "vaultos.pin.dek.v1"
        static let recoveryVerified = "vaultos.recovery.verified.v1"
    }

    @Published public private(set) var isSetupComplete: Bool = false
    @Published public private(set) var isUnlocked: Bool = false
    @Published public var isPrivacyCurtainVisible: Bool = false
    @Published public private(set) var isBiometricUnlockEnabled: Bool = false
    @Published public private(set) var isPINEnabled: Bool = false
    @Published public private(set) var isRecoveryKeyVerified: Bool = false
    @Published public private(set) var failedAttempts: Int = 0
    @Published public private(set) var lockoutUntil: Date?
    @Published public private(set) var lastUnlockedAt: Date?
    @Published public private(set) var lastClipboardCopyMessage: String?

    private var activeDEK: SymmetricKey?
    private let keychain: KeychainStoring
    private let biometricService: BiometricAuthService
    private let pbkdf2Iterations: UInt32
    private var autoLockTimer: Timer?
    private var lastInteractionDate: Date = Date()

    public var autoLockIntervalSeconds: TimeInterval = 300 {
        didSet { restartAutoLockTimer() }
    }

    public init(
        keychain: KeychainStoring = KeychainService.shared,
        biometricService: BiometricAuthService = .shared,
        pbkdf2Iterations: UInt32 = MasterKeyEnvelope.defaultIterations
    ) {
        self.keychain = keychain
        self.biometricService = biometricService
        self.pbkdf2Iterations = pbkdf2Iterations
        refreshStateFromKeychain()
    }

    public func refreshStateFromKeychain() {
        let envelopeData = try? keychain.load(forKey: KeychainKeys.masterEnvelope)
        isSetupComplete = envelopeData != nil
        isBiometricUnlockEnabled = (try? keychain.load(forKey: KeychainKeys.biometricWrappedDEK)) != nil
        isPINEnabled = (try? keychain.load(forKey: KeychainKeys.pinHash)) != nil
        isRecoveryKeyVerified = (try? keychain.load(forKey: KeychainKeys.recoveryVerified)) != nil
    }

    // MARK: - Vault Initialization

    /// Initializes the master key envelope and unlocks the session. Returns the formatted Recovery Key ONCE for the user to record.
    public func initializeVault(masterPassword: String) throws -> String {
        guard masterPassword.count >= 10 else {
            throw SessionError.weakMasterPassword
        }
        let created = try CryptoEngine.createMasterKeyEnvelope(
            password: masterPassword,
            iterations: pbkdf2Iterations
        )
        let envelopeData = try JSONEncoder().encode(created.envelope)
        try keychain.save(envelopeData, forKey: KeychainKeys.masterEnvelope)

        activeDEK = created.dek
        isSetupComplete = true
        isUnlocked = true
        failedAttempts = 0
        lockoutUntil = nil
        lastUnlockedAt = Date()
        recordUserInteraction()
        return created.recoveryKeyFormatted
    }

    public func markRecoveryKeyVerified() {
        try? keychain.save(Data([1]), forKey: KeychainKeys.recoveryVerified)
        isRecoveryKeyVerified = true
    }

    // MARK: - Unlock / Lock

    public func unlock(masterPassword: String) throws {
        try enforceLockout()
        guard let envelopeData = try keychain.load(forKey: KeychainKeys.masterEnvelope) else {
            throw SessionError.notInitialized
        }
        let envelope = try JSONDecoder().decode(MasterKeyEnvelope.self, from: envelopeData)
        do {
            let dek = try CryptoEngine.unwrapDEK(from: envelope, password: masterPassword)
            completeUnlock(with: dek)
        } catch {
            registerFailedAttempt()
            throw SessionError.invalidMasterPassword
        }
    }

    public func unlock(recoveryKey: String) throws {
        try enforceLockout()
        guard let envelopeData = try keychain.load(forKey: KeychainKeys.masterEnvelope) else {
            throw SessionError.notInitialized
        }
        let envelope = try JSONDecoder().decode(MasterKeyEnvelope.self, from: envelopeData)
        do {
            let dek = try CryptoEngine.unwrapDEK(from: envelope, recoveryKey: recoveryKey)
            completeUnlock(with: dek)
        } catch {
            registerFailedAttempt()
            throw SessionError.invalidRecoveryKey
        }
    }

    public func unlockWithBiometrics() async throws {
        try enforceLockout()
        guard isBiometricUnlockEnabled,
              let storedDEKData = try keychain.load(forKey: KeychainKeys.biometricWrappedDEK) else {
            throw SessionError.biometricUnavailable("Biometric unlock is not configured.")
        }
        let result = await biometricService.authenticate(reason: "Unlock VaultOS")
        switch result {
        case .success:
            completeUnlock(with: SymmetricKey(data: storedDEKData))
        case .cancelled:
            throw SessionError.biometricUnavailable("Authentication cancelled.")
        case .unavailable(let msg), .failed(let msg):
            throw SessionError.biometricUnavailable(msg)
        }
    }

    public func unlock(pin: String) throws {
        try enforceLockout()
        guard let salt = try keychain.load(forKey: KeychainKeys.pinSalt),
              let expectedHash = try keychain.load(forKey: KeychainKeys.pinHash),
              let wrappedDEK = try keychain.load(forKey: KeychainKeys.pinWrappedDEK) else {
            throw SessionError.invalidPIN
        }
        var derived = try CryptoEngine.pbkdf2(password: pin, salt: salt, iterations: 120_000, keyByteCount: 32)
        defer { CryptoEngine.secureZero(&derived) }
        let checkHash = CryptoEngine.hash(derived, algorithm: .sha256)
        guard CryptoEngine.constantTimeEqual(checkHash, expectedHash) else {
            registerFailedAttempt()
            throw SessionError.invalidPIN
        }
        var dekData = try CryptoEngine.decryptAESGCM(
            wrappedDEK,
            using: SymmetricKey(data: derived),
            authenticating: Data("VaultOS.PINWrap.v1".utf8)
        )
        defer { CryptoEngine.secureZero(&dekData) }
        completeUnlock(with: SymmetricKey(data: dekData))
    }

    public func lock() {
        activeDEK = nil
        isUnlocked = false
        autoLockTimer?.invalidate()
        autoLockTimer = nil
    }

    private func completeUnlock(with dek: SymmetricKey) {
        activeDEK = dek
        isUnlocked = true
        failedAttempts = 0
        lockoutUntil = nil
        lastUnlockedAt = Date()
        recordUserInteraction()
    }

    private func enforceLockout() throws {
        if let until = lockoutUntil {
            let remaining = until.timeIntervalSinceNow
            if remaining > 0 {
                throw SessionError.lockedOut(remaining)
            } else {
                lockoutUntil = nil
            }
        }
    }

    private func registerFailedAttempt() {
        failedAttempts += 1
        if failedAttempts >= 5 {
            let backoff = min(300.0, pow(2.0, Double(failedAttempts - 4)) * 5.0)
            lockoutUntil = Date().addingTimeInterval(backoff)
        }
    }

    // MARK: - Key Access & Subkey Derivation

    public func requireSubkey(for purpose: KeyPurpose) throws -> SymmetricKey {
        guard isUnlocked, let dek = activeDEK else {
            throw SessionError.vaultLocked
        }
        recordUserInteraction()
        return CryptoEngine.deriveSubkey(from: dek, purpose: purpose)
    }

    /// Re-wraps the DEK with a new master password without re-encrypting vault items.
    public func changeMasterPassword(currentPassword: String, newPassword: String) throws {
        guard newPassword.count >= 10 else { throw SessionError.weakMasterPassword }
        guard let envelopeData = try keychain.load(forKey: KeychainKeys.masterEnvelope) else {
            throw SessionError.notInitialized
        }
        let envelope = try JSONDecoder().decode(MasterKeyEnvelope.self, from: envelopeData)
        let verifiedDEK: SymmetricKey
        do {
            verifiedDEK = try CryptoEngine.unwrapDEK(from: envelope, password: currentPassword)
        } catch {
            throw SessionError.invalidMasterPassword
        }
        let updated = try CryptoEngine.rewrapDEK(
            envelope: envelope,
            currentDEK: verifiedDEK,
            newPassword: newPassword,
            iterations: pbkdf2Iterations
        )
        let updatedData = try JSONEncoder().encode(updated)
        try keychain.save(updatedData, forKey: KeychainKeys.masterEnvelope)
        activeDEK = verifiedDEK
    }

    public func setBiometricUnlock(enabled: Bool) throws {
        if enabled {
            guard isUnlocked, let dek = activeDEK else { throw SessionError.vaultLocked }
            var dekData = dek.withUnsafeBytes { Data($0) }
            defer { CryptoEngine.secureZero(&dekData) }
            try keychain.save(dekData, forKey: KeychainKeys.biometricWrappedDEK)
            isBiometricUnlockEnabled = true
        } else {
            try keychain.delete(forKey: KeychainKeys.biometricWrappedDEK)
            isBiometricUnlockEnabled = false
        }
    }

    public func configurePIN(_ pin: String) throws {
        guard pin.count >= 4, pin.allSatisfy(\.isNumber) else { throw SessionError.invalidPIN }
        guard isUnlocked, let dek = activeDEK else { throw SessionError.vaultLocked }
        let salt = try CryptoEngine.randomBytes(count: 32)
        var derived = try CryptoEngine.pbkdf2(password: pin, salt: salt, iterations: 120_000, keyByteCount: 32)
        defer { CryptoEngine.secureZero(&derived) }
        let pinHash = CryptoEngine.hash(derived, algorithm: .sha256)
        var dekData = dek.withUnsafeBytes { Data($0) }
        defer { CryptoEngine.secureZero(&dekData) }
        let wrapped = try CryptoEngine.encryptAESGCM(
            dekData,
            using: SymmetricKey(data: derived),
            authenticating: Data("VaultOS.PINWrap.v1".utf8)
        )
        try keychain.save(salt, forKey: KeychainKeys.pinSalt)
        try keychain.save(pinHash, forKey: KeychainKeys.pinHash)
        try keychain.save(wrapped, forKey: KeychainKeys.pinWrappedDEK)
        isPINEnabled = true
    }

    public func disablePIN() throws {
        try keychain.delete(forKey: KeychainKeys.pinSalt)
        try keychain.delete(forKey: KeychainKeys.pinHash)
        try keychain.delete(forKey: KeychainKeys.pinWrappedDEK)
        isPINEnabled = false
    }

    public func resetAllCredentials() throws {
        lock()
        try keychain.deleteAll()
        refreshStateFromKeychain()
    }

    // MARK: - Auto-Lock & Scene Lifecycle

    public func recordUserInteraction() {
        lastInteractionDate = Date()
        if isUnlocked && autoLockIntervalSeconds > 0 {
            restartAutoLockTimer()
        }
    }

    private func restartAutoLockTimer() {
        autoLockTimer?.invalidate()
        guard isUnlocked, autoLockIntervalSeconds > 0 else { return }
        autoLockTimer = Timer.scheduledTimer(withTimeInterval: 10, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.isUnlocked else { return }
                if Date().timeIntervalSince(self.lastInteractionDate) >= self.autoLockIntervalSeconds {
                    self.lock()
                }
            }
        }
    }

    public func handleScenePhase(_ phase: ScenePhase, lockOnBackground: Bool) {
        switch phase {
        case .active:
            isPrivacyCurtainVisible = false
            if isUnlocked && autoLockIntervalSeconds > 0 && Date().timeIntervalSince(lastInteractionDate) >= autoLockIntervalSeconds {
                lock()
            }
        case .inactive:
            isPrivacyCurtainVisible = true
        case .background:
            isPrivacyCurtainVisible = true
            if lockOnBackground {
                lock()
            }
        @unknown default:
            isPrivacyCurtainVisible = true
        }
    }

    // MARK: - Safe Clipboard

    public func copySensitive(_ value: String, label: String, expireAfterSeconds: TimeInterval = 45) {
        #if canImport(UIKit)
        let options: [UIPasteboard.OptionsKey: Any] = [
            .localOnly: true,
            .expirationDate: Date().addingTimeInterval(max(10, expireAfterSeconds))
        ]
        UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: value]], options: options)
        #endif
        lastClipboardCopyMessage = "\(label) copied (auto-clears in \(Int(expireAfterSeconds))s)"
    }

    public func clearClipboardNow() {
        #if canImport(UIKit)
        UIPasteboard.general.items = []
        #endif
        lastClipboardCopyMessage = "Clipboard cleared"
    }

    // MARK: - Safe Diagnostics (Zero Secrets)

    public func safeDiagnosticReport() -> String {
        let lines = [
            "VaultOS Diagnostic Summary (Zero-Secret Output)",
            "Initialized: \(isSetupComplete)",
            "Session State: \(isUnlocked ? "Unlocked" : "Locked")",
            "Biometric Unlock Enabled: \(isBiometricUnlockEnabled)",
            "Biometric Hardware: \(biometricService.availableBiometricType().rawValue)",
            "PIN Enabled: \(isPINEnabled)",
            "Recovery Key Verified: \(isRecoveryKeyVerified)",
            "Auto-Lock Timeout: \(Int(autoLockIntervalSeconds))s",
            "Failed Unlock Attempts: \(failedAttempts)",
            "Key Architecture: PBKDF2-HMAC-SHA256 + HKDF-SHA256 + AES-256-GCM",
            "Note: Master passwords, DEKs, OTP seeds, and recovery keys are never logged or exported in diagnostics."
        ]
        return lines.joined(separator: "\n")
    }
}
