import Foundation
import CryptoKit
import CommonCrypto
import Security

public enum CryptoError: LocalizedError, Equatable {
    case randomGenerationFailed(OSStatus)
    case keyDerivationFailed(Int32)
    case encryptionFailed
    case decryptionFailed
    case authenticationFailed
    case invalidKeyMaterial
    case invalidRecoveryKey
    case invalidEncoding
    case unsupportedAlgorithm
    case signatureFailed

    public var errorDescription: String? {
        switch self {
        case .randomGenerationFailed(let status):
            return "Cryptographically secure random generation failed (status \(status))."
        case .keyDerivationFailed(let status):
            return "Key derivation failed (status \(status))."
        case .encryptionFailed:
            return "Authenticated encryption failed."
        case .decryptionFailed:
            return "Decryption failed. The payload may be corrupted or the key is incorrect."
        case .authenticationFailed:
            return "Authentication tag verification failed. Data may have been tampered with or the password is wrong."
        case .invalidKeyMaterial:
            return "Invalid cryptographic key material."
        case .invalidRecoveryKey:
            return "Invalid recovery key format or checksum."
        case .invalidEncoding:
            return "Input could not be decoded with the selected encoding."
        case .unsupportedAlgorithm:
            return "Unsupported cryptographic algorithm."
        case .signatureFailed:
            return "Digital signature operation failed."
        }
    }
}

public enum HashAlgorithm: String, CaseIterable, Identifiable, Codable, Sendable {
    case sha256 = "SHA-256"
    case sha384 = "SHA-384"
    case sha512 = "SHA-512"
    case sha3_256 = "SHA3-256"
    case sha3_512 = "SHA3-512"

    public var id: String { rawValue }
    public var bitLength: Int {
        switch self {
        case .sha256, .sha3_256: return 256
        case .sha384: return 384
        case .sha512, .sha3_512: return 512
        }
    }
}

public enum HMACAlgorithm: String, CaseIterable, Identifiable, Codable, Sendable {
    case sha1 = "HMAC-SHA1 (Legacy OTP)"
    case sha256 = "HMAC-SHA256"
    case sha384 = "HMAC-SHA384"
    case sha512 = "HMAC-SHA512"

    public var id: String { rawValue }
}

public enum PBKDF2Algorithm: String, CaseIterable, Identifiable, Codable, Sendable {
    case sha256 = "PBKDF2-HMAC-SHA256"
    case sha512 = "PBKDF2-HMAC-SHA512"

    public var id: String { rawValue }

    var ccAlgorithm: CCPseudoRandomAlgorithm {
        switch self {
        case .sha256: return CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256)
        case .sha512: return CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512)
        }
    }
}

public enum AsymmetricCurve: String, CaseIterable, Identifiable, Codable, Sendable {
    case p256 = "NIST P-256 (ECDSA)"
    case p384 = "NIST P-384 (ECDSA)"
    case p521 = "NIST P-521 (ECDSA)"
    case ed25519 = "Curve25519 (Ed25519)"

    public var id: String { rawValue }
}

public enum KeyPurpose: String, Sendable {
    case vaultItems = "VaultOS.Subkey.VaultItems.v1"
    case authenticator = "VaultOS.Subkey.Authenticator.v1"
    case files = "VaultOS.Subkey.FileFortress.v1"
    case workspace = "VaultOS.Subkey.SecureWorkspace.v1"
    case backup = "VaultOS.Subkey.BackupArchive.v1"
    case keyWrap = "VaultOS.Subkey.DEKWrap.v1"
}

/// Versioned master-key envelope separating the password-derived KEK from the random 256-bit DEK.
/// Password rotation re-wraps `wrappedDEK` without re-encrypting every vault record.
public struct MasterKeyEnvelope: Codable, Equatable, Sendable {
    public static let currentVersion = 1
    public static let defaultIterations: UInt32 = 310_000

    public var version: Int
    public var salt: Data
    public var iterations: UInt32
    public var wrappedDEK: Data
    public var recoverySalt: Data
    public var recoveryWrappedDEK: Data
    public var createdAt: Date
    public var rotatedAt: Date

    public init(
        version: Int = Self.currentVersion,
        salt: Data,
        iterations: UInt32,
        wrappedDEK: Data,
        recoverySalt: Data,
        recoveryWrappedDEK: Data,
        createdAt: Date = Date(),
        rotatedAt: Date = Date()
    ) {
        self.version = version
        self.salt = salt
        self.iterations = iterations
        self.wrappedDEK = wrappedDEK
        self.recoverySalt = recoverySalt
        self.recoveryWrappedDEK = recoveryWrappedDEK
        self.createdAt = createdAt
        self.rotatedAt = rotatedAt
    }
}

public struct AsymmetricKeyPairInfo: Sendable {
    public let curve: AsymmetricCurve
    public let publicKeyPEM: String
    public let privateKeyPEM: String
    public let fingerprintSHA256: String
    public let publicKeyRawHex: String
}

public struct AESGCMPackageInspection: Sendable {
    public let totalBytes: Int
    public let nonceBytes: Int
    public let ciphertextBytes: Int
    public let tagBytes: Int
    public let nonceHex: String
    public let tagHex: String
    public let isValidStructure: Bool
}

public enum CryptoEngine {
    // MARK: - CSPRNG & Memory Zeroization

    /// Generates cryptographically secure random bytes using Apple's `SecRandomCopyBytes`.
    public static func randomBytes(count: Int) throws -> Data {
        guard count >= 0 else { throw CryptoError.invalidKeyMaterial }
        if count == 0 { return Data() }
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { ptr -> OSStatus in
            guard let baseAddress = ptr.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, baseAddress)
        }
        guard status == errSecSuccess else {
            throw CryptoError.randomGenerationFailed(status)
        }
        return bytes
    }

    /// Best-effort constant-time memory zeroization of mutable Data buffers.
    public static func secureZero(_ data: inout Data) {
        let count = data.count
        guard count > 0 else { return }
        data.withUnsafeMutableBytes { rawBuffer in
            if let base = rawBuffer.baseAddress {
                _ = memset_s(base, count, 0, count)
            }
        }
    }

    // MARK: - Key Derivation (PBKDF2 & HKDF)

    public static func pbkdf2(
        password: String,
        salt: Data,
        iterations: UInt32,
        keyByteCount: Int = 32,
        algorithm: PBKDF2Algorithm = .sha256
    ) throws -> Data {
        guard iterations >= 1, keyByteCount > 0 else {
            throw CryptoError.invalidKeyMaterial
        }
        var passwordData = Data(password.utf8)
        defer { secureZero(&passwordData) }

        var derived = Data(count: keyByteCount)
        let status: Int32 = derived.withUnsafeMutableBytes { derivedPtr in
            salt.withUnsafeBytes { saltPtr in
                passwordData.withUnsafeBytes { passPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passPtr.bindMemory(to: Int8.self).baseAddress,
                        passwordData.count,
                        saltPtr.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        algorithm.ccAlgorithm,
                        iterations,
                        derivedPtr.bindMemory(to: UInt8.self).baseAddress,
                        keyByteCount
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw CryptoError.keyDerivationFailed(status)
        }
        return derived
    }

    public static func hkdfDerive(
        inputKey: SymmetricKey,
        salt: Data,
        info: Data,
        outputByteCount: Int = 32
    ) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: inputKey,
            salt: salt,
            info: info,
            outputByteCount: outputByteCount
        )
    }

    public static func deriveSubkey(from dek: SymmetricKey, purpose: KeyPurpose) -> SymmetricKey {
        let info = Data(purpose.rawValue.utf8)
        let salt = Data("VaultOS.DomainSalt.v1".utf8)
        return hkdfDerive(inputKey: dek, salt: salt, info: info, outputByteCount: 32)
    }

    // MARK: - Master-Key Architecture

    /// Creates a new random 256-bit DEK wrapped by both the master password KEK and a separate 256-bit Recovery Key.
    public static func createMasterKeyEnvelope(
        password: String,
        iterations: UInt32 = MasterKeyEnvelope.defaultIterations
    ) throws -> (envelope: MasterKeyEnvelope, dek: SymmetricKey, recoveryKeyFormatted: String) {
        var dekData = try randomBytes(count: 32)
        defer { secureZero(&dekData) }
        let dek = SymmetricKey(data: dekData)

        let salt = try randomBytes(count: 32)
        var kekData = try pbkdf2(password: password, salt: salt, iterations: iterations, keyByteCount: 32)
        defer { secureZero(&kekData) }
        let kek = deriveSubkey(from: SymmetricKey(data: kekData), purpose: .keyWrap)

        let wrappedDEK = try encryptAESGCM(
            dekData,
            using: kek,
            authenticating: Data("VaultOS.DEK.PasswordWrap.v1".utf8)
        )

        var recoveryRaw = try randomBytes(count: 32)
        defer { secureZero(&recoveryRaw) }
        let recoveryKeyFormatted = formatRecoveryKey(recoveryRaw)
        let recoverySalt = try randomBytes(count: 32)
        let recoveryKEK = hkdfDerive(
            inputKey: SymmetricKey(data: recoveryRaw),
            salt: recoverySalt,
            info: Data("VaultOS.DEK.RecoveryWrap.v1".utf8),
            outputByteCount: 32
        )
        let recoveryWrappedDEK = try encryptAESGCM(
            dekData,
            using: recoveryKEK,
            authenticating: Data("VaultOS.DEK.RecoveryWrap.v1".utf8)
        )

        let envelope = MasterKeyEnvelope(
            salt: salt,
            iterations: iterations,
            wrappedDEK: wrappedDEK,
            recoverySalt: recoverySalt,
            recoveryWrappedDEK: recoveryWrappedDEK
        )
        return (envelope, dek, recoveryKeyFormatted)
    }

    public static func unwrapDEK(from envelope: MasterKeyEnvelope, password: String) throws -> SymmetricKey {
        var kekData = try pbkdf2(
            password: password,
            salt: envelope.salt,
            iterations: envelope.iterations,
            keyByteCount: 32
        )
        defer { secureZero(&kekData) }
        let kek = deriveSubkey(from: SymmetricKey(data: kekData), purpose: .keyWrap)

        var dekData = try decryptAESGCM(
            envelope.wrappedDEK,
            using: kek,
            authenticating: Data("VaultOS.DEK.PasswordWrap.v1".utf8)
        )
        defer { secureZero(&dekData) }
        guard dekData.count == 32 else { throw CryptoError.invalidKeyMaterial }
        return SymmetricKey(data: dekData)
    }

    public static func unwrapDEK(from envelope: MasterKeyEnvelope, recoveryKey: String) throws -> SymmetricKey {
        var recoveryRaw = try parseRecoveryKey(recoveryKey)
        defer { secureZero(&recoveryRaw) }
        let recoveryKEK = hkdfDerive(
            inputKey: SymmetricKey(data: recoveryRaw),
            salt: envelope.recoverySalt,
            info: Data("VaultOS.DEK.RecoveryWrap.v1".utf8),
            outputByteCount: 32
        )
        var dekData = try decryptAESGCM(
            envelope.recoveryWrappedDEK,
            using: recoveryKEK,
            authenticating: Data("VaultOS.DEK.RecoveryWrap.v1".utf8)
        )
        defer { secureZero(&dekData) }
        guard dekData.count == 32 else { throw CryptoError.invalidKeyMaterial }
        return SymmetricKey(data: dekData)
    }

    /// Re-wraps the existing DEK under a new master password without re-encrypting vault records.
    public static func rewrapDEK(
        envelope: MasterKeyEnvelope,
        currentDEK: SymmetricKey,
        newPassword: String,
        iterations: UInt32 = MasterKeyEnvelope.defaultIterations
    ) throws -> MasterKeyEnvelope {
        var dekData = currentDEK.withUnsafeBytes { Data($0) }
        defer { secureZero(&dekData) }

        let newSalt = try randomBytes(count: 32)
        var newKEKData = try pbkdf2(password: newPassword, salt: newSalt, iterations: iterations, keyByteCount: 32)
        defer { secureZero(&newKEKData) }
        let newKEK = deriveSubkey(from: SymmetricKey(data: newKEKData), purpose: .keyWrap)

        let newWrappedDEK = try encryptAESGCM(
            dekData,
            using: newKEK,
            authenticating: Data("VaultOS.DEK.PasswordWrap.v1".utf8)
        )

        var updated = envelope
        updated.salt = newSalt
        updated.iterations = iterations
        updated.wrappedDEK = newWrappedDEK
        updated.rotatedAt = Date()
        return updated
    }

    public static func formatRecoveryKey(_ raw32Bytes: Data) -> String {
        let hex = hexEncode(raw32Bytes).uppercased()
        var groups: [String] = []
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let end = hex.index(idx, offsetBy: 4, limitedBy: hex.endIndex) ?? hex.endIndex
            groups.append(String(hex[idx..<end]))
            idx = end
        }
        return "VOS-" + groups.joined(separator: "-")
    }

    public static func parseRecoveryKey(_ formatted: String) throws -> Data {
        let cleaned = formatted
            .uppercased()
            .replacingOccurrences(of: "VOS-", with: "")
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: " ", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count == 64, let data = hexDecode(cleaned), data.count == 32 else {
            throw CryptoError.invalidRecoveryKey
        }
        return data
    }

    // MARK: - AES-GCM Authenticated Encryption

    public static func encryptAESGCM(
        _ plaintext: Data,
        using key: SymmetricKey,
        authenticating aad: Data? = nil
    ) throws -> Data {
        do {
            let nonce = AES.GCM.Nonce()
            let sealed: AES.GCM.SealedBox
            if let aad {
                sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
            } else {
                sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce)
            }
            guard let combined = sealed.combined else {
                throw CryptoError.encryptionFailed
            }
            return combined
        } catch let error as CryptoError {
            throw error
        } catch {
            throw CryptoError.encryptionFailed
        }
    }

    public static func decryptAESGCM(
        _ combined: Data,
        using key: SymmetricKey,
        authenticating aad: Data? = nil
    ) throws -> Data {
        guard combined.count >= 28 else { // 12-byte nonce + 16-byte tag minimum
            throw CryptoError.decryptionFailed
        }
        do {
            let box = try AES.GCM.SealedBox(combined: combined)
            if let aad {
                return try AES.GCM.open(box, using: key, authenticating: aad)
            } else {
                return try AES.GCM.open(box, using: key)
            }
        } catch CryptoKitError.authenticationFailure {
            throw CryptoError.authenticationFailed
        } catch {
            throw CryptoError.decryptionFailed
        }
    }

    public static func encryptCodable<T: Encodable>(
        _ value: T,
        using key: SymmetricKey,
        authenticating aad: Data? = nil
    ) throws -> Data {
        var encoded = try JSONEncoder().encode(value)
        defer { secureZero(&encoded) }
        return try encryptAESGCM(encoded, using: key, authenticating: aad)
    }

    public static func decryptCodable<T: Decodable>(
        _ type: T.Type,
        from ciphertext: Data,
        using key: SymmetricKey,
        authenticating aad: Data? = nil
    ) throws -> T {
        var plaintext = try decryptAESGCM(ciphertext, using: key, authenticating: aad)
        defer { secureZero(&plaintext) }
        return try JSONDecoder().decode(type, from: plaintext)
    }

    public static func inspectAESGCMPackage(_ combined: Data) -> AESGCMPackageInspection {
        let valid = combined.count >= 28
        let nonceData = valid ? combined.prefix(12) : Data()
        let tagData = valid ? combined.suffix(16) : Data()
        let cipherCount = max(0, combined.count - 28)
        return AESGCMPackageInspection(
            totalBytes: combined.count,
            nonceBytes: valid ? 12 : 0,
            ciphertextBytes: cipherCount,
            tagBytes: valid ? 16 : 0,
            nonceHex: hexEncode(nonceData),
            tagHex: hexEncode(tagData),
            isValidStructure: valid
        )
    }

    // MARK: - Hashing (SHA-2 & NIST FIPS 202 SHA-3)

    public static func hash(_ data: Data, algorithm: HashAlgorithm) -> Data {
        switch algorithm {
        case .sha256:
            return Data(SHA256.hash(data: data))
        case .sha384:
            return Data(SHA384.hash(data: data))
        case .sha512:
            return Data(SHA512.hash(data: data))
        case .sha3_256:
            return KeccakSHA3.sha3_256(data)
        case .sha3_512:
            return KeccakSHA3.sha3_512(data)
        }
    }

    public static func hashHex(_ data: Data, algorithm: HashAlgorithm) -> String {
        hexEncode(hash(data, algorithm: algorithm))
    }

    public static func hashFile(at url: URL, algorithm: HashAlgorithm) throws -> String {
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        return hashHex(data, algorithm: algorithm)
    }

    // MARK: - HMAC

    public static func hmac(data: Data, key: Data, algorithm: HMACAlgorithm) -> Data {
        let symKey = SymmetricKey(data: key)
        switch algorithm {
        case .sha1:
            return Data(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: symKey))
        case .sha256:
            return Data(HMAC<SHA256>.authenticationCode(for: data, using: symKey))
        case .sha384:
            return Data(HMAC<SHA384>.authenticationCode(for: data, using: symKey))
        case .sha512:
            return Data(HMAC<SHA512>.authenticationCode(for: data, using: symKey))
        }
    }

    public static func verifyHMAC(data: Data, key: Data, expectedMAC: Data, algorithm: HMACAlgorithm) -> Bool {
        let computed = hmac(data: data, key: key, algorithm: algorithm)
        return constantTimeEqual(computed, expectedMAC)
    }

    public static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
    }

    // MARK: - Asymmetric Key Generation & Digital Signatures

    public static func generateKeyPair(curve: AsymmetricCurve) -> AsymmetricKeyPairInfo {
        switch curve {
        case .p256:
            let priv = P256.Signing.PrivateKey()
            let pub = priv.publicKey
            let fp = hashHex(pub.derRepresentation, algorithm: .sha256)
            return AsymmetricKeyPairInfo(
                curve: curve,
                publicKeyPEM: pub.pemRepresentation,
                privateKeyPEM: priv.pemRepresentation,
                fingerprintSHA256: fp,
                publicKeyRawHex: hexEncode(pub.rawRepresentation)
            )
        case .p384:
            let priv = P384.Signing.PrivateKey()
            let pub = priv.publicKey
            let fp = hashHex(pub.derRepresentation, algorithm: .sha256)
            return AsymmetricKeyPairInfo(
                curve: curve,
                publicKeyPEM: pub.pemRepresentation,
                privateKeyPEM: priv.pemRepresentation,
                fingerprintSHA256: fp,
                publicKeyRawHex: hexEncode(pub.rawRepresentation)
            )
        case .p521:
            let priv = P521.Signing.PrivateKey()
            let pub = priv.publicKey
            let fp = hashHex(pub.derRepresentation, algorithm: .sha256)
            return AsymmetricKeyPairInfo(
                curve: curve,
                publicKeyPEM: pub.pemRepresentation,
                privateKeyPEM: priv.pemRepresentation,
                fingerprintSHA256: fp,
                publicKeyRawHex: hexEncode(pub.rawRepresentation)
            )
        case .ed25519:
            let priv = Curve25519.Signing.PrivateKey()
            let pub = priv.publicKey
            let pubB64 = pub.rawRepresentation.base64EncodedString()
            let privB64 = priv.rawRepresentation.base64EncodedString()
            let pubPEM = "-----BEGIN ED25519 PUBLIC KEY-----\n\(pubB64)\n-----END ED25519 PUBLIC KEY-----"
            let privPEM = "-----BEGIN ED25519 PRIVATE KEY-----\n\(privB64)\n-----END ED25519 PRIVATE KEY-----"
            let fp = hashHex(pub.rawRepresentation, algorithm: .sha256)
            return AsymmetricKeyPairInfo(
                curve: curve,
                publicKeyPEM: pubPEM,
                privateKeyPEM: privPEM,
                fingerprintSHA256: fp,
                publicKeyRawHex: hexEncode(pub.rawRepresentation)
            )
        }
    }

    public static func sign(data: Data, privateKeyPEM: String, curve: AsymmetricCurve) throws -> Data {
        do {
            switch curve {
            case .p256:
                let key = try P256.Signing.PrivateKey(pemRepresentation: privateKeyPEM)
                return try key.signature(for: data).derRepresentation
            case .p384:
                let key = try P384.Signing.PrivateKey(pemRepresentation: privateKeyPEM)
                return try key.signature(for: data).derRepresentation
            case .p521:
                let key = try P521.Signing.PrivateKey(pemRepresentation: privateKeyPEM)
                return try key.signature(for: data).derRepresentation
            case .ed25519:
                let b64 = stripPEMHeaders(privateKeyPEM)
                guard let raw = Data(base64Encoded: b64) else { throw CryptoError.invalidKeyMaterial }
                let key = try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
                return try key.signature(for: data)
            }
        } catch {
            throw CryptoError.signatureFailed
        }
    }

    public static func verify(data: Data, signature: Data, publicKeyPEM: String, curve: AsymmetricCurve) -> Bool {
        do {
            switch curve {
            case .p256:
                let key = try P256.Signing.PublicKey(pemRepresentation: publicKeyPEM)
                let sig = try P256.Signing.ECDSASignature(derRepresentation: signature)
                return key.isValidSignature(sig, for: data)
            case .p384:
                let key = try P384.Signing.PublicKey(pemRepresentation: publicKeyPEM)
                let sig = try P384.Signing.ECDSASignature(derRepresentation: signature)
                return key.isValidSignature(sig, for: data)
            case .p521:
                let key = try P521.Signing.PublicKey(pemRepresentation: publicKeyPEM)
                let sig = try P521.Signing.ECDSASignature(derRepresentation: signature)
                return key.isValidSignature(sig, for: data)
            case .ed25519:
                let b64 = stripPEMHeaders(publicKeyPEM)
                guard let raw = Data(base64Encoded: b64) else { return false }
                let key = try Curve25519.Signing.PublicKey(rawRepresentation: raw)
                return key.isValidSignature(signature, for: data)
            }
        } catch {
            return false
        }
    }

    private static func stripPEMHeaders(_ pem: String) -> String {
        pem.components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") && !$0.trimmingCharacters(in: .whitespaces).isEmpty }
            .joined()
    }

    // MARK: - Encodings (Not Encryption)

    public static func hexEncode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    public static func hexDecode(_ hex: String) -> Data? {
        let cleaned = hex.replacingOccurrences(of: " ", with: "").replacingOccurrences(of: "\n", with: "")
        guard cleaned.count % 2 == 0 else { return nil }
        var data = Data(capacity: cleaned.count / 2)
        var idx = cleaned.startIndex
        while idx < cleaned.endIndex {
            let next = cleaned.index(idx, offsetBy: 2)
            guard let byte = UInt8(cleaned[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }

    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func base64URLDecode(_ string: String) -> Data? {
        var b64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = b64.count % 4
        if remainder > 0 {
            b64.append(String(repeating: "=", count: 4 - remainder))
        }
        return Data(base64Encoded: b64)
    }

    public static func binaryEncode(_ data: Data) -> String {
        data.map { byte in
            let str = String(byte, radix: 2)
            return String(repeating: "0", count: max(0, 8 - str.count)) + str
        }.joined(separator: " ")
    }

    public static func binaryDecode(_ string: String) -> Data? {
        let cleaned = string.replacingOccurrences(of: " ", with: "").replacingOccurrences(of: "\n", with: "")
        guard cleaned.count % 8 == 0 else { return nil }
        var data = Data(capacity: cleaned.count / 8)
        var idx = cleaned.startIndex
        while idx < cleaned.endIndex {
            let next = cleaned.index(idx, offsetBy: 8)
            guard let byte = UInt8(cleaned[idx..<next], radix: 2) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }
}

// MARK: - Verified NIST FIPS 202 SHA-3 (Keccak-f[1600])

enum KeccakSHA3 {
    private static let roundConstants: [UInt64] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ]

    private static let rotationOffsets: [Int] = [
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14
    ]

    static func sha3_256(_ data: Data) -> Data {
        sponge(data, rateBytes: 136, outputBytes: 32)
    }

    static func sha3_512(_ data: Data) -> Data {
        sponge(data, rateBytes: 72, outputBytes: 64)
    }

    private static func rotl64(_ x: UInt64, _ n: Int) -> UInt64 {
        guard n > 0 else { return x }
        return (x << n) | (x >> (64 - n))
    }

    private static func keccakF1600(_ state: inout [UInt64]) {
        var c = [UInt64](repeating: 0, count: 5)
        var d = [UInt64](repeating: 0, count: 5)
        var b = [UInt64](repeating: 0, count: 25)

        for round in 0..<24 {
            // Theta
            for x in 0..<5 {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            }
            for x in 0..<5 {
                d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1)
            }
            for x in 0..<5 {
                for y in stride(from: 0, to: 25, by: 5) {
                    state[y + x] ^= d[x]
                }
            }

            // Rho and Pi
            for x in 0..<5 {
                for y in 0..<5 {
                    let idx = x + 5 * y
                    let newX = y
                    let newY = (2 * x + 3 * y) % 5
                    b[newX + 5 * newY] = rotl64(state[idx], rotationOffsets[idx])
                }
            }

            // Chi
            for y in stride(from: 0, to: 25, by: 5) {
                for x in 0..<5 {
                    state[y + x] = b[y + x] ^ ((~b[y + ((x + 1) % 5)]) & b[y + ((x + 2) % 5)])
                }
            }

            // Iota
            state[0] ^= roundConstants[round]
        }
    }

    private static func sponge(_ input: Data, rateBytes: Int, outputBytes: Int) -> Data {
        var state = [UInt64](repeating: 0, count: 25)
        var padded = Array(input)
        padded.append(0x06) // FIPS 202 SHA-3 domain separation byte
        while padded.count % rateBytes != 0 {
            padded.append(0x00)
        }
        padded[padded.count - 1] |= 0x80

        var offset = 0
        while offset < padded.count {
            for i in 0..<(rateBytes / 8) {
                var lane: UInt64 = 0
                for b in 0..<8 {
                    lane |= UInt64(padded[offset + i * 8 + b]) << (8 * b)
                }
                state[i] ^= lane
            }
            keccakF1600(&state)
            offset += rateBytes
        }

        var output = Data(capacity: outputBytes)
        while output.count < outputBytes {
            for i in 0..<(rateBytes / 8) {
                var lane = state[i]
                for _ in 0..<8 {
                    if output.count < outputBytes {
                        output.append(UInt8(lane & 0xFF))
                        lane >>= 8
                    }
                }
            }
            if output.count < outputBytes {
                keccakF1600(&state)
            }
        }
        return output
    }
}
