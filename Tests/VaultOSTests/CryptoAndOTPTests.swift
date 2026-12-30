import XCTest
import CryptoKit
@testable import VaultOS

final class CryptoAndOTPTests: XCTestCase {
    func testCSPRNGRandomBytesUniqueness() throws {
        let a = try CryptoEngine.randomBytes(count: 32)
        let b = try CryptoEngine.randomBytes(count: 32)
        XCTAssertEqual(a.count, 32)
        XCTAssertNotEqual(a, b)
    }

    func testPasswordGenerationAndStrengthAnalysis() throws {
        var opts = PasswordGeneratorOptions()
        opts.length = 24
        opts.excludeAmbiguous = true
        let pw = try PasswordEngine.generatePassword(options: opts)
        XCTAssertEqual(pw.count, 24)
        let analysis = PasswordEngine.analyze(pw)
        XCTAssertGreaterThan(analysis.entropyBits, 65)
        XCTAssertTrue(analysis.level == .strong || analysis.level == .fortress)

        let weak = PasswordEngine.analyze("12345678")
        XCTAssertTrue(weak.hasPatterns)
        XCTAssertTrue(weak.level == .critical || weak.level == .weak)

        let rep = PasswordEngine.analyze("aaaaaaaaaaaa")
        XCTAssertTrue(rep.hasRepetition)
    }

    func testPassphrasePINHexTokenUUIDBulk() throws {
        let phrase = try PasswordEngine.generatePassphrase(options: PassphraseOptions(wordCount: 5, separator: "-"))
        XCTAssertEqual(phrase.split(separator: "-").count, 5)

        let pin = try PasswordEngine.generatePIN(digits: 8)
        XCTAssertEqual(pin.count, 8)
        XCTAssertTrue(pin.allSatisfy(\.isNumber))

        let hex = try PasswordEngine.generateHex(byteCount: 16)
        XCTAssertEqual(hex.count, 32)

        let token = try PasswordEngine.generateToken(byteCount: 24)
        XCTAssertFalse(token.isEmpty)

        let uuid = PasswordEngine.generateUUID()
        XCTAssertNotNil(UUID(uuidString: uuid))

        let bulk = try PasswordEngine.generateBulk(count: 5) { try PasswordEngine.generatePassword() }
        XCTAssertEqual(Set(bulk).count, 5)
    }

    func testSHA2AndNISTSHA3Vectors() {
        // NIST FIPS 202 empty string vectors
        XCTAssertEqual(
            CryptoEngine.hashHex(Data(), algorithm: .sha256),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        XCTAssertEqual(
            CryptoEngine.hashHex(Data(), algorithm: .sha3_256),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        )
        XCTAssertEqual(
            CryptoEngine.hashHex(Data("abc".utf8), algorithm: .sha3_256),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        )
        XCTAssertEqual(
            CryptoEngine.hashHex(Data(), algorithm: .sha3_512),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        )
    }

    func testHMACAndAESGCMAndSignatures() throws {
        let msg = Data("VaultOS Integrity Test".utf8)
        let key = Data("super-secret-hmac-key".utf8)
        let mac = CryptoEngine.hmac(data: msg, key: key, algorithm: .sha256)
        XCTAssertTrue(CryptoEngine.verifyHMAC(data: msg, key: key, expectedMAC: mac, algorithm: .sha256))
        XCTAssertFalse(CryptoEngine.verifyHMAC(data: Data("tampered".utf8), key: key, expectedMAC: mac, algorithm: .sha256))

        let symKey = SymmetricKey(size: .bits256)
        let aad = Data("VaultOS.AAD".utf8)
        let sealed = try CryptoEngine.encryptAESGCM(msg, using: symKey, authenticating: aad)
        let opened = try CryptoEngine.decryptAESGCM(sealed, using: symKey, authenticating: aad)
        XCTAssertEqual(opened, msg)

        let kpP256 = CryptoEngine.generateKeyPair(curve: .p256)
        let sig = try CryptoEngine.sign(data: msg, privateKeyPEM: kpP256.privateKeyPEM, curve: .p256)
        XCTAssertTrue(CryptoEngine.verify(data: msg, signature: sig, publicKeyPEM: kpP256.publicKeyPEM, curve: .p256))

        let kpEd = CryptoEngine.generateKeyPair(curve: .ed25519)
        let sigEd = try CryptoEngine.sign(data: msg, privateKeyPEM: kpEd.privateKeyPEM, curve: .ed25519)
        XCTAssertTrue(CryptoEngine.verify(data: msg, signature: sigEd, publicKeyPEM: kpEd.publicKeyPEM, curve: .ed25519))
    }

    func testRFC4226HOTPTestVectors() throws {
        // RFC 4226 Appendix D test secret: ASCII "12345678901234567890"
        let secret = Data("12345678901234567890".utf8)
        let expected = ["755224", "287082", "359152", "969429", "338314"]
        for (idx, exp) in expected.enumerated() {
            let code = try OTPGenerator.generateHOTP(secret: secret, counter: UInt64(idx), digits: 6, algorithm: .sha1)
            XCTAssertEqual(code, exp)
        }
    }

    func testRFC6238TOTPTestVectorsAndURIRoundTrip() throws {
        // RFC 6238 Appendix B: t = 59s, 8 digits, SHA1 secret "12345678901234567890" -> 94287082
        let secret = Data("12345678901234567890".utf8)
        let code = try OTPGenerator.generateTOTP(secret: secret, date: Date(timeIntervalSince1970: 59), period: 30, digits: 8, algorithm: .sha1)
        XCTAssertEqual(code, "94287082")

        let uri = "otpauth://totp/VaultOS:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=VaultOS&algorithm=SHA256&digits=6&period=30"
        let parsed = try OTPGenerator.parseURI(uri)
        XCTAssertEqual(parsed.issuer, "VaultOS")
        XCTAssertEqual(parsed.accountName, "alice@example.com")
        XCTAssertEqual(parsed.algorithm, .sha256)
        XCTAssertEqual(parsed.digits, 6)
    }

    func testDevToolsJSONURLAndJWT() throws {
        let formatted = try DevToolsService.formatJSON("{\"b\":2,\"a\":1}", pretty: false)
        XCTAssertEqual(formatted, "{\"a\":1,\"b\":2}")
        XCTAssertTrue(DevToolsService.validateJSON(formatted).valid)
        XCTAssertFalse(DevToolsService.validateJSON("{bad json").valid)

        let urlCheck = DevToolsService.inspectURL("https://example.com/path?utm_source=ads&id=42")
        XCTAssertEqual(urlCheck?.cleanedURL, "https://example.com/path?id=42")

        // Build HS256 JWT and verify
        let header = CryptoEngine.base64URLEncode(Data("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".utf8))
        let payload = CryptoEngine.base64URLEncode(Data("{\"sub\":\"user1\",\"exp\":4102444800}".utf8))
        let signingInput = "\(header).\(payload)"
        let secret = "vaultos-jwt-test-secret"
        let sig = CryptoEngine.base64URLEncode(CryptoEngine.hmac(data: Data(signingInput.utf8), key: Data(secret.utf8), algorithm: .sha256))
        let jwt = "\(signingInput).\(sig)"

        let unverified = try DevToolsService.inspectJWT(jwt, hmacSecret: nil)
        XCTAssertNil(unverified.signatureVerified) // Never claims authentic without verification

        let verified = try DevToolsService.inspectJWT(jwt, hmacSecret: secret)
        XCTAssertEqual(verified.signatureVerified, true)

        let wrongSecret = try DevToolsService.inspectJWT(jwt, hmacSecret: "wrong")
        XCTAssertEqual(wrongSecret.signatureVerified, false)
    }
}
