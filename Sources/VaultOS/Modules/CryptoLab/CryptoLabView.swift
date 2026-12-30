import SwiftUI
import CryptoKit
import UniformTypeIdentifiers

/// Module E: Cryptography Laboratory — local CryptoKit & CommonCrypto workbench.
public struct CryptoLabView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore

    enum LabTab: String, CaseIterable, Identifiable {
        case hash = "Hashing"
        case symmetric = "AES & KDF"
        case asymmetric = "Signatures"
        case encoding = "Encoding"
        var id: String { rawValue }
    }

    @State private var selectedTab: LabTab = .hash

    // Hashing state
    @State private var hashAlgorithm: HashAlgorithm = .sha256
    @State private var hashInput: String = ""
    @State private var hashCompareTarget: String = ""
    @State private var batchHashMode: Bool = false
    @State private var showFileHashPicker: Bool = false
    @State private var fileHashOutput: String = ""

    // Symmetric / HMAC / KDF state
    @State private var aesPlaintext: String = ""
    @State private var aesKeyPassword: String = ""
    @State private var aesCiphertextB64: String = ""
    @State private var aesDecryptedOutput: String = ""
    @State private var aesError: String?
    @State private var hmacAlgorithm: HMACAlgorithm = .sha256
    @State private var hmacKey: String = ""
    @State private var hmacMessage: String = ""
    @State private var hmacResultHex: String = ""
    @State private var kdfIterations: Int = 100_000
    @State private var kdfDerivedHex: String = ""

    // Asymmetric state
    @State private var selectedCurve: AsymmetricCurve = .p256
    @State private var generatedKeyPair: AsymmetricKeyPairInfo?
    @State private var signMessage: String = "VaultOS cryptographic verification test"
    @State private var signatureB64: String = ""
    @State private var verifyResult: Bool?

    // Encoding state
    enum EncodingFormat: String, CaseIterable, Identifiable {
        case base64 = "Base64"
        case base64URL = "Base64URL"
        case hex = "Hex"
        case binary = "Binary"
        case url = "URL"
        var id: String { rawValue }
    }
    @State private var encodingFormat: EncodingFormat = .base64
    @State private var encodingInput: String = ""
    @State private var encodingOutput: String = ""

    public var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Picker("Lab Section", selection: $selectedTab) {
                    ForEach(LabTab.allCases) { tab in Text(tab.rawValue).tag(tab) }
                }
                .pickerStyle(.segmented)

                switch selectedTab {
                case .hash: hashingSection
                case .symmetric: symmetricSection
                case .asymmetric: asymmetricSection
                case .encoding: encodingSection
                }
            }
            .padding()
        }
        .navigationTitle("Cryptography Lab")
        .fileImporter(isPresented: $showFileHashPicker, allowedContentTypes: [.data]) { result in
            if case .success(let url) = result {
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                if let digest = try? CryptoEngine.hashFile(at: url, algorithm: hashAlgorithm) {
                    fileHashOutput = "\(url.lastPathComponent)\n\(hashAlgorithm.rawValue): \(digest)"
                }
            }
        }
    }

    private var hashingSection: some View {
        VStack(spacing: 14) {
            VaultCard {
                VStack(alignment: .leading, spacing: 10) {
                    Label("Cryptographic hashes are one-way digests for integrity — hashing is NOT encryption.", systemImage: "info.circle.fill")
                        .font(.caption)
                        .foregroundStyle(settings.accentColor)

                    Picker("Algorithm", selection: $hashAlgorithm) {
                        ForEach(HashAlgorithm.allCases) { alg in Text(alg.rawValue).tag(alg) }
                    }
                    .pickerStyle(.menu)

                    Toggle("Batch Mode (hash each line independently)", isOn: $batchHashMode)
                        .font(.subheadline)

                    TextEditor(text: $hashInput)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 90)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.25)))

                    let output = computedHashOutput
                    Text(output)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))

                    HStack {
                        Button("Copy Digest") {
                            session.copySensitive(output, label: hashAlgorithm.rawValue, expireAfterSeconds: 60)
                        }
                        .buttonStyle(.bordered)
                        Button("Hash File...") {
                            showFileHashPicker = true
                        }
                        .buttonStyle(.bordered)
                    }

                    if !fileHashOutput.isEmpty {
                        Text(fileHashOutput)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
                }
            }

            VaultCard {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Hash Comparison / Integrity Check").font(.headline)
                    TextField("Paste expected hex digest...", text: $hashCompareTarget)
                        .font(.caption.monospaced())
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    if !hashCompareTarget.isEmpty && !batchHashMode {
                        let match = hashCompareTarget.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == computedHashOutput.lowercased()
                        Label(match ? "Digests Match (Integrity Verified)" : "Digest Mismatch", systemImage: match ? "checkmark.seal.fill" : "xmark.octagon.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(match ? VaultPalette.emerald : VaultPalette.critical)
                    }
                }
            }
        }
    }

    private var computedHashOutput: String {
        if batchHashMode {
            return hashInput
                .components(separatedBy: .newlines)
                .filter { !$0.isEmpty }
                .map { line in "\(line): \(CryptoEngine.hashHex(Data(line.utf8), algorithm: hashAlgorithm))" }
                .joined(separator: "\n")
        }
        return CryptoEngine.hashHex(Data(hashInput.utf8), algorithm: hashAlgorithm)
    }

    private var symmetricSection: some View {
        VStack(spacing: 14) {
            VaultCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text("AES-256-GCM Authenticated Encryption").font(.headline)
                    SecureField("Passphrase (derives 256-bit key via PBKDF2)", text: $aesKeyPassword)
                        .textFieldStyle(.roundedBorder)
                    TextField("Plaintext message", text: $aesPlaintext, axis: .vertical)
                        .textFieldStyle(.roundedBorder)
                    HStack {
                        Button("Encrypt") { encryptAESLab() }
                            .buttonStyle(.borderedProminent).tint(settings.accentColor)
                        Button("Decrypt") { decryptAESLab() }
                            .buttonStyle(.bordered)
                    }
                    if !aesCiphertextB64.isEmpty {
                        Text("Ciphertext Package (Base64: salt + nonce + ciphertext + GCM tag):")
                            .font(.caption2).foregroundStyle(.secondary)
                        Text(aesCiphertextB64)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                            .padding(8)
                            .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                        if let raw = Data(base64Encoded: aesCiphertextB64), raw.count > 16 {
                            let info = CryptoEngine.inspectAESGCMPackage(Data(raw.dropFirst(16)))
                            Text("Nonce: \(info.nonceBytes)B • Ciphertext: \(info.ciphertextBytes)B • Auth Tag: \(info.tagBytes)B")
                                .font(.caption2.monospaced()).foregroundStyle(.secondary)
                        }
                    }
                    if !aesDecryptedOutput.isEmpty {
                        Text("Decrypted: \(aesDecryptedOutput)")
                            .font(.footnote.monospaced())
                            .foregroundStyle(VaultPalette.emerald)
                    }
                    if let aesError {
                        Text(aesError).font(.caption).foregroundStyle(VaultPalette.critical)
                    }
                }
            }

            VaultCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text("HMAC & PBKDF2 / HKDF Derivation").font(.headline)
                    Picker("HMAC Algorithm", selection: $hmacAlgorithm) {
                        ForEach(HMACAlgorithm.allCases) { alg in Text(alg.rawValue).tag(alg) }
                    }
                    TextField("Key / Secret", text: $hmacKey).textFieldStyle(.roundedBorder)
                    TextField("Message", text: $hmacMessage).textFieldStyle(.roundedBorder)
                    HStack {
                        Button("Compute HMAC") {
                            let mac = CryptoEngine.hmac(data: Data(hmacMessage.utf8), key: Data(hmacKey.utf8), algorithm: hmacAlgorithm)
                            hmacResultHex = CryptoEngine.hexEncode(mac)
                        }
                        .buttonStyle(.bordered)
                        Button("Derive PBKDF2 + HKDF") {
                            let salt = Data("VaultOS.LabSalt".utf8)
                            if let raw = try? CryptoEngine.pbkdf2(password: hmacKey, salt: salt, iterations: UInt32(kdfIterations), keyByteCount: 32) {
                                let derived = CryptoEngine.hkdfDerive(inputKey: SymmetricKey(data: raw), salt: salt, info: Data(hmacMessage.utf8))
                                kdfDerivedHex = derived.withUnsafeBytes { CryptoEngine.hexEncode(Data($0)) }
                            }
                        }
                        .buttonStyle(.bordered)
                    }
                    if !hmacResultHex.isEmpty {
                        Text("HMAC: \(hmacResultHex)").font(.caption2.monospaced()).textSelection(.enabled)
                    }
                    if !kdfDerivedHex.isEmpty {
                        Text("Derived Key: \(kdfDerivedHex)").font(.caption2.monospaced()).textSelection(.enabled)
                    }
                }
            }
        }
    }

    private var asymmetricSection: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 12) {
                Text("Asymmetric Key Generation & Digital Signatures").font(.headline)
                Picker("Curve", selection: $selectedCurve) {
                    ForEach(AsymmetricCurve.allCases) { c in Text(c.rawValue).tag(c) }
                }
                Button("Generate Key Pair") {
                    generatedKeyPair = CryptoEngine.generateKeyPair(curve: selectedCurve)
                    signatureB64 = ""
                    verifyResult = nil
                    Haptics.notify(.success)
                }
                .buttonStyle(.borderedProminent).tint(settings.accentColor)

                if let kp = generatedKeyPair {
                    Text("SHA-256 Public Key Fingerprint:").font(.caption2).foregroundStyle(.secondary)
                    Text(kp.fingerprintSHA256).font(.caption2.monospaced()).textSelection(.enabled)

                    Text("Public Key PEM:").font(.caption2).foregroundStyle(.secondary)
                    Text(kp.publicKeyPEM).font(.caption2.monospaced()).textSelection(.enabled)
                        .padding(8).background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))

                    TextField("Message to sign", text: $signMessage).textFieldStyle(.roundedBorder)
                    HStack {
                        Button("Sign") {
                            if let sig = try? CryptoEngine.sign(data: Data(signMessage.utf8), privateKeyPEM: kp.privateKeyPEM, curve: kp.curve) {
                                signatureB64 = sig.base64EncodedString()
                                verifyResult = nil
                            }
                        }
                        .buttonStyle(.bordered)

                        Button("Verify") {
                            if let sig = Data(base64Encoded: signatureB64) {
                                verifyResult = CryptoEngine.verify(data: Data(signMessage.utf8), signature: sig, publicKeyPEM: kp.publicKeyPEM, curve: kp.curve)
                            }
                        }
                        .buttonStyle(.bordered)
                        .disabled(signatureB64.isEmpty)
                    }

                    if !signatureB64.isEmpty {
                        Text("Signature (Base64): \(signatureB64)").font(.caption2.monospaced()).textSelection(.enabled)
                    }
                    if let verifyResult {
                        Label(verifyResult ? "Valid Cryptographic Signature" : "Invalid Signature", systemImage: verifyResult ? "checkmark.seal.fill" : "xmark.octagon.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(verifyResult ? VaultPalette.emerald : VaultPalette.critical)
                    }
                }
            }
        }
    }

    private var encodingSection: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 12) {
                Label("Encoding transforms data representation — it provides ZERO confidentiality.", systemImage: "exclamationmark.shield")
                    .font(.caption)
                    .foregroundStyle(VaultPalette.medium)

                Picker("Format", selection: $encodingFormat) {
                    ForEach(EncodingFormat.allCases) { f in Text(f.rawValue).tag(f) }
                }
                .pickerStyle(.segmented)

                TextEditor(text: $encodingInput)
                    .font(.footnote.monospaced())
                    .frame(minHeight: 80)
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.25)))

                HStack {
                    Button("Encode") { runEncode() }.buttonStyle(.borderedProminent).tint(settings.accentColor)
                    Button("Decode") { runDecode() }.buttonStyle(.bordered)
                    Button("Copy Output") {
                        session.copySensitive(encodingOutput, label: encodingFormat.rawValue, expireAfterSeconds: 45)
                    }.buttonStyle(.bordered).disabled(encodingOutput.isEmpty)
                }

                if !encodingOutput.isEmpty {
                    Text(encodingOutput)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private func encryptAESLab() {
        aesError = nil
        aesDecryptedOutput = ""
        guard !aesKeyPassword.isEmpty else { aesError = "Enter a passphrase."; return }
        do {
            let salt = try CryptoEngine.randomBytes(count: 16)
            var keyData = try CryptoEngine.pbkdf2(password: aesKeyPassword, salt: salt, iterations: 100_000, keyByteCount: 32)
            defer { CryptoEngine.secureZero(&keyData) }
            let sealed = try CryptoEngine.encryptAESGCM(Data(aesPlaintext.utf8), using: SymmetricKey(data: keyData))
            var combined = salt
            combined.append(sealed)
            aesCiphertextB64 = combined.base64EncodedString()
        } catch {
            aesError = error.localizedDescription
        }
    }

    private func decryptAESLab() {
        aesError = nil
        aesDecryptedOutput = ""
        guard let combined = Data(base64Encoded: aesCiphertextB64), combined.count > 44 else {
            aesError = "Invalid Base64 ciphertext package."
            return
        }
        do {
            let salt = Data(combined.prefix(16))
            let sealed = Data(combined.dropFirst(16))
            var keyData = try CryptoEngine.pbkdf2(password: aesKeyPassword, salt: salt, iterations: 100_000, keyByteCount: 32)
            defer { CryptoEngine.secureZero(&keyData) }
            let plain = try CryptoEngine.decryptAESGCM(sealed, using: SymmetricKey(data: keyData))
            aesDecryptedOutput = String(data: plain, encoding: .utf8) ?? CryptoEngine.hexEncode(plain)
        } catch {
            aesError = error.localizedDescription
        }
    }

    private func runEncode() {
        let data = Data(encodingInput.utf8)
        switch encodingFormat {
        case .base64: encodingOutput = data.base64EncodedString()
        case .base64URL: encodingOutput = CryptoEngine.base64URLEncode(data)
        case .hex: encodingOutput = CryptoEngine.hexEncode(data)
        case .binary: encodingOutput = CryptoEngine.binaryEncode(data)
        case .url: encodingOutput = DevToolsService.urlEncode(encodingInput)
        }
    }

    private func runDecode() {
        switch encodingFormat {
        case .base64:
            encodingOutput = Data(base64Encoded: encodingInput).flatMap { String(data: $0, encoding: .utf8) } ?? "Invalid Base64"
        case .base64URL:
            encodingOutput = CryptoEngine.base64URLDecode(encodingInput).flatMap { String(data: $0, encoding: .utf8) } ?? "Invalid Base64URL"
        case .hex:
            encodingOutput = CryptoEngine.hexDecode(encodingInput).flatMap { String(data: $0, encoding: .utf8) } ?? "Invalid Hex"
        case .binary:
            encodingOutput = CryptoEngine.binaryDecode(encodingInput).flatMap { String(data: $0, encoding: .utf8) } ?? "Invalid Binary"
        case .url:
            encodingOutput = DevToolsService.urlDecode(encodingInput)
        }
    }
}
