import SwiftUI

/// Module K: Developer Security Toolkit — JSON, XML, JWT Inspector/Verifier, PEM/X.509, Timestamps, Diff, QR Generator.
public struct DevToolkitView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore

    enum DevToolTab: String, CaseIterable, Identifiable {
        case jsonXml = "JSON / XML"
        case jwt = "JWT"
        case cert = "PEM / Cert"
        case timeDiff = "Time & Diff"
        case qr = "QR Gen"
        var id: String { rawValue }
    }

    @State private var selectedTab: DevToolTab = .jsonXml

    // JSON / XML
    @State private var jsonInput: String = "{\"app\":\"VaultOS\",\"zeroApiKeys\":true}"
    @State private var jsonOutput: String = ""
    @State private var jsonStatus: String = ""

    // JWT
    @State private var jwtInput: String = ""
    @State private var jwtSecret: String = ""
    @State private var jwtResult: JWTInspectionResult?
    @State private var jwtError: String?

    // PEM / Certificate
    @State private var pemInput: String = ""
    @State private var certResult: CertificateInspectionResult?
    @State private var certError: String?

    // Timestamp & Diff
    @State private var unixInput: String = String(Int(Date().timeIntervalSince1970))
    @State private var diffLeft: String = "line 1\nline 2\nline 3"
    @State private var diffRight: String = "line 1\nline 2 modified\nline 3\nline 4"

    // QR Generator
    @State private var qrText: String = "https://vaultos.local"

    public var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Picker("Tool", selection: $selectedTab) {
                    ForEach(DevToolTab.allCases) { t in Text(t.rawValue).tag(t) }
                }
                .pickerStyle(.segmented)

                switch selectedTab {
                case .jsonXml: jsonXmlSection
                case .jwt: jwtSection
                case .cert: certSection
                case .timeDiff: timeAndDiffSection
                case .qr: qrSection
                }
            }
            .padding()
        }
        .navigationTitle("Developer Toolkit")
    }

    private var jsonXmlSection: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("JSON Validator / Formatter & XML Formatter").font(.headline)
                TextEditor(text: $jsonInput)
                    .font(.caption.monospaced())
                    .frame(minHeight: 110)
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.25)))

                HStack {
                    Button("Pretty JSON") {
                        do {
                            jsonOutput = try DevToolsService.formatJSON(jsonInput, pretty: true)
                            jsonStatus = "Valid JSON formatted."
                        } catch {
                            jsonStatus = "Invalid JSON: \(error.localizedDescription)"
                        }
                    }
                    .buttonStyle(.borderedProminent).tint(settings.accentColor)

                    Button("Minify") {
                        if let min = try? DevToolsService.formatJSON(jsonInput, pretty: false) {
                            jsonOutput = min; jsonStatus = "Minified JSON."
                        }
                    }
                    .buttonStyle(.bordered)

                    Button("Format XML") {
                        jsonOutput = DevToolsService.formatXML(jsonInput)
                        jsonStatus = "XML formatted."
                    }
                    .buttonStyle(.bordered)
                }

                if !jsonStatus.isEmpty {
                    Text(jsonStatus).font(.caption).foregroundStyle(settings.accentColor)
                }
                if !jsonOutput.isEmpty {
                    Text(jsonOutput)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private var jwtSection: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("JWT Structure Inspector & HMAC Verifier").font(.headline)
                Text("Decoding a JWT does NOT prove authenticity. Provide an HMAC secret to verify HS256/HS384/HS512 signatures.")
                    .font(.caption).foregroundStyle(.secondary)

                TextEditor(text: $jwtInput)
                    .font(.caption.monospaced())
                    .frame(minHeight: 80)
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.25)))

                SecureField("Optional HMAC Secret (for HS256/384/512 verification)", text: $jwtSecret)
                    .textFieldStyle(.roundedBorder)

                Button("Inspect JWT") {
                    jwtError = nil
                    do {
                        jwtResult = try DevToolsService.inspectJWT(jwtInput, hmacSecret: jwtSecret.isEmpty ? nil : jwtSecret)
                    } catch {
                        jwtResult = nil
                        jwtError = error.localizedDescription
                    }
                }
                .buttonStyle(.borderedProminent).tint(settings.accentColor)
                .disabled(jwtInput.isEmpty)

                if let jwtError {
                    Text(jwtError).font(.caption).foregroundStyle(VaultPalette.critical)
                }

                if let res = jwtResult {
                    HStack {
                        SecurityBadge("ALG: \(res.algorithm)", color: settings.accentColor)
                        if let verified = res.signatureVerified {
                            SecurityBadge(verified ? "Verified" : "Invalid Signature", color: verified ? VaultPalette.emerald : VaultPalette.critical)
                        } else {
                            SecurityBadge("UNVERIFIED", color: VaultPalette.medium)
                        }
                    }
                    Text(res.verificationNote).font(.caption).foregroundStyle(.secondary)
                    if let exp = res.expiresAt {
                        LabeledContent("Expires", value: exp.formatted())
                            .font(.caption)
                            .foregroundStyle((res.isExpired ?? false) ? VaultPalette.critical : .primary)
                    }
                    Text("Header").font(.caption.bold())
                    Text(res.headerJSON).font(.caption2.monospaced()).textSelection(.enabled)
                        .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                    Text("Payload Claims").font(.caption.bold())
                    Text(res.payloadJSON).font(.caption2.monospaced()).textSelection(.enabled)
                        .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private var certSection: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("PEM / X.509 Certificate Inspector").font(.headline)
                TextEditor(text: $pemInput)
                    .font(.caption2.monospaced())
                    .frame(minHeight: 110)
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.25)))
                Button("Inspect PEM Block") {
                    if let parsed = DevToolsService.inspectPEMCertificate(pemInput) {
                        certResult = parsed; certError = nil
                    } else {
                        certResult = nil; certError = "Could not parse PEM / Base64 DER block."
                    }
                }
                .buttonStyle(.borderedProminent).tint(settings.accentColor)
                if let certError { Text(certError).font(.caption).foregroundStyle(VaultPalette.critical) }
                if let c = certResult {
                    LabeledContent("PEM Type", value: c.pemType).font(.caption)
                    LabeledContent("Subject Summary", value: c.subjectSummary).font(.caption)
                    LabeledContent("DER Size", value: "\(c.derByteCount) bytes").font(.caption)
                    Text("SHA-256: \(c.sha256Fingerprint)").font(.caption2.monospaced()).textSelection(.enabled)
                    Text("SHA-1: \(c.sha1Fingerprint)").font(.caption2.monospaced()).textSelection(.enabled)
                }
            }
        }
    }

    private var timeAndDiffSection: some View {
        VStack(spacing: 14) {
            VaultCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Unix Timestamp Converter").font(.headline)
                    HStack {
                        TextField("Unix Epoch Seconds", text: $unixInput)
                            .keyboardType(.numberPad)
                            .textFieldStyle(.roundedBorder)
                        Button("Now") { unixInput = String(Int(Date().timeIntervalSince1970)) }
                            .buttonStyle(.bordered)
                    }
                    if let epoch = Double(unixInput) {
                        let date = Date(timeIntervalSince1970: epoch)
                        LabeledContent("ISO-8601 (UTC)", value: ISO8601DateFormatter().string(from: date)).font(.caption)
                        LabeledContent("Local Time", value: date.formatted(date: .long, time: .complete)).font(.caption)
                    }
                }
            }

            VaultCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Text Diff Comparator").font(.headline)
                    Text("Original").font(.caption2).foregroundStyle(.secondary)
                    TextEditor(text: $diffLeft).font(.caption.monospaced()).frame(height: 70)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.25)))
                    Text("Modified").font(.caption2).foregroundStyle(.secondary)
                    TextEditor(text: $diffRight).font(.caption.monospaced()).frame(height: 70)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.25)))

                    let lines = DevToolsService.diffLines(left: diffLeft, right: diffRight)
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(lines) { line in
                            Text((line.kind == .added ? "+ " : (line.kind == .removed ? "- " : "  ")) + line.text)
                                .font(.caption2.monospaced())
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(
                                    line.kind == .added ? VaultPalette.emerald.opacity(0.18) :
                                    (line.kind == .removed ? VaultPalette.critical.opacity(0.18) : Color.clear)
                                )
                        }
                    }
                }
            }
        }
    }

    private var qrSection: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 12) {
                Text("Local QR Code Generator").font(.headline)
                TextField("Text or URL to encode", text: $qrText)
                    .textFieldStyle(.roundedBorder)
                if let qrImg = DevToolsService.generateQRCodeImage(from: qrText) {
                    HStack {
                        Spacer()
                        Image(uiImage: qrImg)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 220, height: 220)
                            .padding(12)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 12))
                        Spacer()
                    }
                }
            }
        }
    }
}
