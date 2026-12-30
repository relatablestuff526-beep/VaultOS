import Foundation
import Security
import CryptoKit
import ImageIO
import PDFKit
#if canImport(UIKit)
import UIKit
import CoreImage
#endif

public struct JWTInspectionResult: Equatable, Sendable {
    public let headerJSON: String
    public let payloadJSON: String
    public let algorithm: String
    public let isExpired: Bool?
    public let expiresAt: Date?
    public let issuedAt: Date?
    public let signatureVerified: Bool? // nil = not verified (never claim authentic without verification)
    public let verificationNote: String
}

public struct URLInspectionResult: Equatable, Sendable {
    public let scheme: String
    public let host: String
    public let port: String
    public let path: String
    public let queryItems: [(name: String, value: String, isTracking: Bool)]
    public let fragment: String
    public let cleanedURL: String
    public let warnings: [String]

    public static func == (lhs: URLInspectionResult, rhs: URLInspectionResult) -> Bool {
        lhs.cleanedURL == rhs.cleanedURL && lhs.host == rhs.host && lhs.warnings == rhs.warnings
    }
}

public struct CertificateInspectionResult: Sendable {
    public let subjectSummary: String
    public let sha256Fingerprint: String
    public let sha1Fingerprint: String
    public let derByteCount: Int
    public let pemType: String
}

public struct TextDiffLine: Identifiable, Equatable, Sendable {
    public enum Kind: String, Sendable { case same, added, removed }
    public let id = UUID()
    public let kind: Kind
    public let text: String
}

public enum DevToolsService {
    // MARK: - JSON Formatting & Validation

    public static func formatJSON(_ input: String, pretty: Bool = true) throws -> String {
        guard let data = input.data(using: .utf8) else { throw CryptoError.invalidEncoding }
        let obj = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
        let options: JSONSerialization.WritingOptions = pretty ? [.prettyPrinted, .sortedKeys] : [.sortedKeys]
        let out = try JSONSerialization.data(withJSONObject: obj, options: options)
        return String(data: out, encoding: .utf8) ?? ""
    }

    public static func validateJSON(_ input: String) -> (valid: Bool, message: String) {
        guard let data = input.data(using: .utf8) else { return (false, "Invalid UTF-8 input.") }
        do {
            _ = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
            return (true, "Valid JSON document.")
        } catch {
            return (false, error.localizedDescription)
        }
    }

    // MARK: - XML Formatter

    public static func formatXML(_ input: String) -> String {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let normalized = trimmed.replacingOccurrences(of: ">\\s*<", with: ">\n<", options: .regularExpression)
        let lines = normalized.components(separatedBy: .newlines)
        var indent = 0
        var formatted: [String] = []
        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            if line.hasPrefix("</") {
                indent = max(0, indent - 1)
            }
            formatted.append(String(repeating: "  ", count: indent) + line)
            let isOpening = line.hasPrefix("<") && !line.hasPrefix("</") && !line.hasPrefix("<?") && !line.hasPrefix("<!") && !line.hasSuffix("/>") && !line.contains("</")
            if isOpening {
                indent += 1
            }
        }
        return formatted.joined(separator: "\n")
    }

    // MARK: - URL Encoding / Decoding & Link Inspector

    public static func urlEncode(_ input: String) -> String {
        input.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? input
    }

    public static func urlDecode(_ input: String) -> String {
        input.removingPercentEncoding ?? input
    }

    private static let knownTrackingParams: Set<String> = [
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
        "fbclid", "gclid", "dclid", "msclkid", "yclid", "mc_cid", "mc_eid",
        "igshid", "si", "ref_src", "ref_url", "_hsenc", "_hsmi", "trk"
    ]

    public static func inspectURL(_ raw: String) -> URLInspectionResult? {
        guard let components = URLComponents(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return nil
        }
        let items = (components.queryItems ?? []).map { item in
            let lower = item.name.lowercased()
            let tracking = knownTrackingParams.contains(lower) || lower.hasPrefix("utm_")
            return (name: item.name, value: item.value ?? "", isTracking: tracking)
        }

        var cleanedComps = components
        let nonTracking = (components.queryItems ?? []).filter { item in
            let lower = item.name.lowercased()
            return !knownTrackingParams.contains(lower) && !lower.hasPrefix("utm_")
        }
        cleanedComps.queryItems = nonTracking.isEmpty ? nil : nonTracking

        var warnings: [String] = []
        if components.scheme?.lowercased() == "http" {
            warnings.append("Uses unencrypted HTTP instead of HTTPS.")
        }
        if let host = components.host, host.contains("xn--") {
            warnings.append("Contains Punycode/IDN domain label (xn--); verify carefully for homograph spoofing.")
        }
        if components.user != nil || components.password != nil {
            warnings.append("Contains embedded userinfo credentials in URL.")
        }
        let trackingCount = items.filter(\.isTracking).count
        if trackingCount > 0 {
            warnings.append("Contains \(trackingCount) tracking query parameter(s) that can be stripped.")
        }

        return URLInspectionResult(
            scheme: components.scheme ?? "(none)",
            host: components.host ?? "(none)",
            port: components.port.map(String.init) ?? "(default)",
            path: components.path.isEmpty ? "/" : components.path,
            queryItems: items,
            fragment: components.fragment ?? "",
            cleanedURL: cleanedComps.string ?? raw,
            warnings: warnings
        )
    }

    // MARK: - JWT Inspector (Explicitly Separates Decoding from Cryptographic Verification)

    public static func inspectJWT(_ token: String, hmacSecret: String? = nil) throws -> JWTInspectionResult {
        let parts = token.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              let headerData = CryptoEngine.base64URLDecode(String(parts[0])),
              let payloadData = CryptoEngine.base64URLDecode(String(parts[1]))
        else {
            throw CryptoError.invalidEncoding
        }

        let headerRaw = String(data: headerData, encoding: .utf8) ?? "{}"
        let payloadRaw = String(data: payloadData, encoding: .utf8) ?? "{}"
        let headerPretty = (try? formatJSON(headerRaw, pretty: true)) ?? headerRaw
        let payloadPretty = (try? formatJSON(payloadRaw, pretty: true)) ?? payloadRaw

        let headerObj = (try? JSONSerialization.jsonObject(with: headerData)) as? [String: Any] ?? [:]
        let payloadObj = (try? JSONSerialization.jsonObject(with: payloadData)) as? [String: Any] ?? [:]
        let alg = (headerObj["alg"] as? String) ?? "unknown"

        var expiresAt: Date?
        var isExpired: Bool?
        if let exp = payloadObj["exp"] as? TimeInterval {
            expiresAt = Date(timeIntervalSince1970: exp)
            isExpired = Date() > Date(timeIntervalSince1970: exp)
        }
        var issuedAt: Date?
        if let iat = payloadObj["iat"] as? TimeInterval {
            issuedAt = Date(timeIntervalSince1970: iat)
        }

        var verified: Bool? = nil
        var note = "Decoded only — cryptographic signature has NOT been verified. Do not treat an unverified JWT as authentic."

        if alg.lowercased() == "none" {
            verified = false
            note = "Insecure 'alg: none' token. Unauthenticated."
        } else if let secret = hmacSecret, !secret.isEmpty {
            let signingInput = Data("\(parts[0]).\(parts[1])".utf8)
            if let sigData = CryptoEngine.base64URLDecode(String(parts[2])) {
                switch alg.uppercased() {
                case "HS256":
                    let ok = CryptoEngine.verifyHMAC(data: signingInput, key: Data(secret.utf8), expectedMAC: sigData, algorithm: .sha256)
                    verified = ok
                    note = ok ? "HS256 HMAC signature verified against provided secret." : "HS256 signature verification FAILED."
                case "HS384":
                    let ok = CryptoEngine.verifyHMAC(data: signingInput, key: Data(secret.utf8), expectedMAC: sigData, algorithm: .sha384)
                    verified = ok
                    note = ok ? "HS384 HMAC signature verified against provided secret." : "HS384 signature verification FAILED."
                case "HS512":
                    let ok = CryptoEngine.verifyHMAC(data: signingInput, key: Data(secret.utf8), expectedMAC: sigData, algorithm: .sha512)
                    verified = ok
                    note = ok ? "HS512 HMAC signature verified against provided secret." : "HS512 signature verification FAILED."
                default:
                    verified = nil
                    note = "Algorithm \(alg) requires an asymmetric public key; HMAC secret cannot verify it. Token remains UNVERIFIED."
                }
            }
        }

        return JWTInspectionResult(
            headerJSON: headerPretty,
            payloadJSON: payloadPretty,
            algorithm: alg,
            isExpired: isExpired,
            expiresAt: expiresAt,
            issuedAt: issuedAt,
            signatureVerified: verified,
            verificationNote: note
        )
    }

    // MARK: - PEM / X.509 Certificate Inspection

    public static func inspectPEMCertificate(_ pem: String) -> CertificateInspectionResult? {
        let lines = pem.components(separatedBy: .newlines)
        let header = lines.first(where: { $0.hasPrefix("-----BEGIN ") }) ?? "-----BEGIN CERTIFICATE-----"
        let pemType = header
            .replacingOccurrences(of: "-----BEGIN ", with: "")
            .replacingOccurrences(of: "-----", with: "")
            .trimmingCharacters(in: .whitespaces)
        let base64Body = lines
            .filter { !$0.hasPrefix("-----") && !$0.trimmingCharacters(in: .whitespaces).isEmpty }
            .joined()
        guard let der = Data(base64Encoded: base64Body), !der.isEmpty else { return nil }

        let sha256 = CryptoEngine.hashHex(der, algorithm: .sha256)
        let sha1 = CryptoEngine.hexEncode(Data(Insecure.SHA1.hash(data: der)))

        var summary = "Valid DER/PEM block (\(pemType))"
        if let cert = SecCertificateCreateWithData(nil, der as CFData) {
            if let subject = SecCertificateCopySubjectSummary(cert) as String? {
                summary = subject
            }
        }

        return CertificateInspectionResult(
            subjectSummary: summary,
            sha256Fingerprint: sha256,
            sha1Fingerprint: sha1,
            derByteCount: der.count,
            pemType: pemType
        )
    }

    // MARK: - Text Line Diff

    public static func diffLines(left: String, right: String) -> [TextDiffLine] {
        let a = left.components(separatedBy: .newlines)
        let b = right.components(separatedBy: .newlines)
        let setA = Set(a)
        let setB = Set(b)
        var result: [TextDiffLine] = []
        let maxCount = max(a.count, b.count)
        for i in 0..<maxCount {
            let l = i < a.count ? a[i] : nil
            let r = i < b.count ? b[i] : nil
            if l == r, let l {
                result.append(TextDiffLine(kind: .same, text: l))
            } else {
                if let l {
                    result.append(TextDiffLine(kind: setB.contains(l) ? .same : .removed, text: l))
                }
                if let r {
                    result.append(TextDiffLine(kind: setA.contains(r) ? .same : .added, text: r))
                }
            }
        }
        return result
    }

    // MARK: - Image EXIF Metadata Inspection & Genuine EXIF Stripping

    public static func inspectImageMetadata(_ data: Data) -> [String: String] {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [String: Any]
        else { return [:] }

        var flat: [String: String] = [:]
        for (k, v) in props {
            if let dict = v as? [String: Any] {
                for (subK, subV) in dict {
                    flat["\(k).\(subK)"] = String(describing: subV)
                }
            } else {
                flat[k] = String(describing: v)
            }
        }
        return flat
    }

    /// Re-encodes image pixel data into a clean JPEG/PNG copy without EXIF, GPS, or TIFF metadata.
    public static func stripImageEXIF(_ data: Data) -> Data? {
        #if canImport(UIKit)
        guard let image = UIImage(data: data), let cgImage = image.cgImage else { return nil }
        let outData = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(outData as CFMutableData, "public.jpeg" as CFString, 1, nil) else {
            return nil
        }
        let options: [CFString: Any] = [
            kCGImageDestinationLossyCompressionQuality: 0.92
        ]
        CGImageDestinationAddImage(dest, cgImage, options as CFDictionary)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return outData as Data
        #else
        return nil
        #endif
    }

    // MARK: - PDF Metadata Inspection & Stripping

    public static func inspectPDFMetadata(_ data: Data) -> [String: String] {
        guard let doc = PDFDocument(data: data) else { return [:] }
        var out: [String: String] = ["PageCount": String(doc.pageCount)]
        if let attrs = doc.documentAttributes {
            for (k, v) in attrs {
                out[String(describing: k)] = String(describing: v)
            }
        }
        return out
    }

    public static func stripPDFMetadata(_ data: Data) -> Data? {
        guard let doc = PDFDocument(data: data) else { return nil }
        doc.documentAttributes = [:]
        return doc.dataRepresentation()
    }

    // MARK: - QR Code Generation

    #if canImport(UIKit)
    public static func generateQRCodeImage(from string: String, scale: CGFloat = 8) -> UIImage? {
        guard let data = string.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let outputImage = filter.outputImage else { return nil }
        let transformed = outputImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let context = CIContext()
        guard let cgImage = context.createCGImage(transformed, from: transformed.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
    #endif
}
