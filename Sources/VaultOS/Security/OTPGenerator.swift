import Foundation
import CryptoKit

public enum OTPType: String, Codable, CaseIterable, Identifiable, Sendable {
    case totp = "TOTP"
    case hotp = "HOTP"
    public var id: String { rawValue }
}

public enum OTPAlgorithm: String, Codable, CaseIterable, Identifiable, Sendable {
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha512 = "SHA512"
    public var id: String { rawValue }
}

public struct ParsedOTPURI: Equatable, Sendable {
    public let type: OTPType
    public let issuer: String
    public let accountName: String
    public let secretBase32: String
    public let algorithm: OTPAlgorithm
    public let digits: Int
    public let period: Int
    public let counter: UInt64
}

public enum OTPError: LocalizedError, Equatable {
    case invalidBase32Secret
    case invalidDigits
    case invalidPeriod
    case invalidURI

    public var errorDescription: String? {
        switch self {
        case .invalidBase32Secret: return "The Base32 OTP secret is invalid."
        case .invalidDigits: return "OTP digits must be 6 or 8."
        case .invalidPeriod: return "TOTP period must be greater than zero."
        case .invalidURI: return "Invalid otpauth:// URI."
        }
    }
}

/// Standards-compliant RFC 4226 (HOTP) and RFC 6238 (TOTP) generator.
public enum OTPGenerator {
    private static let base32Alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    public static func decodeBase32(_ input: String) -> Data? {
        let cleaned = input
            .uppercased()
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: "=", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return nil }

        var lookup = [Character: UInt8]()
        for (i, ch) in base32Alphabet.enumerated() {
            lookup[ch] = UInt8(i)
        }

        var buffer: UInt32 = 0
        var bitsLeft = 0
        var output = Data()

        for ch in cleaned {
            guard let val = lookup[ch] else { return nil }
            buffer = (buffer << 5) | UInt32(val)
            bitsLeft += 5
            if bitsLeft >= 8 {
                bitsLeft -= 8
                output.append(UInt8((buffer >> bitsLeft) & 0xFF))
            }
        }
        return output
    }

    public static func encodeBase32(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        var output = ""
        var buffer: UInt32 = 0
        var bitsLeft = 0
        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bitsLeft += 8
            while bitsLeft >= 5 {
                bitsLeft -= 5
                let idx = Int((buffer >> bitsLeft) & 0x1F)
                output.append(base32Alphabet[idx])
            }
        }
        if bitsLeft > 0 {
            let idx = Int((buffer << (5 - bitsLeft)) & 0x1F)
            output.append(base32Alphabet[idx])
        }
        return output
    }

    /// Generates an RFC 4226 HOTP code for the given raw secret and counter.
    public static func generateHOTP(
        secret: Data,
        counter: UInt64,
        digits: Int = 6,
        algorithm: OTPAlgorithm = .sha1
    ) throws -> String {
        guard !secret.isEmpty else { throw OTPError.invalidBase32Secret }
        guard digits == 6 || digits == 8 else { throw OTPError.invalidDigits }

        var bigEndianCounter = counter.bigEndian
        let counterData = Data(bytes: &bigEndianCounter, count: MemoryLayout<UInt64>.size)

        let hmacAlgorithm: HMACAlgorithm
        switch algorithm {
        case .sha1: hmacAlgorithm = .sha1
        case .sha256: hmacAlgorithm = .sha256
        case .sha512: hmacAlgorithm = .sha512
        }

        let hash = CryptoEngine.hmac(data: counterData, key: secret, algorithm: hmacAlgorithm)
        guard let lastByte = hash.last else { throw OTPError.invalidBase32Secret }
        let offset = Int(lastByte & 0x0F)
        guard offset + 4 <= hash.count else { throw OTPError.invalidBase32Secret }

        let truncated =
            (UInt32(hash[offset] & 0x7F) << 24) |
            (UInt32(hash[offset + 1]) << 16) |
            (UInt32(hash[offset + 2]) << 8) |
            UInt32(hash[offset + 3])

        let modulo: UInt32 = digits == 8 ? 100_000_000 : 1_000_000
        let code = truncated % modulo
        return String(format: "%0*u", digits, code)
    }

    /// Generates an RFC 6238 TOTP code for a given Date.
    public static func generateTOTP(
        secret: Data,
        date: Date = Date(),
        period: Int = 30,
        digits: Int = 6,
        algorithm: OTPAlgorithm = .sha1
    ) throws -> String {
        guard period > 0 else { throw OTPError.invalidPeriod }
        let timestamp = max(0, Int64(floor(date.timeIntervalSince1970)))
        let counter = UInt64(timestamp / Int64(period))
        return try generateHOTP(secret: secret, counter: counter, digits: digits, algorithm: algorithm)
    }

    public static func generateTOTP(
        base32Secret: String,
        date: Date = Date(),
        period: Int = 30,
        digits: Int = 6,
        algorithm: OTPAlgorithm = .sha1
    ) throws -> String {
        guard var secret = decodeBase32(base32Secret) else {
            throw OTPError.invalidBase32Secret
        }
        defer { CryptoEngine.secureZero(&secret) }
        return try generateTOTP(secret: secret, date: date, period: period, digits: digits, algorithm: algorithm)
    }

    public static func generateHOTP(
        base32Secret: String,
        counter: UInt64,
        digits: Int = 6,
        algorithm: OTPAlgorithm = .sha1
    ) throws -> String {
        guard var secret = decodeBase32(base32Secret) else {
            throw OTPError.invalidBase32Secret
        }
        defer { CryptoEngine.secureZero(&secret) }
        return try generateHOTP(secret: secret, counter: counter, digits: digits, algorithm: algorithm)
    }

    public static func remainingSeconds(period: Int, at date: Date = Date()) -> Int {
        guard period > 0 else { return 0 }
        let epoch = Int(floor(date.timeIntervalSince1970))
        return period - (epoch % period)
    }

    public static func progress(period: Int, at date: Date = Date()) -> Double {
        guard period > 0 else { return 0 }
        let rem = Double(remainingSeconds(period: period, at: date))
        return max(0, min(1, rem / Double(period)))
    }

    /// Parses standard `otpauth://totp/Issuer:Account?secret=...&issuer=...&algorithm=...&digits=...&period=...` URIs.
    public static func parseURI(_ uriString: String) throws -> ParsedOTPURI {
        guard let components = URLComponents(string: uriString.trimmingCharacters(in: .whitespacesAndNewlines)),
              components.scheme?.lowercased() == "otpauth",
              let host = components.host?.lowercased(),
              let type = host == "totp" ? OTPType.totp : (host == "hotp" ? OTPType.hotp : nil)
        else {
            throw OTPError.invalidURI
        }

        let queryItems = components.queryItems ?? []
        func param(_ name: String) -> String? {
            queryItems.first(where: { $0.name.lowercased() == name })?.value
        }

        guard let secret = param("secret"), decodeBase32(secret) != nil else {
            throw OTPError.invalidBase32Secret
        }

        let rawPath = components.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let pathParts = rawPath.split(separator: ":", maxSplits: 1).map(String.init)
        let pathIssuer = pathParts.count == 2 ? pathParts[0] : ""
        let account = pathParts.count == 2 ? pathParts[1] : (pathParts.first ?? "Account")
        let issuer = param("issuer") ?? (pathIssuer.isEmpty ? "Authenticator" : pathIssuer)

        let algStr = (param("algorithm") ?? "SHA1").uppercased()
        let algorithm = OTPAlgorithm(rawValue: algStr) ?? .sha1
        let digits = Int(param("digits") ?? "6") ?? 6
        guard digits == 6 || digits == 8 else { throw OTPError.invalidDigits }

        let period = Int(param("period") ?? "30") ?? 30
        guard period > 0 else { throw OTPError.invalidPeriod }

        let counter = UInt64(param("counter") ?? "0") ?? 0

        return ParsedOTPURI(
            type: type,
            issuer: issuer,
            accountName: account,
            secretBase32: secret.uppercased().replacingOccurrences(of: " ", with: ""),
            algorithm: algorithm,
            digits: digits,
            period: period,
            counter: counter
        )
    }

    public static func buildURI(
        type: OTPType,
        issuer: String,
        accountName: String,
        secretBase32: String,
        algorithm: OTPAlgorithm,
        digits: Int,
        period: Int,
        counter: UInt64
    ) -> String {
        var comps = URLComponents()
        comps.scheme = "otpauth"
        comps.host = type.rawValue.lowercased()
        comps.path = "/\(issuer):\(accountName)"
        var items = [
            URLQueryItem(name: "secret", value: secretBase32),
            URLQueryItem(name: "issuer", value: issuer),
            URLQueryItem(name: "algorithm", value: algorithm.rawValue),
            URLQueryItem(name: "digits", value: String(digits))
        ]
        if type == .totp {
            items.append(URLQueryItem(name: "period", value: String(period)))
        } else {
            items.append(URLQueryItem(name: "counter", value: String(counter)))
        }
        comps.queryItems = items
        return comps.string ?? ""
    }

    /// Checks whether the device clock appears grossly drifted (e.g., before 2024 or far future) as a local sanity heuristic.
    public static func detectLocalClockSanityWarning(now: Date = Date()) -> String? {
        let year = Calendar.current.component(.year, from: now)
        if year < 2024 || year > 2040 {
            return "System clock year (\(year)) looks unusual. TOTP codes require an accurate device clock."
        }
        return nil
    }
}
