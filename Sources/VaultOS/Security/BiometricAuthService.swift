import Foundation
import LocalAuthentication

public enum BiometricType: String, Sendable {
    case faceID = "Face ID"
    case touchID = "Touch ID"
    case opticID = "Optic ID"
    case none = "Unavailable"

    public var systemImage: String {
        switch self {
        case .faceID: return "faceid"
        case .touchID: return "touchid"
        case .opticID: return "opticid"
        case .none: return "lock.shield"
        }
    }
}

public enum BiometricAuthResult: Equatable, Sendable {
    case success
    case cancelled
    case unavailable(String)
    case failed(String)
}

/// Real LocalAuthentication wrapper. Never bypasses or simulates biometric authentication.
public final class BiometricAuthService: Sendable {
    public static let shared = BiometricAuthService()

    public init() {}

    public func availableBiometricType() -> BiometricType {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return .none
        }
        switch context.biometryType {
        case .faceID: return .faceID
        case .touchID: return .touchID
        case .opticID: return .opticID
        default: return .none
        }
    }

    public var isBiometricAvailable: Bool {
        availableBiometricType() != .none
    }

    public func authenticate(reason: String) async -> BiometricAuthResult {
        let context = LAContext()
        context.localizedFallbackTitle = "Use Master Password"
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return .unavailable(error?.localizedDescription ?? "Biometric authentication is not available on this device.")
        }

        do {
            let success = try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: reason
            )
            return success ? .success : .failed("Biometric verification failed.")
        } catch let laError as LAError {
            switch laError.code {
            case .userCancel, .systemCancel, .appCancel, .userFallback:
                return .cancelled
            case .biometryNotAvailable, .biometryNotEnrolled:
                return .unavailable(laError.localizedDescription)
            default:
                return .failed(laError.localizedDescription)
            }
        } catch {
            return .failed(error.localizedDescription)
        }
    }
}
