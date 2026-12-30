import Foundation
import WidgetKit

/// Strictly non-sensitive snapshot shared with VaultOSWidgets.
/// NEVER contains passwords, OTP secrets, recovery codes, or private notes.
public struct WidgetSafeSnapshot: Codable, Sendable {
    public let isLocked: Bool
    public let securityScore: Int
    public let vaultItemCount: Int
    public let authenticatorCount: Int
    public let lastBackupDate: Date?
    public let updatedAt: Date

    public static let placeholder = WidgetSafeSnapshot(
        isLocked: true,
        securityScore: 92,
        vaultItemCount: 0,
        authenticatorCount: 0,
        lastBackupDate: nil,
        updatedAt: Date()
    )
}

public enum WidgetSnapshotStore {
    private static let key = "vaultos.widget.safeSnapshot.v1"

    public static func save(_ snapshot: WidgetSafeSnapshot) {
        if let data = try? JSONEncoder().encode(snapshot) {
            UserDefaults.standard.set(data, forKey: key)
        }
        WidgetCenter.shared.reloadAllTimelines()
    }

    public static func load() -> WidgetSafeSnapshot {
        guard let data = UserDefaults.standard.data(forKey: key),
              let snap = try? JSONDecoder().decode(WidgetSafeSnapshot.self, from: data)
        else {
            return .placeholder
        }
        return snap
    }
}
