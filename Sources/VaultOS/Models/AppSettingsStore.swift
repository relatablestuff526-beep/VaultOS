import Foundation
import SwiftUI

public enum AppThemeMode: String, CaseIterable, Identifiable, Codable {
    case system = "System"
    case dark = "Dark Graphite"
    case light = "Light"
    public var id: String { rawValue }

    public var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .dark: return .dark
        case .light: return .light
        }
    }
}

public enum AccentThemeOption: String, CaseIterable, Identifiable, Codable {
    case emerald = "Emerald"
    case cyan = "Cyber Cyan"
    case amber = "Amber Shield"
    case violet = "Ultraviolet"
    case cobalt = "Cobalt"
    case crimson = "Crimson Alert"

    public var id: String { rawValue }

    public var color: Color {
        switch self {
        case .emerald: return Color(red: 0.063, green: 0.725, blue: 0.506)
        case .cyan: return Color(red: 0.024, green: 0.714, blue: 0.831)
        case .amber: return Color(red: 0.961, green: 0.620, blue: 0.043)
        case .violet: return Color(red: 0.545, green: 0.361, blue: 0.965)
        case .cobalt: return Color(red: 0.231, green: 0.510, blue: 0.965)
        case .crimson: return Color(red: 0.937, green: 0.267, blue: 0.267)
        }
    }
}

public enum DashboardSectionID: String, CaseIterable, Identifiable, Codable {
    case securityOverview = "Security Overview"
    case quickActions = "Quick Actions"
    case metricsGrid = "Vault & Storage Metrics"
    case recommendations = "Security Recommendations"
    case favorites = "Favorite Items"
    case recentItems = "Recent Activity & Items"
    case backupStatus = "Backup & Recovery Status"

    public var id: String { rawValue }
}

/// Non-secret user preferences stored in UserDefaults.
/// NEVER stores passwords, master keys, OTP seeds, recovery keys, or encrypted item payloads.
@MainActor
public final class AppSettingsStore: ObservableObject {
    public static let shared = AppSettingsStore()
    private let defaults: UserDefaults

    @Published public var themeMode: AppThemeMode {
        didSet { defaults.set(themeMode.rawValue, forKey: "vaultos.pref.themeMode") }
    }
    @Published public var accentOption: AccentThemeOption {
        didSet { defaults.set(accentOption.rawValue, forKey: "vaultos.pref.accent") }
    }
    @Published public var autoLockSeconds: Int {
        didSet { defaults.set(autoLockSeconds, forKey: "vaultos.pref.autoLockSeconds") }
    }
    @Published public var lockOnBackground: Bool {
        didSet { defaults.set(lockOnBackground, forKey: "vaultos.pref.lockOnBackground") }
    }
    @Published public var clipboardClearSeconds: Int {
        didSet { defaults.set(clipboardClearSeconds, forKey: "vaultos.pref.clipboardClearSeconds") }
    }
    @Published public var hapticsEnabled: Bool {
        didSet { defaults.set(hapticsEnabled, forKey: "vaultos.pref.haptics") }
    }
    @Published public var hideNotificationPreviews: Bool {
        didSet { defaults.set(hideNotificationPreviews, forKey: "vaultos.pref.hideNotificationPreviews") }
    }
    @Published public var warnOnPlaintextExport: Bool {
        didSet { defaults.set(warnOnPlaintextExport, forKey: "vaultos.pref.warnPlaintextExport") }
    }
    @Published public var maskSensitiveByDefault: Bool {
        didSet { defaults.set(maskSensitiveByDefault, forKey: "vaultos.pref.maskSensitive") }
    }
    @Published public var dashboardSections: [DashboardSectionID] {
        didSet {
            let raw = dashboardSections.map(\.rawValue)
            defaults.set(raw, forKey: "vaultos.pref.dashboardSections")
        }
    }
    @Published public var hiddenDashboardSections: Set<DashboardSectionID> {
        didSet {
            let raw = hiddenDashboardSections.map(\.rawValue)
            defaults.set(raw, forKey: "vaultos.pref.hiddenDashboardSections")
        }
    }
    @Published public var completedPrivacyChecklistIDs: Set<String> {
        didSet {
            defaults.set(Array(completedPrivacyChecklistIDs), forKey: "vaultos.pref.privacyChecklist")
        }
    }

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        self.themeMode = AppThemeMode(rawValue: defaults.string(forKey: "vaultos.pref.themeMode") ?? "") ?? .dark
        self.accentOption = AccentThemeOption(rawValue: defaults.string(forKey: "vaultos.pref.accent") ?? "") ?? .emerald
        let savedAutoLock = defaults.object(forKey: "vaultos.pref.autoLockSeconds") as? Int
        self.autoLockSeconds = savedAutoLock ?? 300
        self.lockOnBackground = defaults.object(forKey: "vaultos.pref.lockOnBackground") as? Bool ?? true
        self.clipboardClearSeconds = defaults.object(forKey: "vaultos.pref.clipboardClearSeconds") as? Int ?? 45
        self.hapticsEnabled = defaults.object(forKey: "vaultos.pref.haptics") as? Bool ?? true
        self.hideNotificationPreviews = defaults.object(forKey: "vaultos.pref.hideNotificationPreviews") as? Bool ?? true
        self.warnOnPlaintextExport = defaults.object(forKey: "vaultos.pref.warnPlaintextExport") as? Bool ?? true
        self.maskSensitiveByDefault = defaults.object(forKey: "vaultos.pref.maskSensitive") as? Bool ?? true

        if let rawOrder = defaults.stringArray(forKey: "vaultos.pref.dashboardSections") {
            let parsed = rawOrder.compactMap(DashboardSectionID.init(rawValue:))
            self.dashboardSections = parsed.isEmpty ? DashboardSectionID.allCases : parsed
        } else {
            self.dashboardSections = DashboardSectionID.allCases
        }

        let rawHidden = defaults.stringArray(forKey: "vaultos.pref.hiddenDashboardSections") ?? []
        self.hiddenDashboardSections = Set(rawHidden.compactMap(DashboardSectionID.init(rawValue:)))
        self.completedPrivacyChecklistIDs = Set(defaults.stringArray(forKey: "vaultos.pref.privacyChecklist") ?? [])
    }

    public var accentColor: Color { accentOption.color }

    public func isSectionVisible(_ section: DashboardSectionID) -> Bool {
        !hiddenDashboardSections.contains(section)
    }

    public func toggleSection(_ section: DashboardSectionID) {
        if hiddenDashboardSections.contains(section) {
            hiddenDashboardSections.remove(section)
        } else {
            hiddenDashboardSections.insert(section)
        }
    }
}
