import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

public enum VaultPalette {
    public static let canvasDark = Color(red: 0.043, green: 0.055, blue: 0.071)
    public static let surfaceDark = Color(red: 0.078, green: 0.098, blue: 0.125)
    public static let elevatedDark = Color(red: 0.114, green: 0.141, blue: 0.180)
    public static let borderDark = Color.white.opacity(0.08)

    public static let critical = Color(red: 0.937, green: 0.267, blue: 0.267)
    public static let high = Color(red: 0.976, green: 0.451, blue: 0.086)
    public static let medium = Color(red: 0.961, green: 0.620, blue: 0.043)
    public static let low = Color(red: 0.231, green: 0.510, blue: 0.965)
    public static let emerald = Color(red: 0.063, green: 0.725, blue: 0.506)

    public static func severityColor(_ severity: AuditSeverity) -> Color {
        switch severity {
        case .critical: return critical
        case .high: return high
        case .medium: return medium
        case .low: return low
        case .info: return .secondary
        }
    }

    public static func strengthColor(_ level: PasswordStrengthLevel) -> Color {
        switch level {
        case .critical: return critical
        case .weak: return high
        case .fair: return medium
        case .strong: return low
        case .fortress: return emerald
        }
    }
}

public enum Haptics {
    @MainActor
    public static func impact(_ style: UIImpactFeedbackGenerator.FeedbackStyle = .light) {
        guard AppSettingsStore.shared.hapticsEnabled else { return }
        #if canImport(UIKit)
        UIImpactFeedbackGenerator(style: style).impactOccurred()
        #endif
    }

    @MainActor
    public static func notify(_ type: UINotificationFeedbackGenerator.FeedbackType) {
        guard AppSettingsStore.shared.hapticsEnabled else { return }
        #if canImport(UIKit)
        UINotificationFeedbackGenerator().notificationOccurred(type)
        #endif
    }
}

public struct VaultCard<Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    private let content: Content

    public init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    public var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .fill(colorScheme == .dark ? VaultPalette.surfaceDark : Color(.secondarySystemGroupedBackground))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke(colorScheme == .dark ? VaultPalette.borderDark : Color.black.opacity(0.06), lineWidth: 1)
            )
    }
}

public struct MetricTile: View {
    public let title: String
    public let value: String
    public let subtitle: String
    public let icon: String
    public let tint: Color

    public init(title: String, value: String, subtitle: String = "", icon: String, tint: Color) {
        self.title = title
        self.value = value
        self.subtitle = subtitle
        self.icon = icon
        self.tint = tint
    }

    public var body: some View {
        VaultCard {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image(systemName: icon)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(tint)
                        .frame(width: 28, height: 28)
                        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    Spacer()
                }
                Text(value)
                    .font(.title2.weight(.bold).monospacedDigit())
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                if !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }
}

public struct SecurityBadge: View {
    public let text: String
    public let color: Color

    public init(_ text: String, color: Color) {
        self.text = text
        self.color = color
    }

    public var body: some View {
        Text(text.uppercased())
            .font(.caption2.weight(.bold))
            .tracking(0.5)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .foregroundStyle(color)
            .background(color.opacity(0.15), in: Capsule())
    }
}

public struct StrengthMeterBar: View {
    public let analysis: PasswordAnalysis

    public init(analysis: PasswordAnalysis) {
        self.analysis = analysis
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(analysis.level.rawValue)
                    .font(.caption.weight(.bold))
                    .foregroundStyle(VaultPalette.strengthColor(analysis.level))
                Spacer()
                Text("\(Int(analysis.entropyBits)) bits entropy")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.secondary.opacity(0.2))
                    Capsule()
                        .fill(VaultPalette.strengthColor(analysis.level))
                        .frame(width: geo.size.width * CGFloat(max(0.05, Double(analysis.score) / 100.0)))
                }
            }
            .frame(height: 6)
        }
    }
}

public struct MaskedSecretRow: View {
    public let label: String
    public let value: String
    public let isSecret: Bool
    public let onCopy: () -> Void

    @State private var isRevealed: Bool

    public init(label: String, value: String, isSecret: Bool = true, initiallyMasked: Bool = true, onCopy: @escaping () -> Void) {
        self.label = label
        self.value = value
        self.isSecret = isSecret
        self.onCopy = onCopy
        _isRevealed = State(initialValue: !isSecret || !initiallyMasked)
    }

    public var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(label)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(isRevealed ? value : String(repeating: "•", count: min(18, max(8, value.count))))
                    .font(.body.monospaced())
                    .textSelection(.enabled)
            }
            Spacer()
            if isSecret {
                Button {
                    isRevealed.toggle()
                    Haptics.impact(.light)
                } label: {
                    Image(systemName: isRevealed ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(isRevealed ? "Hide \(label)" : "Reveal \(label)")
            }
            Button {
                onCopy()
                Haptics.notify(.success)
            } label: {
                Image(systemName: "doc.on.doc")
                    .foregroundStyle(AppSettingsStore.shared.accentColor)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("Copy \(label)")
        }
        .padding(.vertical, 4)
    }
}

public struct EmptyModuleState: View {
    public let icon: String
    public let title: String
    public let subtitle: String
    public let buttonTitle: String?
    public let action: (() -> Void)?

    public init(icon: String, title: String, subtitle: String, buttonTitle: String? = nil, action: (() -> Void)? = nil) {
        self.icon = icon
        self.title = title
        self.subtitle = subtitle
        self.buttonTitle = buttonTitle
        self.action = action
    }

    public var body: some View {
        VStack(spacing: 14) {
            Image(systemName: icon)
                .font(.system(size: 40, weight: .semibold))
                .foregroundStyle(AppSettingsStore.shared.accentColor)
                .padding(18)
                .background(AppSettingsStore.shared.accentColor.opacity(0.12), in: Circle())
            Text(title)
                .font(.headline)
            Text(subtitle)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
            if let buttonTitle, let action {
                Button(buttonTitle, action: action)
                    .buttonStyle(.borderedProminent)
                    .tint(AppSettingsStore.shared.accentColor)
                    .padding(.top, 4)
            }
        }
        .padding(.vertical, 40)
        .frame(maxWidth: .infinity)
    }
}

public struct PrivacyCurtainOverlay: View {
    public var body: some View {
        ZStack {
            VaultPalette.canvasDark.ignoresSafeArea()
            VStack(spacing: 16) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 56))
                    .foregroundStyle(VaultPalette.emerald)
                Text("VaultOS Protected")
                    .font(.title2.weight(.bold))
                    .foregroundStyle(.white)
                Text("Sensitive content hidden while inactive")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

public func formatBytes(_ bytes: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
}
