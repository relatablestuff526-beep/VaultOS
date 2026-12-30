import WidgetKit
import SwiftUI

/// Strictly non-sensitive widget entry — NEVER exposes passwords, OTP codes, or recovery material.
struct VaultStatusEntry: TimelineEntry {
    let date: Date
    let isLocked: Bool
    let securityScore: Int
    let vaultItemCount: Int
    let authenticatorCount: Int
}

struct VaultStatusProvider: TimelineProvider {
    func placeholder(in context: Context) -> VaultStatusEntry {
        VaultStatusEntry(date: Date(), isLocked: true, securityScore: 94, vaultItemCount: 24, authenticatorCount: 8)
    }

    func getSnapshot(in context: Context, completion: @escaping (VaultStatusEntry) -> Void) {
        completion(loadEntry())
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<VaultStatusEntry>) -> Void) {
        let entry = loadEntry()
        let next = Calendar.current.date(byAdding: .minute, value: 30, to: Date()) ?? Date().addingTimeInterval(1800)
        completion(Timeline(entries: [entry], policy: .after(next)))
    }

    private func loadEntry() -> VaultStatusEntry {
        struct SafeSnap: Decodable {
            let isLocked: Bool
            let securityScore: Int
            let vaultItemCount: Int
            let authenticatorCount: Int
        }
        if let data = UserDefaults.standard.data(forKey: "vaultos.widget.safeSnapshot.v1"),
           let snap = try? JSONDecoder().decode(SafeSnap.self, from: data) {
            return VaultStatusEntry(
                date: Date(),
                isLocked: snap.isLocked,
                securityScore: snap.securityScore,
                vaultItemCount: snap.vaultItemCount,
                authenticatorCount: snap.authenticatorCount
            )
        }
        return VaultStatusEntry(date: Date(), isLocked: true, securityScore: 0, vaultItemCount: 0, authenticatorCount: 0)
    }
}

struct VaultStatusWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let entry: VaultStatusEntry

    private let emerald = Color(red: 0.063, green: 0.725, blue: 0.506)

    var body: some View {
        switch family {
        case .accessoryCircular:
            ZStack {
                AccessoryWidgetBackground()
                VStack(spacing: 1) {
                    Image(systemName: entry.isLocked ? "lock.shield.fill" : "lock.open.fill")
                        .font(.caption)
                    Text("\(entry.securityScore)")
                        .font(.caption2.bold().monospacedDigit())
                }
            }
        case .accessoryRectangular:
            VStack(alignment: .leading, spacing: 2) {
                Label("VaultOS", systemImage: "lock.shield.fill").font(.caption.bold())
                Text(entry.isLocked ? "Locked • Protected" : "Active Session").font(.caption2)
                Text("Score \(entry.securityScore)/100 • \(entry.vaultItemCount) items").font(.caption2).foregroundStyle(.secondary)
            }
        default:
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image(systemName: entry.isLocked ? "lock.shield.fill" : "lock.open.fill")
                        .foregroundStyle(emerald)
                    Text("VaultOS")
                        .font(.headline.bold())
                    Spacer()
                    Text(entry.isLocked ? "LOCKED" : "ACTIVE")
                        .font(.caption2.bold())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(emerald.opacity(0.2), in: Capsule())
                        .foregroundStyle(emerald)
                }
                Spacer()
                HStack(spacing: 12) {
                    VStack(alignment: .leading) {
                        Text("\(entry.securityScore)").font(.title2.bold().monospacedDigit()).foregroundStyle(emerald)
                        Text("Score").font(.caption2).foregroundStyle(.secondary)
                    }
                    VStack(alignment: .leading) {
                        Text("\(entry.vaultItemCount)").font(.title2.bold().monospacedDigit())
                        Text("Records").font(.caption2).foregroundStyle(.secondary)
                    }
                    if family == .systemMedium {
                        VStack(alignment: .leading) {
                            Text("\(entry.authenticatorCount)").font(.title2.bold().monospacedDigit())
                            Text("OTP Accts").font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .padding()
            .containerBackground(for: .widget) {
                Color(red: 0.06, green: 0.08, blue: 0.10)
            }
        }
    }
}

@main
struct VaultOSWidgetBundle: WidgetBundle {
    var body: some Widget {
        VaultOSStatusWidget()
    }
}

struct VaultOSStatusWidget: Widget {
    let kind = "VaultOSStatusWidget"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: VaultStatusProvider()) { entry in
            VaultStatusWidgetView(entry: entry)
        }
        .configurationDisplayName("VaultOS Security Status")
        .description("Displays safe vault lock status, audit score, and counts without exposing secrets.")
        .supportedFamilies([.systemSmall, .systemMedium, .accessoryCircular, .accessoryRectangular])
    }
}
