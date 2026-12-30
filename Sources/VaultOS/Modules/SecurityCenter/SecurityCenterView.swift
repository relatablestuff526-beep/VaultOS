import SwiftUI
import SwiftData
import Charts

/// Module G: Security Center — genuine local vault auditing, score history, findings, remediation, and checklist.
public struct SecurityCenterView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext

    @Query(sort: \SecurityAuditModel.createdAt, order: .reverse) private var audits: [SecurityAuditModel]
    @State private var latestReport: SecurityAuditReport?
    @State private var severityFilter: AuditSeverity?
    @State private var errorMessage: String?

    private var filteredFindings: [AuditFindingDraft] {
        guard let report = latestReport else { return [] }
        guard let severityFilter else { return report.findings }
        return report.findings.filter { $0.severity == severityFilter }
    }

    public var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                VaultCard {
                    HStack(spacing: 16) {
                        ZStack {
                            Circle()
                                .stroke(Color.secondary.opacity(0.2), lineWidth: 10)
                            Circle()
                                .trim(from: 0, to: CGFloat(latestReport?.score ?? audits.first?.score ?? 0) / 100.0)
                                .stroke(scoreColor(latestReport?.score ?? audits.first?.score ?? 0), style: StrokeStyle(lineWidth: 10, lineCap: .round))
                                .rotationEffect(.degrees(-90))
                            VStack(spacing: 2) {
                                Text("\(latestReport?.score ?? audits.first?.score ?? 0)")
                                    .font(.title.bold().monospacedDigit())
                                Text("/100").font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                        .frame(width: 84, height: 84)

                        VStack(alignment: .leading, spacing: 6) {
                            Text("Local Security Audit")
                                .font(.headline)
                            Text("Audits actual decrypted vault passwords, reuse, 2FA coverage, backups, recovery, and lock settings locally.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Button {
                                runLocalAudit()
                            } label: {
                                Label("Run Full Audit Now", systemImage: "checkmark.shield.fill")
                                    .font(.subheadline.weight(.semibold))
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(settings.accentColor)
                            .accessibilityIdentifier("security_center_run_audit")
                        }
                    }
                }

                if let errorMessage {
                    Text(errorMessage).font(.caption).foregroundStyle(VaultPalette.critical)
                }

                if audits.count > 1 {
                    VaultCard {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Audit Score History").font(.headline)
                            Chart(audits.prefix(12).reversed()) { audit in
                                LineMark(
                                    x: .value("Date", audit.createdAt),
                                    y: .value("Score", audit.score)
                                )
                                .foregroundStyle(settings.accentColor)
                                PointMark(
                                    x: .value("Date", audit.createdAt),
                                    y: .value("Score", audit.score)
                                )
                                .foregroundStyle(settings.accentColor)
                            }
                            .chartYScale(domain: 0...100)
                            .frame(height: 140)
                        }
                    }
                }

                if let report = latestReport {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            filterPill("All (\(report.findings.count))", active: severityFilter == nil) { severityFilter = nil }
                            ForEach(AuditSeverity.allCases) { sev in
                                let count = report.findings.filter { $0.severity == sev }.count
                                if count > 0 {
                                    filterPill("\(sev.rawValue) (\(count))", active: severityFilter == sev) {
                                        severityFilter = (severityFilter == sev) ? nil : sev
                                    }
                                }
                            }
                        }
                    }

                    if filteredFindings.isEmpty {
                        VaultCard {
                            Label("No findings in this filter. Great security hygiene!", systemImage: "checkmark.seal.fill")
                                .foregroundStyle(VaultPalette.emerald)
                        }
                    } else {
                        ForEach(filteredFindings) { finding in
                            VaultCard {
                                VStack(alignment: .leading, spacing: 8) {
                                    HStack {
                                        SecurityBadge(finding.severity.rawValue, color: VaultPalette.severityColor(finding.severity))
                                        Text(finding.category)
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.secondary)
                                        Spacer()
                                    }
                                    Text(finding.title).font(.headline)
                                    Text(finding.detail).font(.caption).foregroundStyle(.secondary)
                                    Divider()
                                    Label(finding.remediation, systemImage: "wrench.and.screwdriver.fill")
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(settings.accentColor)
                                }
                            }
                        }
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Label("Honest Scope Disclosure", systemImage: "info.circle.fill")
                            .font(.subheadline.weight(.semibold))
                        Text("iOS sandboxing prevents apps from scanning other apps or the OS kernel for malware or spyware. VaultOS never fabricates threat detections; every finding above is computed directly from your local vault records and configuration.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .padding()
        }
        .navigationTitle("Security Center")
        .onAppear {
            if latestReport == nil {
                runLocalAudit()
            }
        }
    }

    private func scoreColor(_ score: Int) -> Color {
        if score >= 80 { return VaultPalette.emerald }
        if score >= 55 { return VaultPalette.medium }
        return VaultPalette.critical
    }

    private func filterPill(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(active ? settings.accentColor.opacity(0.22) : Color.secondary.opacity(0.12), in: Capsule())
                .foregroundStyle(active ? settings.accentColor : .primary)
        }
        .buttonStyle(.plain)
    }

    private func runLocalAudit() {
        let repo = VaultRepository(context: modelContext, session: session)
        do {
            latestReport = try SecurityAuditService.runAudit(repository: repo, settings: settings, persist: true)
            errorMessage = nil
            Haptics.notify(.success)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
