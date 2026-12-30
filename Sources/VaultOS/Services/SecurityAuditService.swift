import Foundation
import SwiftData

public struct AuditFindingDraft: Identifiable, Sendable {
    public let id = UUID()
    public let severity: AuditSeverity
    public let category: String
    public let title: String
    public let detail: String
    public let remediation: String
    public let relatedItemID: UUID?
}

public struct SecurityAuditReport: Sendable {
    public let score: Int
    public let totalItemsScanned: Int
    public let findings: [AuditFindingDraft]
    public let timestamp: Date
}

/// Real local security auditor. Only evaluates actual inspected vault items, backups, and settings.
/// Never invents findings or claims to detect malware/spyware/device compromise.
@MainActor
public enum SecurityAuditService {
    public static func runAudit(
        repository: VaultRepository,
        settings: AppSettingsStore,
        persist: Bool = true
    ) throws -> SecurityAuditReport {
        let context = repository.context
        let session = repository.session
        guard session.isUnlocked else { throw SessionError.vaultLocked }

        let items = try context.fetch(FetchDescriptor<VaultItemModel>())
        let authEntries = try context.fetch(FetchDescriptor<AuthenticatorEntryModel>())
        let backups = try context.fetch(FetchDescriptor<BackupRecordModel>(sortBy: [SortDescriptor(\.createdAt, order: .reverse)]))

        var findings: [AuditFindingDraft] = []
        var passwordUsageMap: [String: [VaultItemModel]] = [:]
        var penalty = 0

        let now = Date()
        let oldPasswordThreshold: TimeInterval = 180 * 24 * 3600

        for item in items {
            guard let payload = try? repository.decryptVaultItemPayload(item) else { continue }

            // Check logins & passwords
            if item.recordType == .login || item.recordType == .password || item.recordType == .email {
                let pw = payload.primaryPassword ?? ""
                if pw.isEmpty {
                    penalty += 8
                    findings.append(AuditFindingDraft(
                        severity: .high,
                        category: "Credentials",
                        title: "Missing Password: \(item.title)",
                        detail: "This \(item.recordType.rawValue.lowercased()) record does not have a password stored.",
                        remediation: "Open the record and add or generate a strong random password.",
                        relatedItemID: item.id
                    ))
                } else {
                    passwordUsageMap[pw, default: []].append(item)
                    let analysis = PasswordEngine.analyze(pw)
                    if analysis.level == .critical || analysis.level == .weak {
                        penalty += analysis.level == .critical ? 14 : 9
                        findings.append(AuditFindingDraft(
                            severity: analysis.level == .critical ? .critical : .high,
                            category: "Password Strength",
                            title: "Weak Password: \(item.title)",
                            detail: "Estimated entropy is \(Int(analysis.entropyBits)) bits (\(analysis.level.rawValue)). \(analysis.warnings.first ?? "")",
                            remediation: "Generate a 20+ character random password in Password Generator and update the account.",
                            relatedItemID: item.id
                        ))
                    }

                    if let updatedAt = payload.primaryPasswordUpdatedAt, now.timeIntervalSince(updatedAt) > oldPasswordThreshold {
                        penalty += 3
                        findings.append(AuditFindingDraft(
                            severity: .low,
                            category: "Password Age",
                            title: "Old Password (>180 Days): \(item.title)",
                            detail: "Password has not been rotated in over 6 months.",
                            remediation: "Consider rotating high-value credentials periodically.",
                            relatedItemID: item.id
                        ))
                    }
                }

                if item.recordType == .login {
                    let hasTOTP = (payload.login?.hasTOTPConfigured ?? false) ||
                        authEntries.contains(where: { $0.issuer.localizedCaseInsensitiveContains(item.title) || item.title.localizedCaseInsensitiveContains($0.issuer) })
                    if !hasTOTP {
                        penalty += 3
                        findings.append(AuditFindingDraft(
                            severity: .medium,
                            category: "Two-Factor Auth",
                            title: "No Authenticator Linked: \(item.title)",
                            detail: "This login does not appear to have a matching TOTP/HOTP entry in VaultOS Authenticator.",
                            remediation: "Enable 2FA on the service and enroll the QR code in VaultOS Authenticator.",
                            relatedItemID: item.id
                        ))
                    }
                    if (payload.login?.username ?? "").isEmpty && (payload.login?.email ?? "").isEmpty {
                        penalty += 2
                        findings.append(AuditFindingDraft(
                            severity: .low,
                            category: "Incomplete Record",
                            title: "Incomplete Login: \(item.title)",
                            detail: "Neither a username nor an email address is recorded.",
                            remediation: "Complete the login fields so the record is actionable.",
                            relatedItemID: item.id
                        ))
                    }
                }
            }

            if (item.recordType == .creditCard || item.recordType == .identity || item.recordType == .recoveryInfo) && !item.isIndividuallyLocked {
                penalty += 2
                findings.append(AuditFindingDraft(
                    severity: .info,
                    category: "Sensitive Protection",
                    title: "Extra Item Lock Not Enabled: \(item.title)",
                    detail: "High-sensitivity \(item.recordType.rawValue.lowercased()) record does not require re-authentication to view.",
                    remediation: "Enable Individual Item Lock in the record editor for extra protection.",
                    relatedItemID: item.id
                ))
            }

            if let exp = item.expiresAt, exp < now {
                penalty += 4
                findings.append(AuditFindingDraft(
                    severity: .medium,
                    category: "Expiration",
                    title: "Expired Record: \(item.title)",
                    detail: "This record passed its expiration date.",
                    remediation: "Renew or archive the expired credential or document.",
                    relatedItemID: item.id
                ))
            }
        }

        // Duplicate / reused password detection
        for (_, matchedItems) in passwordUsageMap where matchedItems.count > 1 {
            let names = matchedItems.map(\.title).joined(separator: ", ")
            penalty += min(18, 6 * matchedItems.count)
            findings.append(AuditFindingDraft(
                severity: .critical,
                category: "Password Reuse",
                title: "Reused Password Across \(matchedItems.count) Accounts",
                detail: "The exact same password is used in: \(names).",
                remediation: "Assign a unique generated password to every account to prevent credential stuffing.",
                relatedItemID: matchedItems.first?.id
            ))
        }

        // Configuration & recovery checks
        if !session.isRecoveryKeyVerified {
            penalty += 10
            findings.append(AuditFindingDraft(
                severity: .high,
                category: "Recovery",
                title: "Recovery Key Not Confirmed",
                detail: "You have not confirmed that your offline Recovery Key is safely stored.",
                remediation: "Visit Backup & Recovery to verify and record your Recovery Key offline.",
                relatedItemID: nil
            ))
        }

        if let latestBackup = backups.first {
            if now.timeIntervalSince(latestBackup.createdAt) > 30 * 24 * 3600 {
                penalty += 6
                findings.append(AuditFindingDraft(
                    severity: .medium,
                    category: "Backups",
                    title: "Encrypted Backup Outdated",
                    detail: "Your most recent encrypted backup is more than 30 days old.",
                    remediation: "Create a fresh encrypted backup in Backup & Recovery.",
                    relatedItemID: nil
                ))
            }
        } else {
            penalty += 10
            findings.append(AuditFindingDraft(
                severity: .high,
                category: "Backups",
                title: "No Encrypted Backup Found",
                detail: "VaultOS has not recorded an encrypted backup yet.",
                remediation: "Create an encrypted backup and store it in a safe offline location.",
                relatedItemID: nil
            ))
        }

        if settings.autoLockSeconds == 0 || settings.autoLockSeconds > 900 {
            penalty += 6
            findings.append(AuditFindingDraft(
                severity: .medium,
                category: "App Lock",
                title: "Auto-Lock Timeout Too Long or Disabled",
                detail: "Auto-lock is currently set to \(settings.autoLockSeconds == 0 ? "Never" : "\(settings.autoLockSeconds / 60) minutes").",
                remediation: "Set Auto-Lock to 1–5 minutes in Settings.",
                relatedItemID: nil
            ))
        }

        if !settings.warnOnPlaintextExport {
            penalty += 4
            findings.append(AuditFindingDraft(
                severity: .medium,
                category: "Export Safety",
                title: "Plaintext Export Warnings Disabled",
                detail: "VaultOS is configured to skip confirmation warnings on unencrypted exports.",
                remediation: "Re-enable Plaintext Export Warnings in Settings.",
                relatedItemID: nil
            ))
        }

        if !settings.maskSensitiveByDefault {
            penalty += 3
            findings.append(AuditFindingDraft(
                severity: .low,
                category: "Privacy",
                title: "Sensitive Fields Unmasked by Default",
                detail: "Passwords and secrets are shown in plaintext when opening records.",
                remediation: "Enable Mask Sensitive Fields by Default in Settings.",
                relatedItemID: nil
            ))
        }

        findings.sort { $0.severity.sortRank < $1.severity.sortRank }
        let score = max(0, min(100, 100 - penalty))

        if persist {
            let auditModel = SecurityAuditModel(
                score: score,
                totalItemsScanned: items.count,
                criticalCount: findings.filter { $0.severity == .critical }.count,
                highCount: findings.filter { $0.severity == .high }.count,
                mediumCount: findings.filter { $0.severity == .medium }.count,
                lowCount: findings.filter { $0.severity == .low || $0.severity == .info }.count
            )
            context.insert(auditModel)
            for draft in findings {
                let findingModel = SecurityFindingModel(
                    auditID: auditModel.id,
                    severity: draft.severity,
                    category: draft.category,
                    title: draft.title,
                    detail: draft.detail,
                    remediation: draft.remediation,
                    relatedItemID: draft.relatedItemID
                )
                context.insert(findingModel)
            }
            repository.logActivity(module: "Security Center", summary: "Completed local security audit (score \(score)/100)")
            try context.save()
            repository.syncWidgetSnapshot()
        }

        return SecurityAuditReport(
            score: score,
            totalItemsScanned: items.count,
            findings: findings,
            timestamp: now
        )
    }
}
