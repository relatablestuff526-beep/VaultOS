# VaultOS Architecture

## Modular Source Layout

- `Sources/VaultOS/App/` — `VaultOSApp` entry point, versioned SwiftData `ModelContainer` setup with `FileProtectionType.complete`, scene lifecycle & privacy curtain.
- `Sources/VaultOS/Security/` — `CryptoEngine` (PBKDF2, HKDF, AES-GCM, SHA-2, NIST SHA-3, HMAC, ECDSA/Ed25519, CSPRNG, zeroization), `KeychainService`, `BiometricAuthService`, `OTPGenerator` (RFC 6238/4226), `PasswordEngine`, and `VaultSessionManager`.
- `Sources/VaultOS/Models/` — Versioned SwiftData schema (`VaultOSSchemaV1`, `VaultOSMigrationPlan`), 13 persistent models separating non-sensitive metadata from AES-GCM encrypted payload blobs, and `AppSettingsStore` (non-secret preferences only).
- `Sources/VaultOS/Services/` — `VaultRepository`, `FileFortressService`, `SecurityAuditService`, `BackupService`, `DevToolsService`, and `WidgetSnapshotStore`.
- `Sources/VaultOS/DesignSystem/` — Dark graphite palette, emerald/custom accents, reusable cards, strength meter, masked secret rows, haptics, and privacy curtain.
- `Sources/VaultOS/Navigation/` — `MainShellView` 5-tab bar + `ModulesDirectoryView` hub.
- `Sources/VaultOS/Modules/` — All 13 complete modules plus `Onboarding` and `GlobalSearch`.
- `Sources/VaultOSWidgets/` — Home Screen and Lock Screen WidgetKit extension reading strictly non-sensitive metadata snapshots.
- `Tests/VaultOSTests/` & `Tests/VaultOSUITests/` — Unit, Security, Integration, and XCUITest suites.

## Data Separation Pattern

Every sensitive entity (`VaultItemModel`, `VaultRevisionModel`, `AuthenticatorEntryModel`, `WorkspaceItemModel`) stores its sensitive fields inside a single `encryptedPayload: Data` AES-256-GCM blob authenticated with the record's UUID as Associated Authenticated Data (AAD). Non-sensitive metadata (`title`, `categoryName`, `tagsCSV`, timestamps) remains available for fast local listing while keeping secrets encrypted at rest.
