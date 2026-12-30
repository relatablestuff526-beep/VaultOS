# VaultOS — Native iOS 17+ Security, Privacy & Encryption Suite

VaultOS is a comprehensive, 100% local-first native iOS security and privacy workstation built with Swift, SwiftUI, SwiftData, CryptoKit, CommonCrypto, LocalAuthentication, Vision, VisionKit, AVFoundation, PDFKit, Charts, and WidgetKit.

- **Zero API Keys**: No OpenAI, Google, Firebase, Supabase, or third-party API keys.
- **Zero Mandatory Accounts**: Works completely offline with no developer-operated backend.
- **Zero Third-Party Dependencies**: 100% native Apple frameworks.
- **Real Cryptography**: Master-key separation (`PBKDF2-HMAC-SHA256` + `HKDF-SHA256` + `AES-256-GCM`), RFC 6238 TOTP / RFC 4226 HOTP, NIST FIPS 202 SHA-3, ECDSA/Ed25519 signatures, and authenticated versioned backups.

## Complete 13-Module Suite

1. **Command Center**: Real-time security posture, audit score, vault/file/backup metrics, quick actions, favorites, recent activity, customizable section visibility & order, and global search.
2. **Secure Vault**: Multi-vault manager supporting Logins, Passwords, Emails, Software Licenses, Serial Numbers, Credit Cards, Payments, Identities, Addresses, Memberships, Secure Notes, Recovery Info, Custom Records, custom fields, password history, revision history, expiration dates, and individual item locking.
3. **Authenticator**: Local RFC 6238 TOTP and RFC 4226 HOTP (SHA-1, SHA-256, SHA-512; 6/8 digits; configurable intervals), AVFoundation camera QR scanner, Vision photo QR import, `otpauth://` URI parsing, encrypted recovery codes, and local clock sanity check.
4. **Password Generator**: CSPRNG (`SecRandomCopyBytes`) generator for passwords, 512-word offline Diceware passphrases, PINs, hex strings, Base64URL tokens, UUIDs, bulk generation, entropy & pattern analysis, session history, and direct save-to-vault.
5. **Cryptography Laboratory**: SHA-256/384/512 and NIST FIPS 202 SHA3-256/512 (text, file, batch, comparison), AES-256-GCM encrypt/decrypt with package metadata inspection, HMAC generate/verify, PBKDF2/HKDF derivation, P-256/P-384/P-521/Ed25519 key generation & digital signatures, and Base64/Base64URL/Hex/Binary/URL encodings.
6. **File Fortress**: AES-256-GCM encrypted file storage with `FileProtectionType.complete`, folder organization, SHA-256 integrity verification, duplicate detection, in-memory decrypted previews, Charts storage breakdown, encrypted `.vaultarchive` export/restore, and explicit warnings before plaintext export.
7. **Security Center**: Local vault auditor scanning real decrypted passwords for weakness, reuse, age, missing 2FA, expiration, backup recency, recovery key confirmation, and lock settings with Charts score history and remediation steps.
8. **Identity Lab**: Encrypted identity profiles, VisionKit document scanner, on-device Vision OCR, barcode scanning, local PDF generation, EXIF viewer, and rasterized image redaction.
9. **Privacy Toolkit**: Local data inventory, local-only expiring clipboard controls, URL tracking-parameter stripper (`utm_*`, `fbclid`, `gclid`, punycode warnings), genuine EXIF-stripped image copy export (`ImageIO`), PDF metadata stripper (`PDFKit`), and interactive privacy checklist.
10. **Secure Workspace**: AES-256-GCM encrypted notes, private journal, bookmarks, code snippets, interactive checklists, recovery plans, emergency access instructions, revision history, and privacy-safe local reminders.
11. **Developer Security Toolkit**: JSON validator/formatter, XML formatter, JWT structure inspector & optional HS256/384/512 verifier (explicitly flagging unverified tokens), PEM/X.509 certificate parser, Unix timestamp converter, text diff viewer, and CoreImage QR generator.
12. **Backup & Recovery**: Versioned, authenticated, atomically written `.vaultosbackup` packages (full or selective), SHA-256 verification, restore preview before confirmation, and offline Recovery Key workflow.
13. **Settings & Personalization**: Light/Dark Graphite/System themes, 6 accent colors, auto-lock timeout, background lock, real Face ID / Touch ID (`LocalAuthentication`), Quick PIN, Master Password rotation (DEK re-wrap), safe zero-secret diagnostics, and double-confirmed local wipe.

Plus **VaultOSWidgets** (Home Screen & Lock Screen widgets showing strictly non-sensitive lock status, score, and counts).

## Build & Test Instructions

Requires macOS with Xcode 16+ and [XcodeGen](https://github.com/yonaskolb/XcodeGen).

```bash
brew install xcodegen
xcodegen generate
open VaultOS.xcodeproj
```

### Command-Line Testing

```bash
xcodebuild test \
  -project VaultOS.xcodeproj \
  -scheme VaultOS \
  -destination 'platform=iOS Simulator,name=iPhone 16' \
  -only-testing:VaultOSTests \
  CODE_SIGNING_ALLOWED=NO
```

### GitHub Releases (Unsigned IPA)

Tag a release to automatically build, test, package `VaultOS-unsigned.ipa`, compute `VaultOS-unsigned.ipa.sha256`, and publish a GitHub Release:

```bash
git tag v1.0.0
git push origin v1.0.0
```

## Documentation

- [Architecture Documentation](docs/ARCHITECTURE.md)
- [Security Engineering](docs/SECURITY.md)
- [Privacy Policy & Local-First Design](docs/PRIVACY.md)
- [Known iOS Platform Limitations](docs/IOS_LIMITATIONS.md)
