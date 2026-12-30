# VaultOS Security Architecture

## Master-Key Envelope

1. On initial setup, VaultOS generates a random 256-bit **Data Encryption Key (DEK)** using Apple's `SecRandomCopyBytes`.
2. The user's Master Password derives a 256-bit **Key-Encryption Key (KEK)** via `PBKDF2-HMAC-SHA256` (310,000 iterations, 32-byte random salt) followed by `HKDF-SHA256` domain separation.
3. The DEK is encrypted (wrapped) with the KEK using `AES-256-GCM` with AAD `VaultOS.DEK.PasswordWrap.v1`.
4. A separate random 256-bit **Recovery Key** (`VOS-XXXX-...`) independently wraps the same DEK via `HKDF-SHA256` + `AES-256-GCM` with AAD `VaultOS.DEK.RecoveryWrap.v1`.
5. **Master Password Rotation**: Changing the master password unwraps the DEK and re-wraps it under a fresh salt and KEK — no vault records need re-encryption.

## Domain-Separated Subkeys

When unlocked, `VaultSessionManager` holds the DEK in memory only and derives domain-separated 256-bit subkeys via `HKDF-SHA256` for:
- `VaultItems`
- `Authenticator`
- `FileFortress`
- `SecureWorkspace`
- `BackupArchive`

Locking the vault immediately discards the in-memory `SymmetricKey`.

## Additional Hardening

- **Keychain Protection**: Master key envelope and optional biometric/PIN unlock material are stored in Apple Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
- **File Protection**: SwiftData storage, File Fortress blobs, and local backups use `FileProtectionType.complete` and atomic temp-file writes.
- **Clipboard Safety**: Copied secrets use `UIPasteboard.general.setItems(..., options: [.localOnly: true, .expirationDate: ...])` so secrets do not sync via Universal Clipboard and expire automatically.
- **Zero-Secret Diagnostics**: Diagnostic output never includes passwords, DEKs, OTP seeds, or recovery keys (verified by automated security tests).
- **App-Switcher Privacy**: `PrivacyCurtainOverlay` shields the UI whenever `scenePhase != .active`.
- **Honest Cryptography**: Hashing is explicitly distinguished from encryption; encoding is explicitly distinguished from confidentiality; unverified JWTs are never reported as authentic.
