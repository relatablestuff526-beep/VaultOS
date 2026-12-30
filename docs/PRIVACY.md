# VaultOS Privacy Policy & Local-First Guarantee

- **Zero Telemetry & Zero Analytics**: VaultOS does not collect usage analytics, crash telemetry containing user data, or advertising identifiers.
- **Zero API Keys & Zero Cloud Accounts**: All encryption, password auditing, OTP generation, OCR, EXIF/PDF stripping, and encrypted backups run locally on your iPhone.
- **Zero Plaintext in UserDefaults**: `UserDefaults` stores only non-secret UI preferences (theme, accent color, auto-lock timeout) and non-sensitive widget counters.
- **Permissions**:
  - **Face ID / Touch ID**: Used solely to unlock your local vault via Apple `LocalAuthentication`.
  - **Camera**: Used solely for local QR code enrollment and VisionKit document scanning.
  - **Photos**: Used solely when you explicitly select an image for File Fortress encryption, QR import, OCR, or EXIF stripping.
  - **Notifications**: Optional local reminders using generic privacy-safe text.
