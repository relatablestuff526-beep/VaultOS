# Known iOS Platform Limitations

VaultOS respects iOS sandbox and hardware boundaries and never fabricates unsupported capabilities:

1. **No System-Wide Anti-Malware / Spyware Scanning**: iOS sandboxing prevents third-party apps from inspecting other apps' containers, memory, or the iOS kernel. Security Center strictly audits local VaultOS data and security configuration.
2. **No Global Cross-App Network Tracker Blocking**: Outside a user-configured Safari Content Blocker or VPN/NetworkExtension, an iOS app cannot intercept traffic from other apps. Privacy Toolkit provides local link inspection, tracking-parameter stripping, EXIF/PDF sanitization, and iOS privacy education instead.
3. **Flash Storage Secure Deletion**: Modern iPhones use NAND flash with wear-leveling and APFS encryption. No iOS app can guarantee physical sector overwrite. VaultOS relies on cryptographic erasure (destroying the Keychain-stored master key envelope) combined with `FileProtectionType.complete`.
4. **Vector PDF Redaction vs. Rasterized Image Redaction**: Drawing a black rectangle over a PDF does not remove underlying text streams. Identity Lab performs rasterized pixel-level flattening on exported image copies and clearly documents this distinction.
5. **Unsigned IPA Sideloading**: GitHub Actions builds an unsigned `arm64` `.ipa` without requiring Apple Developer certificates. Installing on a physical iPhone requires signing with your own Apple Developer certificate or a local signing tool (e.g., Xcode, AltStore, SideStore, Sideloadly).
