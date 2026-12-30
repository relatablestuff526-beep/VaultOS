import SwiftUI
import SwiftData
import PhotosUI
import UniformTypeIdentifiers

/// Module I: Privacy Toolkit — EXIF/PDF metadata inspection & stripping, URL tracking inspector, clipboard controls, data inventory, and privacy checklist.
public struct PrivacyToolkitView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore

    @Query private var vaultItems: [VaultItemModel]
    @Query private var authEntries: [AuthenticatorEntryModel]
    @Query private var files: [EncryptedFileModel]
    @Query private var workspaceItems: [WorkspaceItemModel]

    @State private var urlInput: String = ""
    @State private var urlResult: URLInspectionResult?
    @State private var selectedPhoto: PhotosPickerItem?
    @State private var exifDict: [String: String] = [:]
    @State private var strippedImageDoc: BinaryExportDocument?
    @State private var showImageExporter = false
    @State private var showPDFPicker = false
    @State private var pdfMeta: [String: String] = [:]
    @State private var strippedPDFDoc: BinaryExportDocument?
    @State private var showPDFExporter = false
    @State private var statusMessage: String?

    private let privacyChecklist: [(id: String, title: String, detail: String)] = [
        ("auto_lock", "Enable short Auto-Lock timeout (1–5 min)", "Prevents unauthorized access if your unlocked phone is left unattended."),
        ("clipboard", "Use auto-expiring local-only clipboard", "VaultOS marks copied secrets as local-only so Universal Clipboard does not sync them."),
        ("exif_strip", "Strip EXIF GPS & camera metadata before sharing", "Photos often embed exact GPS coordinates and camera serial details."),
        ("ios_tracking", "Review iOS App Tracking & Location permissions", "In iOS Settings → Privacy & Security, disable Allow Apps to Request to Track."),
        ("safari_privacy", "Enable Safari Prevent Cross-Site Tracking & HTTPS-Only", "Reduces third-party tracking cookies and unencrypted HTTP leaks."),
        ("recovery_offline", "Store VaultOS Recovery Key offline", "Keep an offline paper or hardware backup of your recovery key.")
    ]

    public var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                VaultCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Local Data Inventory (100% On-Device)").font(.headline)
                        HStack {
                            inventoryPill("Vault", count: vaultItems.count)
                            inventoryPill("OTP", count: authEntries.count)
                            inventoryPill("Files", count: files.count)
                            inventoryPill("Workspace", count: workspaceItems.count)
                        }
                        HStack {
                            Button("Clear Clipboard Now") {
                                session.clearClipboardNow()
                                Haptics.notify(.success)
                            }
                            .buttonStyle(.bordered)
                            Spacer()
                            Text("Auto-clear: \(settings.clipboardClearSeconds)s")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("URL & Link Tracking Inspector").font(.headline)
                        TextField("Paste URL (e.g., https://example.com/?utm_source=x)", text: $urlInput)
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                        Button("Inspect & Strip Tracking Parameters") {
                            urlResult = DevToolsService.inspectURL(urlInput)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(settings.accentColor)
                        .disabled(urlInput.isEmpty)

                        if let res = urlResult {
                            LabeledContent("Scheme", value: res.scheme).font(.caption)
                            LabeledContent("Host", value: res.host).font(.caption)
                            LabeledContent("Path", value: res.path).font(.caption)
                            ForEach(res.warnings, id: \.self) { w in
                                Label(w, systemImage: "exclamationmark.triangle.fill")
                                    .font(.caption2)
                                    .foregroundStyle(VaultPalette.medium)
                            }
                            Text("Cleaned URL:").font(.caption2).foregroundStyle(.secondary)
                            Text(res.cleanedURL).font(.caption.monospaced()).textSelection(.enabled)
                            Button("Copy Cleaned URL") {
                                session.copySensitive(res.cleanedURL, label: "Cleaned URL", expireAfterSeconds: 60)
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("EXIF & PDF Metadata Sanitizer").font(.headline)
                        Text("Inspect hidden GPS, camera, and author metadata, then export a sanitized copy.")
                            .font(.caption).foregroundStyle(.secondary)

                        HStack {
                            PhotosPicker(selection: $selectedPhoto, matching: .images) {
                                Label("Inspect Photo EXIF", systemImage: "photo")
                            }
                            .buttonStyle(.bordered)

                            Button {
                                showPDFPicker = true
                            } label: {
                                Label("Inspect PDF", systemImage: "doc.richtext")
                            }
                            .buttonStyle(.bordered)
                        }

                        if !exifDict.isEmpty {
                            Text("Found \(exifDict.count) EXIF/Image metadata field(s)").font(.caption.weight(.semibold))
                            ForEach(exifDict.keys.sorted().prefix(10), id: \.self) { k in
                                HStack {
                                    Text(k).font(.caption2.weight(.medium))
                                    Spacer()
                                    Text(exifDict[k] ?? "").font(.caption2.monospaced()).lineLimit(1)
                                }
                            }
                            if strippedImageDoc != nil {
                                Button("Export EXIF-Stripped Image Copy") {
                                    showImageExporter = true
                                }
                                .buttonStyle(.borderedProminent).tint(settings.accentColor)
                            }
                        }

                        if !pdfMeta.isEmpty {
                            Text("Found \(pdfMeta.count) PDF metadata attribute(s)").font(.caption.weight(.semibold))
                            ForEach(pdfMeta.keys.sorted(), id: \.self) { k in
                                HStack {
                                    Text(k).font(.caption2.weight(.medium))
                                    Spacer()
                                    Text(pdfMeta[k] ?? "").font(.caption2.monospaced()).lineLimit(1)
                                }
                            }
                            if strippedPDFDoc != nil {
                                Button("Export Metadata-Stripped PDF") {
                                    showPDFExporter = true
                                }
                                .buttonStyle(.borderedProminent).tint(settings.accentColor)
                            }
                        }

                        if let statusMessage {
                            Text(statusMessage).font(.caption).foregroundStyle(settings.accentColor)
                        }
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Privacy Hardening Checklist").font(.headline)
                        ForEach(privacyChecklist, id: \.id) { item in
                            let done = settings.completedPrivacyChecklistIDs.contains(item.id)
                            Button {
                                if done {
                                    settings.completedPrivacyChecklistIDs.remove(item.id)
                                } else {
                                    settings.completedPrivacyChecklistIDs.insert(item.id)
                                }
                                Haptics.impact(.light)
                            } label: {
                                HStack(alignment: .top, spacing: 10) {
                                    Image(systemName: done ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(done ? VaultPalette.emerald : .secondary)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.title).font(.subheadline.weight(.medium)).foregroundStyle(.primary)
                                        Text(item.detail).font(.caption2).foregroundStyle(.secondary)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("iOS Sandbox Transparency", systemImage: "hand.raised.shield.fill")
                            .font(.subheadline.weight(.semibold))
                        Text("Because iOS enforces strict app sandboxing, VaultOS cannot globally block network trackers in other apps or inspect private data owned by other apps. Use iOS Settings → Privacy & Security alongside VaultOS's local sanitization tools.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .padding()
        }
        .navigationTitle("Privacy Toolkit")
        .onChange(of: selectedPhoto) { _, newItem in
            guard let newItem else { return }
            Task {
                if let data = try? await newItem.loadTransferable(type: Data.self) {
                    exifDict = DevToolsService.inspectImageMetadata(data)
                    if let cleaned = DevToolsService.stripImageEXIF(data) {
                        strippedImageDoc = BinaryExportDocument(data: cleaned)
                        statusMessage = "EXIF-stripped JPEG copy prepared in memory."
                    }
                }
            }
        }
        .fileImporter(isPresented: $showPDFPicker, allowedContentTypes: [.pdf]) { result in
            if case .success(let url) = result {
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                if let data = try? Data(contentsOf: url) {
                    pdfMeta = DevToolsService.inspectPDFMetadata(data)
                    if let cleaned = DevToolsService.stripPDFMetadata(data) {
                        strippedPDFDoc = BinaryExportDocument(data: cleaned)
                        statusMessage = "Metadata-stripped PDF prepared in memory."
                    }
                }
            }
        }
        .fileExporter(isPresented: $showImageExporter, document: strippedImageDoc, contentType: .jpeg, defaultFilename: "Sanitized-NoEXIF.jpg") { _ in }
        .fileExporter(isPresented: $showPDFExporter, document: strippedPDFDoc, contentType: .pdf, defaultFilename: "Sanitized-Document.pdf") { _ in }
    }

    private func inventoryPill(_ label: String, count: Int) -> some View {
        VStack(spacing: 2) {
            Text("\(count)").font(.headline.monospacedDigit())
            Text(label).font(.caption2).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
    }
}
