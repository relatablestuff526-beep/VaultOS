import SwiftUI
import SwiftData
import PhotosUI
import UniformTypeIdentifiers
import PDFKit
import Charts

/// Module F: File Fortress — AES-256-GCM encrypted file manager, previews, integrity checks, and encrypted archives.
public struct FileFortressView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext

    @Query(sort: \EncryptedFileModel.updatedAt, order: .reverse) private var files: [EncryptedFileModel]
    @Query(sort: \EncryptedFolderModel.name) private var folders: [EncryptedFolderModel]

    @State private var searchText: String = ""
    @State private var selectedFolderID: UUID?
    @State private var favoritesOnly: Bool = false
    @State private var showFileImporter: Bool = false
    @State private var showArchiveImporter: Bool = false
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var selectedFileForDetail: EncryptedFileModel?
    @State private var showNewFolderAlert: Bool = false
    @State private var newFolderName: String = ""
    @State private var showArchiveSheet: Bool = false
    @State private var archivePassword: String = ""
    @State private var exportDocument: BinaryExportDocument?
    @State private var exportFileName: String = "VaultOS.vaultarchive"
    @State private var showFileExporter: Bool = false
    @State private var statusMessage: String?

    private let fileService = FileFortressService()

    private var filteredFiles: [EncryptedFileModel] {
        var list = files
        if let folderID = selectedFolderID {
            list = list.filter { $0.folderID == folderID }
        }
        if favoritesOnly {
            list = list.filter(\.isFavorite)
        }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            list = list.filter {
                $0.displayName.lowercased().contains(q) ||
                $0.categoryName.lowercased().contains(q) ||
                $0.originalExtension.lowercased().contains(q)
            }
        }
        return list
    }

    private var duplicateGroups: [[EncryptedFileModel]] {
        fileService.findDuplicateGroups(in: files)
    }

    private var categoryUsage: [(category: String, bytes: Int64)] {
        let grouped = Dictionary(grouping: files, by: \.categoryName)
        return grouped.map { ($0.key, $0.value.reduce(0) { $0 + $1.encryptedByteSize }) }
            .sorted { $0.bytes > $1.bytes }
    }

    public var body: some View {
        List {
            if let statusMessage {
                Section {
                    Text(statusMessage).font(.caption).foregroundStyle(settings.accentColor)
                }
            }

            if !files.isEmpty {
                Section("Encrypted Storage Breakdown") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Total Encrypted: \(formatBytes(files.reduce(0) { $0 + $1.encryptedByteSize }))")
                                .font(.subheadline.weight(.semibold))
                            Spacer()
                            Text("\(files.count) file(s)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Chart(categoryUsage, id: \.category) { item in
                            BarMark(
                                x: .value("Bytes", item.bytes),
                                y: .value("Category", item.category)
                            )
                            .foregroundStyle(settings.accentColor)
                        }
                        .frame(height: max(80, CGFloat(categoryUsage.count * 28)))
                    }
                    .padding(.vertical, 4)

                    if !duplicateGroups.isEmpty {
                        Label("\(duplicateGroups.count) duplicate file group(s) detected by SHA-256.", systemImage: "doc.on.doc.fill")
                            .font(.caption)
                            .foregroundStyle(VaultPalette.medium)
                    }
                }
            }

            if !folders.isEmpty {
                Section("Encrypted Folders") {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            folderChip(title: "All Files", active: selectedFolderID == nil) { selectedFolderID = nil }
                            ForEach(folders) { folder in
                                folderChip(title: folder.name, active: selectedFolderID == folder.id) {
                                    selectedFolderID = (selectedFolderID == folder.id) ? nil : folder.id
                                }
                            }
                        }
                    }
                }
            }

            if filteredFiles.isEmpty {
                Section {
                    EmptyModuleState(
                        icon: "folder.badge.gearshape",
                        title: "File Fortress Empty",
                        subtitle: "Import photos, PDFs, or documents. Every file is encrypted with AES-256-GCM + FileProtectionType.complete and verified with SHA-256.",
                        buttonTitle: "Import & Encrypt File"
                    ) {
                        showFileImporter = true
                    }
                }
            } else {
                Section("Encrypted Files (\(filteredFiles.count))") {
                    ForEach(filteredFiles) { file in
                        Button {
                            selectedFileForDetail = file
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: iconForExtension(file.originalExtension))
                                    .font(.title3)
                                    .foregroundStyle(settings.accentColor)
                                    .frame(width: 34, height: 34)
                                    .background(settings.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(file.displayName).font(.headline).foregroundStyle(.primary)
                                        if file.isFavorite {
                                            Image(systemName: "star.fill").font(.caption2).foregroundStyle(.yellow)
                                        }
                                    }
                                    Text("\(file.categoryName) • \(formatBytes(file.originalByteSize)) • SHA-256 \(file.plaintextSHA256.prefix(8))…")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                            }
                        }
                    }
                    .onDelete(perform: deleteFiles)
                }
            }
        }
        .searchable(text: $searchText, prompt: "Search encrypted files...")
        .navigationTitle("File Fortress")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    favoritesOnly.toggle()
                } label: {
                    Image(systemName: favoritesOnly ? "star.fill" : "star")
                }
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                PhotosPicker(selection: $selectedPhotoItem, matching: .any(of: [.images, .videos])) {
                    Image(systemName: "photo.badge.plus")
                }
                Menu {
                    Button { showFileImporter = true } label: { Label("Import & Encrypt File", systemImage: "doc.badge.plus") }
                    Button { showNewFolderAlert = true } label: { Label("New Folder", systemImage: "folder.badge.plus") }
                    Button { showArchiveSheet = true } label: { Label("Create Encrypted Archive", systemImage: "archivebox.fill") }
                        .disabled(files.isEmpty)
                    Button { showArchiveImporter = true } label: { Label("Restore Encrypted Archive", systemImage: "tray.and.arrow.down.fill") }
                } label: {
                    Image(systemName: "plus.circle.fill")
                }
            }
        }
        .fileImporter(isPresented: $showFileImporter, allowedContentTypes: [.data], allowsMultipleSelection: true) { result in
            handleFileImport(result)
        }
        .fileImporter(isPresented: $showArchiveImporter, allowedContentTypes: [.data]) { result in
            handleArchiveImport(result)
        }
        .fileExporter(isPresented: $showFileExporter, document: exportDocument, contentType: .data, defaultFilename: exportFileName) { _ in }
        .onChange(of: selectedPhotoItem) { _, newItem in
            guard let newItem else { return }
            Task { await importPhoto(newItem) }
        }
        .alert("New Encrypted Folder", isPresented: $showNewFolderAlert) {
            TextField("Folder Name", text: $newFolderName)
            Button("Create") {
                if !newFolderName.trimmingCharacters(in: .whitespaces).isEmpty {
                    modelContext.insert(EncryptedFolderModel(name: newFolderName.trimmingCharacters(in: .whitespaces)))
                    try? modelContext.save()
                    newFolderName = ""
                }
            }
            Button("Cancel", role: .cancel) {}
        }
        .sheet(item: $selectedFileForDetail) { file in
            NavigationStack {
                EncryptedFileDetailView(file: file, fileService: fileService, session: session, settings: settings)
            }
        }
        .sheet(isPresented: $showArchiveSheet) {
            NavigationStack {
                Form {
                    Section("Encrypted Archive Password") {
                        SecureField("Archive Passphrase (min 8 chars)", text: $archivePassword)
                        Text("Creates an authenticated `.vaultarchive` package containing all \(files.count) encrypted file(s).")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Section {
                        Button("Build & Export Encrypted Archive") {
                            do {
                                let data = try fileService.createEncryptedArchive(files: files, archivePassword: archivePassword, session: session)
                                exportDocument = BinaryExportDocument(data: data)
                                exportFileName = "VaultOS-Files.vaultarchive"
                                showArchiveSheet = false
                                showFileExporter = true
                                archivePassword = ""
                                statusMessage = "Encrypted archive ready for export."
                            } catch {
                                statusMessage = error.localizedDescription
                            }
                        }
                        .disabled(archivePassword.count < 8)
                    }
                }
                .navigationTitle("Encrypted Archive")
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) { Button("Cancel") { showArchiveSheet = false } }
                }
            }
        }
    }

    private func folderChip(title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(title, systemImage: "folder.fill")
                .font(.caption.weight(.medium))
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(active ? settings.accentColor.opacity(0.22) : Color.secondary.opacity(0.12), in: Capsule())
                .foregroundStyle(active ? settings.accentColor : .primary)
        }
        .buttonStyle(.plain)
    }

    private func iconForExtension(_ ext: String) -> String {
        switch ext.lowercased() {
        case "pdf": return "doc.richtext.fill"
        case "jpg", "jpeg", "png", "heic": return "photo.fill"
        case "mp4", "mov": return "film.fill"
        case "txt", "md", "json", "xml": return "doc.text.fill"
        default: return "doc.fill"
        }
    }

    private func handleFileImport(_ result: Result<[URL], Error>) {
        guard case .success(let urls) = result else { return }
        var imported = 0
        for url in urls {
            let accessed = url.startAccessingSecurityScopedResource()
            defer { if accessed { url.stopAccessingSecurityScopedResource() } }
            if let data = try? Data(contentsOf: url) {
                let ext = url.pathExtension
                let cat = (ext.lowercased() == "pdf") ? "PDFs" : (["jpg", "jpeg", "png", "heic"].contains(ext.lowercased()) ? "Photos" : "Documents")
                if (try? fileService.importAndEncrypt(
                    data: data,
                    displayName: url.lastPathComponent,
                    originalExtension: ext,
                    mimeType: UTType(filenameExtension: ext)?.preferredMIMEType ?? "application/octet-stream",
                    categoryName: cat,
                    folderID: selectedFolderID,
                    session: session,
                    context: modelContext
                )) != nil {
                    imported += 1
                }
            }
        }
        statusMessage = "Encrypted and stored \(imported) file(s)."
        Haptics.notify(.success)
    }

    private func handleArchiveImport(_ result: Result<URL, Error>) {
        guard case .success(let url) = result else { return }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        guard let data = try? Data(contentsOf: url) else { return }
        if !archivePassword.isEmpty,
           let count = try? fileService.restoreEncryptedArchive(archiveData: data, archivePassword: archivePassword, session: session, context: modelContext) {
            statusMessage = "Restored \(count) encrypted file(s) from archive."
        } else {
            statusMessage = "Enter archive password in Create/Restore sheet first to decrypt `.vaultarchive`."
        }
    }

    private func importPhoto(_ item: PhotosPickerItem) async {
        guard let data = try? await item.loadTransferable(type: Data.self) else { return }
        let name = "Photo-\(Int(Date().timeIntervalSince1970)).jpg"
        _ = try? fileService.importAndEncrypt(
            data: data,
            displayName: name,
            originalExtension: "jpg",
            mimeType: "image/jpeg",
            categoryName: "Photos",
            folderID: selectedFolderID,
            session: session,
            context: modelContext
        )
        statusMessage = "Encrypted photo stored in File Fortress."
        Haptics.notify(.success)
    }

    private func deleteFiles(at offsets: IndexSet) {
        for idx in offsets {
            try? fileService.deleteFile(filteredFiles[idx], context: modelContext)
        }
    }
}

private struct EncryptedFileDetailView: View {
    let file: EncryptedFileModel
    let fileService: FileFortressService
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext
    @Environment(\.dismiss) private var dismiss

    @State private var decryptedData: Data?
    @State private var integrityValid: Bool?
    @State private var showPlaintextExportWarning = false
    @State private var showPlaintextExporter = false
    @State private var exportDoc: BinaryExportDocument?
    @State private var errorMessage: String?

    var body: some View {
        List {
            Section("Encrypted File Metadata") {
                LabeledContent("Name", value: file.displayName)
                LabeledContent("Category", value: file.categoryName)
                LabeledContent("Original Size", value: formatBytes(file.originalByteSize))
                LabeledContent("Encrypted Size", value: formatBytes(file.encryptedByteSize))
                LabeledContent("Plaintext SHA-256", value: String(file.plaintextSHA256.prefix(16)) + "…")
                LabeledContent("Encrypted SHA-256", value: String(file.encryptedSHA256.prefix(16)) + "…")
            }

            Section("Integrity & Authorized Decryption") {
                Button("Verify Disk Integrity (SHA-256)") {
                    integrityValid = fileService.verifyIntegrity(of: file)
                }
                if let integrityValid {
                    Label(
                        integrityValid ? "Encrypted Blob Integrity Verified" : "Integrity Check Failed!",
                        systemImage: integrityValid ? "checkmark.seal.fill" : "xmark.octagon.fill"
                    )
                    .foregroundStyle(integrityValid ? VaultPalette.emerald : VaultPalette.critical)
                }

                Button("Decrypt & Preview In-Memory") {
                    do {
                        decryptedData = try fileService.decryptFile(file, session: session)
                        errorMessage = nil
                    } catch {
                        errorMessage = error.localizedDescription
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(settings.accentColor)

                if let errorMessage {
                    Text(errorMessage).foregroundStyle(VaultPalette.critical)
                }
            }

            if let data = decryptedData {
                Section("Decrypted Preview") {
                    if let uiImage = UIImage(data: data) {
                        Image(uiImage: uiImage)
                            .resizable()
                            .scaledToFit()
                            .frame(maxHeight: 280)
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                    } else if file.originalExtension.lowercased() == "pdf", let doc = PDFDocument(data: data) {
                        Text("PDF Document • \(doc.pageCount) page(s) decrypted in memory.")
                            .font(.subheadline)
                    } else if let text = String(data: data, encoding: .utf8) {
                        Text(String(text.prefix(1500)))
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    } else {
                        Text("Binary file decrypted (\(formatBytes(Int64(data.count)))).")
                            .font(.caption)
                    }

                    Button(role: .destructive) {
                        if settings.warnOnPlaintextExport {
                            showPlaintextExportWarning = true
                        } else {
                            exportDoc = BinaryExportDocument(data: data)
                            showPlaintextExporter = true
                        }
                    } label: {
                        Label("Export Unencrypted Copy...", systemImage: "square.and.arrow.up")
                    }
                }
            }
        }
        .navigationTitle(file.displayName)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    file.isFavorite.toggle()
                    try? modelContext.save()
                } label: {
                    Image(systemName: file.isFavorite ? "star.fill" : "star")
                }
            }
            ToolbarItem(placement: .topBarTrailing) { Button("Done") { dismiss() } }
        }
        .confirmationDialog(
            "Warning: Exporting Unencrypted File",
            isPresented: $showPlaintextExportWarning,
            titleVisibility: .visible
        ) {
            Button("I Understand — Export Plaintext", role: .destructive) {
                if let data = decryptedData {
                    exportDoc = BinaryExportDocument(data: data)
                    showPlaintextExporter = true
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The exported file will NOT be encrypted by VaultOS. Anyone with access to the destination can read it.")
        }
        .fileExporter(isPresented: $showPlaintextExporter, document: exportDoc, contentType: .data, defaultFilename: file.displayName) { _ in }
    }
}

public struct BinaryExportDocument: FileDocument {
    public static var readableContentTypes: [UTType] { [.data] }
    public var data: Data

    public init(data: Data) {
        self.data = data
    }

    public init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }

    public func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
