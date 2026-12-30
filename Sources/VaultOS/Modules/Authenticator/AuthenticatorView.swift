import SwiftUI
import SwiftData
import AVFoundation
import PhotosUI
import Vision

/// Module C: Local RFC 6238 TOTP & RFC 4226 HOTP Authenticator.
public struct AuthenticatorView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext

    @Query(sort: \AuthenticatorEntryModel.issuer) private var entries: [AuthenticatorEntryModel]

    @State private var searchText: String = ""
    @State private var favoritesOnly: Bool = false
    @State private var showAddSheet: Bool = false
    @State private var showQRScanner: Bool = false
    @State private var editingEntry: AuthenticatorEntryModel?
    @State private var scannedURI: String?
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var statusMessage: String?

    private var filteredEntries: [AuthenticatorEntryModel] {
        var list = entries
        if favoritesOnly { list = list.filter(\.isFavorite) }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            list = list.filter {
                $0.issuer.lowercased().contains(q) ||
                $0.accountName.lowercased().contains(q) ||
                $0.categoryName.lowercased().contains(q)
            }
        }
        return list
    }

    public var body: some View {
        TimelineView(.periodic(from: .now, by: 1.0)) { timeline in
            List {
                if let clockWarning = OTPGenerator.detectLocalClockSanityWarning(now: timeline.date) {
                    Section {
                        Label(clockWarning, systemImage: "clock.badge.exclamationmark")
                            .font(.caption)
                            .foregroundStyle(VaultPalette.high)
                    }
                }

                if let statusMessage {
                    Section {
                        Text(statusMessage)
                            .font(.caption)
                            .foregroundStyle(settings.accentColor)
                    }
                }

                if filteredEntries.isEmpty {
                    Section {
                        EmptyModuleState(
                            icon: "qrcode.viewfinder",
                            title: "No Authenticator Accounts",
                            subtitle: "Enroll TOTP (RFC 6238) or HOTP (RFC 4226) accounts via QR scan, photo import, or manual Base32 secret. 100% local & encrypted.",
                            buttonTitle: "Add Account"
                        ) {
                            showAddSheet = true
                        }
                    }
                } else {
                    Section("Live Codes (\(filteredEntries.count))") {
                        ForEach(filteredEntries) { entry in
                            AuthenticatorRow(
                                entry: entry,
                                now: timeline.date,
                                session: session,
                                settings: settings,
                                onEdit: { editingEntry = entry }
                            )
                        }
                        .onDelete(perform: deleteEntries)
                    }
                }
            }
        }
        .searchable(text: $searchText, prompt: "Search issuer, account, category...")
        .navigationTitle("Authenticator")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    favoritesOnly.toggle()
                } label: {
                    Image(systemName: favoritesOnly ? "star.fill" : "star")
                        .foregroundStyle(favoritesOnly ? .yellow : .secondary)
                }
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                    Image(systemName: "photo.badge.plus")
                }
                .accessibilityLabel("Import QR Code from Photos")

                Button {
                    showQRScanner = true
                } label: {
                    Image(systemName: "qrcode.viewfinder")
                }
                .accessibilityLabel("Scan QR Code")

                Button {
                    scannedURI = nil
                    showAddSheet = true
                } label: {
                    Image(systemName: "plus.circle.fill")
                }
                .accessibilityIdentifier("auth_add_button")
            }
        }
        .sheet(isPresented: $showAddSheet) {
            NavigationStack {
                AuthenticatorEditorView(existing: nil, initialURI: scannedURI, session: session, settings: settings)
            }
        }
        .sheet(item: $editingEntry) { entry in
            NavigationStack {
                AuthenticatorEditorView(existing: entry, initialURI: nil, session: session, settings: settings)
            }
        }
        .sheet(isPresented: $showQRScanner) {
            NavigationStack {
                CameraQRScannerView { scanned in
                    showQRScanner = false
                    scannedURI = scanned
                    showAddSheet = true
                }
                .navigationTitle("Scan OTP QR Code")
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) { Button("Cancel") { showQRScanner = false } }
                }
            }
        }
        .onChange(of: selectedPhotoItem) { _, newItem in
            guard let newItem else { return }
            Task { await detectQRCodeFromPhoto(newItem) }
        }
    }

    private func deleteEntries(at offsets: IndexSet) {
        for idx in offsets {
            modelContext.delete(filteredEntries[idx])
        }
        try? modelContext.save()
        VaultRepository(context: modelContext, session: session).syncWidgetSnapshot()
    }

    private func detectQRCodeFromPhoto(_ item: PhotosPickerItem) async {
        guard let data = try? await item.loadTransferable(type: Data.self),
              let uiImage = UIImage(data: data),
              let cgImage = uiImage.cgImage else {
            statusMessage = "Could not load selected image."
            return
        }
        let request = VNDetectBarcodesRequest()
        let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
        try? handler.perform([request])
        if let payload = request.results?.first?.payloadStringValue, payload.lowercased().hasPrefix("otpauth://") {
            scannedURI = payload
            showAddSheet = true
            statusMessage = nil
        } else {
            statusMessage = "No valid otpauth:// QR code found in that image."
        }
    }
}

private struct AuthenticatorRow: View {
    let entry: AuthenticatorEntryModel
    let now: Date
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    let onEdit: () -> Void
    @Environment(\.modelContext) private var modelContext

    private var generatedCode: String {
        let repo = VaultRepository(context: modelContext, session: session)
        guard let payload = try? repo.decryptAuthenticatorPayload(entry) else {
            return "LOCKED"
        }
        if entry.otpType == .totp {
            return (try? OTPGenerator.generateTOTP(
                base32Secret: payload.secretBase32,
                date: now,
                period: entry.period,
                digits: entry.digits,
                algorithm: entry.algorithm
            )) ?? "ERR"
        } else {
            return (try? OTPGenerator.generateHOTP(
                base32Secret: payload.secretBase32,
                counter: entry.counter,
                digits: entry.digits,
                algorithm: entry.algorithm
            )) ?? "ERR"
        }
    }

    private var formattedCode: String {
        let code = generatedCode
        guard code.count == 6 || code.count == 8 else { return code }
        let mid = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<mid]) \(code[mid...])"
    }

    var body: some View {
        HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(entry.issuer).font(.headline)
                    if entry.isFavorite {
                        Image(systemName: "star.fill").font(.caption2).foregroundStyle(.yellow)
                    }
                    SecurityBadge("\(entry.otpType.rawValue) • \(entry.algorithm.rawValue)", color: settings.accentColor)
                }
                Text(entry.accountName)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(formattedCode)
                    .font(.system(size: 28, weight: .bold, design: .monospaced))
                    .foregroundStyle(settings.accentColor)
                    .padding(.top, 2)
            }
            Spacer()

            if entry.otpType == .totp {
                let remaining = OTPGenerator.remainingSeconds(period: entry.period, at: now)
                let progress = OTPGenerator.progress(period: entry.period, at: now)
                ZStack {
                    Circle()
                        .stroke(Color.secondary.opacity(0.2), lineWidth: 4)
                    Circle()
                        .trim(from: 0, to: progress)
                        .stroke(remaining <= 5 ? VaultPalette.critical : settings.accentColor, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                    Text("\(remaining)s")
                        .font(.caption2.bold().monospacedDigit())
                }
                .frame(width: 42, height: 42)
            } else {
                Button {
                    let repo = VaultRepository(context: modelContext, session: session)
                    try? repo.incrementHOTPCounter(entry)
                    Haptics.impact(.medium)
                } label: {
                    VStack(spacing: 2) {
                        Image(systemName: "arrow.clockwise.circle.fill").font(.title2)
                        Text("#\(entry.counter)").font(.caption2.monospacedDigit())
                    }
                }
                .buttonStyle(.borderless)
            }
        }
        .padding(.vertical, 4)
        .contentShape(Rectangle())
        .onTapGesture {
            session.copySensitive(generatedCode, label: "\(entry.issuer) OTP", expireAfterSeconds: 30)
            Haptics.notify(.success)
        }
        .contextMenu {
            Button {
                session.copySensitive(generatedCode, label: "\(entry.issuer) OTP", expireAfterSeconds: 30)
            } label: { Label("Copy Code", systemImage: "doc.on.doc") }
            Button {
                entry.isFavorite.toggle()
                try? modelContext.save()
            } label: { Label(entry.isFavorite ? "Unfavorite" : "Favorite", systemImage: "star") }
            Button(action: onEdit) { Label("Edit Account", systemImage: "pencil") }
        }
    }
}

public struct AuthenticatorEditorView: View {
    public let existing: AuthenticatorEntryModel?
    public let initialURI: String?
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore

    @Environment(\.modelContext) private var modelContext
    @Environment(\.dismiss) private var dismiss

    @State private var otpURIInput: String = ""
    @State private var issuer: String = ""
    @State private var accountName: String = ""
    @State private var secretBase32: String = ""
    @State private var otpType: OTPType = .totp
    @State private var algorithm: OTPAlgorithm = .sha1
    @State private var digits: Int = 6
    @State private var period: Int = 30
    @State private var counter: UInt64 = 0
    @State private var categoryName: String = "General"
    @State private var isFavorite: Bool = false
    @State private var recoveryCodesText: String = ""
    @State private var notes: String = ""
    @State private var errorMessage: String?

    public var body: some View {
        Form {
            if existing == nil {
                Section("Quick Import via otpauth:// URI") {
                    TextField("otpauth://totp/...", text: $otpURIInput)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .font(.caption.monospaced())
                    Button("Parse URI") {
                        applyURI(otpURIInput)
                    }
                    .disabled(otpURIInput.isEmpty)
                }
            }

            Section("Account Details") {
                TextField("Issuer (e.g., GitHub, Cloudflare)", text: $issuer)
                TextField("Account Name (e.g., alice@example.com)", text: $accountName)
                    .textInputAutocapitalization(.never)
                TextField("Base32 Secret Key", text: $secretBase32)
                    .font(.body.monospaced())
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.characters)
                TextField("Category", text: $categoryName)
                Toggle("Favorite", isOn: $isFavorite)
            }

            Section("OTP Parameters") {
                Picker("Type", selection: $otpType) {
                    ForEach(OTPType.allCases) { t in Text(t.rawValue).tag(t) }
                }
                Picker("Algorithm", selection: $algorithm) {
                    ForEach(OTPAlgorithm.allCases) { a in Text(a.rawValue).tag(a) }
                }
                Picker("Digits", selection: $digits) {
                    Text("6 Digits").tag(6)
                    Text("8 Digits").tag(8)
                }
                if otpType == .totp {
                    Picker("Interval", selection: $period) {
                        Text("15 seconds").tag(15)
                        Text("30 seconds (Standard)").tag(30)
                        Text("60 seconds").tag(60)
                    }
                } else {
                    Stepper("Counter: \(counter)", value: $counter, in: 0...1_000_000)
                }
            }

            Section("Recovery Codes (Encrypted, one per line)") {
                TextEditor(text: $recoveryCodesText)
                    .font(.footnote.monospaced())
                    .frame(minHeight: 80)
                TextField("Notes", text: $notes)
            }

            if let errorMessage {
                Section { Text(errorMessage).foregroundStyle(VaultPalette.critical) }
            }
        }
        .navigationTitle(existing == nil ? "Add Authenticator" : "Edit Authenticator")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .topBarTrailing) {
                Button("Save") { saveEntry() }
                    .fontWeight(.semibold)
                    .disabled(issuer.isEmpty || secretBase32.isEmpty)
            }
        }
        .onAppear {
            if let initialURI { applyURI(initialURI) }
            if let existing {
                issuer = existing.issuer
                accountName = existing.accountName
                otpType = existing.otpType
                algorithm = existing.algorithm
                digits = existing.digits
                period = existing.period
                counter = existing.counter
                categoryName = existing.categoryName
                isFavorite = existing.isFavorite
                let repo = VaultRepository(context: modelContext, session: session)
                if let p = try? repo.decryptAuthenticatorPayload(existing) {
                    secretBase32 = p.secretBase32
                    recoveryCodesText = p.recoveryCodes.map(\.code).joined(separator: "\n")
                    notes = p.notes
                }
            }
        }
    }

    private func applyURI(_ uri: String) {
        do {
            let parsed = try OTPGenerator.parseURI(uri)
            issuer = parsed.issuer
            accountName = parsed.accountName
            secretBase32 = parsed.secretBase32
            otpType = parsed.type
            algorithm = parsed.algorithm
            digits = parsed.digits
            period = parsed.period
            counter = parsed.counter
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func saveEntry() {
        let codes = recoveryCodesText
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .map { RecoveryCode(code: $0) }
        let payload = AuthenticatorPayload(secretBase32: secretBase32, recoveryCodes: codes, notes: notes)
        let repo = VaultRepository(context: modelContext, session: session)
        do {
            _ = try repo.saveAuthenticatorEntry(
                existing: existing,
                issuer: issuer,
                accountName: accountName,
                otpType: otpType,
                algorithm: algorithm,
                digits: digits,
                period: period,
                counter: counter,
                categoryName: categoryName,
                isFavorite: isFavorite,
                payload: payload
            )
            repo.syncWidgetSnapshot()
            Haptics.notify(.success)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

/// Real AVFoundation camera QR scanner for local OTP enrollment.
public struct CameraQRScannerView: UIViewControllerRepresentable {
    public let onCodeScanned: (String) -> Void

    public func makeUIViewController(context: Context) -> QRScannerController {
        let vc = QRScannerController()
        vc.onCodeScanned = onCodeScanned
        return vc
    }

    public func updateUIViewController(_ uiViewController: QRScannerController, context: Context) {}
}

public final class QRScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCodeScanned: ((String) -> Void)?
    private let session = AVCaptureSession()
    private var hasReported = false

    public override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            showUnavailableLabel()
            return
        }
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else {
            showUnavailableLabel()
            return
        }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]

        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.frame = view.bounds
        preview.videoGravity = .resizeAspectFill
        view.layer.addSublayer(preview)

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.session.startRunning()
        }
    }

    public override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if session.isRunning { session.stopRunning() }
    }

    private func showUnavailableLabel() {
        let label = UILabel()
        label.text = "Camera unavailable (e.g. Simulator). Use Photo Import or Manual Entry."
        label.textColor = .white
        label.numberOfLines = 0
        label.textAlignment = .center
        label.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            label.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            label.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 24),
            label.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -24)
        ])
    }

    public func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !hasReported,
              let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              let str = obj.stringValue else { return }
        hasReported = true
        session.stopRunning()
        onCodeScanned?(str)
    }
}
