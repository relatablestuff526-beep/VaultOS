import SwiftUI
import SwiftData
import Vision
import VisionKit
import PhotosUI
import PDFKit

/// Module H: Identity Lab — identity profiles, VisionKit document scanner, Vision OCR, PDF generation, rasterized redaction, and Emergency Card.
public struct IdentityLabView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext

    @Query(sort: \VaultItemModel.updatedAt, order: .reverse) private var allItems: [VaultItemModel]
    @Query(sort: \VaultModel.createdAt) private var vaults: [VaultModel]

    @State private var selectedPhoto: PhotosPickerItem?
    @State private var scannedImage: UIImage?
    @State private var ocrText: String = ""
    @State private var barcodeResult: String = ""
    @State private var imageEXIF: [String: String] = [:]
    @State private var showDocScanner: Bool = false
    @State private var showNewIdentitySheet: Bool = false
    @State private var generatedPDFDoc: BinaryExportDocument?
    @State private var showPDFExporter: Bool = false
    @State private var redactionPercentY: Double = 0.45
    @State private var redactionHeightPercent: Double = 0.14
    @State private var redactedImage: UIImage?
    @State private var statusNote: String?

    private var identityItems: [VaultItemModel] {
        allItems.filter { $0.recordType == .identity || $0.recordType == .address }
    }

    public var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                VaultCard {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Label("Identity Profiles (\(identityItems.count))", systemImage: "person.text.rectangle.fill")
                                .font(.headline)
                            Spacer()
                            Button("Add") { showNewIdentitySheet = true }
                                .buttonStyle(.bordered)
                                .tint(settings.accentColor)
                        }
                        if identityItems.isEmpty {
                            Text("Store encrypted personal profiles, addresses, government IDs, passport details, and emergency contacts.")
                                .font(.caption).foregroundStyle(.secondary)
                        } else {
                            ForEach(identityItems) { item in
                                NavigationLink {
                                    VaultItemDetailView(item: item, session: session, settings: settings)
                                } label: {
                                    HStack {
                                        VStack(alignment: .leading) {
                                            Text(item.title).font(.subheadline.weight(.semibold))
                                            Text(item.subtitle.isEmpty ? item.recordType.rawValue : item.subtitle)
                                                .font(.caption).foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
                                    }
                                    .padding(.vertical, 4)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }

                VaultCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Local Document Scanner, Vision OCR & PDF").font(.headline)
                        Text("Runs 100% on-device using Apple Vision & VisionKit. No cloud OCR APIs.")
                            .font(.caption).foregroundStyle(.secondary)

                        HStack(spacing: 10) {
                            if VNDocumentCameraViewController.isSupported {
                                Button {
                                    showDocScanner = true
                                } label: {
                                    Label("Scan Document", systemImage: "doc.viewfinder")
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(settings.accentColor)
                            }

                            PhotosPicker(selection: $selectedPhoto, matching: .images) {
                                Label("Pick Image", systemImage: "photo")
                            }
                            .buttonStyle(.bordered)
                        }

                        if let img = redactedImage ?? scannedImage {
                            Image(uiImage: img)
                                .resizable()
                                .scaledToFit()
                                .frame(maxHeight: 220)
                                .clipShape(RoundedRectangle(cornerRadius: 10))

                            HStack {
                                Button("Export as PDF") {
                                    if let pdfData = renderPDF(from: img) {
                                        generatedPDFDoc = BinaryExportDocument(data: pdfData)
                                        showPDFExporter = true
                                    }
                                }
                                .buttonStyle(.bordered)

                                Button("Apply Rasterized Redaction") {
                                    redactedImage = applyRasterizedRedaction(to: scannedImage ?? img)
                                    statusNote = "Applied pixel-level rasterized redaction band (re-rendered into a flat bitmap so underlying pixels are removed)."
                                }
                                .buttonStyle(.bordered)
                            }

                            VStack(alignment: .leading, spacing: 4) {
                                Text("Redaction Band Position: \(Int(redactionPercentY * 100))%").font(.caption2).foregroundStyle(.secondary)
                                Slider(value: $redactionPercentY, in: 0.05...0.85)
                                Text("Note: VaultOS flattens redacted images into new raster bitmaps; it never claims a vector overlay on a PDF removes underlying text.")
                                    .font(.caption2).foregroundStyle(.secondary)
                            }
                        }

                        if !ocrText.isEmpty {
                            Divider()
                            HStack {
                                Text("Extracted Vision OCR Text").font(.subheadline.weight(.semibold))
                                Spacer()
                                Button("Copy") {
                                    session.copySensitive(ocrText, label: "OCR Text", expireAfterSeconds: 60)
                                }
                                .font(.caption)
                            }
                            Text(ocrText)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .padding(8)
                                .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                        }

                        if !barcodeResult.isEmpty {
                            Label("Detected Barcode/QR: \(barcodeResult)", systemImage: "barcode.viewfinder")
                                .font(.caption.monospaced())
                                .foregroundStyle(settings.accentColor)
                        }

                        if !imageEXIF.isEmpty {
                            DisclosureGroup("Document EXIF Metadata (\(imageEXIF.count) fields)") {
                                ForEach(imageEXIF.keys.sorted().prefix(15), id: \.self) { k in
                                    HStack {
                                        Text(k).font(.caption2.weight(.semibold))
                                        Spacer()
                                        Text(imageEXIF[k] ?? "").font(.caption2.monospaced()).lineLimit(1)
                                    }
                                }
                            }
                            .font(.caption)
                        }

                        if let statusNote {
                            Text(statusNote).font(.caption).foregroundStyle(settings.accentColor)
                        }
                    }
                }
            }
            .padding()
        }
        .navigationTitle("Identity Lab")
        .onChange(of: selectedPhoto) { _, item in
            guard let item else { return }
            Task { await processSelectedPhoto(item) }
        }
        .sheet(isPresented: $showDocScanner) {
            DocumentCameraRepresentable { image in
                showDocScanner = false
                if let image {
                    scannedImage = image
                    redactedImage = nil
                    runVisionAnalysis(on: image)
                }
            }
        }
        .sheet(isPresented: $showNewIdentitySheet) {
            if let vault = vaults.first {
                NavigationStack {
                    VaultItemEditorView(vaultID: vault.id, existingItem: nil, session: session, settings: settings)
                }
            }
        }
        .fileExporter(isPresented: $showPDFExporter, document: generatedPDFDoc, contentType: .pdf, defaultFilename: "VaultOS-Document.pdf") { _ in }
    }

    private func processSelectedPhoto(_ item: PhotosPickerItem) async {
        guard let data = try? await item.loadTransferable(type: Data.self),
              let uiImage = UIImage(data: data) else { return }
        scannedImage = uiImage
        redactedImage = nil
        imageEXIF = DevToolsService.inspectImageMetadata(data)
        runVisionAnalysis(on: uiImage)
    }

    private func runVisionAnalysis(on image: UIImage) {
        guard let cgImage = image.cgImage else { return }
        let textReq = VNRecognizeTextRequest()
        textReq.recognitionLevel = .accurate
        let barcodeReq = VNDetectBarcodesRequest()
        let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
        try? handler.perform([textReq, barcodeReq])

        let lines = (textReq.results ?? []).compactMap { $0.topCandidates(1).first?.string }
        ocrText = lines.joined(separator: "\n")
        barcodeResult = barcodeReq.results?.compactMap(\.payloadStringValue).joined(separator: " | ") ?? ""
    }

    private func renderPDF(from image: UIImage) -> Data? {
        let bounds = CGRect(origin: .zero, size: image.size)
        let renderer = UIGraphicsPDFRenderer(bounds: bounds)
        return renderer.pdfData { ctx in
            ctx.beginPage()
            image.draw(in: bounds)
        }
    }

    private func applyRasterizedRedaction(to image: UIImage) -> UIImage {
        let renderer = UIGraphicsImageRenderer(size: image.size)
        return renderer.image { ctx in
            image.draw(at: .zero)
            let y = image.size.height * redactionPercentY
            let h = image.size.height * redactionHeightPercent
            UIColor.black.setFill()
            ctx.fill(CGRect(x: 0, y: y, width: image.size.width, height: h))
        }
    }
}

private struct DocumentCameraRepresentable: UIViewControllerRepresentable {
    let onFinish: (UIImage?) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onFinish: onFinish) }

    func makeUIViewController(context: Context) -> VNDocumentCameraViewController {
        let vc = VNDocumentCameraViewController()
        vc.delegate = context.coordinator
        return vc
    }

    func updateUIViewController(_ uiViewController: VNDocumentCameraViewController, context: Context) {}

    final class Coordinator: NSObject, VNDocumentCameraViewControllerDelegate {
        let onFinish: (UIImage?) -> Void
        init(onFinish: @escaping (UIImage?) -> Void) { self.onFinish = onFinish }

        func documentCameraViewController(_ controller: VNDocumentCameraViewController, didFinishWith scan: VNDocumentCameraScan) {
            onFinish(scan.pageCount > 0 ? scan.imageOfPage(at: 0) : nil)
        }

        func documentCameraViewControllerDidCancel(_ controller: VNDocumentCameraViewController) {
            onFinish(nil)
        }

        func documentCameraViewController(_ controller: VNDocumentCameraViewController, didFailWithError error: Error) {
            onFinish(nil)
        }
    }
}
