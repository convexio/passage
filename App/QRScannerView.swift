import RemoteTransfer
import SwiftUI

#if os(iOS)
import VisionKit
#else
import AppKit
import UniformTypeIdentifiers
import Vision
#endif

/// Scans a QR code and returns its text. Used for otpauth:// URIs, age keys, repository
/// URLs, and terminal transfer/pairing codes. On iOS, VisionKit uses the camera; on macOS,
/// Vision decodes an image from the clipboard or a file. Nothing leaves the device during scanning.
struct QRScannerView: View {
    @Environment(\.dismiss) private var dismiss
    let title: LocalizedStringKey
    /// Return false to keep scanning (e.g. the code isn't the expected kind).
    let accept: (String) -> Bool
    @State private var hint: String?
    #if os(macOS)
        @State private var pickingImage = false
    #endif

    var body: some View {
        NavigationStack {
            #if os(iOS)
                Group {
                    if DataScannerViewController.isSupported && DataScannerViewController.isAvailable {
                        Scanner { handle($0) }
                            .ignoresSafeArea()
                            .overlay(alignment: .bottom) {
                                if let hint {
                                    Text(hint).font(.footnote).padding(10).glassEffect().padding()
                                }
                            }
                    } else {
                        ContentUnavailableView(
                            "Camera Unavailable", systemImage: "camera",
                            description: Text("Allow camera access for Passage in Settings, or paste the text instead."))
                    }
                }
                .navigationTitle(title)
                .inlineNavigationTitle()
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("Cancel", role: .cancel) { dismiss() } }
                }
            #else
                Form {
                    Section {
                        Button("Scan Image from Clipboard", systemImage: "doc.on.clipboard") { scanClipboard() }
                        Button("Choose Image File…", systemImage: "photo") { pickingImage = true }
                    } footer: {
                        Text("Copy a screenshot or image containing a QR code (for example with Shift-Command-Control-4), then scan it here. Recognition happens entirely on your Mac.")
                    }
                    if let hint {
                        Section {
                            Label(hint, systemImage: "exclamationmark.triangle")
                                .foregroundStyle(.orange)
                        }
                    }
                }
                .groupedFormStyle()
                .navigationTitle(title)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("Cancel", role: .cancel) { dismiss() } }
                }
                .fileImporter(isPresented: $pickingImage, allowedContentTypes: [.image]) { result in
                    guard case .success(let url) = result else { return }
                    scanFile(url)
                }
                .macSheetFrame(minWidth: 420, minHeight: 240)
            #endif
        }
    }

    private func handle(_ text: String) {
        if accept(text) {
            dismiss()
        } else if text.lowercased().hasPrefix("fido:/") {
            // A website's "use a phone" passkey code. The OS runs that exchange itself and hands
            // the request to Passage.
            hint = String(localized: "This is a passkey code. Scan it with the Camera app, then choose Passage to save or use the passkey.")
        } else if QRPayload.isRemoteTransferURL(text) {
            hint = String(localized: "This is a terminal transfer or pairing code. Use “Scan Terminal QR” from the main toolbar, or scan it with the Camera app.")
        } else {
            hint = String(localized: "That code isn't what Passage expects here.")
        }
    }

    #if os(iOS)
        private struct Scanner: UIViewControllerRepresentable {
            let found: (String) -> Void

            func makeUIViewController(context: Context) -> DataScannerViewController {
                let scanner = DataScannerViewController(
                    recognizedDataTypes: [.barcode(symbologies: [.qr])], qualityLevel: .accurate, isHighlightingEnabled: true)
                scanner.delegate = context.coordinator
                try? scanner.startScanning()
                return scanner
            }

            func updateUIViewController(_ controller: DataScannerViewController, context: Context) {}

            func makeCoordinator() -> Coordinator { Coordinator(found: found) }

            final class Coordinator: NSObject, DataScannerViewControllerDelegate {
                let found: (String) -> Void
                init(found: @escaping (String) -> Void) { self.found = found }

                func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
                    for item in addedItems {
                        if case .barcode(let barcode) = item, let text = barcode.payloadStringValue {
                            found(text)
                            return
                        }
                    }
                }
            }
        }
    #else
        private func scanClipboard() {
            hint = nil
            guard let image = NSImage(pasteboard: .general),
                let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil)
            else {
                hint = String(localized: "The clipboard doesn't contain an image.")
                return
            }
            decode(cg)
        }

        private func scanFile(_ url: URL) {
            hint = nil
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let image = NSImage(contentsOf: url),
                let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil)
            else {
                hint = String(localized: "Couldn't read that image.")
                return
            }
            decode(cg)
        }

        private func decode(_ cgImage: CGImage) {
            let request = VNDetectBarcodesRequest()
            request.symbologies = [.qr]
            let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
            try? handler.perform([request])
            guard let payload = request.results?.first?.payloadStringValue else {
                hint = String(localized: "No QR code found in that image.")
                return
            }
            handle(payload)
        }
    #endif
}
