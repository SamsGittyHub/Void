//  QRScanner.swift
//
//  Reads an invitation's QR code — the other half of FR-DISC-01. VisionKit's
//  `DataScannerViewController` (iOS 16+, matching NFR-COMP-01) does the
//  recognition on-device; this file hands back the first `void://` code it
//  sees. An invitation is one code (D-027), so there is nothing to reassemble.

import AVFoundation
import SwiftUI
import UIKit
import VisionKit

/// Whether a scanned payload is a Void link at all. Everything else in view —
/// a menu, a parking meter — is ignored rather than reported as an error.
func isVoidLink(_ payload: String) -> Bool {
    payload.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("void://")
}

/// The first `void://` link anywhere in `text` — what someone pastes is often
/// the whole message the link came in, not the link alone.
func findVoidLink(in text: String) -> String? {
    guard let start = text.range(of: "void://", options: .caseInsensitive) else { return nil }
    let stoppers = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "<>\"'"))
    var end = start.upperBound
    while end < text.endIndex, text[end].unicodeScalars.allSatisfy({ !stoppers.contains($0) }) {
        end = text.index(after: end)
    }
    var link = String(text[start.lowerBound..<end])
    // Sentence punctuation a message app or a person put after the link.
    while let last = link.last, ".,;:!?)".contains(last) { link.removeLast() }
    return link.count > "void://".count ? link : nil
}

struct InviteScannerView: UIViewControllerRepresentable {
    var onScanned: (String) -> Void
    var onFailed: (String) -> Void

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let controller = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isHighlightingEnabled: true
        )
        controller.delegate = context.coordinator
        do {
            try controller.startScanning()
        } catch {
            // Never a silent black screen: say why, and offer the other way in.
            DispatchQueue.main.async {
                onFailed("The camera couldn't start. Paste the invitation link instead.")
            }
        }
        return controller
    }

    func updateUIViewController(_ controller: DataScannerViewController, context: Context) {}

    static func dismantleUIViewController(_ controller: DataScannerViewController, coordinator: Coordinator) {
        controller.stopScanning()
    }

    func makeCoordinator() -> Coordinator { Coordinator(onScanned: onScanned) }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private let onScanned: (String) -> Void
        private var done = false

        init(onScanned: @escaping (String) -> Void) {
            self.onScanned = onScanned
        }

        func dataScanner(
            _ dataScanner: DataScannerViewController,
            didAdd addedItems: [RecognizedItem],
            allItems: [RecognizedItem]
        ) {
            guard !done else { return }
            for item in addedItems {
                if case let .barcode(barcode) = item, let payload = barcode.payloadStringValue,
                    isVoidLink(payload)
                {
                    done = true
                    dataScanner.stopScanning()
                    onScanned(payload.trimmingCharacters(in: .whitespacesAndNewlines))
                    return
                }
            }
        }
    }
}

/// The sheet presented from "Scan a code": live camera, closing itself the
/// moment an invitation is in view. Falls back to a plain message — never a
/// silent dead end — on hardware/OS combinations `DataScannerViewController`
/// doesn't support (the Simulator has no camera at all, and older devices
/// lack the on-device model it depends on), and when the camera won't start.
struct InviteScanSheet: View {
    var onScanned: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var failure: String?
    /// Camera permission, asked for here rather than assumed: `isAvailable`
    /// is false until it is granted, so without asking, a phone that had
    /// never used the scanner was told scanning wasn't available at all.
    @State private var cameraAccess = AVCaptureDevice.authorizationStatus(for: .video)

    var body: some View {
        NavigationStack {
            Group {
                if let failure {
                    unavailable(failure)
                } else if !DataScannerViewController.isSupported {
                    unavailable("Scanning isn't available on this device. Paste the invitation link instead.")
                } else if cameraAccess == .notDetermined {
                    ProgressView()
                        .task {
                            let granted = await AVCaptureDevice.requestAccess(for: .video)
                            cameraAccess = granted ? .authorized : .denied
                        }
                } else if cameraAccess != .authorized {
                    VStack(spacing: 16) {
                        unavailable("Void isn't allowed to use the camera. Allow it in Settings, or paste the invitation link instead.")
                        Button("Open Settings") {
                            if let url = URL(string: UIApplication.openSettingsURLString) {
                                UIApplication.shared.open(url)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else if DataScannerViewController.isAvailable {
                    ZStack(alignment: .bottom) {
                        InviteScannerView(
                            onScanned: { link in
                                onScanned(link)
                                dismiss()
                            },
                            onFailed: { failure = $0 }
                        )
                        .ignoresSafeArea()

                        Text("Point the camera at their Void code")
                            .font(.subheadline)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 8)
                            .background(.ultraThinMaterial, in: Capsule())
                            .padding(.bottom, 24)
                    }
                } else {
                    unavailable("Scanning isn't available on this device. Paste the invitation link instead.")
                }
            }
            .navigationTitle("Scan a code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }

    private func unavailable(_ message: String) -> some View {
        VStack(spacing: 12) {
            Image(systemName: "camera.fill")
                .font(.largeTitle)
                .foregroundStyle(.secondary)
            Text(message)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding()
    }
}
