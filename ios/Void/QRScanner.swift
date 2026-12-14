//  QRScanner.swift
//
//  Reads an invitation's QR code — the other half of FR-DISC-01. An
//  invitation is one code (D-027), so there is nothing to reassemble: the
//  first `void://` code in view is the answer.
//
//  The camera runs on AVFoundation directly (D-039), not VisionKit's
//  DataScannerViewController, which this used to be. That one needs an A12 or
//  later, was never restarted here after an interruption — a notification
//  banner, a call, Control Center — and picks its own lens and focus, with no
//  way to favour a code held close. Here every frame is read twice, by
//  AVFoundation's own QR reader and by
//  Vision, so a frame either can read counts; the camera is chosen and zoomed
//  so a code a hand's width away is in focus; and an interruption pauses the
//  scanner and resumes it, instead of leaving a frozen picture.

import AVFoundation
import CoreImage
import SwiftUI
import UIKit
import Vision

/// Whether a scanned payload is a Void link at all. Everything else in view —
/// a menu, a parking meter — is ignored rather than reported as an error.
func isVoidLink(_ payload: String) -> Bool {
    findVoidLink(in: payload) != nil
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

// MARK: - Decoding

/// Finds a Void link in a picture: a camera frame, or — for the end-to-end
/// tests, which have no camera — a screenshot of the other phone's code.
enum QRDecoder {
    /// What one picture held.
    struct Result {
        /// The Void link, if there was one.
        var link: String?
        /// Whether some other QR code was in view.
        var sawOtherCode = false
    }

    static func read(_ pixelBuffer: CVPixelBuffer) -> Result {
        // A QR code reads the same at any rotation, so the frame's orientation
        // does not matter.
        let handler = VNImageRequestHandler(cvPixelBuffer: pixelBuffer, orientation: .up)
        return detect(with: handler)
    }

    static func read(_ image: CGImage) -> Result {
        var result = detect(with: VNImageRequestHandler(cgImage: image, orientation: .up))
        if result.link == nil {
            // A second, independent reader, for a still picture where there is
            // no next frame to try again with.
            let ci = CIImage(cgImage: image)
            let detector = CIDetector(
                ofType: CIDetectorTypeQRCode, context: nil,
                options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
            for case let feature as CIQRCodeFeature in detector?.features(in: ci) ?? [] {
                if let message = feature.messageString {
                    if let link = findVoidLink(in: message) {
                        result.link = link
                        break
                    }
                    result.sawOtherCode = true
                }
            }
        }
        return result
    }

    private static func detect(with handler: VNImageRequestHandler) -> Result {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try? handler.perform([request])
        var result = Result()
        for observation in request.results ?? [] {
            guard let payload = observation.payloadStringValue else { continue }
            if let link = findVoidLink(in: payload) {
                result.link = link
                return result
            }
            result.sawOtherCode = true
        }
        return result
    }
}

// MARK: - Camera

/// The live camera, reading QR codes until it finds a Void one.
final class QRScanController: UIViewController {
    var onFound: (String) -> Void = { _ in }
    /// A line for the person scanning: what the scanner is waiting for, or
    /// why it is not scanning. `nil` for the usual hint.
    var onStatus: (String?) -> Void = { _ in }
    /// The camera cannot be used at all.
    var onFailure: (String) -> Void = { _ in }

    private let session = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "app.void.scanner.session")
    /// Both readers report on this one queue, so `finished` needs no lock.
    private let readQueue = DispatchQueue(label: "app.void.scanner.read")
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var configured = false
    private var finished = false
    private var lastOtherCode = Date.distantPast
    private var observers: [NSObjectProtocol] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        view.layer.addSublayer(preview)
        previewLayer = preview
        observe()
        sessionQueue.async { [weak self] in self?.configure() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
        rotatePreview()
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        start()
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        sessionQueue.async { [session] in
            if session.isRunning { session.stopRunning() }
        }
    }

    deinit {
        observers.forEach(NotificationCenter.default.removeObserver)
    }

    private func start() {
        sessionQueue.async { [weak self] in
            guard let self, self.configured, !self.session.isRunning else { return }
            self.readQueue.sync { self.finished = false }
            self.session.startRunning()
        }
    }

    // Runs on `sessionQueue`.
    private func configure() {
        guard let device = Self.camera() else {
            DispatchQueue.main.async {
                self.onFailure("This device has no camera Void can use. Paste the invitation link instead.")
            }
            return
        }
        session.beginConfiguration()
        if session.canSetSessionPreset(.hd1920x1080) {
            session.sessionPreset = .hd1920x1080
        } else {
            session.sessionPreset = .high
        }
        guard let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) else {
            session.commitConfiguration()
            DispatchQueue.main.async {
                self.onFailure("The camera couldn't start. Paste the invitation link instead.")
            }
            return
        }
        session.addInput(input)

        let metadata = AVCaptureMetadataOutput()
        if session.canAddOutput(metadata) {
            session.addOutput(metadata)
            metadata.setMetadataObjectsDelegate(self, queue: readQueue)
            if metadata.availableMetadataObjectTypes.contains(.qr) {
                metadata.metadataObjectTypes = [.qr]
            }
        }
        let video = AVCaptureVideoDataOutput()
        video.alwaysDiscardsLateVideoFrames = true
        video.videoSettings = [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
        ]
        if session.canAddOutput(video) {
            session.addOutput(video)
            video.setSampleBufferDelegate(self, queue: readQueue)
        }
        session.commitConfiguration()
        Self.focusClose(device)
        configured = true
        session.startRunning()
        DispatchQueue.main.async { self.rotatePreview() }
    }

    /// The back camera, preferring the kinds that switch to the ultra-wide
    /// lens for a subject too close for the main one — a code held up to the
    /// phone. Otherwise the main lens, or whatever camera there is.
    private static func camera() -> AVCaptureDevice? {
        let kinds: [AVCaptureDevice.DeviceType] = [
            .builtInTripleCamera, .builtInDualWideCamera, .builtInWideAngleCamera,
        ]
        return AVCaptureDevice.DiscoverySession(deviceTypes: kinds, mediaType: .video, position: .back)
            .devices.first ?? AVCaptureDevice.default(for: .video)
    }

    /// Set the camera up for a code on another phone's screen, a hand's width
    /// away: continuous focus biased near, and enough zoom that the code fills
    /// the frame while still being far enough away to focus on.
    private static func focusClose(_ device: AVCaptureDevice) {
        guard (try? device.lockForConfiguration()) != nil else { return }
        defer { device.unlockForConfiguration() }
        if device.isFocusModeSupported(.continuousAutoFocus) {
            device.focusMode = .continuousAutoFocus
        }
        if device.isAutoFocusRangeRestrictionSupported {
            device.autoFocusRangeRestriction = .near
        }
        if device.isSmoothAutoFocusSupported {
            device.isSmoothAutoFocusEnabled = false
        }
        if device.isExposureModeSupported(.continuousAutoExposure) {
            device.exposureMode = .continuousAutoExposure
        }
        let switchOver = device.virtualDeviceSwitchOverVideoZoomFactors
        if let wide = switchOver.first,
            device.constituentDevices.contains(where: { $0.deviceType == .builtInUltraWideCamera })
        {
            // A virtual camera starts on its ultra-wide lens. Show the main
            // lens's view; the device moves to the ultra-wide by itself when a
            // code comes closer than the main lens can focus.
            device.videoZoomFactor = min(CGFloat(truncating: wide), device.maxAvailableVideoZoomFactor)
            return
        }
        // One lens: Apple's barcode-scanning recipe. Zoom so that a code of a
        // phone screen's size fills most of the frame at the closest distance
        // the lens focuses, so holding it close enough to fill the frame also
        // keeps it in focus.
        let closest = Float(device.minimumFocusDistance)  // millimetres, or -1
        guard closest > 0 else { return }
        let fieldOfView = device.activeFormat.videoFieldOfView * .pi / 180
        let codeWidth: Float = 50
        let fill: Float = 0.6
        let distance = (codeWidth / fill) / tan(fieldOfView / 2)
        if distance < closest {
            let zoom = CGFloat(closest / distance)
            device.videoZoomFactor = max(1, min(zoom, device.activeFormat.videoMaxZoomFactor, 4))
        }
    }

    private func rotatePreview() {
        guard let connection = previewLayer?.connection else { return }
        let orientation = view.window?.windowScene?.interfaceOrientation ?? .portrait
        let angle: CGFloat
        switch orientation {
        case .landscapeLeft: angle = 180
        case .landscapeRight: angle = 0
        case .portraitUpsideDown: angle = 270
        default: angle = 90
        }
        if #available(iOS 17.0, *) {
            if connection.isVideoRotationAngleSupported(angle) {
                connection.videoRotationAngle = angle
            }
        } else if connection.isVideoOrientationSupported {
            switch orientation {
            case .landscapeLeft: connection.videoOrientation = .landscapeLeft
            case .landscapeRight: connection.videoOrientation = .landscapeRight
            case .portraitUpsideDown: connection.videoOrientation = .portraitUpsideDown
            default: connection.videoOrientation = .portrait
            }
        }
    }

    /// Interruptions pause the camera; when they end it resumes by itself. A
    /// camera another app holds — iPad split view — says so rather than
    /// showing a frozen picture.
    private func observe() {
        let center = NotificationCenter.default
        observers.append(
            center.addObserver(
                forName: AVCaptureSession.wasInterruptedNotification, object: session, queue: .main
            ) { [weak self] note in
                let raw = note.userInfo?[AVCaptureSessionInterruptionReasonKey] as? Int
                let reason = raw.flatMap(AVCaptureSession.InterruptionReason.init(rawValue:))
                switch reason {
                case .videoDeviceInUseByAnotherClient:
                    self?.onStatus("Another app is using the camera. Close it, or paste the link instead.")
                case .videoDeviceNotAvailableWithMultipleForegroundApps:
                    self?.onStatus("The camera only works with Void full screen. Close the other app, or paste the link instead.")
                case .videoDeviceNotAvailableDueToSystemPressure:
                    self?.onStatus("The camera paused because the phone is too warm. It will come back by itself.")
                default:
                    self?.onStatus("The camera paused. It will come back by itself.")
                }
            })
        observers.append(
            center.addObserver(
                forName: AVCaptureSession.interruptionEndedNotification, object: session, queue: .main
            ) { [weak self] _ in
                self?.onStatus(nil)
                self?.start()
            })
        observers.append(
            center.addObserver(
                forName: AVCaptureSession.runtimeErrorNotification, object: session, queue: .main
            ) { [weak self] _ in
                // Media services reset, or a one-off failure: start again.
                self?.start()
            })
        observers.append(
            center.addObserver(
                forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main
            ) { [weak self] _ in
                self?.start()
            })
    }

    // Runs on `readQueue`.
    private func handle(_ result: QRDecoder.Result) {
        guard !finished else { return }
        if let link = result.link {
            finished = true
            sessionQueue.async { [session] in session.stopRunning() }
            DispatchQueue.main.async {
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                self.onFound(link)
            }
        } else if result.sawOtherCode, Date().timeIntervalSince(lastOtherCode) > 3 {
            lastOtherCode = Date()
            DispatchQueue.main.async {
                self.onStatus("That isn't a Void code. Point at the code on their Void screen.")
                DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self.onStatus(nil) }
            }
        }
    }
}

extension QRScanController: AVCaptureMetadataOutputObjectsDelegate {
    func metadataOutput(
        _ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        var result = QRDecoder.Result()
        for case let code as AVMetadataMachineReadableCodeObject in metadataObjects {
            guard let payload = code.stringValue else { continue }
            if let link = findVoidLink(in: payload) {
                result.link = link
                break
            }
            result.sawOtherCode = true
        }
        handle(result)
    }
}

extension QRScanController: AVCaptureVideoDataOutputSampleBufferDelegate {
    func captureOutput(
        _ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        guard !finished, let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        handle(QRDecoder.read(pixelBuffer))
    }
}

struct InviteScannerView: UIViewControllerRepresentable {
    var onScanned: (String) -> Void
    var onStatus: (String?) -> Void
    var onFailed: (String) -> Void

    func makeUIViewController(context: Context) -> QRScanController {
        let controller = QRScanController()
        controller.onFound = onScanned
        controller.onStatus = onStatus
        controller.onFailure = onFailed
        return controller
    }

    func updateUIViewController(_ controller: QRScanController, context: Context) {}
}

// MARK: - The sheet

/// The sheet presented from "Scan their code": live camera, closing itself the
/// moment an invitation is in view. Never a silent dead end: without a camera,
/// or without permission to use it, it says so and offers the other way in.
struct InviteScanSheet: View {
    var onScanned: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var failure: String?
    @State private var status: String?
    /// Camera permission, asked for here rather than assumed.
    @State private var cameraAccess = AVCaptureDevice.authorizationStatus(for: .video)

    var body: some View {
        NavigationStack {
            Group {
                if let failure {
                    unavailable(failure)
                } else if let testImage = Self.testImagePath {
                    TestImageScanner(path: testImage) { link in
                        onScanned(link)
                        dismiss()
                    }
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
                } else {
                    ZStack(alignment: .bottom) {
                        InviteScannerView(
                            onScanned: { link in
                                onScanned(link)
                                dismiss()
                            },
                            onStatus: { status = $0 },
                            onFailed: { failure = $0 }
                        )
                        .ignoresSafeArea()

                        Viewfinder()
                            .allowsHitTesting(false)

                        Text(status ?? "Point the camera at the code on their screen")
                            .font(.subheadline)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 10)
                            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14))
                            .padding(.horizontal, 24)
                            .padding(.bottom, 28)
                            .accessibilityIdentifier("scannerStatus")
                    }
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

    /// The end-to-end tests run on Simulators, which have no camera. They hand
    /// the scanner a screenshot of the other phone's code instead, and it is
    /// read by the same decoder a camera frame goes through.
    static var testImagePath: String? {
        #if DEBUG
            return ProcessInfo.processInfo.environment["VOID_TEST_SCAN_IMAGE"]
        #else
            return nil
        #endif
    }
}

/// A square to aim with.
private struct Viewfinder: View {
    var body: some View {
        GeometryReader { geometry in
            let side = min(geometry.size.width, geometry.size.height) * 0.68
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .strokeBorder(.white.opacity(0.85), lineWidth: 3)
                .frame(width: side, height: side)
                .position(x: geometry.size.width / 2, y: geometry.size.height / 2)
        }
    }
}

/// Reads a code from a picture on disk, once it appears there. Tests only.
private struct TestImageScanner: View {
    let path: String
    var onScanned: (String) -> Void
    @State private var note = "Waiting for the code…"

    var body: some View {
        Text(note)
            .accessibilityIdentifier("scannerStatus")
            .task {
                while !Task.isCancelled {
                    if let image = UIImage(contentsOfFile: path)?.cgImage {
                        if let link = QRDecoder.read(image).link {
                            onScanned(link)
                            return
                        }
                        note = "That picture has no Void code in it."
                    }
                    try? await Task.sleep(nanoseconds: 500_000_000)
                }
            }
    }
}
