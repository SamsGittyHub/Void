//  QRCode.swift
//
//  QR rendering for invitation links (FR-DISC-01).
//
//  An invitation link is short — `void://i/<relay>#<secret>`, about 130
//  characters — because the invitation itself is parked, encrypted, on the
//  relay (D-027). So it is one small QR code, easy to scan at arm's length.
//  It used to be the whole signed prekey bundle, about 14,600 characters and
//  thirteen codes to swipe through; full `void://c/` links still open, they are
//  just never shown as a code.
//
//  Drawn for a camera reading it off a screen (D-039): black on white whatever
//  the appearance, with the four-module white margin the QR standard asks for
//  (CoreImage's generator leaves one), every module the same whole number of
//  pixels, and left alone by Smart Invert, so a phone set to dark everything
//  still shows a code other phones can read.

import CoreImage.CIFilterBuiltins
import SwiftUI

/// One QR code image, rendered from CoreImage's built-in generator — no
/// third-party dependency, matching NFR-SEC-07's bar for the trusted path
/// even though this is a display-only concern, not a cryptographic one.
struct QRCodeImage: View {
    let content: String

    var body: some View {
        if let uiImage = Self.render(content) {
            Image(uiImage: uiImage)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .accessibilityIgnoresInvertColors(true)
                .accessibilityLabel("QR code for your invitation")
        } else {
            VStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle")
                    .font(.title)
                    .foregroundStyle(.orange)
                Text("Could not render this code")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, minHeight: 200)
        }
    }

    /// Pixels per module in the rendered image. A whole number, so every
    /// module comes out the same size; the view scales the result with
    /// nearest-neighbour sampling, which keeps the edges hard.
    static let moduleScale: CGFloat = 12

    static func render(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        // M: a fifteenth of the code can be lost to glare or a fingertip and
        // it still reads, without making the modules much smaller than L.
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        // The generator's output is one pixel per module with a one-module
        // margin. Widen the margin to four, in white.
        let quiet = output.extent.insetBy(dx: -3, dy: -3)
        let padded = output.composited(over: CIImage(color: .white).cropped(to: quiet))
        let scaled = padded.samplingNearest()
            .transformed(by: CGAffineTransform(scaleX: moduleScale, y: moduleScale))
        let context = CIContext()
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}

/// Turns the screen up to full brightness while a code is on it — the way
/// Wallet does for a boarding pass — and puts it back afterwards, or when
/// the app leaves the foreground. A dim screen in daylight is the commonest
/// reason a code on a phone will not scan.
struct FullBrightness: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase
    @State private var saved: CGFloat?

    func body(content: Content) -> some View {
        content
            .onAppear(perform: brighten)
            .onDisappear(perform: restore)
            .onChange(of: scenePhase) { phase in
                if phase == .active {
                    brighten()
                } else {
                    restore()
                }
            }
    }

    private var screen: UIScreen? {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first { $0.activationState == .foregroundActive }?.screen
    }

    private func brighten() {
        guard saved == nil, let screen else { return }
        saved = screen.brightness
        screen.brightness = 1
    }

    private func restore() {
        guard let previous = saved else { return }
        saved = nil
        screen?.brightness = previous
    }
}
