//  ScreenShield.swift
//
//  Keeps Void's screens out of screenshots and screen recordings (D-051).
//
//  iOS has no switch for this, unlike Android's FLAG_SECURE. What it does
//  have is the layer a password field draws into: the system leaves it out
//  of screenshots, screen recordings, AirPlay mirroring and QuickTime
//  capture, and shows black where it was. Moving the window's whole layer
//  into that one puts everything Void draws there — sheets, alerts and calls
//  included, since they are all in the window.
//
//  That layer is not public API, so this is belt and braces: whenever iOS
//  says the screen is being captured (recording, mirroring), a cover goes
//  over everything as well, and when the layer cannot be found the cover is
//  the only protection and still applies.

import SwiftUI
import UIKit

@MainActor
enum ScreenShield {
    /// Whether screenshots in UI tests should see the app: the end-to-end
    /// test reads a QR code off a screenshot. DEBUG builds only.
    static var isDisabledForTests: Bool {
        #if DEBUG
        return ProcessInfo.processInfo.arguments.contains("-uiTestsAllowScreenshots")
        #else
        return false
        #endif
    }

    private static var shielded = Set<ObjectIdentifier>()
    /// The fields whose secure layer each window now lives in, kept alive.
    private static var fields: [ObjectIdentifier: UITextField] = [:]

    /// Move `window`'s layer into a secure text field's, once per window.
    /// Returns whether the window is now shielded.
    @discardableResult
    static func protect(_ window: UIWindow) -> Bool {
        let id = ObjectIdentifier(window)
        if shielded.contains(id) { return true }
        guard !isDisabledForTests else { return false }
        guard let superlayer = window.layer.superlayer else { return false }

        let field = UITextField()
        field.isSecureTextEntry = true
        field.isUserInteractionEnabled = false
        field.translatesAutoresizingMaskIntoConstraints = false
        window.addSubview(field)
        // Edge to edge, so the secure layer's origin is the screen's and the
        // window drawn inside it lands where it always was — and so do the
        // touch and accessibility frames UIKit works out through it.
        NSLayoutConstraint.activate([
            field.leadingAnchor.constraint(equalTo: window.leadingAnchor),
            field.trailingAnchor.constraint(equalTo: window.trailingAnchor),
            field.topAnchor.constraint(equalTo: window.topAnchor),
            field.bottomAnchor.constraint(equalTo: window.bottomAnchor),
        ])
        window.layoutIfNeeded()

        // The secure container is the field's canvas layer: the last sublayer
        // on current iOS, the first on older releases.
        guard let canvas = field.layer.sublayers?.last ?? field.layer.sublayers?.first else {
            field.removeFromSuperview()
            return false
        }
        superlayer.addSublayer(field.layer)
        canvas.addSublayer(window.layer)
        shielded.insert(id)
        fields[id] = field
        return true
    }
}

/// Finds the window it is placed in and shields it.
struct ScreenShieldInstaller: UIViewRepresentable {
    func makeUIView(context: Context) -> ProbeView { ProbeView() }
    func updateUIView(_ uiView: ProbeView, context: Context) {}

    final class ProbeView: UIView {
        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard let window else { return }
            // After this pass: the window's layer must already be in the
            // layer tree to be moved.
            DispatchQueue.main.async { ScreenShield.protect(window) }
        }
    }
}

/// Watches whether the screen is being recorded or mirrored.
@MainActor
final class ScreenCaptureWatcher: ObservableObject {
    @Published private(set) var isCaptured = false
    private var observer: NSObjectProtocol?

    init() {
        refresh()
        observer = NotificationCenter.default.addObserver(
            forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    deinit {
        if let observer { NotificationCenter.default.removeObserver(observer) }
    }

    private func refresh() {
        guard !ScreenShield.isDisabledForTests else {
            isCaptured = false
            return
        }
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        isCaptured = scenes.contains { $0.screen.isCaptured }
    }
}

/// What shows instead of Void while the screen is recorded or mirrored.
struct ScreenCaptureCover: View {
    var body: some View {
        ZStack {
            Theme.callBackground.ignoresSafeArea()
            VStack(spacing: 18) {
                VoidMark(size: 84)
                Text("Void is hidden while your screen is being recorded or shared.")
                    .font(.subheadline)
                    .foregroundStyle(Theme.heroText.opacity(0.85))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 40)
            }
        }
        .accessibilityIdentifier("screenCaptureCover")
    }
}
