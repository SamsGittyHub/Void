// The surface of the app's other files that AppState.swift and
// AppDirectories.swift use, so that they can be type-checked on Linux: the
// files themselves need SwiftUI, UserNotifications, AVFoundation, Security or
// UIKit, and only CI's macOS job builds them. Keep in step with them — a
// signature that drifts fails here, which is the point.
import LocalAuthentication
import UIKit

// AppLock.swift
enum RelockAfter: Int, CaseIterable, Identifiable {
    case immediately = 0
    case oneMinute = 60
    case fiveMinutes = 300
    case fifteenMinutes = 900
    case oneHour = 3600
    case launchOnly = -1

    static let storageKey = "relockAfter"
    static let `default`: RelockAfter = .fiveMinutes
    var id: Int { rawValue }
    var label: String { "" }
    func locks(after away: TimeInterval) -> Bool { false }
}

func deviceCanAuthenticate() -> Bool {
    var error: NSError?
    return LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
}

// KeyVault.swift
enum KeyVault {
    static func destroy() {}
}

// Notifications.swift
@MainActor
final class Notifier: NSObject {
    static let shared = Notifier()
    var onOpenConversation: ((Data) -> Void)?
    func message(from name: String, conversation: Data, text: String) {}
    func incomingCall(from name: String, conversation: Data, video: Bool) {}
    func missedCall(from name: String, conversation: Data) {}
    func clearCall() {}
    func takePendingConversation() -> Data? { nil }
}

@MainActor
final class Ringer {
    static let shared = Ringer()
    func start() {}
    func stop() {}
}

// MediaCapture.swift and AttachmentViews.swift
final class ProfilePictures {
    static let shared = ProfilePictures()
    func id(for owner: Data) -> Data? { nil }
    func set(_ image: UIImage?, id: Data?, for owner: Data) {}
    func keepOnly(_ owners: Set<Data>) {}
}

enum OutgoingMedia {
    static func prepareProfilePicture(_ image: UIImage) -> AppState.OutgoingFile? { nil }
}

// QRScanner.swift
func findVoidLink(in text: String) -> String? { nil }
