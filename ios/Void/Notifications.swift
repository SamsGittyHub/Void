//  Notifications.swift
//
//  Telling the user something arrived when they are not looking at it: a
//  message, a call, a call they missed. And the ring of an incoming call while
//  Void is open.
//
//  ## Local, and what that means
//
//  Every notification here is made on this phone, by Void, from something it
//  has already received and decrypted. None goes through Apple: there is no
//  push server, and no device token anyone holds (FR-NOTIF-03/04 are about
//  push, which this is not). The cost of that is when they can arrive: only
//  while Void is running — open, in the half minute iOS allows after leaving
//  it, or for as long as a call keeps it going. A message sent while Void is
//  closed shows up when it is next opened. The settings screen says so.
//
//  ## What one says
//
//  A notification is shown on the lock screen, to anyone holding the phone,
//  and kept by iOS until it is cleared. So what it says is the user's choice
//  (FR-NOTIF-06), least revealing first, and by default it says only that
//  something arrived — the store's own default, `NotificationDetail::Generic`.

import AudioToolbox
import AVFoundation
import UIKit
@preconcurrency import UserNotifications

/// What a notification says, least revealing first.
enum NotificationContent: String, CaseIterable, Identifiable {
    case generic
    case senderName
    case preview

    static let storageKey = "notificationContent"
    var id: String { rawValue }

    var label: String {
        switch self {
        case .generic: return "Only that something arrived"
        case .senderName: return "Who it's from"
        case .preview: return "Who it's from, and the message"
        }
    }

    static var current: NotificationContent {
        UserDefaults.standard.string(forKey: storageKey).flatMap(NotificationContent.init) ?? .generic
    }
}

@MainActor
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    static let shared = Notifier()

    /// Opens a conversation from a tapped notification, once the app is up.
    var onOpenConversation: ((Data) -> Void)?
    /// A conversation tapped before the app was up — Face ID still to come.
    private var pendingConversation: Data?

    private let center = UNUserNotificationCenter.current()
    private static let callIdentifier = "app.void.call"

    /// Become the delegate. Called at launch, before a tapped notification
    /// can be delivered.
    func install() {
        center.delegate = self
    }

    /// Ask, once, whether Void may notify. iOS shows its own prompt; after
    /// that the answer lives in Settings.
    func requestAuthorizationIfNeeded() {
        #if DEBUG
            // A system prompt over the screen stops a UI test dead.
            if ProcessInfo.processInfo.arguments.contains("-uiTestsSkipOnboarding") { return }
        #endif
        center.getNotificationSettings { [center] settings in
            guard settings.authorizationStatus == .notDetermined else { return }
            center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
    }

    func message(from name: String, conversation: Data, text: String) {
        let content = UNMutableNotificationContent()
        switch NotificationContent.current {
        case .generic:
            content.body = "Message received"
        case .senderName:
            content.title = name
            content.body = "New message"
        case .preview:
            content.title = name
            content.body = text.isEmpty ? "Sent you something" : String(text.prefix(140))
        }
        post(content, conversation: conversation, id: UUID().uuidString)
    }

    func incomingCall(from name: String, conversation: Data, video: Bool) {
        let content = UNMutableNotificationContent()
        let kind = video ? "video call" : "call"
        switch NotificationContent.current {
        case .generic:
            content.body = "Incoming Void \(kind)"
        case .senderName, .preview:
            content.title = name
            content.body = "Incoming Void \(kind)"
        }
        post(content, conversation: conversation, id: Self.callIdentifier)
    }

    func missedCall(from name: String, conversation: Data) {
        let content = UNMutableNotificationContent()
        switch NotificationContent.current {
        case .generic:
            content.body = "Missed call"
        case .senderName, .preview:
            content.title = name
            content.body = "Missed call"
        }
        post(content, conversation: conversation, id: UUID().uuidString)
    }

    /// The call was answered, declined, or ended: its notification goes.
    func clearCall() {
        center.removeDeliveredNotifications(withIdentifiers: [Self.callIdentifier])
        center.removePendingNotificationRequests(withIdentifiers: [Self.callIdentifier])
    }

    func takePendingConversation() -> Data? {
        defer { pendingConversation = nil }
        return pendingConversation
    }

    private func post(_ content: UNMutableNotificationContent, conversation: Data, id: String) {
        content.sound = .default
        // Which conversation it is about is kept only when the notification
        // already names who it is from: otherwise iOS would be holding an
        // identifier the text deliberately leaves out.
        if NotificationContent.current != .generic {
            content.threadIdentifier = conversation.base64EncodedString()
            content.userInfo = ["conversation": conversation.base64EncodedString()]
        }
        center.add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
    }

    // MARK: UNUserNotificationCenterDelegate

    /// With Void on screen, it says so itself, in its own banner.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let encoded = response.notification.request.content.userInfo["conversation"] as? String
        let id = encoded.flatMap { Data(base64Encoded: $0) }
        Task { @MainActor in
            if let id {
                if let open = self.onOpenConversation {
                    open(id)
                } else {
                    self.pendingConversation = id
                }
            }
            completionHandler()
        }
    }
}

/// The sound and buzz of an incoming call while Void is open, until it is
/// answered, declined, or gone. Quiet when the phone's switch is set to
/// silent, as a ringtone is: the buzz still comes.
@MainActor
final class Ringer {
    static let shared = Ringer()

    private var player: AVAudioPlayer?
    private var buzz: Timer?

    func start() {
        guard player == nil, buzz == nil else { return }
        if let tone = Self.tone,
            (try? AVAudioSession.sharedInstance().setCategory(.soloAmbient)) != nil,
            let player = try? AVAudioPlayer(data: tone)
        {
            player.numberOfLoops = -1
            player.play()
            self.player = player
        }
        AudioServicesPlayAlertSound(kSystemSoundID_Vibrate)
        buzz = Timer.scheduledTimer(withTimeInterval: 2.5, repeats: true) { _ in
            AudioServicesPlayAlertSound(kSystemSoundID_Vibrate)
        }
    }

    func stop() {
        player?.stop()
        player = nil
        buzz?.invalidate()
        buzz = nil
    }

    /// A ring made here rather than shipped: two short bursts of a two-tone
    /// chord, then quiet, as one 16-bit WAV in memory.
    private static let tone: Data? = {
        let rate = 22_050
        let pattern: [(on: Bool, seconds: Double)] = [(true, 0.4), (false, 0.2), (true, 0.4), (false, 2.0)]
        var samples: [Int16] = []
        var t = 0
        for part in pattern {
            let count = Int(Double(rate) * part.seconds)
            for i in 0..<count {
                guard part.on else {
                    samples.append(0)
                    continue
                }
                let time = Double(t + i) / Double(rate)
                // A short fade at each edge, so the bursts don't click.
                let edge = min(1, Double(min(i, count - i)) / (0.01 * Double(rate)))
                let value = (sin(2 * .pi * 440 * time) + sin(2 * .pi * 480 * time)) * 0.25 * edge
                samples.append(Int16(value * Double(Int16.max)))
            }
            t += count
        }
        var data = Data()
        func append<T: FixedWidthInteger>(_ value: T) {
            withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) }
        }
        let bytes = samples.count * 2
        data.append(contentsOf: Array("RIFF".utf8))
        append(UInt32(36 + bytes))
        data.append(contentsOf: Array("WAVEfmt ".utf8))
        append(UInt32(16))
        append(UInt16(1))  // PCM
        append(UInt16(1))  // mono
        append(UInt32(rate))
        append(UInt32(rate * 2))
        append(UInt16(2))
        append(UInt16(16))
        data.append(contentsOf: Array("data".utf8))
        append(UInt32(bytes))
        for sample in samples { append(sample) }
        return data
    }()
}
