//  Push.swift
//
//  Being told of a message or a call while Void is not running (D-052).
//
//  iOS suspends Void soon after it leaves the screen, and with it the Tor
//  connection that hears from the relay. So the relay, given this phone's
//  push tokens, asks Apple to wake it:
//
//  - for a message, with an ordinary notification that says only "New
//    message" — no sender, no text; the relay knows neither — and Void fetches
//    the message itself, over Tor, when it is next opened;
//  - for a call, with a VoIP push, which iOS hands to Void at once, even when
//    the phone is locked, and which Void must answer by ringing through
//    CallKit: the system's own incoming-call screen.
//
//  What a push costs is set out in the settings screen and in D-052: the
//  relay learns which mailboxes are this phone's, and Apple learns when it is
//  woken. Neither learns who from, or what.
//
//  ## Ringing before Void is unlocked
//
//  A VoIP push can arrive while Void is closed and the phone locked, when the
//  key that opens Void's data needs Face ID. So the call rings as "Void
//  call", without a name: the offer itself — who is calling — is fetched and
//  decrypted only once Void is open. Answering on the lock screen takes the
//  user into Void, which asks for Face ID, collects the offer, and puts the
//  call through after the call disclosure, as any call. A call nobody opens
//  Void for stops ringing on its own.

import AVFoundation
import CallKit
import PushKit
import UIKit
@preconcurrency import UserNotifications

@MainActor
final class PushCenter: NSObject {
    static let shared = PushCenter()

    /// Apple's production service, or the sandbox a development build uses.
    static var production: Bool {
        #if DEBUG
            return false
        #else
            return true
        #endif
    }

    /// Called with (alert token, VoIP token — empty until PushKit gives one)
    /// whenever either changes.
    var onTokens: ((Data, Data) -> Void)? {
        didSet { deliverTokens() }
    }
    /// The user answered the ringing call on the system's call screen.
    var onAnswer: (() -> Void)?
    /// The user declined or hung up on the system's call screen.
    var onEnd: (() -> Void)?

    private var alertToken: Data?
    private var voipToken: Data?
    private let registry = PKPushRegistry(queue: .main)
    private let provider: CXProvider

    /// The call on the system's call screen, if any.
    private var current: UUID?
    /// Which Void call it is, once the offer has been decrypted.
    private var currentCallId: Data?
    private var answered = false
    private var expiry: Task<Void, Never>?

    /// How long a call rung by a push waits for Void to be opened and the
    /// offer read, before it stops: longer once answered, as the user is
    /// then unlocking their phone.
    private static let unansweredTimeout: UInt64 = 45
    private static let answeredTimeout: UInt64 = 120

    override init() {
        let config = CXProviderConfiguration()
        config.supportsVideo = true
        config.maximumCallGroups = 1
        config.maximumCallsPerCallGroup = 1
        config.supportedHandleTypes = [.generic]
        // A call log in the Phone app, synced to iCloud, is a record of who
        // called and when, kept outside Void. None is made.
        config.includesCallsInRecents = false
        provider = CXProvider(configuration: config)
        super.init()
        provider.setDelegate(self, queue: nil)
    }

    /// Ask for both tokens. Called at launch, before Void is unlocked: a VoIP
    /// push that launched the app must find a delegate.
    func install() {
        registry.delegate = self
        registry.desiredPushTypes = [.voIP]
        UIApplication.shared.registerForRemoteNotifications()
    }

    func didRegister(alertToken token: Data) {
        guard token != alertToken else { return }
        alertToken = token
        deliverTokens()
    }

    private func deliverTokens() {
        guard let alertToken, let onTokens else { return }
        onTokens(alertToken, voipToken ?? Data())
    }

    // MARK: The system's call screen

    /// Whether a call is on the system's call screen.
    var isRinging: Bool { current != nil }

    /// Ring, or — if a push already rang — say who it is. `name` nil keeps
    /// it as "Void call".
    func reportIncoming(name: String?, video: Bool, callId: Data?) {
        let update = CXCallUpdate()
        update.remoteHandle = CXHandle(type: .generic, value: name ?? "Void")
        update.localizedCallerName = name ?? "Void call"
        update.hasVideo = video
        update.supportsGrouping = false
        update.supportsUngrouping = false
        update.supportsHolding = false
        update.supportsDTMF = false
        if let current {
            if callId != nil { currentCallId = callId }
            provider.reportCall(with: current, updated: update)
            if callId != nil {
                // The offer is read: from here the engine's own call timeout
                // decides when it stops ringing.
                expiry?.cancel()
                expiry = nil
            }
            return
        }
        let id = UUID()
        current = id
        currentCallId = callId
        answered = false
        provider.reportNewIncomingCall(with: id, update: update) { [weak self] error in
            guard error != nil else { return }
            // Do Not Disturb, or a call already in progress: iOS refused it.
            Task { @MainActor in
                if self?.current == id { self?.clear() }
            }
        }
        if callId == nil { expire(after: Self.unansweredTimeout) }
    }

    /// The Void call is over, however it ended: take it off the system's
    /// screen. Safe to call when nothing is there.
    func endCall(answeredElsewhere: Bool = false) {
        guard let current else { return }
        provider.reportCall(
            with: current, endedAt: nil,
            reason: answeredElsewhere ? .answeredElsewhere : (answered ? .remoteEnded : .unanswered))
        clear()
    }

    private func clear() {
        expiry?.cancel()
        expiry = nil
        current = nil
        currentCallId = nil
        answered = false
    }

    private func expire(after seconds: UInt64) {
        expiry?.cancel()
        guard let id = current else { return }
        expiry = Task { [weak self] in
            try? await Task.sleep(nanoseconds: seconds * 1_000_000_000)
            // Still ringing, and the offer it is for never came.
            guard !Task.isCancelled, let self, self.current == id, self.currentCallId == nil else { return }
            self.provider.reportCall(with: id, endedAt: nil, reason: .unanswered)
            self.clear()
            self.onEnd?()
        }
    }

    // MARK: Ordinary pushes

    /// "New message" pushes still on the lock screen once Void is open and
    /// has fetched what they were about.
    func clearMessagePushes() {
        let center = UNUserNotificationCenter.current()
        center.getDeliveredNotifications { notes in
            let pushed = notes.filter { $0.request.trigger is UNPushNotificationTrigger }
                .map { $0.request.identifier }
            guard !pushed.isEmpty else { return }
            center.removeDeliveredNotifications(withIdentifiers: pushed)
        }
    }
}

extension PushCenter: PKPushRegistryDelegate {
    nonisolated func pushRegistry(
        _ registry: PKPushRegistry, didUpdate pushCredentials: PKPushCredentials, for type: PKPushType
    ) {
        let token = pushCredentials.token
        MainActor.assumeIsolated {
            guard token != voipToken else { return }
            voipToken = token
            deliverTokens()
        }
    }

    nonisolated func pushRegistry(_ registry: PKPushRegistry, didInvalidatePushTokenFor type: PKPushType) {
        MainActor.assumeIsolated {
            voipToken = nil
            deliverTokens()
        }
    }

    /// A call. iOS requires a call on the system's screen before this
    /// returns, or it stops delivering VoIP pushes to Void: so it rings now,
    /// as "Void call", and is named once the offer is read.
    nonisolated func pushRegistry(
        _ registry: PKPushRegistry, didReceiveIncomingPushWith payload: PKPushPayload,
        for type: PKPushType, completion: @escaping () -> Void
    ) {
        MainActor.assumeIsolated {
            if current == nil {
                reportIncoming(name: nil, video: false, callId: nil)
            }
            completion()
        }
    }
}

extension PushCenter: CXProviderDelegate {
    nonisolated func providerDidReset(_ provider: CXProvider) {
        MainActor.assumeIsolated {
            clear()
        }
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXAnswerCallAction) {
        action.fulfill()
        MainActor.assumeIsolated {
            guard action.callUUID == current else { return }
            answered = true
            if currentCallId == nil { expire(after: Self.answeredTimeout) }
            onAnswer?()
        }
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXEndCallAction) {
        action.fulfill()
        MainActor.assumeIsolated {
            guard action.callUUID == current else { return }
            clear()
            onEnd?()
        }
    }

    nonisolated func provider(_ provider: CXProvider, didActivate audioSession: AVAudioSession) {}
    nonisolated func provider(_ provider: CXProvider, didDeactivate audioSession: AVAudioSession) {}
}

/// Hands the alert token to `PushCenter`: SwiftUI apps get it only through
/// an application delegate.
final class PushAppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        MainActor.assumeIsolated {
            PushCenter.shared.didRegister(alertToken: deviceToken)
        }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {}
}
