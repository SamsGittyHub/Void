//  CallViews.swift
//
//  The call screen, voice and video; the incoming-call screen; and the
//  disclosure a user reads before every call.
//
//  FR-UI-03 wants security state in plain language rather than iconography
//  someone has to learn. Two things follow from that here.
//
//  **The delay is stated, not hidden.** A call over Tor runs about
//  three-quarters of a second each way (measured — see
//  experiments/onion-call/RESULTS.md). The mic is open both ways, so this is a
//  call; it is a call with noticeable lag, and a user who is told that adapts
//  while a user who is not assumes the app is broken.
//
//  **The disclosure text comes from the core.** `CALL_DISCLOSURE` and, for a
//  video call, `VIDEO_CALL_DISCLOSURE` live in `void_proto::call` next to the
//  behaviour they describe, so this file cannot soften them and the Kotlin one
//  cannot drift from them. They say what a call actually costs — that the
//  other person learns you are online, and that a call's traffic shape is
//  nothing like messaging's — and they do not claim location exposure, because
//  media runs over onion services in both directions and that would be false.

import SwiftUI

// MARK: - The call screen

struct CallView: View {
    @EnvironmentObject var state: AppState
    let call: CallSession
    let contactName: String
    @Binding var isMuted: Bool
    var onHangUp: () -> Void

    @State private var showingDetails = false
    @State private var localCorner: Alignment = .topTrailing

    private var showsVideo: Bool {
        call.phase == .active && state.callVideo != nil
    }

    /// Whether the camera button is offered: a video call, or a voice call
    /// whose other end can take a switch to video (D-041).
    private var offersCamera: Bool {
        call.video || state.canTurnOnVideo
    }

    var body: some View {
        ZStack {
            Theme.callBackground.ignoresSafeArea()
            if showsVideo, state.receivingVideo, let video = state.callVideo {
                RemoteVideoView(video: video, quarterTurns: state.remoteRotation)
                    .ignoresSafeArea()
                    .opacity(state.remoteVideo.started && !state.remoteVideo.cameraOff ? 1 : 0)
                    .animation(.easeInOut(duration: 0.3), value: state.remoteVideo)
                    .accessibilityLabel("\(contactName)'s camera")
                    .accessibilityIdentifier("remoteVideo")
                if !state.remoteVideo.started || state.remoteVideo.cameraOff {
                    portrait(subtitle: state.remoteVideo.cameraOff ? "Camera off" : "Waiting for their picture…")
                }
                LinearGradient(colors: [.black.opacity(0.55), .clear], startPoint: .top, endPoint: .center)
                    .ignoresSafeArea()
                    .allowsHitTesting(false)
                LinearGradient(colors: [.clear, .black.opacity(0.6)], startPoint: .center, endPoint: .bottom)
                    .ignoresSafeArea()
                    .allowsHitTesting(false)
            } else {
                portrait(subtitle: statusLine)
            }

            VStack(spacing: 0) {
                topBar
                if call.group {
                    participants
                }
                Spacer()
                if call.phase == .active {
                    // Not an apology — an instruction. Users who know about the
                    // lag pause for it; users who do not talk over each other
                    // and conclude the app is broken.
                    Text("About a second of delay each way — leave a beat before you reply.")
                        .font(.footnote)
                        .foregroundStyle(.white.opacity(0.75))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 32)
                        .padding(.bottom, 18)
                        .accessibilityIdentifier("callLatencyExplanation")
                }
                controls
            }

            if showsVideo, state.sendingVideo, let video = state.callVideo {
                LocalVideoView(video: video)
                    .frame(width: 112, height: 150)
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 18, style: .continuous)
                            .stroke(.white.opacity(0.25), lineWidth: 1))
                    .overlay {
                        if !state.isCameraOn {
                            ZStack {
                                RoundedRectangle(cornerRadius: 18).fill(.black.opacity(0.75))
                                Image(systemName: "video.slash.fill").foregroundStyle(.white)
                            }
                        }
                    }
                    .shadow(color: .black.opacity(0.4), radius: 12, y: 6)
                    .padding(.top, 70)
                    .padding(.horizontal, 16)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: localCorner)
                    .gesture(
                        DragGesture(minimumDistance: 20).onEnded { drag in
                            withAnimation(.spring(response: 0.4, dampingFraction: 0.8)) {
                                localCorner = drag.translation.width < 0 ? .topLeading : .topTrailing
                            }
                        }
                    )
                    .accessibilityLabel(state.isCameraOn ? "Your camera" : "Your camera is off")
                    .accessibilityIdentifier("localVideo")
            }
        }
        .preferredColorScheme(.dark)
        .sheet(isPresented: $state.showingAddToCall) {
            AddToCallSheet()
                .environmentObject(state)
                .presentationDetents([.medium, .large])
        }
        .sheet(isPresented: $showingDetails) {
            CallDetails(call: call, stats: state.callStats, video: state.videoStats)
                .presentationDetents([.medium])
        }
        // D-041: turning the camera on in a voice call costs what a video
        // call costs, so it is said first, in the core's own words.
        .alert("Turn on your camera?", isPresented: $state.askingToTurnOnVideo) {
            Button("Turn on camera") { state.turnOnVideo() }
                .accessibilityIdentifier("turnOnCameraConfirm")
            Button("Not now", role: .cancel) {}
        } message: {
            Text(VoidCore.videoCallDisclosure)
        }
    }

    /// Who else is on a group call (D-053), under the top bar.
    private var participants: some View {
        let host = call.role == .callee ? "\(contactName) (hosting)" : contactName
        let names = [host] + call.others.map { $0.connected ? $0.name : "\($0.name) (ringing)" }
        return VStack(spacing: 4) {
            Label("Group call · \(names.count + 1) people", systemImage: "person.3.fill")
                .font(.caption.weight(.semibold))
            Text(names.joined(separator: ", "))
                .font(.footnote)
                .multilineTextAlignment(.center)
                .lineLimit(3)
        }
        .foregroundStyle(.white.opacity(0.9))
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(.ultraThinMaterial))
        .padding(.top, 10)
        .padding(.horizontal, 24)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("callParticipants")
    }

    private func portrait(subtitle: String) -> some View {
        VStack(spacing: 18) {
            ZStack {
                if call.phase != .active {
                    PulsingRings(color: .white)
                        .frame(width: 150, height: 150)
                }
                Avatar(name: contactName, fingerprint: call.fingerprint, size: 120)
            }
            .frame(width: 220, height: 220)
            VStack(spacing: 6) {
                Text(contactName)
                    .font(.title.weight(.semibold))
                    .foregroundStyle(.white)
                Text(subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.white.opacity(0.7))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 40)
                    .accessibilityIdentifier("callStatus")
            }
        }
        .padding(.bottom, 120)
    }

    private var topBar: some View {
        HStack {
            // Back to the rest of the app; the call carries on, and a bar at
            // the top of every screen brings it back.
            Button {
                state.isCallMinimized = true
            } label: {
                Image(systemName: "chevron.down")
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 36, height: 36)
                    .background(Circle().fill(.ultraThinMaterial))
            }
            .accessibilityLabel("Back to chats. The call carries on.")
            .accessibilityIdentifier("minimizeCallButton")
            Label {
                Text(call.video ? "Video call over Tor" : "Call over Tor")
            } icon: {
                Image(systemName: "lock.fill")
            }
            .font(.caption.weight(.semibold))
            .foregroundStyle(.white.opacity(0.85))
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(Capsule().fill(.ultraThinMaterial))
            Spacer()
            if call.phase == .active, let connected = call.connectedAt {
                TimelineView(.periodic(from: connected, by: 1)) { context in
                    Text(Format.duration(context.date.timeIntervalSince(connected)))
                        .font(.callout.monospacedDigit().weight(.semibold))
                        .foregroundStyle(.white)
                }
                .accessibilityIdentifier("callTimer")
            }
            Button {
                showingDetails = true
            } label: {
                Image(systemName: "info.circle")
                    .font(.title3)
                    .foregroundStyle(.white.opacity(0.85))
                    .padding(8)
            }
            .accessibilityLabel("Call details")
            .accessibilityIdentifier("callDetailsButton")
        }
        .padding(.horizontal, 20)
        .padding(.top, 8)
    }

    private var controls: some View {
        // With the camera's two controls there are five; at full size they
        // overflow a phone.
        let crowded = call.phase == .active && (offersCamera || state.canAddToCall)
        let size: CGFloat = crowded ? 54 : 64
        return HStack(spacing: crowded ? 12 : 22) {
            if call.phase == .active {
                // Mute, not push-to-talk: the microphone is open both ways for
                // the whole call. Muting stops the microphone, not the emission
                // — silence frames go out on the same cadence, so the traffic
                // shape of a muted call and a talking one are identical.
                CallControl(
                    systemImage: isMuted ? "mic.slash.fill" : "mic.fill",
                    label: isMuted ? "Unmute" : "Mute", isOn: isMuted, diameter: size
                ) { isMuted.toggle() }
                .accessibilityIdentifier("muteButton")
                CallControl(
                    systemImage: state.isSpeaker ? "speaker.wave.3.fill" : "speaker.fill",
                    label: "Speaker", isOn: state.isSpeaker, diameter: size
                ) { state.isSpeaker.toggle() }
                .accessibilityIdentifier("speakerButton")
                if offersCamera {
                    CallControl(
                        systemImage: state.isCameraOn ? "video.fill" : "video.slash.fill",
                        label: state.isCameraOn ? "Camera" : "Camera off", isOn: !state.isCameraOn,
                        diameter: size
                    ) { state.toggleCamera() }
                    .accessibilityIdentifier("cameraButton")
                    CallControl(
                        systemImage: "arrow.triangle.2.circlepath.camera", label: "Flip", diameter: size
                    ) {
                        state.flipCamera()
                    }
                    .disabled(!state.isCameraOn)
                    .accessibilityIdentifier("flipCameraButton")
                }
                if state.canAddToCall {
                    CallControl(systemImage: "person.badge.plus", label: "Add", diameter: size) {
                        state.showingAddToCall = true
                    }
                    .accessibilityIdentifier("addToCallButton")
                }
            }
            CallControl(
                systemImage: "phone.down.fill",
                label: call.phase == .active ? "End" : "Cancel",
                tint: Theme.danger, diameter: size
            ) { onHangUp() }
            .accessibilityIdentifier("endCallButton")
        }
        .padding(.vertical, 22)
        .padding(.horizontal, crowded ? 18 : 26)
        .background(
            Capsule(style: .continuous)
                .fill(.ultraThinMaterial)
                .opacity(call.phase == .active ? 1 : 0))
        .padding(.bottom, 26)
    }

    private var statusLine: String {
        switch call.phase {
        case .publishing:
            return "Setting up a private connection…"
        case .ringing:
            // Honest about the wait: the offer travels through their mailbox,
            // and that takes up to a minute (D-028).
            return "Ringing. It can take up to a minute to reach them."
        case .incoming:
            return "Incoming"
        case .connecting:
            return "Connecting…"
        case .active:
            return "Connected over Tor"
        }
    }
}

/// What the call is carrying, for anyone who wants to look — and for the
/// end-to-end tests, which cannot listen.
private struct CallDetails: View {
    @Environment(\.dismiss) private var dismiss
    let call: CallSession
    let stats: CallStats
    let video: CallVideo.VideoStats

    var body: some View {
        NavigationStack {
            List {
                Section("Audio") {
                    row("Sent", "\(stats.sentAudio) frames, \(stats.sentSilence) silent", id: "statsAudioSent")
                    row("Received", "\(stats.receivedAudio) frames, \(stats.receivedSilence) silent", id: "statsAudioReceived")
                    row("Echo cancellation", stats.echoCancellation ? "On" : "Not available here", id: "statsEcho")
                }
                if call.video {
                    Section("Video") {
                        row("Sent", "\(video.sent) frames, \(video.dropped) dropped", id: "statsVideoSent")
                        row("Received", "\(video.received) frames, \(video.shown) shown", id: "statsVideoReceived")
                    }
                }
                Section {
                    Text(
                        "Every frame on the wire is the same size whether anyone is talking, and "
                            + "whether the camera is on — so these numbers are visible only here."
                    )
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Call details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("callDetailsDone")
                }
            }
        }
    }

    private func row(_ title: String, _ value: String, id: String) -> some View {
        HStack {
            Text(title)
            Spacer()
            Text(value)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier(id)
        }
    }
}

// MARK: - Video surfaces

/// The other person's picture.
struct RemoteVideoView: UIViewRepresentable {
    let video: CallVideo
    let quarterTurns: Int

    func makeUIView(context: Context) -> RemoteVideoUIView {
        RemoteVideoUIView(layer: video.remoteLayer)
    }

    func updateUIView(_ view: RemoteVideoUIView, context: Context) {
        view.quarterTurns = quarterTurns
        // One picture, two places it can be shown — the call screen and the
        // small window over the app — and a layer lives in one at a time.
        view.reclaimDisplay()
    }
}

/// This end's own picture. The camera's preview layer mirrors the front
/// camera itself, as a mirror does; what is sent is never mirrored.
struct LocalVideoView: UIViewRepresentable {
    let video: CallVideo

    func makeUIView(context: Context) -> UIView {
        let container = UIView()
        container.backgroundColor = .black
        let local = video.localView
        local.removeFromSuperview()
        local.frame = container.bounds
        local.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        container.addSubview(local)
        return container
    }

    func updateUIView(_ view: UIView, context: Context) {}
}

// MARK: - The call, tucked away

/// A bar across the top of the app while a call goes on behind it. Tap it to
/// go back to the call; mute and hang up without going back.
struct MinimizedCallBar: View {
    @EnvironmentObject var state: AppState
    let call: CallSession
    let contactName: String

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: call.video ? "video.fill" : "phone.fill")
                .font(.footnote.weight(.bold))
            Text(contactName)
                .font(.subheadline.weight(.semibold))
                .lineLimit(1)
            Spacer(minLength: 8)
            if call.phase == .active, let connected = call.connectedAt {
                TimelineView(.periodic(from: connected, by: 1)) { context in
                    Text(Format.duration(context.date.timeIntervalSince(connected)))
                        .font(.subheadline.monospacedDigit().weight(.medium))
                }
            } else {
                Text(call.phase == .ringing ? "Ringing…" : "Connecting…")
                    .font(.subheadline)
            }
            if call.phase == .active {
                Button {
                    state.isMuted.toggle()
                } label: {
                    Image(systemName: state.isMuted ? "mic.slash.fill" : "mic.fill")
                        .font(.footnote.weight(.bold))
                        .frame(width: 30, height: 30)
                        .background(Circle().fill(.white.opacity(state.isMuted ? 0.35 : 0.18)))
                }
                .accessibilityLabel(state.isMuted ? "Unmute" : "Mute")
            }
            Button {
                state.hangUp()
            } label: {
                Image(systemName: "phone.down.fill")
                    .font(.footnote.weight(.bold))
                    .frame(width: 30, height: 30)
                    .background(Circle().fill(Theme.danger))
            }
            .accessibilityLabel("End call")
            .accessibilityIdentifier("minimizedEndCallButton")
        }
        .foregroundStyle(.white)
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
        .frame(maxWidth: .infinity)
        .background(Theme.answer)
        .contentShape(Rectangle())
        .onTapGesture { state.isCallMinimized = false }
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel("Call with \(contactName). Tap to go back to the call.")
        .accessibilityIdentifier("minimizedCallBar")
    }
}

/// Their picture, small, over the app while a video call is tucked away.
/// Drag it to another corner; tap it to go back to the call.
struct MinimizedCallVideo: View {
    @EnvironmentObject var state: AppState
    @State private var corner: Alignment = .bottomTrailing

    var body: some View {
        if state.isCallMinimized, state.activeCall?.phase == .active, state.receivingVideo,
            state.remoteVideo.started, !state.remoteVideo.cameraOff, let video = state.callVideo
        {
            RemoteVideoView(video: video, quarterTurns: state.remoteRotation)
                .frame(width: 108, height: 152)
                .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .stroke(.white.opacity(0.3), lineWidth: 1))
                .shadow(color: .black.opacity(0.35), radius: 12, y: 6)
                .onTapGesture { state.isCallMinimized = false }
                .gesture(
                    DragGesture(minimumDistance: 20).onEnded { drag in
                        withAnimation(.spring(response: 0.4, dampingFraction: 0.8)) {
                            let left = drag.translation.width < 0
                            let up = drag.translation.height < -40
                            corner = up ? (left ? .topLeading : .topTrailing) : (left ? .bottomLeading : .bottomTrailing)
                        }
                    }
                )
                .padding(.horizontal, 14)
                .padding(.top, 60)
                .padding(.bottom, 64)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: corner)
                .accessibilityLabel("Their camera. Tap to go back to the call.")
                .accessibilityIdentifier("minimizedCallVideo")
        }
    }
}

// MARK: - The incoming call screen

struct IncomingCallView: View {
    let contactName: String
    let fingerprint: Data
    let isVideo: Bool
    var isGroup = false
    let isVerified: Bool
    var onAnswer: () -> Void
    var onDecline: () -> Void

    var body: some View {
        ZStack {
            Theme.callBackground.ignoresSafeArea()
            VStack(spacing: 22) {
                Spacer()
                ZStack {
                    PulsingRings(color: Theme.accent)
                        .frame(width: 150, height: 150)
                    Avatar(name: contactName, fingerprint: fingerprint, size: 120)
                }
                .frame(width: 230, height: 230)

                VStack(spacing: 8) {
                    Text(contactName)
                        .font(.largeTitle.weight(.semibold))
                        .foregroundStyle(.white)
                    Label(
                        (isGroup ? "Void group " : "Void ") + (isVideo ? "video call" : "call"),
                        systemImage: isGroup ? "person.3.fill" : (isVideo ? "video.fill" : "phone.fill"))
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.white.opacity(0.75))

                    // FR-UI-03: the trust state is a sentence, not a badge. An
                    // unverified contact on a call is worth saying out loud,
                    // because voice feels like proof of identity and is not.
                    Text(
                        isVerified
                            ? "You've checked their security code."
                            : (isVideo
                                ? "You haven't checked their security code yet. A face and a voice can both be imitated."
                                : "You haven't checked their security code yet. A voice can be imitated.")
                    )
                    .font(.footnote)
                    .foregroundStyle(isVerified ? .white.opacity(0.6) : .white.opacity(0.9))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 36)
                    .padding(.top, 6)
                    .accessibilityIdentifier("incomingCallTrustNote")
                }

                Spacer()

                HStack(spacing: 70) {
                    CallControl(systemImage: "phone.down.fill", label: "Decline", tint: Theme.danger, diameter: 74) {
                        onDecline()
                    }
                    .accessibilityIdentifier("declineCallButton")
                    CallControl(
                        systemImage: isVideo ? "video.fill" : "phone.fill", label: "Answer", tint: Theme.answer,
                        diameter: 74
                    ) {
                        onAnswer()
                    }
                    .accessibilityIdentifier("answerCallButton")
                }
                .padding(.bottom, 48)
            }
        }
        .preferredColorScheme(.dark)
    }
}

// MARK: - The disclosure

/// Shown before a call connects — placing one or answering one.
///
/// The body text is `void_proto::call::CALL_DISCLOSURE`, and for a video call
/// `VIDEO_CALL_DISCLOSURE` after it, fetched rather than retyped so neither can
/// be softened here. Per non-negotiable #8 the option states its cost, and per
/// FR-UI-03 it does so in sentences rather than a warning triangle nobody
/// reads.
///
/// The confirming button is not "OK". A user who has read this is agreeing to
/// something specific, so the button says what they are agreeing to.
struct CallDisclosureView: View {
    let contactName: String
    let isAnswering: Bool
    var isVideo = false
    var onContinue: () -> Void
    var onCancel: () -> Void

    var body: some View {
        ZStack {
            Theme.callBackground.ignoresSafeArea()
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 12) {
                    Image(systemName: isVideo ? "video.badge.checkmark" : "phone.badge.checkmark")
                        .font(.system(size: 26, weight: .semibold))
                        .foregroundStyle(Theme.accent)
                        .frame(width: 52, height: 52)
                        .background(Circle().fill(Theme.accent.opacity(0.18)))
                    Text(isAnswering ? "Before you answer" : "Before you call")
                        .font(.title2.weight(.semibold))
                        .foregroundStyle(.white)
                }
                .padding(.top, 12)

                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        Text(VoidCore.callDisclosure)
                            .accessibilityIdentifier("callDisclosureText")
                        if isVideo {
                            Text(VoidCore.videoCallDisclosure)
                                .accessibilityIdentifier("videoCallDisclosureText")
                        }
                    }
                    .font(.body)
                    .foregroundStyle(.white.opacity(0.88))
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(18)
                    .background(
                        RoundedRectangle(cornerRadius: 20, style: .continuous)
                            .fill(.white.opacity(0.07)))
                }

                Text(
                    isAnswering
                        ? "Answering tells \(contactName) you're here."
                        : "Calling tells \(contactName) you're here."
                )
                .font(.footnote)
                .foregroundStyle(.white.opacity(0.6))

                VStack(spacing: 10) {
                    Button(action: onContinue) {
                        Text(isAnswering ? "Answer anyway" : (isVideo ? "Start video call" : "Call anyway"))
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .accessibilityIdentifier("callDisclosureContinue")

                    Button(action: onCancel) {
                        Text("Not now")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .foregroundStyle(.white.opacity(0.85))
                    }
                    .accessibilityIdentifier("callDisclosureCancel")
                }
            }
            .padding(24)
        }
        .preferredColorScheme(.dark)
    }
}

/// Pick someone to add to the call this end hosts (D-053). The host carries
/// everyone's audio — and video, on a video call — so it says how many more
/// the call can take.
struct AddToCallSheet: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(state.addableToCall) { contact in
                        Button {
                            state.addToCall(contact.id)
                        } label: {
                            HStack(spacing: 12) {
                                Avatar(name: contact.name, fingerprint: contact.id, size: 36)
                                Text(contact.name.isEmpty ? "Unnamed contact" : contact.name)
                                    .foregroundStyle(.primary)
                            }
                        }
                        .accessibilityIdentifier("addToCall-\(contact.name)")
                    }
                } footer: {
                    Text(
                        "Room for \(state.callRoom) more. Everyone's audio\(state.activeCall?.video == true ? " and video" : "") "
                            + "goes through your phone, so you carry the call: if you hang up, it ends for everyone. "
                            + "Each person you add sees the others' names as you have them."
                    )
                }
            }
            .navigationTitle("Add to call")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }
}
