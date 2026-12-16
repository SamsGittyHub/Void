//  VoidApp.swift
//
//  The app entry point. Unlocks this device's key, opens its engine, and
//  decides between onboarding (FR-UI-05, FR-REC-01) and the main app.

import SwiftUI

@main
struct VoidApp: App {
    @UIApplicationDelegateAdaptor(PushAppDelegate.self) private var pushDelegate
    @StateObject private var appState = AppStateBox()
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage(Appearance.storageKey) private var appearance: Appearance = .system
    @StateObject private var capture = ScreenCaptureWatcher()

    init() {
        // Before anything can be tapped: a notification that opened the app
        // is delivered to the delegate as it launches.
        Notifier.shared.install()
        // D-052: a VoIP push that launched Void must find PushKit's delegate
        // set before anything else, Face ID included.
        PushCenter.shared.install()
    }

    var body: some Scene {
        WindowGroup {
            RootView(box: appState)
                .tint(Theme.accent)
                .preferredColorScheme(appearance.colorScheme)
                // FR-STOR-06: the app switcher's snapshot is a screenshot
                // iOS takes and caches to disk. Covering the content
                // whenever the scene is not `.active` — not just
                // `.background` — is what keeps a message from sitting in
                // that snapshot the instant the user swipes to another app.
                .privacyCover(scenePhase != .active)
                // D-051: no screenshots or recordings of Void. The window is
                // moved into the layer iOS leaves out of captures, and while
                // the screen is recorded or mirrored a cover goes on as well.
                .overlay {
                    if capture.isCaptured { ScreenCaptureCover() }
                }
                .background(ScreenShieldInstaller().frame(width: 0, height: 0))
        }
    }
}

private extension View {
    func privacyCover(_ isCovered: Bool) -> some View {
        overlay {
            if isCovered {
                ZStack {
                    Theme.callBackground.ignoresSafeArea()
                    VoidMark(size: 84)
                }
                .transition(.opacity)
            }
        }
        .animation(.easeInOut(duration: 0.15), value: isCovered)
    }
}

/// Opens the engine before anything else can run.
///
/// Opening needs the key-encryption key, and releasing that key can mean a
/// Face ID or passcode prompt (`KeyVault`), which must not block the main
/// thread. Until it is released there is no identity and no contacts to show.
@MainActor
final class AppStateBox: ObservableObject {
    enum Phase {
        case unlocking
        case ready(AppState)
        /// The user dismissed the prompt. Nothing is wrong; offer it again.
        case locked(String)
        case failed(String)
    }

    @Published private(set) var phase: Phase = .unlocking

    init() {
        unlock()
    }

    func unlock() {
        phase = .unlocking
        // Launched in the background — by a push — Face ID cannot be asked
        // for. Wait until the user opens Void.
        if UIApplication.shared.applicationState == .background {
            var observer: NSObjectProtocol?
            observer = NotificationCenter.default.addObserver(
                forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main
            ) { [weak self] _ in
                if let observer { NotificationCenter.default.removeObserver(observer) }
                MainActor.assumeIsolated { self?.unlock() }
            }
            return
        }
        // Opening an engine for the first time generates its identity, which
        // needs `CoreThread`'s stack, not a dispatch queue's.
        CoreThread.detach(name: "app.void.unlock", qos: .userInitiated) { [weak self] in
            let result = Result { () throws -> (VoidCore, VaultBacking, String) in
                var opened = try KeyVault.openOrCreate(reason: "Unlock Void")
                let core = try VoidCore(
                    dataDirectory: AppDirectories.database(),
                    kek: &opened.kek,
                    backing: opened.backing,
                    nowMs: Clock.nowMs
                )
                return (core, opened.backing, core.fingerprintWords)
            }
            Task { @MainActor in self?.opened(result) }
        }
    }

    /// Replace this phone's fresh Void with one restored from a recovery file
    /// (D-047). Returns why it failed, or nil. A wrong passphrase leaves the
    /// fresh Void as it was, and it opens again.
    func restore(archive: Data, passphrase: String) async -> String? {
        guard case .ready(let state) = phase else { return "Void isn't ready yet." }
        await state.shutDown()
        phase = .unlocking
        let result = await withCheckedContinuation {
            (continuation: CheckedContinuation<Result<(VoidCore, VaultBacking, String), Error>, Never>) in
            CoreThread.detach(name: "app.void.restore", qos: .userInitiated) {
                let result = Result { () throws -> (VoidCore, VaultBacking, String) in
                    var opened = try KeyVault.openOrCreate(reason: "Restore Void")
                    let core = try VoidCore.restore(
                        dataDirectory: AppDirectories.database(), kek: &opened.kek,
                        backing: opened.backing, archive: archive, passphrase: passphrase,
                        nowMs: Clock.nowMs)
                    return (core, opened.backing, core.fingerprintWords)
                }
                continuation.resume(returning: result)
            }
        }
        switch result {
        case .success:
            opened(result)
            return nil
        case .failure(let error):
            unlock()
            return (error as? VoidError) == .failed
                ? "This Void has already been used, so it can't be replaced by a restored one."
                : error.localizedDescription
        }
    }

    private func opened(_ result: Result<(VoidCore, VaultBacking, String), Error>) {
        switch result {
        case .success(let (core, backing, words)):
            let state = AppState(core: core, backing: backing, fingerprintWords: words)
            // The duress PIN starts Void again, empty (D-017).
            state.onDuress = { [weak self] in self?.unlock() }
            state.onRestore = { [weak self] archive, passphrase in
                await self?.restore(archive: archive, passphrase: passphrase) ?? "Void isn't ready yet."
            }
            phase = .ready(state)
        case .failure(KeyVault.Failure.cancelled):
            phase = .locked(KeyVault.Failure.cancelled.localizedDescription)
        case .failure(VoidError.locked):
            // Never papered over by making a new identity: that would silently
            // replace the user's, and every contact would see a stranger.
            phase = .failed(
                "This phone's key no longer opens Void's data. Nothing has been changed or replaced.")
        case .failure(let error):
            phase = .failed(error.localizedDescription)
        }
    }
}

private struct RootView: View {
    @ObservedObject var box: AppStateBox

    var body: some View {
        switch box.phase {
        case .ready(let state):
            MainView()
                // D-047: over everything, sheets and calls included. A view
                // of its own, so it watches the state; this one watches only
                // the box.
                .overlay { LockGate() }
                .environmentObject(state)
        case .unlocking:
            ZStack {
                Theme.heroBackground.ignoresSafeArea()
                VStack(spacing: 22) {
                    VoidMark(size: 96)
                    ProgressView().tint(Theme.heroText)
                    Text("Unlocking…")
                        .font(.subheadline)
                        .foregroundStyle(Theme.heroText.opacity(0.7))
                }
            }
        case .locked(let message):
            ZStack {
                Theme.heroBackground.ignoresSafeArea()
                VStack(spacing: 20) {
                    VoidMark(size: 96)
                    Text(message)
                        .foregroundStyle(Theme.heroText.opacity(0.85))
                        .multilineTextAlignment(.center)
                    Button("Unlock") { box.unlock() }
                        .buttonStyle(PrimaryButtonStyle())
                        .frame(maxWidth: 220)
                }
                .padding(32)
            }
        case .failed(let message):
            VStack(spacing: 12) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.largeTitle)
                    .foregroundStyle(.orange)
                Text("Void could not start")
                    .font(.headline)
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 32)
            }
        }
    }
}

private struct MainView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        if !state.protectionAcknowledged {
            OnboardingFlow {
                state.finishOnboarding()
            }
        } else {
            TabView(selection: $state.selectedTab) {
                ConversationListView()
                    .tabItem { Label("Chats", systemImage: "bubble.left.and.bubble.right.fill") }
                    .tag(MainTab.chats)

                NavigationStack {
                    SecurityHomeView()
                }
                .tabItem { Label("Security", systemImage: "lock.shield.fill") }
                .tag(MainTab.security)
            }
            // A call tucked away to use the rest of the app: a bar across the
            // top of every screen, and their picture if they have a camera on.
            .safeAreaInset(edge: .top, spacing: 0) {
                if let call = state.activeCall, state.isCallMinimized {
                    MinimizedCallBar(call: call, contactName: callName(call.fingerprint))
                        .transition(.move(edge: .top).combined(with: .opacity))
                }
            }
            .overlay {
                MinimizedCallVideo()
            }
            .animation(.easeInOut(duration: 0.25), value: state.isCallMinimized)
            .overlay(alignment: .top) {
                NoticeBanner(text: state.notice) { state.notice = nil }
            }
            .task {
                Notifier.shared.requestAuthorizationIfNeeded()
            }
            .sheet(
                isPresented: $state.showingNewContact,
                onDismiss: { state.newContactScreenClosed() }
            ) {
                NewContactView().environmentObject(state)
            }
            // One presentation for everything about a call, disclosure
            // included. A sheet for the disclosure followed by a cover for the
            // call meant dismissing one and presenting the other in the same
            // moment, which UIKit can refuse — leaving a call with no screen.
            .fullScreenCover(
                isPresented: Binding(
                    get: {
                        (state.activeCall != nil && !state.isCallMinimized) || state.pendingDisclosure != nil
                    },
                    set: { _ in }
                )
            ) {
                CallContainer().environmentObject(state)
            }
            .alert(
                "Something went wrong",
                isPresented: Binding(
                    get: { state.lastError != nil },
                    set: { if !$0 { state.lastError = nil } }
                )
            ) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(state.lastError ?? "")
            }
            // A `void://` link tapped in Messages, Mail or anywhere else.
            .onOpenURL { url in
                state.openInvite(url.absoluteString)
                state.showingNewContact = true
            }
            .onChange(of: scenePhase) { phase in
                switch phase {
                case .background: state.enteredBackground()
                case .active: state.becameActive()
                default: break
                }
            }
        }
    }

    private func callName(_ fingerprint: Data) -> String {
        let name = state.conversations.first { $0.id == fingerprint }?.name ?? ""
        return name.isEmpty ? "Unnamed contact" : name
    }
}

/// The disclosure, the incoming-call screen, and the ringing and in-call
/// screen, one at a time. The disclosure comes first, in either direction.
private struct CallContainer: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        Group {
            if let pending = state.pendingDisclosure {
                CallDisclosureView(
                    contactName: disclosureName(pending.fingerprint),
                    isAnswering: pending.isAnswering,
                    isVideo: pending.isVideo,
                    onContinue: { state.confirmDisclosure() },
                    onCancel: { state.cancelDisclosure() }
                )
            } else if let call = state.activeCall {
                if call.phase == .incoming {
                    IncomingCallView(
                        contactName: name(call.fingerprint),
                        fingerprint: call.fingerprint,
                        isVideo: call.video,
                        isGroup: call.group,
                        isVerified: trust(call.fingerprint) == .verified,
                        onAnswer: { state.requestAnswer() },
                        onDecline: { state.hangUp() }
                    )
                } else {
                    CallView(
                        call: call,
                        contactName: name(call.fingerprint),
                        isMuted: $state.isMuted,
                        onHangUp: { state.hangUp() }
                    )
                }
            }
        }
        .animation(.easeInOut(duration: 0.25), value: state.activeCall?.phase)
    }

    private func disclosureName(_ fingerprint: Data) -> String {
        let name = state.conversations.first { $0.id == fingerprint }?.name ?? ""
        return name.isEmpty ? "them" : name
    }

    private func name(_ fingerprint: Data?) -> String {
        let name = state.conversations.first { $0.id == fingerprint }?.name ?? ""
        return name.isEmpty ? "Unnamed contact" : name
    }

    private func trust(_ fingerprint: Data) -> TrustState {
        state.conversations.first { $0.id == fingerprint }?.trust ?? .unverified
    }
}

/// A short line at the top of the screen that goes away on its own.
private struct NoticeBanner: View {
    let text: String?
    var onDismiss: () -> Void

    var body: some View {
        Group {
            if let text {
                HStack(spacing: 10) {
                    Image(systemName: "bell.fill")
                        .font(.footnote)
                        .foregroundStyle(Theme.accent)
                    Text(text)
                        .font(.subheadline.weight(.medium))
                        .multilineTextAlignment(.leading)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 11)
                .background(.regularMaterial, in: Capsule())
                .shadow(color: .black.opacity(0.12), radius: 10, y: 4)
                .padding(.top, 8)
                .padding(.horizontal, 16)
                // Taps go through to whatever is underneath: the line goes on
                // its own, and must never stand between a thumb and a button.
                .allowsHitTesting(false)
                .transition(.move(edge: .top).combined(with: .opacity))
                .accessibilityAddTraits(.isStaticText)
                .accessibilityIdentifier("noticeBanner")
            }
        }
        .animation(.spring(response: 0.35, dampingFraction: 0.8), value: text)
    }
}

/// Adding a contact (FR-DISC-01), both ways round: show my code to someone,
/// or scan or paste theirs. Each invitation is for one person and is one QR
/// code (D-027).
private struct NewContactView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss

    private enum Mode: Hashable {
        case showCode
        case scan
    }

    @State private var mode: Mode = .showCode
    @State private var contactLabel = ""
    @State private var pastedLink = ""
    @State private var showingScanner = false
    @State private var confirmName = ""
    @State private var confirmMessage = ""

    var body: some View {
        NavigationStack {
            // Ticks once a second, so what the screen says while waiting can
            // change the longer it waits.
            TimelineView(.periodic(from: .now, by: 1)) { timeline in
                Form {
                    if let connecting = state.connecting {
                        connectingSection(connecting)
                    } else {
                        Section {
                            Picker("How", selection: $mode) {
                                Text("Show my code").tag(Mode.showCode)
                                Text("Scan or paste").tag(Mode.scan)
                            }
                            .pickerStyle(.segmented)
                        } footer: {
                            Text("Only one of you needs to do this: one shows a code, the other scans it.")
                        }
                        .listRowBackground(Color.clear)

                        switch mode {
                        case .showCode: showCode
                        case .scan: scanOrPaste(now: timeline.date)
                        }
                    }
                }
            }
            .navigationTitle("Add a contact")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
            .sheet(isPresented: $showingScanner) {
                InviteScanSheet { link in state.openInvite(link) }
            }
            .onAppear {
                // Opened from a tapped link, or brought back by an invitation
                // that arrived: show its progress, not my code.
                if state.openedInvite != nil { mode = .scan }
                // Adding someone takes a minute or two of both phones staying
                // awake: the code being parked, their reply being collected.
                // A screen that locks itself in the middle pauses all of it.
                UIApplication.shared.isIdleTimerDisabled = true
            }
            .onDisappear { UIApplication.shared.isIdleTimerDisabled = false }
            .onChange(of: state.openedInvite) { opened in
                guard let opened else { return }
                mode = .scan
                if case .ready(let inviterName, _) = opened.stage, confirmName.isEmpty {
                    confirmName = inviterName
                }
            }
        }
    }

    // MARK: Connecting

    @ViewBuilder private func connectingSection(_ connection: ConnectingContact) -> some View {
        Section {
            VStack(spacing: 14) {
                if connection.confirmed {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 52))
                        .foregroundStyle(Theme.verified)
                    Text("Connected with \(connection.name)")
                        .font(.title3.weight(.semibold))
                        .multilineTextAlignment(.center)
                    Text("You can message each other now.")
                        .foregroundStyle(.secondary)
                } else if let remaining = connection.remaining, remaining > 0 {
                    ProgressView(
                        value: Double(max(0, connection.total - remaining)),
                        total: Double(max(1, connection.total)))
                    Text(
                        "Sending your reply to \(connection.name) — about \(max(2, remaining * 2)) seconds. "
                            + "Keep Void open until it's done."
                    )
                    .multilineTextAlignment(.center)
                } else {
                    ProgressView()
                    Text(
                        "Sent. Waiting for \(connection.name)'s phone to pick it up — keep Void open on "
                            + "both phones. This usually takes under a minute."
                    )
                    .multilineTextAlignment(.center)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 18)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("connectingStatus")
        }
        Section {
            Button {
                state.openConnected(connection.fingerprint)
            } label: {
                Label("Open chat", systemImage: "bubble.left.fill")
            }
            .accessibilityIdentifier("openConnectedChat")
            if connection.confirmed {
                Button("Done") {
                    state.dismissConnecting()
                    dismiss()
                }
                .accessibilityIdentifier("connectedDone")
            } else {
                Button("Add someone else") { state.stopShowingConnection() }
            }
        } footer: {
            if !connection.confirmed {
                Text("You can close this; Void tells you when it's done, as long as it stays open.")
            }
        }
    }

    // MARK: Show my code

    @ViewBuilder private var showCode: some View {
        if let invite = state.shownInvite {
            Section {
                VStack(spacing: 16) {
                    QRCodeImage(content: invite.link)
                        .padding(10)
                        .background(RoundedRectangle(cornerRadius: 22, style: .continuous).fill(.white))
                        .frame(maxWidth: 360)
                        .aspectRatio(1, contentMode: .fit)
                        .shadow(color: Theme.accent.opacity(0.25), radius: 18, y: 8)
                        .modifier(FullBrightness())
                        .accessibilityIdentifier("inviteQRCode")
                    HStack(spacing: 8) {
                        if invite.joinedName != nil {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.verified)
                        } else if invite.uploadRemaining != 0 && !invite.expired {
                            ProgressView().controlSize(.small)
                        } else if !invite.expired {
                            Image(systemName: "dot.radiowaves.left.and.right").foregroundStyle(Theme.accent)
                        }
                        Text(status(of: invite))
                            .font(.subheadline)
                            .foregroundStyle(invite.joinedName == nil ? .secondary : .primary)
                            .multilineTextAlignment(.center)
                            .accessibilityIdentifier("inviteStatus")
                    }
                    // The link goes out only once the invitation is on the
                    // relay. Sending it sooner meant switching to another app
                    // mid-upload, iOS suspending this one, and the other
                    // person waiting for an invitation that never finished
                    // arriving.
                    let ready = invite.uploadRemaining == 0 && !invite.expired
                    HStack(spacing: 10) {
                        ShareLink(item: shareText(invite.link)) {
                            Label("Share link", systemImage: "square.and.arrow.up")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("shareInviteButton")
                        Button {
                            UIPasteboard.general.string = invite.link
                        } label: {
                            Label("Copy", systemImage: "doc.on.doc")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                    .controlSize(.large)
                    .disabled(!ready || invite.joinedName != nil)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .listRowBackground(Color.clear)
            } footer: {
                Text("One code is for one person, and it works for 24 hours. Anyone who has it can use it, so send the link only to them.")
            }

            Section {
                if let fingerprint = invite.joinedFingerprint {
                    Button("Open chat") { state.openConnected(fingerprint) }
                        .accessibilityIdentifier("openJoinedChat")
                    Button("Done") { dismiss() }
                } else if invite.joinedName != nil {
                    Button("Done") { dismiss() }
                } else {
                    Button("Make a code for someone else") {
                        contactLabel = ""
                        state.dismissShownInvite()
                    }
                    Button("Cancel this invitation", role: .destructive) {
                        state.cancelShownInvite()
                    }
                }
            }
        } else {
            Section {
                TextField("Their name (optional)", text: $contactLabel)
            } header: {
                Text("Who's this for?")
            } footer: {
                Text("Only you see this. They'll appear under this name when they connect.")
            }

            Section {
                TextField("Your name (optional)", text: $state.inviteName)
            } header: {
                Text("Your name on invitations")
            } footer: {
                Text("Shown to whoever opens your invitation, so they know it's from you. Anyone can type any name, which is why you compare security codes.")
            }

            Section {
                Button {
                    state.createInvite(for: contactLabel)
                } label: {
                    Label("Create a code", systemImage: "qrcode")
                }
                .buttonStyle(PrimaryButtonStyle())
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())
                .accessibilityIdentifier("createInviteButton")
            }
        }
    }

    /// What "Share link" sends: the link, and what to do with it, since a
    /// messaging app may not make a `void://` link tappable. Pasting the whole
    /// message into Void works too: it finds the link inside.
    private func shareText(_ link: String) -> String {
        "Add me on Void: \(link)\n\nIf the link doesn't open, copy this message, open Void, tap the "
            + "new-chat button, choose \"Scan or paste\" and paste it."
    }

    private func status(of invite: ShownInvite) -> String {
        let who = invite.contactLabel.isEmpty ? "them" : invite.contactLabel
        if let joined = invite.joinedName {
            return "\(joined) joined. You can message them now."
        }
        if invite.expired {
            return "This code expired. Make a new one."
        }
        switch invite.uploadRemaining {
        case .none:
            return "Getting it ready…"
        case .some(0):
            return "Ready. Show this code to \(who), or send them the link. "
                + "Keep Void open until they've joined — it takes about a minute after they scan."
        case .some(let remaining):
            if state.isOffline {
                return "Waiting for the network. The code will work once Void is online."
            }
            // One record leaves per one-second slot; over Tor a slot is
            // sometimes missed, so allow two.
            let seconds = max(2, remaining * 2)
            return "Getting it ready — about \(seconds) seconds. Keep Void open until then. "
                + "They can scan it now and wait; the link can be sent once it's ready."
        }
    }

    // MARK: Scan or paste

    @ViewBuilder private func scanOrPaste(now: Date) -> some View {
        if let opened = state.openedInvite {
            switch opened.stage {
            case .fetching:
                let waited = now.timeIntervalSince(opened.openedAt)
                Section {
                    HStack(spacing: 12) {
                        ProgressView()
                        Text(waited < 90 ? "Getting their invitation…" : "Still waiting for their invitation…")
                            .accessibilityIdentifier("fetchingStatus")
                    }
                    Button("Cancel", role: .cancel) { state.cancelOpenedInvite() }
                } footer: {
                    if waited < 90 {
                        Text("This finishes about a minute after their code says Ready. Keep Void open.")
                    } else {
                        Text(
                            "Look at their screen: their code is only ready once it says Ready, and only "
                                + "while Void is open on their phone. This finishes by itself as soon as it is "
                                + "— keep Void open here too. If they cancelled that code, ask for a new one."
                        )
                    }
                }
            case .ready(let inviterName, let fingerprint):
                Section {
                    TextField("Their name", text: $confirmName)
                    TextField("First message (optional)", text: $confirmMessage, axis: .vertical)
                        .lineLimit(1...4)
                } header: {
                    Text(inviterName.isEmpty ? "Connect with this person?" : "Connect with \(inviterName)?")
                } footer: {
                    Text(
                        "Their security code is \(VoidCore.fingerprintWords(for: fingerprint)). Compare it with them in person to be sure it's really them."
                    )
                }
                Section {
                    Button {
                        state.confirmOpenedInvite(name: confirmName, firstMessage: confirmMessage)
                    } label: {
                        Label("Connect", systemImage: "person.crop.circle.badge.plus")
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                    .accessibilityIdentifier("confirmInviteButton")
                }
                Section {
                    Button("Cancel", role: .cancel) {
                        confirmName = ""
                        confirmMessage = ""
                        state.cancelOpenedInvite()
                    }
                }
            case .alreadyConnected(let name, let fingerprint):
                Section {
                    Label(
                        "You're already connected with \(name.isEmpty ? "this person" : name).",
                        systemImage: "checkmark.circle.fill"
                    )
                    .accessibilityIdentifier("alreadyConnectedStatus")
                    Button("Open chat") { state.openConnected(fingerprint) }
                }
                Section {
                    Button("Connect again") {
                        state.confirmOpenedInvite(name: "", firstMessage: "", again: true)
                    }
                    Button("Cancel", role: .cancel) { state.cancelOpenedInvite() }
                } footer: {
                    Text(
                        "Connect again only if \(name.isEmpty ? "they" : name) can't see you in their Void — "
                            + "for example, after reinstalling it. Your messages stay as they are."
                    )
                }
            case .failed(let message):
                Section {
                    Text(message)
                    Button("Try another invitation") {
                        state.cancelOpenedInvite()
                    }
                }
            }
        } else {
            Section {
                Button {
                    showingScanner = true
                } label: {
                    Label("Scan their code", systemImage: "qrcode.viewfinder")
                }
                .buttonStyle(PrimaryButtonStyle())
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())
                .accessibilityIdentifier("scanCodeButton")
            }
            Section {
                PasteButton(payloadType: String.self) { strings in
                    guard let text = strings.first else { return }
                    Task { @MainActor in state.openInvite(text) }
                }
                .accessibilityIdentifier("pasteInviteButton")
                TextField("void://…", text: $pastedLink)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.callout.monospaced())
                    .accessibilityIdentifier("pasteLinkField")
                Button("Open") {
                    state.openInvite(pastedLink)
                    pastedLink = ""
                }
                .disabled(pastedLink.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                .accessibilityIdentifier("openLinkButton")
            } header: {
                Text("Or paste their link")
            } footer: {
                Text("The whole message they sent is fine; Void finds the link in it. Keep Void open while it connects.")
            }
        }
    }
}
