//  SecuritySettingsViews.swift
//
//  The screens where PRD non-negotiable #8 applies: "No dark patterns on
//  security choices. Push, retention, and duress settings are presented
//  honestly, with the costs of each option stated."
//
//  That principle has concrete consequences, and each is marked where it shows
//  up below:
//
//  - FR-UI-06: the push on/off choice has equal visual weight. No prominent
//    "Enable" and greyed-out "Not now".
//  - FR-STOR-04: retention options are ordered shortest first, so the most
//    protective option is where the thumb lands.
//  - FR-UI-04: duress setup requires typing a confirmation phrase.
//  - Every option states its cost, not just its benefit.

import PhotosUI
import SwiftUI
import UserNotifications

// MARK: - Notifications (FR-NOTIF-04, FR-UI-06)

struct NotificationSettingsView: View {
    @Binding var pushEnabled: Bool
    @Binding var detail: NotificationDetail

    /// FR-UI-06 in one place: both options are the same control, the same size,
    /// the same colour, and each states what it costs. Neither is preselected
    /// visually — `pushEnabled` starts false per FR-NOTIF-04, but the UI does
    /// not nudge.
    var body: some View {
        Form {
            Section {
                choiceRow(
                    title: "Notifications off",
                    detail: "Messages arrive only when you open Void. Nothing tells Apple that "
                        + "your phone received anything.",
                    cost: "You will not know a message arrived until you look.",
                    selected: !pushEnabled
                ) { pushEnabled = false }

                choiceRow(
                    title: "Notifications on",
                    detail: "Void's server pings your phone when something is waiting. The ping "
                        + "carries no sender, no preview, and nothing about the message.",
                    cost: "Apple can see that your phone was pinged, and when. Over months that "
                        + "is a pattern, and it is available to anyone who can compel Apple.",
                    selected: pushEnabled
                ) { pushEnabled = true }
            } header: {
                Text("Notifications")
            } footer: {
                Text(
                    "There is no right answer here. If you are worried about a government "
                        + "asking Apple about your phone, leave this off. Otherwise, on is "
                        + "reasonable."
                )
            }

            if pushEnabled {
                Section {
                    Picker("On the lock screen", selection: $detail) {
                        // Ordered least-revealing first, same principle as
                        // retention.
                        Text("\"Message received\"").tag(NotificationDetail.generic)
                        Text("Who it's from").tag(NotificationDetail.senderName)
                        Text("A preview").tag(NotificationDetail.preview)
                    }
                    .pickerStyle(.inline)
                } header: {
                    Text("What the notification says")
                } footer: {
                    Text(
                        "Whatever you pick here is visible to anyone holding your phone, "
                            + "without unlocking it."
                    )
                }
            }
        }
        .navigationTitle("Notifications")
    }

    /// Both choices render through this, so they cannot diverge in weight.
    private func choiceRow(
        title: String,
        detail: String,
        cost: String,
        selected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                    .foregroundStyle(selected ? Color.accentColor : Color.secondary)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 6) {
                    Text(title).font(.headline)
                    Text(detail)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Label(cost, systemImage: "exclamationmark.circle")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.vertical, 6)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? [.isSelected] : [])
    }
}

enum NotificationDetail: Hashable {
    case generic, senderName, preview
}

// MARK: - Retention (FR-STOR-04)

struct RetentionSettingsView: View {
    @Binding var policy: RetentionPolicy

    var body: some View {
        Form {
            Section {
                ForEach(RetentionPolicy.ordered, id: \.self) { option in
                    Button {
                        policy = option
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(option.label).font(.headline)
                                Text(option.consequence)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer()
                            if policy == option {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(Color.accentColor)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(policy == option ? [.isSelected] : [])
                .accessibilityIdentifier("retention-\(option.code)")
                }
            } header: {
                Text("Delete messages after")
            } footer: {
                Text(
                    "The strongest protection against someone forcing you to unlock your phone "
                        + "is not having the messages on it."
                )
            }

            Section {
                Text(
                    "Shortening this applies to messages you already have: any older than the new "
                        + "limit are deleted straight away. Lengthening it does not bring back "
                        + "messages that were already deleted, and does not extend ones that are "
                        + "already counting down. A chat's disappearing-messages timer, if shorter, "
                        + "still applies."
                )
                .font(.footnote)
                .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("Message history")
    }
}

// MARK: - Duress PIN (FR-STOR-02, FR-UI-04)

struct DuressSetupView: View {
    @State private var duressPin = ""
    @State private var confirmPhrase = ""
    @Environment(\.dismiss) private var dismiss

    var onConfirm: (String) -> Void

    private var phraseMatches: Bool {
        confirmPhrase.trimmingCharacters(in: .whitespacesAndNewlines)
            .caseInsensitiveCompare(VoidText.duressConfirmation) == .orderedSame
    }

    private var canConfirm: Bool {
        duressPin.count >= 4 && phraseMatches
    }

    var body: some View {
        Form {
            Section {
                // The disclosure PRD §7.4.1 requires "in those words or close
                // to them", fetched from the core so it is those words exactly.
                Text(VoidText.duressDisclosure)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            } header: {
                Text("Read this first")
            }

            Section {
                Text(
                    "A duress PIN looks like a normal PIN. Entering it at the lock screen "
                        + "destroys the key that protects everything on this phone, and shows "
                        + "an empty Void as if you had just installed it."
                )
                .font(.subheadline)
                Text(
                    "It takes less than half a second and cannot be stopped once started. "
                        + "There is no way to undo it and no way for us to recover anything."
                )
                .font(.subheadline)
                .foregroundStyle(.secondary)
            } header: {
                Text("What it does")
            }

            Section {
                SecureField("Duress PIN", text: $duressPin)
                    .keyboardType(.numberPad)
                    .textContentType(.oneTimeCode)
            } header: {
                Text("Choose a duress PIN")
            } footer: {
                Text(
                    "It must be different from your normal PIN, and memorable enough to enter "
                        + "under pressure."
                )
            }

            Section {
                // FR-UI-04: "requires the user to type a confirmation phrase
                // acknowledging that destruction is irreversible and that
                // nothing is hidden." Typing, not tapping — a tap is muscle
                // memory, typing is a decision.
                Text("Type: \(VoidText.duressConfirmation)")
                    .font(.footnote.monospaced())
                    .foregroundStyle(.secondary)
                TextField("Confirmation phrase", text: $confirmPhrase)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            } header: {
                Text("Confirm")
            }

            Section {
                Button(role: .destructive) {
                    onConfirm(duressPin)
                    dismiss()
                } label: {
                    Text("Set duress PIN").frame(maxWidth: .infinity)
                }
                .disabled(!canConfirm)
            }
        }
        .navigationTitle("Duress PIN")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - Key storage (NFR-COMP-02)

struct KeyStorageView: View {
    let backing: VaultBacking

    var body: some View {
        Form {
            Section {
                Label {
                    Text(backing.userDescription)
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(
                        systemName: backing.isHardwareBacked
                            ? "lock.shield.fill" : "exclamationmark.shield.fill"
                    )
                    .foregroundStyle(backing.isHardwareBacked ? Color.green : Color.orange)
                }
            } header: {
                Text("How your keys are protected")
            } footer: {
                // FR-ID-02a, made user-facing. The honest claim is "not
                // extractable from a locked device", not "never in memory".
                Text(
                    "Your keys cannot be copied off a locked phone. While Void is unlocked and "
                        + "in use, they are in the phone's memory like any other app's data — "
                        + "which is why a phone taken while unlocked, or one with spyware on "
                        + "it, is outside what Void can protect."
                )
            }
        }
        .navigationTitle("Key storage")
    }
}

// MARK: - The Security tab

/// Everything about how this phone is protected, in one place: your own
/// security code, how your keys are held, how Void reaches the network, and —
/// FR-UI-05 — the "what Void does and does not protect" screen, reachable from
/// here and not only during onboarding.
struct SecurityHomeView: View {
    @EnvironmentObject var state: AppState
    @AppStorage(Appearance.storageKey) private var appearance: Appearance = .system
    @AppStorage(NotificationContent.storageKey) private var notificationContent: NotificationContent = .generic
    @AppStorage(RelockAfter.storageKey) private var relockAfter: RelockAfter = .default
    @ObservedObject private var pictures = ProfilePictures.shared
    @State private var profileItem: PhotosPickerItem?
    @State private var showingCamera = false
    @State private var takenPhoto: UIImage?

    private var hasPicture: Bool { pictures.images[state.ownFingerprint] != nil }

    var body: some View {
        List {
            profileSection

            Section {
                VStack(spacing: 14) {
                    VoidMark(size: 64)
                        .padding(.top, 10)
                    Text("Your security code")
                        .font(.headline)
                        .foregroundStyle(Theme.heroText)
                    Text(state.fingerprintWords)
                        .font(.callout.monospaced().weight(.medium))
                        .foregroundStyle(Theme.heroText.opacity(0.9))
                        .multilineTextAlignment(.center)
                        .textSelection(.enabled)
                        .accessibilityLabel(spelled(state.fingerprintWords))
                    Text("Read this to someone when you compare codes in person. It is yours alone.")
                        .font(.caption)
                        .foregroundStyle(Theme.heroText.opacity(0.65))
                        .multilineTextAlignment(.center)
                        .padding(.bottom, 12)
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 8)
                .listRowBackground(Theme.heroBackground)
            }

            Section {
                NavigationLink {
                    KeyStorageView(backing: state.backing)
                } label: {
                    row(
                        icon: state.backing.isHardwareBacked ? "lock.shield.fill" : "exclamationmark.shield.fill",
                        tint: state.backing.isHardwareBacked ? Theme.verified : Theme.warning,
                        title: "Key storage",
                        detail: state.backing.isHardwareBacked ? "Secure Enclave" : "Software only")
                }
                row(
                    icon: state.isOffline ? "network.slash" : "network",
                    tint: state.isOffline ? Theme.warning : Theme.verified,
                    title: "Connection",
                    detail: state.isOffline ? "Not connected — nothing is sent" : "Connected over Tor")
                    .accessibilityIdentifier("securityConnectionRow")
            } header: {
                Text("This phone")
            } footer: {
                Text("Void reaches the network only through Tor. If Tor is down, messages wait on this phone; there is no other way out.")
            }

            Section {
                NavigationLink {
                    AppLockSettingsView()
                } label: {
                    row(
                        icon: "lock.fill", tint: Theme.accent, title: "App lock",
                        detail: state.pinState.hasPin
                            ? (state.pinState.hasDuressPin ? "PIN and duress PIN" : "PIN")
                            : relockAfter.label)
                }
                .accessibilityIdentifier("appLockRow")
                NavigationLink {
                    RetentionSettingsView(
                        policy: Binding(get: { state.retention }, set: { state.setRetention($0) }))
                } label: {
                    row(
                        icon: "clock.arrow.circlepath", tint: Theme.accent, title: "Message history",
                        detail: state.retention == .forever
                            ? "Kept until you delete them" : "Kept for \(state.retention.label)")
                }
                .accessibilityIdentifier("messageHistoryRow")
                NavigationLink {
                    RecoveryFileView()
                } label: {
                    row(icon: "externaldrive.fill", tint: Theme.accent, title: "Recovery file", detail: nil)
                }
                .accessibilityIdentifier("recoveryFileRow")
                NavigationLink {
                    BlockedContactsView()
                } label: {
                    row(
                        icon: "hand.raised.fill", tint: Theme.warning, title: "Blocked",
                        detail: state.blockedContacts.isEmpty ? "Nobody" : "\(state.blockedContacts.count)")
                }
                .accessibilityIdentifier("blockedRow")
            } header: {
                Text("Protections")
            }

            Section {
                NavigationLink {
                    ProtectionScreen(onAcknowledge: nil)
                        .navigationTitle("What Void protects")
                        .navigationBarTitleDisplayMode(.inline)
                } label: {
                    row(
                        icon: "checkmark.shield", tint: Theme.accent,
                        title: "What Void protects, and what it doesn't", detail: nil)
                }
            }

            Section {
                Toggle(isOn: Binding(get: { state.readReceipts }, set: { state.setReadReceipts($0) })) {
                    row(icon: "checkmark.circle.fill", tint: Theme.accent, title: "Read receipts", detail: nil)
                }
                .accessibilityIdentifier("readReceiptsToggle")
                row(
                    icon: "eye.slash.fill", tint: Theme.verified, title: "Screenshots and recording",
                    detail: "Blocked")
                    .accessibilityIdentifier("screenShieldRow")
            } header: {
                Text("Privacy")
            } footer: {
                Text("With read receipts on, your contacts see when you've read their messages, and you see when they've read yours. Turn them off and neither happens; they still see that a message arrived. Screenshots and screen recordings of Void come out blank, and Void hides itself while the screen is being recorded or shared.")
            }

            Section {
                NavigationLink {
                    LocalNotificationSettings()
                } label: {
                    row(
                        icon: "bell.badge.fill", tint: Theme.accent, title: "Notifications",
                        detail: notificationContent.label)
                }
                .accessibilityIdentifier("notificationSettingsRow")
            }

            Section("Appearance") {
                Picker("Appearance", selection: $appearance) {
                    ForEach(Appearance.allCases) { option in
                        Text(option.label).tag(option)
                    }
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("appearancePicker")
            }

            Section("About") {
                LabeledContent("Protocol", value: "v\(VoidCore.protocolVersion)")
                LabeledContent("Record size", value: "\(VoidCore.recordSize) bytes")
                VStack(alignment: .leading, spacing: 4) {
                    Text("Protocol identifier")
                    Text(VoidCore.protocolIdentifier)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
        }
        .navigationTitle("Security")
        .onChange(of: profileItem) { item in
            guard let item else { return }
            profileItem = nil
            Task {
                guard let data = try? await item.loadTransferable(type: Data.self),
                    let image = UIImage(data: data)
                else {
                    state.lastError = "That photo couldn't be read."
                    return
                }
                state.setProfilePicture(image)
            }
        }
        .fullScreenCover(isPresented: $showingCamera, onDismiss: {
            if let photo = takenPhoto {
                takenPhoto = nil
                state.setProfilePicture(photo)
            }
        }) {
            CameraPicker(allowsVideo: false) { captured in
                if case .photo(let image) = captured { takenPhoto = image }
            }
            .ignoresSafeArea()
        }
    }

    /// The photo contacts see next to this user's name (D-042).
    private var profileSection: some View {
        Section {
            HStack(spacing: 16) {
                Avatar(
                    name: state.inviteName.isEmpty ? "Me" : state.inviteName,
                    fingerprint: state.ownFingerprint, size: 64
                )
                .overlay {
                    if state.updatingProfilePicture {
                        ProgressView()
                            .tint(.white)
                            .frame(width: 64, height: 64)
                            .background(Circle().fill(.black.opacity(0.45)))
                    }
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("Profile photo")
                        .font(.headline)
                    Text(
                        state.updatingProfilePicture
                            ? "Sending it to your contacts…"
                            : hasPicture
                                ? "Your contacts see this next to your name."
                                : "Add a photo your contacts see next to your name."
                    )
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("profilePhotoStatus")
                }
            }
            .padding(.vertical, 4)
            PhotosPicker(selection: $profileItem, matching: .images) {
                Label(hasPicture ? "Choose another photo" : "Choose a photo", systemImage: "photo")
            }
            .disabled(state.updatingProfilePicture)
            .accessibilityIdentifier("chooseProfilePhoto")
            if CameraPicker.isAvailable {
                Button {
                    showingCamera = true
                } label: {
                    Label("Take a photo", systemImage: "camera")
                }
                .disabled(state.updatingProfilePicture)
            }
            if hasPicture {
                Button(role: .destructive) {
                    state.removeProfilePicture()
                } label: {
                    Label("Remove photo", systemImage: "trash")
                }
                .disabled(state.updatingProfilePicture)
            }
            #if DEBUG
                // UI tests cannot drive the photo library; what is under test
                // is everything after it.
                if ProcessInfo.processInfo.arguments.contains("-uiTestsAttachmentFixture") {
                    Button("Use a test photo") {
                        let size = CGSize(width: 600, height: 600)
                        let image = UIGraphicsImageRenderer(size: size).image { context in
                            UIColor.systemTeal.setFill()
                            context.fill(CGRect(origin: .zero, size: size))
                            UIColor.white.setFill()
                            context.cgContext.fillEllipse(in: CGRect(x: 150, y: 150, width: 300, height: 300))
                        }
                        state.setProfilePicture(image)
                    }
                    .accessibilityIdentifier("useTestProfilePhoto")
                }
            #endif
        } header: {
            Text("Profile")
        } footer: {
            Text(
                "Your photo goes only to your contacts, encrypted like a message. The relay holds "
                    + "it sealed for up to a week; a contact who is away longer keeps your old one "
                    + "until you change it again."
            )
        }
    }

    private func row(icon: String, tint: Color, title: String, detail: String?) -> some View {
        HStack(spacing: 14) {
            Image(systemName: icon)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 32, height: 32)
                .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(tint))
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                if let detail {
                    Text(detail).font(.footnote).foregroundStyle(.secondary)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }

    /// Spelled letter by letter for VoiceOver, as the verification screen does.
    private func spelled(_ code: String) -> String {
        code.replacingOccurrences(of: "\n", with: ", ")
            .split(separator: "-")
            .map { $0.map(String.init).joined(separator: " ") }
            .joined(separator: ", then ")
    }
}

// MARK: - Notifications, as they are (FR-NOTIF-06)

/// Whether Void may notify, and what a notification says. These are local
/// notifications: Void makes them itself, so they can only come while it runs —
/// and the screen says that plainly rather than letting a user find out by
/// missing a message.
struct LocalNotificationSettings: View {
    @AppStorage(NotificationContent.storageKey) private var content: NotificationContent = .generic
    @State private var status: UNAuthorizationStatus = .notDetermined

    var body: some View {
        Form {
            Section {
                LabeledContent("Notifications", value: statusText)
                if status == .denied, let settings = URL(string: UIApplication.openSettingsURLString) {
                    Button("Allow in Settings") { UIApplication.shared.open(settings) }
                } else if status == .notDetermined {
                    Button("Allow notifications") {
                        Task {
                            _ = try? await UNUserNotificationCenter.current()
                                .requestAuthorization(options: [.alert, .sound])
                            await refresh()
                        }
                    }
                }
            } footer: {
                Text(
                    "When Void is closed, its relay asks Apple to tell your phone: \"New message\", "
                        + "or a call that rings like a phone call, on the lock screen too. Apple and the "
                        + "relay never learn who it is from or what it says; the relay does learn which "
                        + "mailboxes are this phone's, and Apple when your phone is woken. Who is "
                        + "calling shows once you open Void."
                )
            }

            Section {
                Picker("What a notification says", selection: $content) {
                    // Least revealing first, as with retention.
                    ForEach(NotificationContent.allCases) { option in
                        Text(option.label).tag(option)
                    }
                }
                .pickerStyle(.inline)
                .labelsHidden()
            } header: {
                Text("What a notification says")
            } footer: {
                Text(
                    "Whatever you pick here is shown to anyone holding your phone, without "
                        + "unlocking it, and kept by iOS until you clear it."
                )
            }
        }
        .navigationTitle("Notifications")
        .task { await refresh() }
    }

    private var statusText: String {
        switch status {
        case .authorized, .provisional, .ephemeral: return "Allowed"
        case .denied: return "Off in Settings"
        default: return "Not asked yet"
        }
    }

    private func refresh() async {
        status = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }
}
