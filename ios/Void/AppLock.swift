//  AppLock.swift
//
//  Locking Void again, the PIN and the duress PIN, the recovery file, and the
//  blocked list (D-047).
//
//  - **Face ID again on return.** Launch already asks for Face ID or the
//    passcode, to release the database key (`KeyVault`). Coming back after the
//    chosen time away asks again — the same check, through LocalAuthentication.
//  - **A PIN, and a duress PIN.** With a PIN set, Void asks for it instead —
//    at launch after the Face ID check, and on return. The duress PIN is typed
//    into the same box; it destroys the key and the database (D-017) and Void
//    opens empty, as if just installed. Both are checked in the core, which
//    keeps only Argon2id hashes, and take the same second either way.
//  - **The recovery file**, made here and restored at first launch.

import LocalAuthentication
import SwiftUI
import UniformTypeIdentifiers

// MARK: - When Void locks again

enum RelockAfter: Int, CaseIterable, Identifiable {
    case immediately = 0
    case oneMinute = 60
    case fiveMinutes = 300
    case fifteenMinutes = 900
    case oneHour = 3600
    /// Only at launch, as before D-047.
    case launchOnly = -1

    static let storageKey = "relockAfter"
    static let `default`: RelockAfter = .fiveMinutes

    var id: Int { rawValue }

    var label: String {
        switch self {
        case .immediately: return "Immediately"
        case .oneMinute: return "After 1 minute"
        case .fiveMinutes: return "After 5 minutes"
        case .fifteenMinutes: return "After 15 minutes"
        case .oneHour: return "After 1 hour"
        case .launchOnly: return "Only when Void starts"
        }
    }

    /// Whether leaving Void for `away` seconds locks it.
    func locks(after away: TimeInterval) -> Bool {
        self != .launchOnly && away >= TimeInterval(rawValue)
    }
}

/// Whether this phone can ask for Face ID, Touch ID or its passcode. Not on a
/// phone with no passcode set, nor in the Simulator.
func deviceCanAuthenticate() -> Bool {
    var error: NSError?
    return LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
}

// MARK: - The lock screen

/// Shows the lock screen while Void is locked.
struct LockGate: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        if state.isLocked {
            LockScreen()
                .transition(.opacity)
        }
    }
}

struct LockScreen: View {
    @EnvironmentObject var state: AppState
    @State private var pin = ""
    @State private var checking = false
    @State private var wrong = false
    @FocusState private var focused: Bool

    var body: some View {
        ZStack {
            Theme.heroBackground.ignoresSafeArea()
            VStack(spacing: 22) {
                VoidMark(size: 84)
                Text("Void is locked")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(Theme.heroText)
                if state.pinState.hasPin {
                    pinEntry
                } else {
                    Button("Unlock") {
                        Task { await state.unlockWithDevice() }
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .frame(maxWidth: 220)
                    .accessibilityIdentifier("unlockButton")
                }
            }
            .padding(32)
        }
        .task {
            if !state.pinState.hasPin {
                await state.unlockWithDevice()
            } else {
                focused = true
            }
        }
    }

    private var pinEntry: some View {
        VStack(spacing: 14) {
            SecureField("PIN", text: $pin)
                .keyboardType(.numberPad)
                .textContentType(.oneTimeCode)
                .multilineTextAlignment(.center)
                .font(.title2.monospaced())
                .padding(.vertical, 12)
                .background(RoundedRectangle(cornerRadius: 14).fill(.white.opacity(0.12)))
                .foregroundStyle(Theme.heroText)
                .focused($focused)
                .frame(maxWidth: 240)
                .disabled(checking)
                .accessibilityIdentifier("lockPinField")
                .onSubmit(submit)
            Text(wrong ? "That's not your PIN." : " ")
                .font(.footnote)
                .foregroundStyle(Theme.warning)
                .accessibilityHidden(!wrong)
            Button(action: submit) {
                if checking {
                    ProgressView().tint(.white)
                } else {
                    Text("Unlock")
                }
            }
            .buttonStyle(PrimaryButtonStyle())
            .frame(maxWidth: 220)
            .disabled(pin.count < 4 || checking)
            .accessibilityIdentifier("lockUnlockButton")
        }
    }

    private func submit() {
        guard pin.count >= 4, !checking else { return }
        checking = true
        wrong = false
        let entered = pin
        Task {
            let unlocked = await state.enterPin(entered)
            checking = false
            pin = ""
            wrong = !unlocked
            if !unlocked { focused = true }
        }
    }
}

// MARK: - Settings: locking and the PIN

struct AppLockSettingsView: View {
    @EnvironmentObject var state: AppState
    @AppStorage(RelockAfter.storageKey) private var relockAfter: RelockAfter = .default
    @State private var settingPin = false
    @State private var settingDuress = false
    @State private var confirmingRemove = false

    var body: some View {
        Form {
            Section {
                Picker("Lock again", selection: $relockAfter) {
                    ForEach(RelockAfter.allCases) { option in
                        Text(option.label).tag(option)
                    }
                }
                .accessibilityIdentifier("relockPicker")
            } footer: {
                Text(
                    deviceCanAuthenticate() || state.pinState.hasPin
                        ? "When you come back to Void after this long, it asks for "
                            + (state.pinState.hasPin ? "your PIN" : "Face ID or your passcode")
                            + " again. Shorter is safer if someone could pick up your phone while it's unlocked."
                        : "This phone has no passcode, so Void can't lock with Face ID. Set a passcode in "
                            + "Settings, or a PIN below."
                )
            }

            Section {
                if state.pinState.hasPin {
                    Button("Change PIN") { settingPin = true }
                    Button("Turn off PIN", role: .destructive) { confirmingRemove = true }
                } else {
                    Button("Set a PIN") { settingPin = true }
                        .accessibilityIdentifier("setPinButton")
                }
            } header: {
                Text("PIN")
            } footer: {
                Text(
                    "With a PIN, Void asks for it — instead of Face ID — whenever it locks. It is "
                        + "separate from your phone's passcode. Only a slow hash of it is kept, inside "
                        + "Void's encrypted storage."
                )
            }

            Section {
                if state.pinState.hasDuressPin {
                    Label("Duress PIN is set", systemImage: "checkmark.shield")
                    Button("Change duress PIN") { settingDuress = true }
                    Button("Remove duress PIN", role: .destructive) { settingDuress = true }
                } else {
                    Button("Set a duress PIN") { settingDuress = true }
                        .disabled(!state.pinState.hasPin)
                        .accessibilityIdentifier("setDuressPinButton")
                }
            } header: {
                Text("Duress PIN")
            } footer: {
                Text(
                    state.pinState.hasPin
                        ? "A second PIN that, typed at Void's lock screen, destroys everything on this "
                            + "phone instead of unlocking."
                        : "Set a PIN first: the duress PIN is typed where the PIN is."
                )
            }
        }
        .navigationTitle("App lock")
        .sheet(isPresented: $settingPin) {
            NavigationStack { PinSetupView(changingDuress: false) }.environmentObject(state)
        }
        .sheet(isPresented: $settingDuress) {
            NavigationStack { PinSetupView(changingDuress: true) }.environmentObject(state)
        }
        .confirmationDialog("Turn off the PIN?", isPresented: $confirmingRemove, titleVisibility: .visible) {
            Button("Turn off PIN and duress PIN", role: .destructive) { state.clearPin() }
        } message: {
            Text("Void will ask for Face ID or your passcode instead. A duress PIN goes with it.")
        }
    }
}

/// Set or change the PIN, or set, change or remove the duress PIN. Setting
/// either needs the PIN: the core keeps the two as one record of hashes.
struct PinSetupView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let changingDuress: Bool

    @State private var currentPin = ""
    @State private var newPin = ""
    @State private var repeatPin = ""
    @State private var duressPin = ""
    @State private var confirmPhrase = ""
    @State private var removeDuress = false
    @State private var working = false
    @State private var problem: String?

    private var needsCurrent: Bool { state.pinState.hasPin }

    private var phraseMatches: Bool {
        confirmPhrase.trimmingCharacters(in: .whitespacesAndNewlines)
            .caseInsensitiveCompare(VoidText.duressConfirmation) == .orderedSame
    }

    private var canSave: Bool {
        if working { return false }
        if needsCurrent && currentPin.count < 4 { return false }
        if changingDuress {
            return removeDuress || (duressPin.count >= 4 && phraseMatches)
        }
        return newPin.count >= 4 && newPin == repeatPin
    }

    var body: some View {
        Form {
            if needsCurrent {
                Section("Your PIN") {
                    SecureField("Current PIN", text: $currentPin)
                        .keyboardType(.numberPad)
                        .accessibilityIdentifier("currentPinField")
                }
            }
            if changingDuress {
                Section {
                    Text(VoidText.duressDisclosure)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                } header: {
                    Text("Read this first")
                }
                if state.pinState.hasDuressPin {
                    Section {
                        Toggle("Remove the duress PIN", isOn: $removeDuress)
                    }
                }
                if !removeDuress {
                    Section {
                        SecureField("Duress PIN", text: $duressPin)
                            .keyboardType(.numberPad)
                            .accessibilityIdentifier("duressPinField")
                    } header: {
                        Text("Duress PIN")
                    } footer: {
                        Text(
                            "Different from your PIN, and memorable enough to type under pressure. "
                                + "Typed at Void's lock screen, it destroys the key that protects "
                                + "everything here in under a second, and Void opens empty. It can't "
                                + "be undone, by you or by us."
                        )
                    }
                    Section {
                        // FR-UI-04: typing, not tapping.
                        Text("Type: \(VoidText.duressConfirmation)")
                            .font(.footnote.monospaced())
                            .foregroundStyle(.secondary)
                        TextField("Confirmation phrase", text: $confirmPhrase)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .accessibilityIdentifier("duressPhraseField")
                    } header: {
                        Text("Confirm")
                    }
                }
            } else {
                Section {
                    SecureField("New PIN", text: $newPin)
                        .keyboardType(.numberPad)
                        .accessibilityIdentifier("newPinField")
                    SecureField("New PIN again", text: $repeatPin)
                        .keyboardType(.numberPad)
                        .accessibilityIdentifier("repeatPinField")
                } footer: {
                    Text(
                        "At least four digits; six or more is better. "
                            + (state.pinState.hasDuressPin
                                ? "Changing it removes your duress PIN; set it again after."
                                : "")
                    )
                }
            }
            if let problem {
                Section {
                    Text(problem).foregroundStyle(Theme.warning)
                }
            }
            Section {
                Button(action: save) {
                    if working {
                        ProgressView()
                    } else {
                        Text(changingDuress ? (removeDuress ? "Remove duress PIN" : "Set duress PIN") : "Save PIN")
                    }
                }
                .disabled(!canSave)
                .accessibilityIdentifier("savePinButton")
            }
        }
        .navigationTitle(changingDuress ? "Duress PIN" : (needsCurrent ? "Change PIN" : "Set a PIN"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
        }
    }

    private func save() {
        working = true
        problem = nil
        Task {
            defer { working = false }
            if needsCurrent {
                // A duress PIN typed here as the "current PIN" must not wipe
                // anything: only the real PIN goes on.
                guard await state.checkPin(currentPin) == .unlock else {
                    problem = "That's not your PIN."
                    return
                }
            }
            let ok: Bool
            if changingDuress {
                ok = await state.setPin(currentPin, duress: removeDuress ? nil : duressPin)
            } else {
                ok = await state.setPin(newPin, duress: nil)
            }
            if ok {
                dismiss()
            } else {
                problem = "The duress PIN must be different from your PIN."
            }
        }
    }
}

// MARK: - The recovery file (FR-REC-01 … FR-REC-04)

struct RecoveryFileView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var repeated = ""
    @State private var includeMessages = true
    @State private var readWarning = false
    @State private var working = false
    @State private var file: SharedFile?

    private struct SharedFile: Identifiable {
        let url: URL
        var id: URL { url }
    }

    private var strongEnough: Bool { passphrase.count >= 12 }

    var body: some View {
        Form {
            Section {
                Text(
                    "A recovery file holds your identity — your security code — your contacts and "
                        + "settings, and if you choose your messages, sealed with a passphrase. On a new "
                        + "phone, restore it when Void first opens; then reconnect with each contact by "
                        + "a new invitation. Your security code stays the same, so verifications still hold."
                )
                .font(.subheadline)
            }
            Section {
                SecureField("Passphrase", text: $passphrase)
                    .textContentType(.newPassword)
                    .accessibilityIdentifier("recoveryPassphraseField")
                SecureField("Passphrase again", text: $repeated)
                    .textContentType(.newPassword)
                    .accessibilityIdentifier("recoveryRepeatField")
                Toggle("Include messages", isOn: $includeMessages)
            } header: {
                Text("Passphrase")
            } footer: {
                Text(
                    "At least 12 characters. Several unrelated words are easy to remember and hard to "
                        + "guess. Nobody can recover a forgotten one — not you, not us."
                )
            }
            Section {
                Text(VoidText.exportStorageWarning)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                Toggle("I understand where this file can be read", isOn: $readWarning)
                    .accessibilityIdentifier("recoveryWarningToggle")
            } header: {
                Text("Before you save it")
            }
            Section {
                Button {
                    make()
                } label: {
                    if working {
                        HStack {
                            ProgressView()
                            Text("Sealing — a few seconds")
                        }
                    } else {
                        Text("Make recovery file")
                    }
                }
                .disabled(!strongEnough || passphrase != repeated || !readWarning || working)
                .accessibilityIdentifier("makeRecoveryFileButton")
            }
        }
        .navigationTitle("Recovery file")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $file, onDismiss: {
            if let url = file?.url { TempFiles.remove(url) }
        }) { shared in
            ShareSheet(items: [shared.url])
        }
    }

    private func make() {
        working = true
        Task {
            let url = await state.makeRecoveryFile(passphrase: passphrase, includeMessages: includeMessages)
            working = false
            if let url {
                passphrase = ""
                repeated = ""
                file = SharedFile(url: url)
            }
        }
    }
}

/// UIKit's share sheet, for the recovery file.
struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

/// Restore a recovery file, at first launch.
struct RestoreFromFileView: View {
    @Environment(\.dismiss) private var dismiss
    var onRestore: (Data, String) async -> String?

    @State private var picking = false
    @State private var archive: Data?
    @State private var fileName = ""
    @State private var passphrase = ""
    @State private var working = false
    @State private var problem: String?

    var body: some View {
        Form {
            Section {
                Text(
                    "Restoring brings back your identity, contacts and settings, and your messages if "
                        + "the file has them. It replaces this new, empty Void. Each contact appears as "
                        + "waiting to reconnect: send them a new invitation, or scan theirs."
                )
                .font(.subheadline)
            }
            Section {
                Button(archive == nil ? "Choose the file" : "Chosen: \(fileName)") { picking = true }
                SecureField("Passphrase", text: $passphrase)
                    .textContentType(.password)
            }
            if let problem {
                Section { Text(problem).foregroundStyle(Theme.warning) }
            }
            Section {
                Button {
                    restore()
                } label: {
                    if working {
                        HStack {
                            ProgressView()
                            Text("Opening — a few seconds")
                        }
                    } else {
                        Text("Restore")
                    }
                }
                .disabled(archive == nil || passphrase.isEmpty || working)
            }
        }
        .navigationTitle("Restore")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data]) { result in
            guard case .success(let url) = result else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            archive = try? Data(contentsOf: url)
            fileName = url.lastPathComponent
            if archive == nil { problem = "That file couldn't be read." }
        }
    }

    private func restore() {
        guard let archive else { return }
        working = true
        problem = nil
        Task {
            let failure = await onRestore(archive, passphrase)
            working = false
            if let failure {
                problem = failure
            } else {
                dismiss()
            }
        }
    }
}

// MARK: - Blocked people

struct BlockedContactsView: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        List {
            if state.blockedContacts.isEmpty {
                Text("Nobody. Block someone from their contact details, in the conversation.")
                    .foregroundStyle(.secondary)
            }
            ForEach(state.blockedContacts) { blocked in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(blocked.name.isEmpty ? "Unnamed contact" : blocked.name)
                        Text("Blocked \(blocked.blockedAt.formatted(date: .abbreviated, time: .omitted))")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Unblock") { state.unblock(blocked.fingerprint) }
                        .buttonStyle(.bordered)
                }
            }
        }
        .navigationTitle("Blocked")
        .task { await state.refreshBlocked() }
    }
}
