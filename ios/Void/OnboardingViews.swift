//  OnboardingViews.swift
//
//  The two screens the PRD requires before a user can do anything:
//
//  - FR-UI-05: "an in-app 'What Void does and does not protect' screen, written
//    for a non-technical reader, reachable from settings and shown once during
//    onboarding."
//  - FR-REC-01: "during onboarding the user is told, in one screen they must
//    acknowledge, that losing the device means losing all messages and their
//    identity, unless they set up a recovery method."
//
//  Both are written to be read, not dismissed. That means: no wall of text, a
//  clear split between what is protected and what is not, and no "Got it"
//  button that appears before the user has plausibly reached the bottom.

import SwiftUI

// MARK: - What Void does and does not protect (FR-UI-05)

struct ProtectionScreen: View {
    var onAcknowledge: (() -> Void)?

    /// Derived from PRD §1 and §9.3. The negative list is first and is longer,
    /// which is deliberate: a user deciding whether Void is safe enough for
    /// their situation needs the limits more than the features.
    private let protects: [(String, String)] = [
        (
            "Nobody can read your messages",
            "Not us, not the servers that carry them, not anyone watching the network. "
                + "Only the person you are talking to."
        ),
        (
            "A future quantum computer still can't",
            "Someone recording your messages today cannot decrypt them later, even with "
                + "technology that does not exist yet."
        ),
        (
            "We never learn who you talk to",
            "There is no account, no phone number, no address book on any server. The "
                + "server that carries your messages sees only anonymous mailboxes: each "
                + "conversation's changes every day, and each is collected over a Tor "
                + "connection of its own, which makes them hard to link. Hard, not "
                + "impossible: a server watching closely when things arrive could still try."
        ),
        (
            "Your messages are deleted automatically",
            "After 30 days unless you choose otherwise in Security, under Message history — "
                + "and in any chat with disappearing messages on, as soon as its timer says."
        ),
    ]

    private let doesNotProtect: [(String, String)] = [
        (
            "A phone someone else controls",
            "If someone installs spyware on your phone, or takes it while it is unlocked, "
                + "they can read what you can read. No messaging app can prevent that."
        ),
        (
            "The fact that you use Void",
            "Void appears on your phone like any other app. Anyone who looks can see it "
                + "is installed. In some places, that alone attracts attention."
        ),
        (
            "What a notification shows",
            "When Void is closed, Apple's push service wakes your phone with \"New "
                + "message\" or a ringing call, and nothing more: no name, no text. Apple sees "
                + "when your phone is woken. A notification shows on your lock screen to anyone "
                + "holding the phone — choose what it says in Security."
        ),
        (
            "Someone watching both ends",
            "An adversary who can watch your internet connection and your contact's, over "
                + "a long time, may be able to tell you are talking. Void makes this "
                + "expensive. It does not make it impossible."
        ),
        (
            "Anything you tell someone else",
            "The person you message can screenshot it, repeat it, or hand over their phone."
        ),
    ]

    @State private var scrolledToEnd = false

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    hero

                    Text("What Void protects, and what it doesn't")
                        .font(.title.bold())
                        .fixedSize(horizontal: false, vertical: true)

                    Text(
                        "Please read this. It is the honest version, and it is short."
                    )
                    .font(.body)
                    .foregroundStyle(.secondary)

                    section(
                        title: "What Void protects",
                        symbol: "checkmark.shield.fill",
                        tint: Theme.verified,
                        bullet: "checkmark.circle.fill",
                        items: protects
                    )

                    section(
                        title: "What Void does not protect",
                        symbol: "exclamationmark.triangle.fill",
                        tint: Theme.warning,
                        bullet: "minus.circle.fill",
                        items: doesNotProtect
                    )

                    // A sentinel at the bottom: the acknowledge button only
                    // enables once this is on screen. Not a dark pattern in
                    // reverse — just refusing to let the safety screen be
                    // dismissed in under a second.
                    Color.clear
                        .frame(height: 1)
                        .onAppear { scrolledToEnd = true }
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 32)
            }

            if onAcknowledge != nil {
                Button(action: { onAcknowledge?() }) {
                    Text(scrolledToEnd ? "I've read this" : "Scroll to the end")
                }
                .buttonStyle(PrimaryButtonStyle(tint: scrolledToEnd ? Theme.accent : .secondary))
                .disabled(!scrolledToEnd)
                .padding(.horizontal, 20)
                .padding(.vertical, 14)
                .background(.bar)
                .animation(.easeInOut(duration: 0.2), value: scrolledToEnd)
            }
        }
        // FR-UI-05 and NFR-COMP-04: this screen must be usable with VoiceOver,
        // because a user who cannot see it is exactly as entitled to the
        // warnings as one who can.
        .accessibilityElement(children: .contain)
    }

    /// Void's mark on deep space: what the app is, before what it does.
    private var hero: some View {
        VStack(spacing: 14) {
            VoidMark(size: 78)
                .padding(.top, 26)
            Text("Void")
                .font(.system(size: 34, weight: .bold, design: .rounded))
                .foregroundStyle(Theme.heroText)
            Text("Messages, calls and files that go only where you send them — over Tor, end to end.")
                .font(.subheadline)
                .foregroundStyle(Theme.heroText.opacity(0.75))
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
                .padding(.bottom, 26)
        }
        .frame(maxWidth: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 28, style: .continuous)
                .fill(Theme.heroBackground))
        .padding(.top, 12)
        .accessibilityElement(children: .combine)
    }

    private func section(
        title: String,
        symbol: String,
        tint: Color,
        bullet: String,
        items: [(String, String)]
    ) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(title, systemImage: symbol)
                .font(.title3.bold())
                .foregroundStyle(tint)

            ForEach(items, id: \.0) { item in
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: bullet)
                        .foregroundStyle(tint)
                        .padding(.top, 2)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(item.0).font(.headline)
                        Text(item.1)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .accessibilityElement(children: .combine)
            }
        }
        .padding(18)
        .background(
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .fill(tint.opacity(0.07)))
    }
}

// MARK: - Device loss (FR-REC-01)

struct DeviceLossScreen: View {
    var onSetUpRecovery: () -> Void
    var onAcceptTheRisk: () -> Void
    var onRestore: (() -> Void)? = nil

    @State private var understood = false

    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            Spacer(minLength: 20)

            Image(systemName: "iphone.slash")
                .font(.system(size: 34, weight: .semibold))
                .foregroundStyle(Theme.warning)
                .frame(width: 76, height: 76)
                .background(Circle().fill(Theme.warning.opacity(0.14)))

            Text("If you lose this phone")
                .font(.largeTitle.bold())

            // Straight from the core, so it cannot drift from Android's copy.
            Text(VoidText.deviceLossWarning)
                .font(.body)
                .fixedSize(horizontal: false, vertical: true)

            Text(
                "This is not a limitation we can remove. Your keys never leave this device, "
                    + "which is the reason nobody else can read your messages — and the reason "
                    + "nobody, including us, can get them back for you."
            )
            .font(.subheadline)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)

            Toggle(isOn: $understood) {
                Text("I understand that losing this phone means losing my messages and my identity.")
                    .font(.subheadline)
            }
            .tint(Theme.accent)
            .padding(16)
            .background(RoundedRectangle(cornerRadius: 18).fill(Color(.secondarySystemBackground)))
            .padding(.top, 8)

            Spacer()

            VStack(spacing: 12) {
                Button(action: onSetUpRecovery) {
                    Text("Set up a recovery file")
                }
                .buttonStyle(PrimaryButtonStyle(tint: understood ? Theme.accent : .secondary))
                .disabled(!understood)

                // Both options are real choices and are presented as such.
                // Non-negotiable #8: no dark patterns on security choices. For
                // Persona A, "no recovery file" may be exactly right.
                Button(action: onAcceptTheRisk) {
                    Text("Continue without one")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                }
                .buttonStyle(.bordered)
                .tint(Theme.accent)
                .disabled(!understood)

                if let onRestore {
                    Button("I have a recovery file — restore it", action: onRestore)
                        .font(.subheadline)
                        .padding(.top, 4)
                        .accessibilityIdentifier("restoreRecoveryFileButton")
                }
            }
        }
        .padding(24)
    }
}

// MARK: - Onboarding flow

struct OnboardingFlow: View {
    enum Step {
        case protection
        case deviceLoss
        case done
    }

    @EnvironmentObject var state: AppState
    @State private var step: Step = .protection
    @State private var makingRecoveryFile = false
    @State private var restoring = false
    var onFinished: () -> Void

    var body: some View {
        Group {
            switch step {
            case .protection:
                ProtectionScreen { step = .deviceLoss }
                    .transition(.asymmetric(insertion: .opacity, removal: .move(edge: .leading)))
            case .deviceLoss:
                DeviceLossScreen(
                    onSetUpRecovery: { makingRecoveryFile = true },
                    onAcceptTheRisk: { step = .done },
                    onRestore: { restoring = true }
                )
                .transition(.move(edge: .trailing))
            case .done:
                Color.clear.onAppear(perform: onFinished)
            }
        }
        .animation(.easeInOut(duration: 0.3), value: step)
        // FR-REC-01's "set up a recovery method", here and now.
        .sheet(isPresented: $makingRecoveryFile, onDismiss: { step = .done }) {
            NavigationStack {
                RecoveryFileView()
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Done") { makingRecoveryFile = false }
                        }
                    }
            }
            .environmentObject(state)
        }
        .sheet(isPresented: $restoring) {
            NavigationStack {
                RestoreFromFileView { archive, passphrase in
                    await state.onRestore?(archive, passphrase) ?? "Void isn't ready yet."
                }
            }
        }
    }
}
