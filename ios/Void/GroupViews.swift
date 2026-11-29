//  GroupViews.swift
//
//  Group conversations (D-035): making one, and seeing and changing who is in
//  it. A group's messages show in the same conversation screen as anyone's;
//  what is here is everything around them.
//
//  What a group costs, said where the user decides (FR-UI-03): each message
//  goes to every member separately, and members who are not each other's
//  contacts hear each other through the person who made the group.

import SwiftUI

/// A group's picture: its colours, from its id, behind a people symbol.
struct GroupAvatar: View {
    let id: Data
    var size: CGFloat = 44

    var body: some View {
        ZStack {
            Circle()
                .fill(
                    LinearGradient(
                        colors: Theme.avatarColors(for: id),
                        startPoint: .topLeading, endPoint: .bottomTrailing))
            Image(systemName: "person.3.fill")
                .font(.system(size: size * 0.32, weight: .semibold))
                .foregroundStyle(.white)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// How many are in a group, or that the user is no longer in it — words,
/// with colour only as reinforcement (FR-UI-03).
struct GroupBadge: View {
    let group: GroupSummary

    static func describe(_ group: GroupSummary) -> String {
        guard group.isActive else { return "You left this group" }
        let count = group.members.count
        return count == 1 ? "1 member" : "\(count) members"
    }

    var body: some View {
        Text(group.isActive ? "Group" : "Left")
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(Capsule().fill((group.isActive ? Theme.accent : Color.secondary).opacity(0.16)))
            .foregroundStyle(group.isActive ? Theme.accent : .secondary)
            .accessibilityHidden(true)
    }
}

/// What a group costs and how it works, in a sentence or two.
private let groupExplanation =
    "Each message goes to every member separately, end to end. Members who aren't each "
    + "other's contacts hear each other through you, so your phone passes their messages on "
    + "while Void is open."

// MARK: - Making a group

struct NewGroupView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    var onCreated: (Data) -> Void

    @State private var name = ""
    @State private var chosen: Set<Data> = []
    @State private var creating = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Group name", text: $name)
                        .accessibilityIdentifier("groupNameField")
                } footer: {
                    Text("Everyone in the group sees this name.")
                }
                Section {
                    ContactChooser(chosen: $chosen, excluding: [])
                } header: {
                    Text("Members")
                } footer: {
                    Text(groupExplanation)
                }
            }
            .navigationTitle("New group")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        creating = true
                        let members = state.conversations.filter { chosen.contains($0.id) }.map(\.id)
                        state.createGroup(
                            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                            members: members
                        ) { id in
                            onCreated(id)
                        }
                    }
                    .disabled(chosen.isEmpty || creating)
                    .accessibilityIdentifier("createGroupButton")
                }
            }
        }
    }
}

/// The user's contacts, each with a tick to choose them.
private struct ContactChooser: View {
    @EnvironmentObject var state: AppState
    @Binding var chosen: Set<Data>
    /// Contacts not to offer: those already in the group.
    let excluding: Set<Data>

    private var contacts: [ConversationSummary] {
        state.conversations
            .filter { !$0.isGroup && !excluding.contains($0.id) }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    var body: some View {
        if contacts.isEmpty {
            Text("Everyone you're connected with is already here. Add a contact first to add them.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        ForEach(contacts) { contact in
            let isChosen = chosen.contains(contact.id)
            Button {
                if isChosen { chosen.remove(contact.id) } else { chosen.insert(contact.id) }
            } label: {
                HStack(spacing: 12) {
                    Avatar(name: contact.name, fingerprint: contact.id, size: 36)
                    Text(contact.name.isEmpty ? "Unnamed contact" : contact.name)
                        .foregroundStyle(.primary)
                    Spacer()
                    Image(systemName: isChosen ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(isChosen ? Theme.accent : Color.secondary.opacity(0.5))
                }
            }
            .disabled(!contact.trust.canSend)
            .accessibilityLabel(contact.name)
            .accessibilityValue(isChosen ? "Chosen" : "Not chosen")
            .accessibilityAddTraits(isChosen ? .isSelected : [])
            .accessibilityIdentifier("chooseContact-\(contact.name)")
        }
    }
}

// MARK: - A group's details

struct GroupDetailsView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    /// The group as it was when the sheet opened; `current` follows changes.
    let group: GroupSummary

    @State private var renaming = false
    @State private var newName = ""
    @State private var adding = false
    @State private var confirmingLeave = false

    private var current: GroupSummary {
        state.groups.first { $0.id == group.id } ?? group
    }

    private var canManage: Bool { current.isAdmin && current.isActive }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(spacing: 10) {
                        GroupAvatar(id: current.id, size: 76)
                        Text(AppState.title(of: current))
                            .font(.title2.weight(.semibold))
                            .multilineTextAlignment(.center)
                        Text(GroupBadge.describe(current))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .listRowBackground(Color.clear)
                }

                Section {
                    ForEach(Array(current.members.enumerated()), id: \.element.id) { index, member in
                        MemberRow(member: member, isAdmin: index == 0)
                            .swipeActions {
                                if canManage, index != 0 {
                                    Button("Remove", role: .destructive) { remove(member) }
                                }
                            }
                    }
                    if canManage {
                        Button {
                            adding = true
                        } label: {
                            Label("Add people", systemImage: "person.badge.plus")
                        }
                        .accessibilityIdentifier("addGroupMembers")
                    }
                } header: {
                    Text("Members")
                } footer: {
                    Text(
                        canManage
                            ? "You made this group, so you choose who is in it. Swipe to remove someone. "
                                + groupExplanation
                            : "Only the person who made this group can add or remove people. Someone "
                                + "who isn't one of your contacts is named by them.")
                }

                if canManage {
                    Section {
                        Button {
                            newName = current.name
                            renaming = true
                        } label: {
                            Label("Rename group", systemImage: "pencil")
                        }
                    }
                }

                if current.isActive {
                    Section {
                        Button(role: .destructive) {
                            confirmingLeave = true
                        } label: {
                            Label(
                                current.isAdmin ? "Close group" : "Leave group",
                                systemImage: "rectangle.portrait.and.arrow.right")
                        }
                        .accessibilityIdentifier("leaveGroupButton")
                    }
                }
            }
            .navigationTitle("Group")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .alert("Rename group", isPresented: $renaming) {
                TextField("Name", text: $newName)
                Button("Save") { state.renameGroup(current.id, to: newName) }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Everyone in the group sees this name.")
            }
            .confirmationDialog(
                current.isAdmin ? "Close this group for everyone?" : "Leave this group?",
                isPresented: $confirmingLeave, titleVisibility: .visible
            ) {
                Button(current.isAdmin ? "Close group" : "Leave group", role: .destructive) {
                    state.leaveGroup(current.id)
                }
            } message: {
                Text(
                    current.isAdmin
                        ? "You made it, so it ends when you leave: no one can send to it after. "
                            + "Messages already here stay until they expire."
                        : "You'll stop getting its messages. Those already here stay until they expire.")
            }
            .sheet(isPresented: $adding) {
                AddMembersView(group: current).environmentObject(state)
            }
        }
    }

    private func remove(_ member: GroupMember) {
        let others = current.members.dropFirst().map(\.fingerprint).filter { $0 != member.fingerprint }
        state.setGroupMembers(current.id, members: others)
    }
}

private struct MemberRow: View {
    let member: GroupMember
    let isAdmin: Bool

    var body: some View {
        HStack(spacing: 12) {
            Avatar(name: member.name, fingerprint: member.fingerprint, size: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text(member.name)
                if !member.isContact, member.name != "You" {
                    Text("Not one of your contacts")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            if isAdmin {
                Text("Made the group")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

private struct AddMembersView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let group: GroupSummary
    @State private var chosen: Set<Data> = []

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    ContactChooser(chosen: $chosen, excluding: Set(group.members.map(\.fingerprint)))
                } footer: {
                    Text("They'll see who is in the group, and messages from now on — not earlier ones.")
                }
            }
            .navigationTitle("Add people")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        let existing = group.members.dropFirst().map(\.fingerprint)
                        state.setGroupMembers(group.id, members: existing + Array(chosen))
                        dismiss()
                    }
                    .disabled(chosen.isEmpty)
                }
            }
        }
    }
}
