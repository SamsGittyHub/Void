//  Models.swift
//
//  The plain values the screens render. No SwiftUI and no FFI here: `AppState`
//  fills these from the engine, and the views only read them.

import Foundation

/// One row of the conversation list.
struct ConversationSummary: Identifiable, Equatable {
    let id: Data  // the contact's fingerprint, or a group's id
    var name: String
    var trust: TrustState
    var lastMessage: String
    var unread: Int
    /// When the last message was sent or received, for sorting and the row.
    var lastActivity: Date?
    /// Set for a group conversation (D-035): who is in it, and whether the
    /// user still is.
    var group: GroupSummary? = nil
    /// The disappearing-message timer, for a one-to-one conversation (D-047).
    var timer: DisappearingTimer = .off
    /// A contact restored from a recovery file who has not reconnected yet:
    /// nothing can be sent until one of you shares a new invitation (D-047).
    var needsReconnecting = false

    var isGroup: Bool { group != nil }
    /// Whether the composer is open: the contact's code has not changed, or
    /// the user is still in the group.
    var canSend: Bool { group.map(\.isActive) ?? (trust.canSend && !needsReconnecting) }
}

/// One message in a conversation.
struct MessageItem: Identifiable, Equatable {
    /// Stable for the message's life: the engine's record id, or a
    /// placeholder's for a file still uploading.
    let id: String
    var text: String
    var isOutgoing: Bool
    var delivery: DeliveryState
    var timestamp: Date
    /// The file it carries, if any.
    var attachment: AttachmentInfo?
    /// A transfer in progress for that file, or one that failed.
    var transfer: TransferProgress?
    /// In a group, who wrote it (for someone else's message).
    var author: MessageAuthor? = nil
    /// A line about a group itself, shown centred rather than as a bubble.
    var isNotice = false

    /// What the conversation list shows for this message.
    var preview: String {
        let body = bodyPreview
        guard let author, !isOutgoing else { return body }
        return "\(author.name): \(body)"
    }

    private var bodyPreview: String {
        guard let attachment else { return text }
        let what: String
        if attachment.isImage {
            what = "Photo"
        } else if attachment.isVideo {
            what = "Video"
        } else {
            what = attachment.name
        }
        return text.isEmpty ? what : "\(what) · \(text)"
    }
}

/// A file moving to or from the relay.
struct TransferProgress: Equatable {
    enum Direction: Equatable {
        case upload
        case download
    }

    var direction: Direction
    /// From 0 to 1. Sealing the file counts as zero.
    var fraction: Double
    /// Why it stopped, in plain language, if it failed.
    var failure: String?
}

/// One call, as the UI needs to see it. The media secret is deliberately not
/// here: it goes straight from the engine to the media connection and is never
/// part of what a screen can render.
struct CallSession: Equatable {
    let fingerprint: Data
    var callId: Data
    let role: CallRole
    var phase: CallPhase
    /// A video call: fixed by the offer, for both ends.
    var video = false
    /// When the call connected, for the timer on the call screen.
    var connectedAt: Date?
    /// A group call (D-053): this end hosts it, or was added to one.
    var group = false
    /// Everyone else on a group call but `fingerprint`: for the host, those
    /// it added; for anyone else, who the host says is on.
    var others: [CallParticipant] = []
}

/// Someone else on a group call.
struct CallParticipant: Equatable, Identifiable {
    let fingerprint: Data
    var name: String
    /// Their media is flowing; until then, they are being rung.
    var connected: Bool
    var id: Data { fingerprint }
}

/// Where a call is in its life.
enum CallPhase: Equatable {
    case publishing  // our onion service is going up
    case ringing  // offer sent, waiting for them
    case incoming  // they are calling us
    case connecting  // answered; waiting for the first authenticated audio
    case active  // audio is flowing
}
