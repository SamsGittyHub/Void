//  MediaCapture.swift
//
//  What the user makes in the app and sends: a photo or a video from the
//  camera, a voice message from the microphone, a profile picture. And the
//  pictures and voices that arrive.
//
//  ## What leaves the phone
//
//  The same rule as photos from the library (AttachmentViews.swift): what is
//  sent is made again from the pixels and samples alone, so where and on what
//  it was recorded stays here. A video is re-encoded with its metadata
//  filtered for sharing, which drops location; a voice message is recorded
//  straight to AAC and carries nothing else.

import AVFoundation
import AVKit
import CoreTransferable
import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

// MARK: - Profile pictures, shown

/// Every profile picture on screen, by whose it is (D-042). The avatars read
/// it; `AppState` fills it.
final class ProfilePictures: ObservableObject {
    static let shared = ProfilePictures()

    @Published private(set) var images: [Data: UIImage] = [:]
    private var ids: [Data: Data] = [:]

    func id(for owner: Data) -> Data? { ids[owner] }

    func set(_ image: UIImage?, id: Data?, for owner: Data) {
        images[owner] = image
        ids[owner] = id
    }

    func keepOnly(_ owners: Set<Data>) {
        for owner in images.keys where !owners.contains(owner) {
            images[owner] = nil
            ids[owner] = nil
        }
    }
}

// MARK: - Preparing what is sent

extension OutgoingMedia {
    /// A profile picture: the middle square of `image`, 512 pixels a side —
    /// about forty kilobytes, so a few seconds over Tor.
    static func prepareProfilePicture(_ image: UIImage) -> AppState.OutgoingFile? {
        let side: CGFloat = 512
        let size = image.size
        guard size.width > 0, size.height > 0 else { return nil }
        let scale = side / min(size.width, size.height)
        let drawn = CGSize(width: size.width * scale, height: size.height * scale)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        let square = UIGraphicsImageRenderer(size: CGSize(width: side, height: side), format: format).image { _ in
            image.draw(in: CGRect(
                x: (side - drawn.width) / 2, y: (side - drawn.height) / 2,
                width: drawn.width, height: drawn.height))
        }
        guard let jpeg = square.jpegData(compressionQuality: 0.8) else { return nil }
        let url = TempFiles.path(named: "profile.jpg")
        guard (try? jpeg.write(to: url, options: [.completeFileProtection])) != nil else { return nil }
        return AppState.OutgoingFile(url: url, name: "profile.jpg", mime: "image/jpeg", width: 512, height: 512)
    }

    /// A video re-encoded for sending: 960 by 540 at most, metadata filtered
    /// for sharing. Deletes `source` if `deleteSource`. Nil if it can't be read.
    static func prepareVideo(_ source: URL, deleteSource: Bool) async -> AppState.OutgoingFile? {
        defer {
            if deleteSource { TempFiles.remove(source) }
        }
        let asset = AVURLAsset(url: source)
        guard let export = AVAssetExportSession(asset: asset, presetName: AVAssetExportPreset960x540)
        else { return nil }
        let stamp = Date().formatted(.iso8601.year().month().day().time(includingFractionalSeconds: false))
            .replacingOccurrences(of: ":", with: "-")
        let name = "Video \(stamp).mp4"
        let url = TempFiles.path(named: name)
        export.outputURL = url
        export.outputFileType = .mp4
        export.shouldOptimizeForNetworkUse = true
        export.metadataItemFilter = .forSharing()
        export.metadata = []
        await export.export()
        guard export.status == .completed else {
            TempFiles.remove(url)
            return nil
        }
        var width = 0
        var height = 0
        if let track = try? await AVURLAsset(url: url).loadTracks(withMediaType: .video).first,
            let (natural, transform) = try? await track.load(.naturalSize, .preferredTransform)
        {
            let shown = natural.applying(transform)
            width = Int(abs(shown.width))
            height = Int(abs(shown.height))
        }
        return AppState.OutgoingFile(url: url, name: name, mime: "video/mp4", width: width, height: height)
    }
}

/// A video picked from the library, copied somewhere Void owns while access
/// to it lasts.
struct PickedMovie: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(contentType: .movie) { movie in
            SentTransferredFile(movie.url)
        } importing: { received in
            let copy = TempFiles.path(named: received.file.lastPathComponent)
            try FileManager.default.copyItem(at: received.file, to: copy)
            return PickedMovie(url: copy)
        }
    }
}

// MARK: - The camera

/// The system camera, for a photo or — when `allowsVideo` — a video, handed
/// back as one or the other. Dismisses itself.
struct CameraPicker: UIViewControllerRepresentable {
    enum Captured {
        case photo(UIImage)
        case video(URL)
    }

    var allowsVideo = true
    var onCapture: (Captured) -> Void
    @Environment(\.dismiss) private var dismiss

    static var isAvailable: Bool { UIImagePickerController.isSourceTypeAvailable(.camera) }

    func makeUIViewController(context: Context) -> UIImagePickerController {
        let picker = UIImagePickerController()
        picker.sourceType = .camera
        picker.mediaTypes = allowsVideo ? [UTType.image.identifier, UTType.movie.identifier] : [UTType.image.identifier]
        picker.videoQuality = .typeMedium
        picker.videoMaximumDuration = 180
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ picker: UIImagePickerController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    final class Coordinator: NSObject, UIImagePickerControllerDelegate, UINavigationControllerDelegate {
        let parent: CameraPicker
        init(_ parent: CameraPicker) { self.parent = parent }

        func imagePickerController(
            _ picker: UIImagePickerController, didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]
        ) {
            if let url = info[.mediaURL] as? URL {
                // The picker's copy is gone once this returns: keep one.
                let copy = TempFiles.path(named: url.lastPathComponent)
                if (try? FileManager.default.copyItem(at: url, to: copy)) != nil {
                    parent.onCapture(.video(copy))
                }
            } else if let image = info[.originalImage] as? UIImage {
                parent.onCapture(.photo(image))
            }
            parent.dismiss()
        }

        func imagePickerControllerDidCancel(_ picker: UIImagePickerController) {
            parent.dismiss()
        }
    }
}

extension UIImage {
    /// JPEG bytes for `OutgoingMedia.preparePhoto`, which re-encodes from the
    /// pixels alone. A camera photo has no file of its own to start from.
    var cameraJPEG: Data? { jpegData(compressionQuality: 0.95) }
}

// MARK: - Voice messages

/// Records one voice message at a time: AAC, mono, 32 kbit/s — a minute is
/// about 240 kilobytes. Up to five minutes.
///
/// The screen side. The recording itself happens on `RecordingEngine`'s own
/// queue, because starting a microphone is not quick: an audio session and its
/// input can take a moment on a phone — longer while something else holds the
/// microphone — and on the Simulator a whole minute, which held the app frozen.
@MainActor
final class VoiceRecorder: ObservableObject {
    /// From the tap, so the screen answers at once; false again if the
    /// microphone could not start.
    @Published private(set) var isRecording = false
    @Published private(set) var elapsed: TimeInterval = 0
    /// Loudness now, 0 to 1, for the meter.
    @Published private(set) var level: Double = 0

    static let maxDuration: TimeInterval = 300
    private let engine = RecordingEngine()
    private var meter: Timer?

    /// Start recording, asking for the microphone first if Void has not.
    func start() {
        guard !isRecording else { return }
        CallAudio.requestMicrophone { [weak self] granted in
            guard let self, granted, !self.isRecording else { return }
            self.isRecording = true
            self.elapsed = 0
            self.engine.start { started in
                Task { @MainActor in
                    guard self.isRecording else { return }
                    if started {
                        self.watch()
                    } else {
                        self.isRecording = false
                    }
                }
            }
        }
    }

    private func watch() {
        meter?.invalidate()
        meter = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.engine.sample { elapsed, level in
                    Task { @MainActor in
                        guard self.isRecording else { return }
                        self.elapsed = elapsed
                        self.level = level
                    }
                }
            }
        }
    }

    /// Stop, and hand over the recording to send — nil if it is too short to
    /// be anything but a slip of the finger.
    func finish(_ done: @escaping @MainActor ((url: URL, duration: TimeInterval)?) -> Void) {
        guard isRecording else { return }
        reset()
        engine.finish { recording in
            Task { @MainActor in done(recording) }
        }
    }

    func cancel() {
        guard isRecording else { return }
        reset()
        engine.cancel()
    }

    private func reset() {
        meter?.invalidate()
        meter = nil
        isRecording = false
        level = 0
    }
}

/// The microphone and the file, on a queue of their own; everything here
/// happens on `queue`.
private final class RecordingEngine: @unchecked Sendable {
    private let queue = DispatchQueue(label: "app.void.voice-recorder", qos: .userInitiated)
    private var recorder: AVAudioRecorder?
    private var url: URL?
    private var started: Date?
    private var synthetic = false

    func start(_ done: @escaping @Sendable (Bool) -> Void) {
        queue.async { [self] in
            let url = TempFiles.path(named: "Voice message.m4a")
            #if DEBUG
                // UI tests run on Simulators, whose microphone cannot be
                // relied on: they record a tone instead, and test everything
                // after the microphone.
                if ProcessInfo.processInfo.arguments.contains("-uiTestsAttachmentFixture") {
                    self.url = url
                    started = Date()
                    synthetic = true
                    done(true)
                    return
                }
            #endif
            let session = AVAudioSession.sharedInstance()
            do {
                try session.setCategory(.playAndRecord, mode: .default, options: [.defaultToSpeaker, .allowBluetooth])
                try session.setActive(true)
                let recorder = try AVAudioRecorder(url: url, settings: Self.settings)
                recorder.isMeteringEnabled = true
                guard recorder.record(forDuration: VoiceRecorder.maxDuration) else {
                    throw VoidError.failed
                }
                self.recorder = recorder
                self.url = url
                started = Date()
                done(true)
            } catch {
                TempFiles.remove(url)
                try? session.setActive(false, options: .notifyOthersOnDeactivation)
                done(false)
            }
        }
    }

    func sample(_ done: @escaping @Sendable (TimeInterval, Double) -> Void) {
        queue.async { [self] in
            guard let started else { return }
            guard let recorder else {
                done(Date().timeIntervalSince(started), 0.5)
                return
            }
            recorder.updateMeters()
            let power = Double(recorder.averagePower(forChannel: 0))  // -160...0 dB
            done(recorder.isRecording ? recorder.currentTime : Date().timeIntervalSince(started),
                 max(0, min(1, (power + 50) / 50)))
        }
    }

    func finish(_ done: @escaping @Sendable ((url: URL, duration: TimeInterval)?) -> Void) {
        queue.async { [self] in
            guard let url, let started else {
                done(nil)
                return
            }
            var duration = min(Date().timeIntervalSince(started), VoiceRecorder.maxDuration)
            if synthetic {
                #if DEBUG
                    if (try? Self.writeTone(to: url, seconds: duration)) == nil { duration = 0 }
                #endif
            } else {
                recorder?.stop()
                try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
            }
            clear()
            guard duration >= 0.6 else {
                TempFiles.remove(url)
                done(nil)
                return
            }
            done((url, duration))
        }
    }

    func cancel() {
        queue.async { [self] in
            recorder?.stop()
            if !synthetic {
                try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
            }
            if let url { TempFiles.remove(url) }
            clear()
        }
    }

    private func clear() {
        recorder = nil
        url = nil
        started = nil
        synthetic = false
    }

    private static let settings: [String: Any] = [
        AVFormatIDKey: kAudioFormatMPEG4AAC,
        AVSampleRateKey: 24_000,
        AVNumberOfChannelsKey: 1,
        AVEncoderBitRateKey: 32_000,
        AVEncoderAudioQualityKey: AVAudioQuality.medium.rawValue,
    ]

    #if DEBUG
        /// A tone in place of a voice, written as a voice message would be.
        private static func writeTone(to url: URL, seconds: TimeInterval) throws {
            let rate = 24_000.0
            let file = try AVAudioFile(
                forWriting: url, settings: settings, commonFormat: .pcmFormatFloat32, interleaved: false)
            let frames = AVAudioFrameCount(rate * seconds)
            guard let buffer = AVAudioPCMBuffer(pcmFormat: file.processingFormat, frameCapacity: frames),
                let samples = buffer.floatChannelData?[0]
            else { throw VoidError.failed }
            for i in 0..<Int(frames) {
                samples[i] = Float(sin(2 * .pi * 330 * Double(i) / rate) * 0.3)
            }
            buffer.frameLength = frames
            try file.write(from: buffer)
        }
    #endif
}

/// Plays one voice message at a time, from its bytes in memory: nothing is
/// written out in the clear to play it.
@MainActor
final class VoicePlayback: NSObject, ObservableObject, AVAudioPlayerDelegate {
    static let shared = VoicePlayback()

    @Published private(set) var playing: Data?
    @Published private(set) var progress: Double = 0
    /// Durations of messages loaded so far, by attachment id.
    @Published private(set) var durations: [Data: TimeInterval] = [:]

    private var player: AVAudioPlayer?
    private var ticker: Timer?

    func noteDuration(_ data: Data, for id: Data) {
        guard durations[id] == nil, let player = try? AVAudioPlayer(data: data) else { return }
        durations[id] = player.duration
    }

    func toggle(_ id: Data, data: Data) {
        if playing == id {
            stop()
            return
        }
        stop()
        do {
            try AVAudioSession.sharedInstance().setCategory(.playback, mode: .spokenAudio)
            try AVAudioSession.sharedInstance().setActive(true)
            let player = try AVAudioPlayer(data: data)
            player.delegate = self
            durations[id] = player.duration
            guard player.play() else { return }
            self.player = player
            playing = id
            progress = 0
            ticker = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in
                Task { @MainActor in
                    guard let self, let player = self.player, player.duration > 0 else { return }
                    self.progress = player.currentTime / player.duration
                }
            }
        } catch {
            stop()
        }
    }

    func stop() {
        player?.stop()
        player = nil
        ticker?.invalidate()
        ticker = nil
        playing = nil
        progress = 0
    }

    nonisolated func audioPlayerDidFinishPlaying(_ player: AVAudioPlayer, successfully flag: Bool) {
        Task { @MainActor in
            self.stop()
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        }
    }
}

/// A recording's length as the clock shows it: 0:07, 1:32.
enum ClockText {
    static func clock(_ seconds: TimeInterval) -> String {
        let whole = Int(seconds.rounded(.down))
        return String(format: "%d:%02d", whole / 60, whole % 60)
    }
}
