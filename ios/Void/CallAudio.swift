//  CallAudio.swift
//
//  Captures, encodes, sends, receives, decodes and plays one call's audio.
//
//  ## Group calls (D-053)
//
//  A call has one leg — one media connection — for each person on the other
//  end. Someone on a group call who is not hosting it has one, to the host.
//  The host has one per person and is the hub: every 20 ms it sends each of
//  them a mix of its own microphone and everyone else's latest frame, encoded
//  for that leg alone, so each hears everyone but themselves. Every leg keeps
//  the constant cadence below; a group call looks, on each circuit, like a
//  one-to-one call.
//
//  ## Why the codec is here and not in Rust
//
//  `void-crypto` has two third-party dependencies and a CI check that fails
//  the build on a third (NFR-SEC-07). Linking libopus would mean C in the
//  workspace, `unsafe` outside the FFI crates, and a `check_deps.sh`
//  exemption — for a codec both platforms already ship. iOS has had Opus in
//  AudioToolbox since iOS 11, so the core stays codec-agnostic and moves
//  opaque bytes, and this file is the only place that knows what those bytes
//  are.
//
//  ## Constant bitrate, deliberately
//
//  The encoder runs CBR with no voice-activity detection. A variable-rate
//  codec makes packet sizes track the shape of speech, which leaks phonetics
//  to anyone counting bytes — a published attack, not a hypothetical. The core
//  pads every frame to one size anyway; configuring the encoder to match means
//  that padding is not also wasting bandwidth on a slow circuit.
//
//  ## Three threads, none of them the audio thread
//
//  - The input tap converts whatever the microphone produces to 16 kHz mono
//    and appends it to a short queue. It never touches the network: an audio
//    callback that blocks on Tor stalls the whole audio engine.
//  - A paced sender takes exactly one 20 ms frame from that queue every 20 ms,
//    encodes it and sends it — or sends silence if there is none or the
//    microphone is muted, so the cadence never varies.
//  - A receiver blocks on the network, decodes, and schedules playback. It
//    also decides when the call has dropped: the connection closed, or ten
//    seconds passed with nothing authenticated arriving.

import AVFoundation
import Foundation

/// What a call has carried so far, for the call screen's details and for the
/// end-to-end tests that cannot listen.
struct CallStats: Equatable {
    var sentAudio = 0
    var sentSilence = 0
    var receivedAudio = 0
    var receivedSilence = 0
    var played = 0
    var echoCancellation = false
}

final class CallAudio: @unchecked Sendable {
    /// One media connection, to one person (D-053). Its mutable state is
    /// guarded by `CallAudio.lock`.
    private final class Leg: @unchecked Sendable {
        let id: Int
        let media: CallMedia
        let encoder: AVAudioConverter
        let decoder: AVAudioConverter
        let player = AVAudioPlayerNode()
        var open = true
        var heardFrom = false
        var scheduledFrames = 0
        /// Decoded frames waiting to be mixed into what the others hear.
        var mix: [[Float]] = []
        /// How loud they are, smoothed: which picture a group video call shows.
        var level: Float = 0
        var onConnected: (@Sendable () -> Void)?
        var onDropped: (@Sendable (_ connectionClosed: Bool) -> Void)?

        init(id: Int, media: CallMedia, encoder: AVAudioConverter, decoder: AVAudioConverter) {
            self.id = id
            self.media = media
            self.encoder = encoder
            self.decoder = decoder
        }
    }

    private let engine = AVAudioEngine()
    private var legs: [Leg] = []
    private var nextLegId = 1

    /// 16 kHz mono float: what the encoder takes and the decoder produces.
    /// Wideband speech is what a circuit this slow carries without the delay
    /// growing further.
    private let pcmFormat: AVAudioFormat
    private let opusFormat: AVAudioFormat
    private var captureConverter: AVAudioConverter?

    private let samplesPerFrame: Int
    private let frameNanos: UInt64

    private let lock = NSLock()
    private var captured: [Float] = []
    private var muted = false
    private var running = false
    private var engineStarted = false
    private var interruptionObserver: NSObjectProtocol?
    private var engineObservers: [NSObjectProtocol] = []
    /// Engine restarts happen here, one at a time, never on an audio thread.
    private let audioQueue = DispatchQueue(label: "app.void.call-audio")
    private var speaker = false
    private let threads = DispatchGroup()
    private var stats = CallStats()

    /// Counts so far. Any thread.
    var currentStats: CallStats { lock.withLock { stats } }

    /// Called on a leg's receiving thread after every receive, whatever it
    /// produced, with that leg's media — where a video call takes the frames
    /// that arrived with it, on the thread that already holds them, so video
    /// adds no thread of its own to the network side. Set before `start`.
    var afterReceive: (@Sendable (CallMedia) -> Void)?

    /// Called once, on the receiving thread, when the first leg's first
    /// authenticated frame arrives — audio or silence. For the caller, that is
    /// the answer. Set before `start`.
    var onConnected: (@Sendable () -> Void)? {
        get { lock.withLock { legs.first?.onConnected } }
        set { lock.withLock { legs.first?.onConnected = newValue } }
    }
    /// Called once, from an audio thread, when the first leg is over from
    /// this end's point of view: `true` if the connection closed — nearly
    /// always the other end hanging up, whose relayed "ended" arrives seconds
    /// later — `false` if it stalled, open but carrying nothing authenticated
    /// for ten seconds. Set before `start`.
    var onDropped: (@Sendable (_ connectionClosed: Bool) -> Void)? {
        get { lock.withLock { legs.first?.onDropped } }
        set { lock.withLock { legs.first?.onDropped = newValue } }
    }

    /// At most this much received audio waits to be played. Tor delivers late
    /// packets in clumps (runs of half a second and more are in the
    /// measurements); playing a clump in full would add its length to every
    /// word that followed, for the rest of the call.
    private static let maxQueuedPlaybackMs = 400
    /// How long without an authenticated frame before the call counts as
    /// dropped.
    private static let dropAfterSeconds: TimeInterval = 10
    /// The most captured audio held for the sender, so a stalled sender cannot
    /// grow the queue without bound.
    private static let maxCapturedMs = 200

    init(media: CallMedia) throws {
        let frameMs = Int(VoidCore.frameDurationMs)
        let sampleRate = 16_000.0
        let perFrame = Int(sampleRate) * frameMs / 1000
        samplesPerFrame = perFrame
        frameNanos = UInt64(frameMs) * 1_000_000

        guard
            let pcm = AVAudioFormat(
                commonFormat: .pcmFormatFloat32, sampleRate: sampleRate, channels: 1,
                interleaved: false)
        else { throw VoidError.failed }
        var description = AudioStreamBasicDescription(
            mSampleRate: sampleRate,
            mFormatID: kAudioFormatOpus,
            mFormatFlags: 0,
            mBytesPerPacket: 0,
            mFramesPerPacket: UInt32(perFrame),
            mBytesPerFrame: 0,
            mChannelsPerFrame: 1,
            mBitsPerChannel: 0,
            mReserved: 0
        )
        guard let opus = AVAudioFormat(streamDescription: &description) else { throw VoidError.failed }
        pcmFormat = pcm
        opusFormat = opus
        legs = [try makeLeg(id: 0, media: media)]
    }

    /// A leg's own encoder and decoder: Opus keeps state from frame to frame,
    /// so one stream per codec.
    private func makeLeg(id: Int, media: CallMedia) throws -> Leg {
        guard let encoder = AVAudioConverter(from: pcmFormat, to: opusFormat),
            let decoder = AVAudioConverter(from: opusFormat, to: pcmFormat)
        else { throw VoidError.failed }
        encoder.bitRate = 16_000
        encoder.bitRateStrategy = AVAudioBitRateStrategy_Constant
        return Leg(id: id, media: media, encoder: encoder, decoder: decoder)
    }

    // MARK: Group calls (D-053)

    /// Host: add a leg for someone just added to the call, its media already
    /// connected. Returns its id, for `removeLeg`.
    @discardableResult
    func addLeg(
        _ media: CallMedia,
        onConnected: @escaping @Sendable () -> Void,
        onDropped: @escaping @Sendable (_ connectionClosed: Bool) -> Void
    ) throws -> Int {
        let id = lock.withLock { () -> Int in
            defer { nextLegId += 1 }
            return nextLegId
        }
        let leg = try makeLeg(id: id, media: media)
        leg.onConnected = onConnected
        leg.onDropped = onDropped
        let started = lock.withLock { () -> Bool in
            legs.append(leg)
            return engineStarted
        }
        #if DEBUG
            let headless = Self.headless
        #else
            let headless = false
        #endif
        if started, !headless {
            audioQueue.sync {
                engine.attach(leg.player)
                engine.connect(leg.player, to: engine.mainMixerNode, format: pcmFormat)
                leg.player.play()
            }
        }
        if isRunning {
            spawn("void-call-receive-\(leg.id)") { [self] in receiveLoop(leg) }
        }
        return leg.id
    }

    /// Host: take a leg off the call — they hung up or dropped.
    func removeLeg(_ id: Int) {
        guard let leg = lock.withLock({ legs.first { $0.id == id } }) else { return }
        close(leg)
    }

    /// The leg whose person is loudest now, if anyone is speaking: whose
    /// picture a group video call shows.
    var loudestLeg: CallMedia? {
        lock.withLock {
            legs.filter { $0.open && $0.level > 0.02 }.max { $0.level < $1.level }?.media
        }
    }

    /// How many legs are still connected.
    var openLegs: Int { lock.withLock { legs.filter(\.open).count } }

    /// Ask for the microphone, once, at the moment the user chooses to call or
    /// answer — not mid-call, and not at launch for a feature they may never
    /// use.
    @MainActor
    static func requestMicrophone(_ completion: @escaping @MainActor (Bool) -> Void) {
        let session = AVAudioSession.sharedInstance()
        switch session.recordPermission {
        case .granted:
            completion(true)
        case .denied:
            completion(false)
        default:
            session.requestRecordPermission { granted in
                Task { @MainActor in completion(granted) }
            }
        }
    }

    /// Whether the microphone is muted. Muting stops the microphone, not the
    /// emission: silence goes out on the same cadence, so muting changes what
    /// the other person hears and nothing about what the network sees.
    var isMuted: Bool {
        get { lock.withLock { muted } }
        set { lock.withLock { muted = newValue } }
    }

    /// Whether the call plays through the loudspeaker rather than the
    /// earpiece (or whatever headset is connected). Any thread.
    var isSpeaker: Bool {
        get { lock.withLock { speaker } }
        set {
            lock.withLock { speaker = newValue }
            audioQueue.async { [weak self] in self?.applyRoute() }
        }
    }

    private func applyRoute() {
        let session = AVAudioSession.sharedInstance()
        let wanted = isSpeaker
        // Only the built-in route is overridden: a headset or a car keeps the
        // call when the speaker is off.
        try? session.overrideOutputAudioPort(wanted ? .speaker : .none)
    }

    /// Start capture, playback, and the two network threads. The microphone
    /// permission must already be granted — asking mid-call is the wrong moment.
    /// `speaker` starts the call on the loudspeaker: a video call, held at arm's
    /// length, would otherwise play through the earpiece, which sounds like no
    /// sound at all.
    func start(speaker: Bool = false) throws {
        #if DEBUG
            if Self.headless {
                lock.withLock {
                    self.speaker = speaker
                    running = true
                }
                spawn("void-call-send") { [self] in sendLoop() }
                for leg in lock.withLock({ legs }) {
                    spawn("void-call-receive-\(leg.id)") { [self] in receiveLoop(leg) }
                }
                return
            }
        #endif
        let session = AVAudioSession.sharedInstance()
        try session.setCategory(
            .playAndRecord, mode: .voiceChat, options: [.allowBluetooth, .allowBluetoothA2DP])
        try session.setActive(true)
        lock.withLock { self.speaker = speaker }
        applyRoute()

        // Echo cancellation: without it the other person hears themselves a
        // second later, which on a line with this much delay is unusable.
        // Where the hardware has none to give — the Simulator — the call goes
        // ahead without it rather than not at all.
        let echoCancellation = (try? engine.inputNode.setVoiceProcessingEnabled(true)) != nil
        lock.withLock { stats.echoCancellation = echoCancellation }

        for leg in lock.withLock({ legs }) {
            engine.attach(leg.player)
        }
        try wireAndStart()

        interruptionObserver = NotificationCenter.default.addObserver(
            forName: AVAudioSession.interruptionNotification, object: session, queue: nil
        ) { [weak self] note in
            self?.handleInterruption(note)
        }
        // iOS stops the engine whenever the audio hardware is reconfigured — a
        // route change, Bluetooth coming or going, voice processing settling
        // in just after the call starts — and says so with this. Left
        // unanswered, the call stayed connected and went silent both ways.
        let center = NotificationCenter.default
        engineObservers.append(
            center.addObserver(forName: .AVAudioEngineConfigurationChange, object: engine, queue: nil) {
                [weak self] _ in
                self?.audioQueue.async { self?.restart() }
            })
        engineObservers.append(
            center.addObserver(
                forName: AVAudioSession.mediaServicesWereResetNotification, object: nil, queue: nil
            ) { [weak self] _ in
                self?.audioQueue.async {
                    try? AVAudioSession.sharedInstance().setCategory(
                        .playAndRecord, mode: .voiceChat, options: [.allowBluetooth, .allowBluetoothA2DP])
                    try? AVAudioSession.sharedInstance().setActive(true)
                    self?.restart()
                }
            })

        lock.withLock { running = true }
        spawn("void-call-send") { [self] in sendLoop() }
        for leg in lock.withLock({ legs }) {
            spawn("void-call-receive-\(leg.id)") { [self] in receiveLoop(leg) }
        }
    }

    /// Connect the microphone tap and the player in the formats the hardware
    /// has now, and start. Run again after every reconfiguration, since the
    /// microphone's format can change with the route.
    private func wireAndStart() throws {
        let input = engine.inputNode
        input.removeTap(onBus: 0)
        let inputFormat = input.outputFormat(forBus: 0)
        guard inputFormat.sampleRate > 0, inputFormat.channelCount > 0,
            let converter = AVAudioConverter(from: inputFormat, to: pcmFormat)
        else { throw VoidError.failed }
        lock.withLock { captureConverter = converter }
        input.installTap(onBus: 0, bufferSize: 1024, format: inputFormat) { [weak self] buffer, _ in
            self?.capture(buffer)
        }
        // Connected in the decoder's own format; the mixer converts to the
        // hardware's. Connecting with `format: nil` left the player expecting
        // one format and receiving another.
        let players = lock.withLock { legs.map(\.player) }
        for player in players {
            engine.connect(player, to: engine.mainMixerNode, format: pcmFormat)
        }
        engine.prepare()
        try engine.start()
        for player in players {
            player.play()
        }
        lock.withLock { engineStarted = true }
    }

    /// On `audioQueue`: the engine was stopped under the call. Start it again.
    private func restart() {
        guard isRunning else { return }
        engine.stop()
        lock.withLock {
            for leg in legs { leg.scheduledFrames = 0 }
        }
        do {
            try wireAndStart()
        } catch {
            // Try once more shortly: the hardware may still be settling.
            audioQueue.asyncAfter(deadline: .now() + 0.5) { [weak self] in
                guard let self, self.isRunning, !self.engine.isRunning else { return }
                try? self.wireAndStart()
            }
        }
        applyRoute()
    }

    /// Hang up the audio: close the media connection, let both threads finish,
    /// then release the audio hardware. Returns at once; the teardown finishes
    /// in the background.
    func stop() {
        let wasRunning = lock.withLock { () -> Bool in
            let was = running
            running = false
            return was
        }
        let all = lock.withLock { legs }
        for leg in all { leg.media.close() }
        if let observer = interruptionObserver {
            NotificationCenter.default.removeObserver(observer)
            interruptionObserver = nil
        }
        engineObservers.forEach(NotificationCenter.default.removeObserver)
        engineObservers.removeAll()
        guard wasRunning else { return }
        let group = threads
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            // A blocked receive wakes within about a tenth of a second of
            // `close`, and the sender within one frame.
            _ = group.wait(timeout: .now() + 3)
            #if DEBUG
                if Self.headless { return }
            #endif
            engine.inputNode.removeTap(onBus: 0)
            for leg in all { leg.player.stop() }
            engine.stop()
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        }
    }

    private var isRunning: Bool { lock.withLock { running } }

    #if DEBUG
        /// UI tests on a Mac with no microphone: the call sends silence and
        /// counts what arrives, and never touches the audio hardware, which
        /// there takes up to a minute to give up on an input that isn't there.
        static let headless = ProcessInfo.processInfo.arguments.contains("-uiTestsHeadlessAudio")
    #endif

    private func spawn(_ name: String, _ body: @escaping () -> Void) {
        threads.enter()
        let thread = Thread { [threads] in
            body()
            threads.leave()
        }
        thread.name = name
        // Both loops call into the core; see `CoreThread`.
        thread.stackSize = CoreThread.stackSize
        thread.qualityOfService = .userInteractive
        thread.start()
    }

    // MARK: Capture

    /// On the tap's thread: convert to 16 kHz mono and queue it for the sender.
    private func capture(_ buffer: AVAudioPCMBuffer) {
        guard let converter = lock.withLock({ captureConverter }), buffer.frameLength > 0 else {
            return
        }
        let ratio = pcmFormat.sampleRate / buffer.format.sampleRate
        let capacity = AVAudioFrameCount(Double(buffer.frameLength) * ratio) + 32
        guard let out = AVAudioPCMBuffer(pcmFormat: pcmFormat, frameCapacity: capacity) else {
            return
        }
        var supplied = false
        var error: NSError?
        _ = converter.convert(to: out, error: &error) { _, status in
            if supplied {
                status.pointee = .noDataNow
                return nil
            }
            supplied = true
            status.pointee = .haveData
            return buffer
        }
        guard error == nil, out.frameLength > 0, let channel = out.floatChannelData?[0] else {
            return
        }
        let samples = UnsafeBufferPointer(start: channel, count: Int(out.frameLength))
        let limit = samplesPerFrame * Self.maxCapturedMs / Int(VoidCore.frameDurationMs)
        lock.withLock {
            captured.append(contentsOf: samples)
            if captured.count > limit {
                captured.removeFirst(captured.count - limit)
            }
        }
    }

    // MARK: Sending

    /// One frame every 20 ms, on a clock that does not drift: each deadline is
    /// the previous one plus a frame, not "now plus a frame".
    private func sendLoop() {
        var deadline = DispatchTime.now().uptimeNanoseconds
        while isRunning {
            let frame: [Float]? = lock.withLock {
                if muted {
                    // Dropped, not kept: unmuting must not send what was said
                    // while muted.
                    captured.removeAll(keepingCapacity: true)
                    return nil
                }
                guard captured.count >= samplesPerFrame else { return nil }
                let next = Array(captured.prefix(samplesPerFrame))
                captured.removeFirst(samplesPerFrame)
                return next
            }
            let open = lock.withLock { legs.filter(\.open) }
            if open.isEmpty { return }
            // Host: each leg's next decoded frame, taken once this tick, to go
            // to everyone else.
            var latest: [Int: [Float]] = [:]
            if open.count > 1 {
                lock.withLock {
                    for leg in open where !leg.mix.isEmpty {
                        latest[leg.id] = leg.mix.removeFirst()
                    }
                }
            }
            for (index, leg) in open.enumerated() {
                var mixed = frame
                for (id, pcm) in latest where id != leg.id {
                    mixed = Self.add(pcm, to: mixed)
                }
                let payload = mixed.flatMap { encode($0, with: leg.encoder) } ?? Data()
                if index == 0 {
                    lock.withLock {
                        if payload.isEmpty { stats.sentSilence += 1 } else { stats.sentAudio += 1 }
                    }
                }
                if !leg.media.send(payload) {
                    // Refused because the connection is gone: whichever of the
                    // two threads notices first, a closed connection means the
                    // same.
                    dropped(leg, connectionClosed: true)
                }
            }
            deadline += frameNanos
            let now = DispatchTime.now().uptimeNanoseconds
            if deadline > now {
                Thread.sleep(forTimeInterval: Double(deadline - now) / 1_000_000_000)
            } else if now - deadline > 10 * frameNanos {
                // Far behind — the app was suspended. Resynchronise instead of
                // sending a burst to catch up.
                deadline = now
            }
        }
    }

    /// One frame added to another, held inside full scale.
    private static func add(_ pcm: [Float], to frame: [Float]?) -> [Float] {
        guard var out = frame else { return pcm }
        for i in 0..<min(out.count, pcm.count) {
            out[i] = max(-1, min(1, out[i] + pcm[i]))
        }
        return out
    }

    /// Encode one 20 ms frame. `nil` if the encoder produced nothing usable,
    /// in which case silence goes out instead.
    private func encode(_ samples: [Float], with encoder: AVAudioConverter) -> Data? {
        guard let pcm = AVAudioPCMBuffer(pcmFormat: pcmFormat, frameCapacity: AVAudioFrameCount(samplesPerFrame)),
            let channel = pcm.floatChannelData?[0]
        else { return nil }
        pcm.frameLength = AVAudioFrameCount(samplesPerFrame)
        samples.withUnsafeBufferPointer { src in
            if let base = src.baseAddress {
                channel.update(from: base, count: samplesPerFrame)
            }
        }
        let out = AVAudioCompressedBuffer(
            format: opusFormat,
            packetCapacity: 1,
            maximumPacketSize: max(encoder.maximumOutputPacketSize, VoidCore.maxPayloadLength)
        )
        var supplied = false
        var error: NSError?
        let status = encoder.convert(to: out, error: &error) { _, inputStatus in
            if supplied {
                inputStatus.pointee = .noDataNow
                return nil
            }
            supplied = true
            inputStatus.pointee = .haveData
            return pcm
        }
        guard status != .error, error == nil, out.packetCount > 0, out.byteLength > 0 else {
            return nil
        }
        let offset = Int(out.packetDescriptions?.pointee.mStartOffset ?? 0)
        let size = Int(out.packetDescriptions?.pointee.mDataByteSize ?? out.byteLength)
        // Anything larger than the core carries is dropped rather than cut:
        // half an Opus packet is noise, not quieter speech.
        guard size > 0, size <= VoidCore.maxPayloadLength else { return nil }
        return Data(bytes: out.data.advanced(by: offset), count: size)
    }

    // MARK: Receiving

    private func receiveLoop(_ leg: Leg) {
        var lastHeard = Date()
        while isRunning, lock.withLock({ leg.open }) {
            let received = leg.media.receive()
            afterReceive?(leg.media)
            switch received {
            case .audio(let frame):
                lastHeard = Date()
                lock.withLock { stats.receivedAudio += 1 }
                announceConnected(leg)
                play(frame, on: leg)
            case .silence:
                lastHeard = Date()
                lock.withLock {
                    stats.receivedSilence += 1
                    leg.level *= 0.8
                }
                announceConnected(leg)
            case .nothing:
                if Date().timeIntervalSince(lastHeard) > Self.dropAfterSeconds {
                    dropped(leg, connectionClosed: false)
                    return
                }
            case .closed:
                if isRunning { dropped(leg, connectionClosed: true) }
                return
            }
        }
    }

    private func announceConnected(_ leg: Leg) {
        let (first, callback) = lock.withLock { () -> (Bool, (@Sendable () -> Void)?) in
            defer { leg.heardFrom = true }
            return (!leg.heardFrom, leg.onConnected)
        }
        if first { callback?() }
    }

    /// A leg is over. The call goes on while any leg is open: on a group call
    /// the host decides, from `onDropped`, whether it is over.
    private func dropped(_ leg: Leg, connectionClosed: Bool) {
        let (wasOpen, callback) = lock.withLock { () -> (Bool, (@Sendable (Bool) -> Void)?) in
            let was = leg.open
            leg.open = false
            leg.mix.removeAll()
            if !legs.contains(where: \.open) { running = false }
            return (was, leg.onDropped)
        }
        leg.media.close()
        if wasOpen { callback?(connectionClosed) }
    }

    /// Close a leg on purpose: no `onDropped`.
    private func close(_ leg: Leg) {
        lock.withLock {
            leg.open = false
            leg.mix.removeAll()
        }
        leg.media.close()
    }

    private func play(_ frame: Data, on leg: Leg) {
        #if DEBUG
            // Headless, the player was never attached to the engine, and
            // scheduling a buffer on it raises — which ended the app the first
            // time a call's other end sent real audio rather than silence (an
            // Android emulator's microphone sends a tone). Counted, not played.
            if Self.headless {
                lock.withLock { stats.played += 1 }
                return
            }
        #endif
        let player = leg.player
        let decoder = leg.decoder
        let compressed = AVAudioCompressedBuffer(
            format: opusFormat, packetCapacity: 1, maximumPacketSize: max(frame.count, 1))
        frame.withUnsafeBytes { src in
            if let base = src.baseAddress {
                compressed.data.copyMemory(from: base, byteCount: frame.count)
            }
        }
        compressed.byteLength = UInt32(frame.count)
        compressed.packetCount = 1
        compressed.packetDescriptions?.pointee = AudioStreamPacketDescription(
            mStartOffset: 0, mVariableFramesInPacket: 0, mDataByteSize: UInt32(frame.count))

        // Room for a whole Opus frame at 48 kHz, whatever the encoder chose.
        guard let pcm = AVAudioPCMBuffer(pcmFormat: pcmFormat, frameCapacity: 2_880) else { return }
        var supplied = false
        var error: NSError?
        let status = decoder.convert(to: pcm, error: &error) { _, inputStatus in
            if supplied {
                inputStatus.pointee = .noDataNow
                return nil
            }
            supplied = true
            inputStatus.pointee = .haveData
            return compressed
        }
        guard status != .error, error == nil, pcm.frameLength > 0 else { return }

        // For the host of a group call: how loud, and a copy for the others.
        if let channel = pcm.floatChannelData?[0] {
            let samples = Array(UnsafeBufferPointer(start: channel, count: Int(pcm.frameLength)))
            let rms = (samples.reduce(0) { $0 + $1 * $1 } / Float(max(samples.count, 1))).squareRoot()
            lock.withLock {
                leg.level = leg.level * 0.8 + rms * 0.2
                if legs.count > 1 {
                    var frame = Array(samples.prefix(samplesPerFrame))
                    if frame.count < samplesPerFrame {
                        frame += [Float](repeating: 0, count: samplesPerFrame - frame.count)
                    }
                    leg.mix.append(frame)
                    // At most a few frames behind; older ones are dropped, as
                    // for playback.
                    if leg.mix.count > 5 { leg.mix.removeFirst(leg.mix.count - 5) }
                }
            }
        }

        let maxQueued = Self.maxQueuedPlaybackMs / Int(VoidCore.frameDurationMs)
        let behind = lock.withLock { leg.scheduledFrames >= maxQueued }
        if behind {
            // Drop the oldest audio rather than fall further behind. `stop`
            // discards everything scheduled; each dropped buffer's completion
            // handler still runs and keeps the count honest.
            player.stop()
            player.play()
        }
        lock.withLock {
            leg.scheduledFrames += 1
            stats.played += 1
        }
        player.scheduleBuffer(pcm) { [weak self] in
            guard let self else { return }
            self.lock.withLock { leg.scheduledFrames = max(0, leg.scheduledFrames - 1) }
        }
    }

    // MARK: Interruptions

    /// A phone call or Siri takes the audio hardware. Frames keep going out as
    /// silence meanwhile — the cadence never varies — and audio resumes when the
    /// interruption ends.
    private func handleInterruption(_ note: Notification) {
        guard let raw = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
            let type = AVAudioSession.InterruptionType(rawValue: raw)
        else { return }
        switch type {
        case .began:
            lock.withLock { captured.removeAll() }
        case .ended:
            guard isRunning else { return }
            try? AVAudioSession.sharedInstance().setActive(true)
            audioQueue.async { [weak self] in self?.restart() }
        @unknown default:
            break
        }
    }
}
