//  EndToEndUITests.swift
//
//  Two phones, one relay, the live Tor network: everything a person would do,
//  driven through the real interface on two Simulators at once. One test plays
//  Ada, who makes an invitation; the other plays Bea, who accepts it. Then:
//  messages both ways, a photo, a group, a voice call, and a video call.
//
//  The two runs meet through files in a shared directory on the host — the
//  only thing they share. `scripts/run_ios_e2e.sh` starts a relay behind a
//  Tor onion service, launches both runs, and passes the directory and the
//  relay's address in the runner's environment:
//
//      E2E_DIR     the shared directory
//      E2E_RELAY   the relay's onion address
//      E2E_RUN     a name for this run, so each starts from a new identity
//      E2E_MODE    "qr" (the default): Bea scans Ada's code, in person, both
//                  phones staying in Void; "link": Ada sends the link from
//                  another app, Bea pastes it, both leaving Void for a minute
//
//  The Simulator has no camera either, so in "qr" mode Ada's run saves a
//  screenshot of the code on her screen and Bea's scanner reads that picture,
//  through the same decoder a camera frame goes through (QRScanner.swift).
//
//  Without those, both tests skip: CI's `xcodebuild test` has no relay.
//
//  The Simulator has no camera, so the video either side sends is the app's
//  own test pattern (see CallVideo.swift). Its microphone is the Mac's. What
//  this checks for media is what the call screen's details count: frames
//  sent, received, decoded and shown — it cannot listen.

import CoreImage
import XCTest

final class EndToEndUITests: XCTestCase {
    private var shared: URL!
    private var relay = ""
    private var run = "e2e"
    private var role = ""
    private var mode = "qr"
    /// "contact": stop once a message has gone each way.
    private var stop = ""

    override func setUpWithError() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let dir = environment["E2E_DIR"], let relay = environment["E2E_RELAY"] else {
            throw XCTSkip("Two-phone run: start it with scripts/run_ios_e2e.sh")
        }
        shared = URL(fileURLWithPath: dir)
        self.relay = relay
        run = environment["E2E_RUN"] ?? "e2e"
        mode = environment["E2E_MODE"] ?? "qr"
        stop = environment["E2E_STOP"] ?? ""
        continueAfterFailure = false
        addUIInterruptionMonitor(withDescription: "Permission") { alert in
            for label in ["Allow", "OK", "Allow While Using App"] where alert.buttons[label].exists {
                alert.buttons[label].tap()
                return true
            }
            return false
        }
    }

    // MARK: Ada

    func testAda() throws {
        role = "ada"
        let app = launch(as: "Ada")
        waitConnected(app)

        // An invitation, with our name on it and theirs for us.
        app.buttons["Add contact"].tap()
        type("Bea", into: field(app, "Their name (optional)"))
        type("Ada", into: field(app, "Your name (optional)"))
        app.buttons["createInviteButton"].tap()
        let code = app.descendants(matching: .any)["inviteQRCode"]
        XCTAssertTrue(code.waitForExistence(timeout: 20))
        let link = try XCTUnwrap(readQRCode(code), "the code on screen must read back as a link")
        XCTAssertTrue(link.hasPrefix("void://i/"), link)
        note("invitation made: \(link.prefix(24))…")
        snapshot(app, "01-ada-invitation")
        let made = Date()
        if mode == "qr" {
            // Shown to Bea straight away, the way people do in person:
            // before it says Ready.
            try code.screenshot().pngRepresentation.write(to: shared.appendingPathComponent("qr.png"))
            post("qr-shown")
            note("code shown to Bea")
        }

        // The link can be sent only once the invitation is on the relay.
        let status = app.staticTexts["inviteStatus"]
        let share = app.buttons["shareInviteButton"]
        XCTAssertFalse(share.isEnabled && !status.label.contains("Ready"), "sharable before it was ready")
        XCTAssertTrue(
            waitUntil(timeout: 300) { status.label.contains("Ready") }, "the invitation never finished uploading")
        XCTAssertTrue(share.isEnabled, "ready, but the link can't be shared")
        note("invitation ready to share")

        if mode == "link" {
            // What a person does next on a phone: leave Void to send the link
            // in another app, long enough for iOS to suspend it, and come back.
            XCUIDevice.shared.press(.home)
            post("link", "Add me on Void: \(link)\n\nIf the link doesn't open, paste this into Void.")
            sleep(60)
            app.activate()
            // The privacy cover fades out as the app becomes active; a tap
            // before then lands on the cover, not the screen beneath.
            sleep(2)
            note("back in Void after a minute away")
        }

        // Bea collects it, confirms, and her handshake arrives. The sheet
        // says so — and if something swiped it away meanwhile, the contact
        // appearing in the list says the same thing.
        let row = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Bea'")).firstMatch
        let joined = app.buttons["openJoinedChat"]
        XCTAssertTrue(
            waitUntil(timeout: 600) {
                joined.exists || (status.exists && status.label.contains("joined. You can")) || row.exists
            },
            "Bea never joined")
        note("Bea joined, \(Int(Date().timeIntervalSince(made))) s after the code was made")
        snapshot(app, "02-ada-bea-joined")
        if app.buttons["Close"].exists {
            app.buttons["Close"].tap()
        }

        openConversation(app, "Bea")
        XCTAssertTrue(message(app, "Hi Ada, it's Bea").waitForExistence(timeout: 300), "Bea's first message")
        note("Bea's first message arrived")

        send(app, "Hello Bea, this is Ada over Tor")
        XCTAssertTrue(waitUntil(timeout: 180) { self.footer(app, "Sent").exists }, "never sent")
        note("message sent")
        post("ada-sent")
        if stop == "contact" {
            XCTAssertNotNil(wait(for: "bea-got-message", timeout: 600), "Bea never got Ada's message")
            note("done")
            return
        }

        // Bea sends a photo; it is fetched and opens.
        XCTAssertNotNil(wait(for: "bea-sent-photo", timeout: 600))
        let photo = app.descendants(matching: .any).matching(identifier: "attachmentPhoto").firstMatch
        XCTAssertTrue(photo.waitForExistence(timeout: 300), "the photo's pointer never arrived")
        XCTAssertTrue(
            waitUntil(timeout: 300) { (photo.value as? String)?.hasPrefix("loaded") == true },
            "the photo never downloaded")
        snapshot(app, "05-ada-photo-received")
        photo.tap()
        XCTAssertTrue(app.buttons["Share"].waitForExistence(timeout: 30), "the photo never opened")
        snapshot(app, "06-ada-photo-viewer")
        app.buttons["Done"].tap()
        note("photo received and opened")
        post("ada-got-photo")

        // A group (D-035): Ada makes it, writes, and hears Bea's reply.
        app.navigationBars.buttons["Chats"].tap()
        tapWhenReady(app.buttons["newGroupButton"], timeout: 10)
        type("Weekend", into: field(app, "Group name"))
        tapWhenReady(app.buttons["chooseContact-Bea"], timeout: 10)
        app.buttons["createGroupButton"].tap()
        XCTAssertTrue(
            message(app, "You made the group").waitForExistence(timeout: 30), "the group never opened")
        snapshot(app, "06a-ada-group-made")
        send(app, "Group hello from Ada")
        XCTAssertTrue(waitUntil(timeout: 180) { self.footer(app, "Sent").exists }, "the group message never sent")
        note("group made, message sent")
        post("ada-group-sent")
        XCTAssertTrue(
            message(app, "Group reply from Bea").waitForExistence(timeout: 400), "Bea's group reply")
        note("Bea's group reply arrived")
        snapshot(app, "06b-ada-group-reply")
        app.navigationBars.buttons["Chats"].tap()
        openConversation(app, "Bea")

        // A voice call, from Ada.
        app.buttons["callButton"].tap()
        tapWhenReady(app.buttons["callDisclosureContinue"], timeout: 15)
        XCTAssertTrue(
            app.staticTexts["callTimer"].waitForExistence(timeout: 300), "the voice call never connected")
        note("voice call connected")
        sleep(12)
        let voice = readStats(app, video: false)
        note("voice call stats: \(voice)")
        snapshot(app, "07-ada-voice-call")
        XCTAssertGreaterThan(voice.audioReceived + voice.silenceReceived, 50, "no media arrived")
        app.buttons["endCallButton"].tap()
        note("voice call ended")
        post("ada-voice-done")

        // A video call, from Bea.
        let answer = app.buttons["answerCallButton"]
        XCTAssertTrue(answer.waitForExistence(timeout: 400), "Bea's video call never rang")
        snapshot(app, "10-ada-incoming-video")
        answer.tap()
        tapWhenReady(app.buttons["callDisclosureContinue"], timeout: 15)
        XCTAssertTrue(app.staticTexts["callTimer"].waitForExistence(timeout: 180), "never connected")
        XCTAssertTrue(
            waitUntil(timeout: 120) { self.readStats(app, video: true).videoShown > 10 },
            "no video was shown")
        sleep(6)
        let video = readStats(app, video: true)
        note("video call stats: \(video)")
        snapshot(app, "11-ada-video-call")
        XCTAssertNotNil(wait(for: "bea-video-done", timeout: 300))
        note("done")
    }

    // MARK: Bea

    func testBea() throws {
        role = "bea"
        let app = launch(as: "Bea")
        waitConnected(app)

        if mode == "link" {
            let link = try XCTUnwrap(wait(for: "link", timeout: 900), "Ada never made an invitation")
            // Bea, too, was in another app when the link arrived.
            XCUIDevice.shared.press(.home)
            sleep(60)
            app.activate()
            // The privacy cover fades out as the app becomes active; a tap
            // before then lands on the cover, not the screen beneath.
            sleep(2)
            note("back in Void after a minute away")
            app.buttons["Add contact"].tap()
            tapWhenReady(app.buttons["Scan or paste"], timeout: 10)
            // The whole message, not just the link: Void finds the link in it.
            type(link.replacingOccurrences(of: "\n", with: " "), into: field(app, "void://…"))
            app.buttons["openLinkButton"].tap()
            note("opened the invitation")
        } else {
            // In person: scan the code on Ada's screen.
            XCTAssertNotNil(wait(for: "qr-shown", timeout: 900), "Ada never showed a code")
            app.buttons["Add contact"].tap()
            tapWhenReady(app.buttons["Scan or paste"], timeout: 10)
            tapWhenReady(app.buttons["scanCodeButton"], timeout: 10)
            note("scanning")
        }
        let opened = Date()

        let connect = app.buttons["confirmInviteButton"]
        XCTAssertTrue(connect.waitForExistence(timeout: 600), "the invitation never arrived")
        note("invitation arrived, \(Int(Date().timeIntervalSince(opened))) s after scanning")
        snapshot(app, "03-bea-connect")
        type("Hi Ada, it's Bea", into: field(app, "First message (optional)"))
        connect.tap()
        let tapped = Date()

        // The screen stays, showing the reply leave and then Ada confirm.
        let connecting = app.descendants(matching: .any)["connectingStatus"]
        XCTAssertTrue(connecting.waitForExistence(timeout: 30), "no progress after Connect")
        snapshot(app, "03b-bea-connecting")
        XCTAssertTrue(
            waitUntil(timeout: 600) { connecting.label.contains("Connected with") },
            "Ada never confirmed")
        note("connected, confirmed by Ada \(Int(Date().timeIntervalSince(tapped))) s after Connect")
        snapshot(app, "03c-bea-connected")
        tapWhenReady(app.buttons["openConnectedChat"], timeout: 10)

        XCTAssertTrue(
            message(app, "Hello Bea, this is Ada over Tor").waitForExistence(timeout: 400),
            "Ada's message never arrived")
        note("Ada's message arrived")
        snapshot(app, "04-bea-conversation")
        if stop == "contact" {
            post("bea-got-message")
            note("done")
            return
        }

        // A photo, made in the app (the Simulator's library cannot be driven).
        XCTAssertNotNil(wait(for: "ada-sent", timeout: 60))
        app.buttons["attachButton"].tap()
        tapWhenReady(app.buttons["attachTestPicture"], timeout: 10)
        let sent = app.descendants(matching: .any).matching(identifier: "attachmentPhoto").firstMatch
        XCTAssertTrue(sent.waitForExistence(timeout: 30))
        XCTAssertTrue(
            waitUntil(timeout: 400) { (sent.value as? String)?.contains("Sent") == true },
            "the photo never finished sending")
        note("photo sent")
        snapshot(app, "05-bea-photo-sent")
        post("bea-sent-photo")

        // Ada's group: it appears, with her message in it, and Bea answers.
        XCTAssertNotNil(wait(for: "ada-group-sent", timeout: 900), "Ada never made the group")
        app.navigationBars.buttons["Chats"].tap()
        openConversation(app, "Weekend")
        XCTAssertTrue(
            message(app, "Group hello from Ada").waitForExistence(timeout: 400),
            "Ada's group message never arrived")
        note("group appeared with Ada's message")
        snapshot(app, "06a-bea-group")
        send(app, "Group reply from Bea")
        XCTAssertTrue(waitUntil(timeout: 180) { self.footer(app, "Sent").exists }, "the reply never sent")
        note("group reply sent")
        snapshot(app, "06b-bea-group-replied")
        app.navigationBars.buttons["Chats"].tap()
        openConversation(app, "Ada")

        // Ada's voice call.
        let answer = app.buttons["answerCallButton"]
        XCTAssertTrue(answer.waitForExistence(timeout: 600), "Ada's call never rang")
        snapshot(app, "07-bea-incoming-voice")
        answer.tap()
        tapWhenReady(app.buttons["callDisclosureContinue"], timeout: 15)
        XCTAssertTrue(app.staticTexts["callTimer"].waitForExistence(timeout: 180), "never connected")
        note("voice call connected")
        XCTAssertNotNil(wait(for: "ada-voice-done", timeout: 300))
        XCTAssertTrue(waitUntil(timeout: 60) { !app.staticTexts["callTimer"].exists }, "the call never ended")
        note("voice call ended")

        // A video call, to Ada.
        sleep(5)
        app.buttons["videoCallButton"].tap()
        snapshot(app, "09-bea-video-disclosure")
        tapWhenReady(app.buttons["callDisclosureContinue"], timeout: 15)
        XCTAssertTrue(app.staticTexts["callTimer"].waitForExistence(timeout: 400), "the video call never connected")
        XCTAssertTrue(
            waitUntil(timeout: 120) { self.readStats(app, video: true).videoShown > 10 },
            "no video was shown")
        sleep(10)
        let video = readStats(app, video: true)
        note("video call stats: \(video)")
        snapshot(app, "11-bea-video-call")
        app.buttons["cameraButton"].tap()
        sleep(3)
        snapshot(app, "12-bea-camera-off")
        app.buttons["endCallButton"].tap()
        post("bea-video-done")
        note("done")
    }

    // MARK: Driving the app

    private func launch(as name: String) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments += [
            "-uiTestsSkipOnboarding", "-uiTestsAttachmentFixture",
            "-uiTestsDataSuffix", "\(run)\(name)", "-uiTestsRelay", relay,
        ]
        // What the scanner reads instead of a camera (QRScanner.swift).
        app.launchEnvironment["VOID_TEST_SCAN_IMAGE"] = shared.appendingPathComponent("qr.png").path
        app.launch()
        return app
    }

    private func waitConnected(_ app: XCUIApplication) {
        let connected = app.descendants(matching: .any)["connectionIndicator"]
        XCTAssertTrue(connected.waitForExistence(timeout: 420), "never connected over Tor")
        note("connected over Tor")
    }

    private func openConversation(_ app: XCUIApplication, _ name: String) {
        let row = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", name)).firstMatch
        XCTAssertTrue(row.waitForExistence(timeout: 60), "no conversation with \(name)")
        row.tap()
    }

    private func send(_ app: XCUIApplication, _ text: String) {
        type(text, into: field(app, "Message"))
        app.buttons["sendButton"].tap()
    }

    /// A text field by its placeholder. SwiftUI's vertical text fields do not
    /// answer to their label, but they do to this.
    private func field(_ app: XCUIApplication, _ placeholder: String) -> XCUIElement {
        let byPlaceholder = app.textFields.matching(NSPredicate(format: "placeholderValue == %@", placeholder))
        let views = app.textViews.matching(NSPredicate(format: "placeholderValue == %@", placeholder))
        return byPlaceholder.count > 0 ? byPlaceholder.firstMatch : views.firstMatch
    }

    private func message(_ app: XCUIApplication, _ text: String) -> XCUIElement {
        app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch
    }

    private func footer(_ app: XCUIApplication, _ text: String) -> XCUIElement {
        app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch
    }

    private func type(_ text: String, into field: XCUIElement) {
        XCTAssertTrue(field.waitForExistence(timeout: 20), "no field for \(text.prefix(12))")
        field.tap()
        field.typeText(text)
    }

    private func tapWhenReady(_ element: XCUIElement, timeout: TimeInterval) {
        XCTAssertTrue(element.waitForExistence(timeout: timeout), "\(element) never appeared")
        element.tap()
    }

    private struct Stats: CustomStringConvertible {
        var audioReceived = 0
        var silenceReceived = 0
        var audioSent = 0
        var videoSent = 0
        var videoShown = 0
        var description: String {
            "audio sent \(audioSent), received \(audioReceived) (+\(silenceReceived) silent); "
                + "video sent \(videoSent), shown \(videoShown)"
        }
    }

    /// Open the call's details, read what it has carried, close them again.
    private func readStats(_ app: XCUIApplication, video: Bool) -> Stats {
        let details = app.buttons["callDetailsButton"]
        guard details.waitForExistence(timeout: 10) else { return Stats() }
        details.tap()
        var stats = Stats()
        let numbers = { (id: String) -> [Int] in
            let element = app.staticTexts[id]
            guard element.waitForExistence(timeout: 5) else { return [] }
            return element.label.split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
        }
        let received = numbers("statsAudioReceived")
        if received.count >= 2 {
            stats.audioReceived = received[0]
            stats.silenceReceived = received[1]
        }
        stats.audioSent = numbers("statsAudioSent").first ?? 0
        if video {
            stats.videoSent = numbers("statsVideoSent").first ?? 0
            let shown = numbers("statsVideoReceived")
            stats.videoShown = shown.count >= 2 ? shown[1] : 0
        }
        snapshot(app, "stats-\(Int(Date().timeIntervalSince1970))")
        app.buttons["callDetailsDone"].tap()
        return stats
    }

    // MARK: Between the two runs

    private func post(_ name: String, _ value: String = "") {
        try? value.write(to: shared.appendingPathComponent(name), atomically: true, encoding: .utf8)
    }

    private func wait(for name: String, timeout: TimeInterval) -> String? {
        let url = shared.appendingPathComponent(name)
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if let value = try? String(contentsOf: url, encoding: .utf8) { return value }
            Thread.sleep(forTimeInterval: 1)
        }
        return nil
    }

    private func waitUntil(timeout: TimeInterval, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            Thread.sleep(forTimeInterval: 1)
        }
        return condition()
    }

    private func note(_ line: String) {
        let stamp = ISO8601DateFormatter().string(from: Date())
        let url = shared.appendingPathComponent("log-\(role).txt")
        let entry = "\(stamp) \(line)\n"
        if let handle = try? FileHandle(forWritingTo: url) {
            handle.seekToEndOfFile()
            handle.write(Data(entry.utf8))
            try? handle.close()
        } else {
            try? entry.write(to: url, atomically: true, encoding: .utf8)
        }
    }

    private func snapshot(_ app: XCUIApplication, _ name: String) {
        let shot = XCUIScreen.main.screenshot()
        let attachment = XCTAttachment(screenshot: shot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
        try? shot.pngRepresentation.write(to: shared.appendingPathComponent("\(name).png"))
    }

    private func readQRCode(_ element: XCUIElement) -> String? {
        guard let image = CIImage(image: element.screenshot().image),
            let detector = CIDetector(
                ofType: CIDetectorTypeQRCode, context: nil,
                options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        else { return nil }
        return detector.features(in: image).compactMap { ($0 as? CIQRCodeFeature)?.messageString }.first
    }
}
