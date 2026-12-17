//  AppLockUITests.swift
//
//  Drives the real app in one Simulator, offline: set a PIN and a duress PIN,
//  let Void lock, and type the duress PIN at the lock screen (D-047). Void
//  must not unlock: it destroys its key and store and opens again empty —
//  which shows here as no PIN, since the PIN was kept in the store that went.
//  The two-phone run (EndToEndUITests) covers the PIN itself.

import XCTest

final class AppLockUITests: XCTestCase {
    private let pin = "2468"
    private let duressPin = "9753"
    /// `VoidText.duressConfirmation`, the phrase setting a duress PIN asks for.
    private let confirmation = "I understand this cannot be undone"

    func testTheDuressPinOpensVoidEmpty() {
        let app = XCUIApplication()
        // Not a test of the screen shield (D-051): on iOS 18 XCTest cannot
        // scroll to an element inside the shielded layer, so it is lifted.
        app.launchArguments += ["-uiTestsSkipOnboarding", "-uiTestsAllowScreenshots"]
        app.launch()
        XCTAssertTrue(app.buttons["Add contact"].waitForExistence(timeout: 30), "Void never opened")

        openAppLock(app)
        tapWhenReady(app.buttons["setPinButton"])
        type(pin, into: app.secureTextFields["newPinField"])
        type(pin, into: app.secureTextFields["repeatPinField"])
        tapWhenReady(app.buttons["savePinButton"])
        XCTAssertTrue(app.buttons["Change PIN"].waitForExistence(timeout: 60), "the PIN was never set")

        scrollTo(app.buttons["setDuressPinButton"], in: app)
        tapWhenReady(app.buttons["setDuressPinButton"])
        type(pin, into: app.secureTextFields["currentPinField"])
        type(duressPin, into: app.secureTextFields["duressPinField"])
        type(confirmation, into: app.textFields["duressPhraseField"])
        tapWhenReady(app.buttons["savePinButton"])
        XCTAssertTrue(
            labelled(app, "Duress PIN is set").waitForExistence(timeout: 60), "the duress PIN was never set")
        attach(app, "duress-pin-set")

        // Lock as soon as Void is left, so the test need not wait.
        scrollTo(app.buttons["relockPicker"], in: app)
        tapWhenReady(app.buttons["relockPicker"])
        tapWhenReady(app.buttons["Immediately"].firstMatch)
        XCUIDevice.shared.press(.home)
        sleep(2)
        app.activate()
        let pinField = app.secureTextFields["lockPinField"]
        XCTAssertTrue(pinField.waitForExistence(timeout: 30), "Void didn't ask for the PIN on return")

        type(duressPin, into: pinField)
        app.buttons["lockUnlockButton"].tap()

        // From outside, the lock screen simply goes away — onto a Void with
        // nothing in it.
        XCTAssertTrue(
            app.buttons["Add contact"].waitForExistence(timeout: 60), "Void didn't open again after the duress PIN")
        XCTAssertFalse(pinField.exists, "the lock screen stayed")
        attach(app, "after-duress-pin")
        openAppLock(app)
        XCTAssertTrue(
            app.buttons["setPinButton"].waitForExistence(timeout: 30),
            "a PIN is still set: what it was kept in survived the duress PIN")
        XCTAssertFalse(app.buttons["Change PIN"].exists, "the old PIN survived the duress PIN")
        XCTAssertFalse(labelled(app, "Duress PIN is set").exists, "the duress PIN survived itself")
    }

    // MARK: Helpers

    private func openAppLock(_ app: XCUIApplication) {
        tapWhenReady(app.tabBars.buttons["Security"])
        // The Security list makes its rows only as they scroll into view.
        scrollTo(app.buttons["appLockRow"], in: app)
        tapWhenReady(app.buttons["appLockRow"])
    }

    private func labelled(_ app: XCUIApplication, _ text: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch
    }

    private func type(_ text: String, into field: XCUIElement) {
        XCTAssertTrue(field.waitForExistence(timeout: 20), "no field for \(text.prefix(12))")
        field.tap()
        field.typeText(text)
    }

    private func scrollTo(_ element: XCUIElement, in app: XCUIApplication) {
        for _ in 0..<6 where !element.isHittable {
            app.swipeUp()
        }
        for _ in 0..<8 where !element.isHittable {
            app.swipeDown()
        }
    }

    private func tapWhenReady(_ element: XCUIElement, timeout: TimeInterval = 15) {
        XCTAssertTrue(element.waitForExistence(timeout: timeout), "\(element) never appeared")
        element.tap()
    }

    private func attach(_ app: XCUIApplication, _ name: String) {
        let attachment = XCTAttachment(screenshot: app.screenshot())
        attachment.lifetime = .keepAlways
        attachment.name = name
        add(attachment)
    }
}
