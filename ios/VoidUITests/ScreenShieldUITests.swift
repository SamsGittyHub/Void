//  ScreenShieldUITests.swift
//
//  D-051: a screenshot of Void shows none of it. The app is launched without
//  the test-only switch that lets screenshots through, a screen with plenty
//  on it is opened, and the screenshot iOS hands back must be blank: every
//  sampled pixel the same colour.

import XCTest

final class ScreenShieldUITests: XCTestCase {
    func testScreenshotsShowNothingOfVoid() throws {
        let app = XCUIApplication()
        app.launchArguments += ["-uiTestsSkipOnboarding"]
        app.launch()

        let addContact = app.buttons["Add contact"]
        XCTAssertTrue(addContact.waitForExistence(timeout: 20))
        // A sheet too: presentations must be covered as well as the root.
        tapByPosition(addContact, in: app)
        let create = app.buttons["createInviteButton"]
        XCTAssertTrue(create.waitForExistence(timeout: 5))
        tapByPosition(create, in: app)
        XCTAssertTrue(app.descendants(matching: .any)["inviteQRCode"].waitForExistence(timeout: 10))

        let shot = XCUIScreen.main.screenshot()
        let attachment = XCTAttachment(screenshot: shot)
        attachment.lifetime = .keepAlways
        attachment.name = "shielded-screenshot"
        add(attachment)

        let distinct = try XCTUnwrap(Self.distinctColours(shot.image, ignoringTop: 0.07))
        XCTAssertLessThanOrEqual(distinct, 1, "the screenshot shows Void's content")
    }

    /// Tap where `element` is on screen. `element.tap()` first asks
    /// accessibility to scroll it into view, which iOS 18 refuses for
    /// anything inside the shielded layer; a tap at a point does not ask.
    private func tapByPosition(_ element: XCUIElement, in app: XCUIApplication) {
        let frame = element.frame
        app.coordinate(withNormalizedOffset: .zero)
            .withOffset(CGVector(dx: frame.midX, dy: frame.midY))
            .tap()
    }

    /// How many distinct colours a grid of samples finds below the status bar.
    private static func distinctColours(_ image: UIImage, ignoringTop fraction: CGFloat) -> Int? {
        guard let cg = image.cgImage else { return nil }
        let width = cg.width, height = cg.height
        var pixels = [UInt8](repeating: 0, count: width * height * 4)
        guard let ctx = CGContext(
            data: &pixels, width: width, height: height, bitsPerComponent: 8,
            bytesPerRow: width * 4, space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
        else { return nil }
        ctx.draw(cg, in: CGRect(x: 0, y: 0, width: width, height: height))
        var seen = Set<UInt32>()
        let top = Int(CGFloat(height) * fraction)
        let bottom = height - Int(CGFloat(height) * 0.04)   // the home indicator
        for y in stride(from: top, to: bottom, by: 23) {
            for x in stride(from: 0, to: width, by: 17) {
                let i = (y * width + x) * 4
                seen.insert(UInt32(pixels[i]) << 16 | UInt32(pixels[i + 1]) << 8 | UInt32(pixels[i + 2]))
            }
        }
        return seen.count
    }
}
