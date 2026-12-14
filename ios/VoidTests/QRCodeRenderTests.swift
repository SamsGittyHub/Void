//  QRCodeRenderTests.swift
//
//  An invitation is one QR code (D-027). This renders a real short link made
//  by the real core and reads it back with CoreImage's own detector — the round
//  trip a person's camera makes, without needing a camera. It replaces a test
//  of the thirteen-frame carousel, which only checked that a PNG was non-empty
//  and so passed on a placeholder image.

import CoreImage
import UIKit
import XCTest

@testable import Void

final class QRCodeRenderTests: XCTestCase {
    func testAnInvitationFromTheCoreRendersAsOneCodeThatReadsBack() throws {
        let core = try VoidCore()
        let (link, _) = try core.createInvite(
            relay: RelayConfig.address,
            myLabel: "Sam",
            contactLabel: "",
            now: UInt64(Date().timeIntervalSince1970),
            ttlSeconds: 3600
        )
        XCTAssertTrue(link.hasPrefix("void://i/"))
        XCTAssertLessThanOrEqual(link.count, 150, "one small code, easy to scan at arm's length")

        let image = try XCTUnwrap(QRCodeImage.render(link))
        let ciImage = try XCTUnwrap(CIImage(image: image))
        let detector = try XCTUnwrap(
            CIDetector(
                ofType: CIDetectorTypeQRCode, context: nil,
                options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]))
        let decoded = detector.features(in: ciImage).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
        XCTAssertEqual(decoded, [link], "the code must read back as exactly the link")
    }

    // MARK: The scanner's reader (D-039)

    private func invitationLink() throws -> String {
        try VoidCore().createInvite(
            relay: RelayConfig.address, myLabel: "Sam", contactLabel: "",
            now: UInt64(Date().timeIntervalSince1970), ttlSeconds: 3600
        ).link
    }

    /// The code as a camera might see it: on a dark screen around a white
    /// card, at `pixels` across, tilted, blurred, with glare and noise.
    private func photographed(
        _ link: String, pixels: CGFloat, tilt: CGFloat = 0, blur: Double = 0, glare: CGFloat = 0,
        noise: CGFloat = 0, inverted: Bool = false
    ) throws -> CGImage {
        let code = try XCTUnwrap(CIImage(image: try XCTUnwrap(QRCodeImage.render(link))))
        let card = CIImage(color: .white).cropped(to: code.extent.insetBy(dx: -40, dy: -40))
        let screen = CIImage(color: CIColor(red: 0.07, green: 0.07, blue: 0.09))
            .cropped(to: card.extent.insetBy(dx: -260, dy: -260))
        var image = code.composited(over: card).composited(over: screen)
        let scale = pixels / code.extent.width
        image = image.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        if tilt > 0 {
            let e = image.extent
            let d = tilt * e.width
            image = image.applyingFilter(
                "CIPerspectiveTransform",
                parameters: [
                    "inputTopLeft": CIVector(cgPoint: CGPoint(x: e.minX + d, y: e.maxY)),
                    "inputTopRight": CIVector(cgPoint: CGPoint(x: e.maxX - d, y: e.maxY - d * 0.6)),
                    "inputBottomLeft": CIVector(cgPoint: CGPoint(x: e.minX, y: e.minY)),
                    "inputBottomRight": CIVector(cgPoint: CGPoint(x: e.maxX, y: e.minY + d * 0.6)),
                ])
        }
        if blur > 0 { image = image.applyingGaussianBlur(sigma: blur) }
        if glare > 0 {
            let e = image.extent
            let spot = CIFilter(
                name: "CIRadialGradient",
                parameters: [
                    "inputCenter": CIVector(x: e.midX - e.width * 0.12, y: e.midY + e.height * 0.1),
                    "inputRadius0": 0, "inputRadius1": e.width * 0.2,
                    "inputColor0": CIColor(red: 1, green: 1, blue: 1, alpha: glare),
                    "inputColor1": CIColor(red: 1, green: 1, blue: 1, alpha: 0),
                ])!.outputImage!.cropped(to: e)
            image = spot.composited(over: image)
        }
        if noise > 0 {
            let grain = CIFilter(name: "CIRandomGenerator")!.outputImage!.cropped(to: image.extent)
                .applyingFilter(
                    "CIColorMatrix",
                    parameters: [
                        "inputRVector": CIVector(x: noise, y: 0, z: 0, w: 0),
                        "inputGVector": CIVector(x: 0, y: noise, z: 0, w: 0),
                        "inputBVector": CIVector(x: 0, y: 0, z: noise, w: 0),
                        "inputBiasVector": CIVector(x: -noise / 2, y: -noise / 2, z: -noise / 2, w: 0),
                    ])
            image = grain.applyingFilter("CIAdditionCompositing", parameters: ["inputBackgroundImage": image])
                .cropped(to: image.extent)
        }
        if inverted { image = image.applyingFilter("CIColorInvert") }
        return try XCTUnwrap(CIContext().createCGImage(image, from: image.extent))
    }

    func testTheCodeHasTheQuietZoneAndWholePixelModules() throws {
        let link = try invitationLink()
        let image = try XCTUnwrap(QRCodeImage.render(link)?.cgImage)
        let scale = Int(QRCodeImage.moduleScale)
        XCTAssertEqual(image.width % scale, 0, "every module the same whole number of pixels")
        XCTAssertEqual(image.width, image.height)
        // The outer four modules are white all round.
        let data = try XCTUnwrap(image.dataProvider?.data) as Data
        let perRow = image.bytesPerRow
        let bytesPerPixel = image.bitsPerPixel / 8
        let margin = 4 * scale
        for y in [0, margin / 2, margin - 1, image.height - 1] {
            for x in stride(from: 0, to: image.width, by: 7) {
                XCTAssertGreaterThan(data[y * perRow + x * bytesPerPixel], 200, "dark pixel at \(x),\(y)")
            }
        }
    }

    func testTheScannersReaderFindsTheLinkTheWayACameraSeesIt() throws {
        let link = try invitationLink()
        // A phone held a hand's width away fills much of a 1080p frame; a
        // farther, smaller one, down to about a fifth of the frame's width.
        let cases: [(String, CGImage)] = [
            ("large", try photographed(link, pixels: 700)),
            ("small", try photographed(link, pixels: 260)),
            ("tilted", try photographed(link, pixels: 420, tilt: 0.18, blur: 0.8, noise: 0.08)),
            // A reflection over part of the code. A bigger, brighter one
            // can wash out more than error correction recovers in any single
            // frame; the live scanner reads every frame, and the next one,
            // with the phone tilted a little, has it somewhere else.
            ("glare", try photographed(link, pixels: 420, blur: 0.8, glare: 0.45, noise: 0.08)),
            ("soft focus", try photographed(link, pixels: 420, blur: 1.6, noise: 0.1)),
            ("screen inverted", try photographed(link, pixels: 420, inverted: true)),
        ]
        for (name, picture) in cases {
            XCTAssertEqual(QRDecoder.read(picture).link, link, name)
        }
    }

    func testTheReaderPicksTheVoidCodeAndIgnoresOthers() throws {
        let link = try invitationLink()
        let other = try XCTUnwrap(CIImage(image: try XCTUnwrap(QRCodeImage.render("https://example.com/menu"))))
        let ours = try XCTUnwrap(CIImage(image: try XCTUnwrap(QRCodeImage.render(link))))
        let side = ours.extent.width
        let both = other.transformed(by: CGAffineTransform(translationX: side * 1.2, y: 0))
            .composited(over: ours)
            .composited(
                over: CIImage(color: .white).cropped(
                    to: CGRect(x: -40, y: -40, width: side * 2.4 + 80, height: side + 80)))
        let picture = try XCTUnwrap(CIContext().createCGImage(both, from: both.extent))
        XCTAssertEqual(QRDecoder.read(picture).link, link)

        let onlyOther = try XCTUnwrap(CIContext().createCGImage(other, from: other.extent))
        let result = QRDecoder.read(onlyOther)
        XCTAssertNil(result.link)
        XCTAssertTrue(result.sawOtherCode, "so the scanner can say it isn't a Void code")
    }

    func testALinkFoundInText() {
        let link = "void://i/abc.onion:9443#ABCDEFGH"
        XCTAssertEqual(findVoidLink(in: "Add me on Void: \(link).\n\nThanks"), link)
        XCTAssertEqual(findVoidLink(in: "(\(link))"), link)
        XCTAssertEqual(findVoidLink(in: "VOID://I/ABC.ONION:9443#ABCDEFGH"), "VOID://I/ABC.ONION:9443#ABCDEFGH")
        XCTAssertNil(findVoidLink(in: "void://"))
        XCTAssertNil(findVoidLink(in: "nothing here"))
    }
}
