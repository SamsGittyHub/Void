//  MediaPreparationTests.swift
//
//  What the app makes before it sends something it captured: a profile picture
//  squared and shrunk (D-042), and the length a voice message shows (D-043).

import UIKit
import XCTest

@testable import Void

final class MediaPreparationTests: XCTestCase {
    func testAProfilePictureIsTheMiddleSquareAt512Pixels() throws {
        // Wide, with a band of colour down the middle that the square keeps.
        let size = CGSize(width: 1200, height: 600)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let image = UIGraphicsImageRenderer(size: size, format: format).image { context in
            UIColor.black.setFill()
            context.fill(CGRect(origin: .zero, size: size))
            UIColor.red.setFill()
            context.fill(CGRect(x: 300, y: 0, width: 600, height: 600))
        }

        let file = try XCTUnwrap(OutgoingMedia.prepareProfilePicture(image))
        defer { TempFiles.remove(file.url) }
        XCTAssertEqual(file.mime, "image/jpeg")
        XCTAssertEqual(file.width, 512)
        XCTAssertEqual(file.height, 512)
        let data = try Data(contentsOf: file.url)
        XCTAssertLessThan(data.count, 100_000, "small enough to cross Tor in seconds")
        let decoded = try XCTUnwrap(UIImage(data: data))
        XCTAssertEqual(decoded.size, CGSize(width: 512, height: 512))

        // A corner is the red middle, not the black sides.
        let corner = try XCTUnwrap(decoded.cgImage?.cropping(to: CGRect(x: 4, y: 4, width: 1, height: 1)))
        var rgba = [UInt8](repeating: 0, count: 4)
        rgba.withUnsafeMutableBytes { buffer in
            let context = CGContext(
                data: buffer.baseAddress, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4,
                space: CGColorSpaceCreateDeviceRGB(),
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
            context?.draw(corner, in: CGRect(x: 0, y: 0, width: 1, height: 1))
        }
        XCTAssertGreaterThan(Int(rgba[0]), 200, "kept the middle of the picture")
        XCTAssertLessThan(Int(rgba[1]), 60)
    }

    func testARecordingsLengthReadsLikeAClock() {
        XCTAssertEqual(ClockText.clock(0), "0:00")
        XCTAssertEqual(ClockText.clock(7.9), "0:07")
        XCTAssertEqual(ClockText.clock(92), "1:32")
        XCTAssertEqual(ClockText.clock(300), "5:00")
    }
}
