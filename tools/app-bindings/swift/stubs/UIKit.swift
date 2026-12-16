// Linux stand-in for the slice of UIKit that AppState.swift uses: whether the
// app is in front, background time, and decoding a picture. Type-checking
// only; it says nothing about whether view code compiles.
@_exported import Foundation

public struct UIBackgroundTaskIdentifier: Equatable, Sendable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }
    public static let invalid = UIBackgroundTaskIdentifier(rawValue: 0)
}

@MainActor
public final class UIApplication {
    public enum State: Int, Sendable {
        case active, inactive, background
    }

    public static let shared = UIApplication()
    public var applicationState: State { .active }
    public func beginBackgroundTask(
        withName taskName: String?, expirationHandler handler: (@MainActor @Sendable () -> Void)? = nil
    ) -> UIBackgroundTaskIdentifier { .invalid }
    public func endBackgroundTask(_ identifier: UIBackgroundTaskIdentifier) {}
}

open class UIImage: @unchecked Sendable {
    public init?(data: Data) {}
    public var size: CGSize { CGSize(width: 0, height: 0) }
    public func preparingThumbnail(of size: CGSize) -> UIImage? { nil }
}
