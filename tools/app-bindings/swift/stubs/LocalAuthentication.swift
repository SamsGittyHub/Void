// Linux stand-in for the slice of LocalAuthentication that AppState.swift and
// AppLock.swift use: Face ID, Touch ID or the passcode. Type-checking only.
@_exported import Foundation

public enum LAPolicy: Int, Sendable {
    case deviceOwnerAuthenticationWithBiometrics = 1
    case deviceOwnerAuthentication = 2
}

open class LAContext {
    public init() {}
    // On Apple platforms `error` is an AutoreleasingUnsafeMutablePointer; call
    // sites pass `&error` either way.
    open func canEvaluatePolicy(_ policy: LAPolicy, error: UnsafeMutablePointer<NSError?>?) -> Bool {
        false
    }
    open func evaluatePolicy(_ policy: LAPolicy, localizedReason: String) async throws -> Bool {
        false
    }
}
