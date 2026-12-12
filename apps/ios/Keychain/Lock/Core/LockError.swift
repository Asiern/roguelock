import Foundation

/// Every failure the lock client can report. `code` is a stable, short
/// identifier that the HIL controller reads from the UI and from the log.
nonisolated enum LockError: Error, LocalizedError, Equatable {
    // Link (BLE)
    case bluetoothUnavailable(String)
    case lockNotFound
    case timeout(String)
    case disconnected
    case gatt(String)
    case fragmentation(String)

    // Security channel
    case alert(UInt8)
    case handshakeFailed(String)
    case replayDetected
    case decryptFailed
    case unexpectedRecord(String)
    case modeNotImplemented(SecurityMode)

    // Lock protocol
    case malformedMessage(String)
    case unexpectedMessage(String)
    case rejected(ResponseStatus)

    var code: String {
        switch self {
        case .bluetoothUnavailable: "bluetooth_unavailable"
        case .lockNotFound: "lock_not_found"
        case .timeout: "timeout"
        case .disconnected: "disconnected"
        case .gatt: "gatt_error"
        case .fragmentation: "fragmentation_error"
        case .alert(let raw): "alert_" + (AlertCode(rawValue: raw)?.name ?? String(format: "0x%02x", raw))
        case .handshakeFailed: "handshake_failed"
        case .replayDetected: "replay_detected"
        case .decryptFailed: "decrypt_failed"
        case .unexpectedRecord: "unexpected_record"
        case .modeNotImplemented: "mode_not_implemented"
        case .malformedMessage: "malformed_message"
        case .unexpectedMessage: "unexpected_message"
        case .rejected(let status): "rejected_" + status.name
        }
    }

    var errorDescription: String? {
        switch self {
        case .bluetoothUnavailable(let why): "Bluetooth unavailable: \(why)"
        case .lockNotFound: "No lock found nearby"
        case .timeout(let step): "Timed out: \(step)"
        case .disconnected: "The lock disconnected"
        case .gatt(let why): "GATT error: \(why)"
        case .fragmentation(let why): "Fragmentation error: \(why)"
        case .alert: "Lock closed the session (\(code))"
        case .handshakeFailed(let why): "Secure session failed: \(why)"
        case .replayDetected: "Replayed message from the lock"
        case .decryptFailed: "Message from the lock failed authentication"
        case .unexpectedRecord(let why): "Unexpected record: \(why)"
        case .modeNotImplemented(let mode): "Security mode \(mode.name) is not implemented"
        case .malformedMessage(let why): "Malformed message: \(why)"
        case .unexpectedMessage(let why): "Unexpected message: \(why)"
        case .rejected(let status): "Lock rejected the command (\(status.name))"
        }
    }
}
