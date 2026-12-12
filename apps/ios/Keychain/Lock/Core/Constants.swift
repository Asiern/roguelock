import Foundation

// Wire constants of the RogueLock protocol. Must match roguelock/PROTOCOL.md,
// roguelock/src/config.h and tools/hil/roguelock_hil/constants.py.

nonisolated enum LockProtocol {
    static let version: UInt8 = 1
    static let maxMessage = 1024

    static let serviceUUID = "9A7E0001-6F2B-4C1E-9B8A-526F67754C6B"
    static let rxCharacteristicUUID = "9A7E0002-6F2B-4C1E-9B8A-526F67754C6B" // app -> lock (write)
    static let txCharacteristicUUID = "9A7E0003-6F2B-4C1E-9B8A-526F67754C6B" // lock -> app (notify)
}

/// Security mode of the channel. Chosen by the app's configuration, never
/// negotiated from what the lock advertises or reports (PROTOCOL.md §4.1).
nonisolated enum SecurityMode: UInt8, CaseIterable, Identifiable {
    case plaintext = 0
    case aead = 1
    case dtls = 2

    var id: UInt8 { rawValue }

    var name: String {
        switch self {
        case .plaintext: "plaintext"
        case .aead: "aead"
        case .dtls: "dtls"
        }
    }

    init?(name: String) {
        guard let mode = Self.allCases.first(where: { $0.name == name.lowercased() }) else { return nil }
        self = mode
    }
}

nonisolated enum RecordType: UInt8 {
    case alert = 0x15
    case handshake = 0x16
    case data = 0x17
}

nonisolated enum AlertCode: UInt8 {
    case handshakeFailure = 0x01
    case decryptError = 0x02
    case replay = 0x03
    case unexpectedMessage = 0x04
    case unsupportedMode = 0x05
    case internalError = 0x06

    var name: String {
        switch self {
        case .handshakeFailure: "handshake_failure"
        case .decryptError: "decrypt_error"
        case .replay: "replay"
        case .unexpectedMessage: "unexpected_message"
        case .unsupportedMode: "unsupported_mode"
        case .internalError: "internal_error"
        }
    }
}

nonisolated enum MessageType: UInt8 {
    case getInfo = 0x01
    case getChallenge = 0x02
    case unlock = 0x10
    case lock = 0x11
    case getStatus = 0x20
    case event = 0x80

    static let responseBit: UInt8 = 0x40
}

nonisolated enum ResponseStatus: UInt8 {
    case ok = 0x00
    case denied = 0x01
    case badChallenge = 0x02
    case badRequest = 0x03
    case unsupported = 0x04
    case internalError = 0xFF

    var name: String {
        switch self {
        case .ok: "ok"
        case .denied: "denied"
        case .badChallenge: "bad_challenge"
        case .badRequest: "bad_request"
        case .unsupported: "unsupported"
        case .internalError: "internal_error"
        }
    }
}

nonisolated enum LockState: UInt8 {
    case locked = 0
    case unlocked = 1

    var name: String { self == .locked ? "locked" : "unlocked" }
}
