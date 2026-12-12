import CryptoKit
import Foundation

/// App-side security layer between the BLE byte pipe and the lock protocol
/// (PROTOCOL.md §4). One instance per connection.
nonisolated protocol SecureChannel: AnyObject {
    var mode: SecurityMode { get }
    var isEstablished: Bool { get }

    /// First handshake record to send, or nil if the mode has no handshake.
    func clientHello() throws -> Data?
    /// Processes the lock's handshake record; returns the next record to send.
    func handleServerHello(_ record: Data) throws -> Data
    /// Protects an outgoing lock-protocol message.
    func seal(_ message: Data) throws -> Data
    /// Verifies and unwraps an incoming record into a lock-protocol message.
    func open(_ record: Data) throws -> Data
}

nonisolated enum SecureChannels {
    static func make(_ mode: SecurityMode, psk: SymmetricKey) -> SecureChannel {
        switch mode {
        case .plaintext: PlaintextChannel()
        case .aead: AeadChannel(psk: psk)
        case .dtls: DtlsChannel()
        }
    }

    /// Throws `.alert` if the record is an ALERT from the lock.
    static func checkAlert(_ record: Data) throws {
        guard record.first == RecordType.alert.rawValue else { return }
        throw LockError.alert(record.count > 1 ? record.byte(at: 1) : 0)
    }
}

// MARK: - Plaintext

nonisolated final class PlaintextChannel: SecureChannel {
    let mode = SecurityMode.plaintext
    let isEstablished = true

    func clientHello() throws -> Data? { nil }

    func handleServerHello(_ record: Data) throws -> Data {
        throw LockError.unexpectedRecord("no handshake in plaintext mode")
    }

    func seal(_ message: Data) throws -> Data {
        Data([RecordType.data.rawValue]) + message
    }

    func open(_ record: Data) throws -> Data {
        try SecureChannels.checkAlert(record)
        guard record.first == RecordType.data.rawValue else {
            throw LockError.unexpectedRecord("expected DATA")
        }
        return record.suffix(from: 1)
    }
}

// MARK: - DTLS (specified, not implemented)

/// DTLS 1.2 needs a third-party stack on iOS (Network.framework only runs
/// DTLS over UDP). Kept behind the same interface; see PROTOCOL.md §4.4.
nonisolated final class DtlsChannel: SecureChannel {
    let mode = SecurityMode.dtls
    let isEstablished = false

    func clientHello() throws -> Data? { throw LockError.modeNotImplemented(.dtls) }
    func handleServerHello(_ record: Data) throws -> Data { throw LockError.modeNotImplemented(.dtls) }
    func seal(_ message: Data) throws -> Data { throw LockError.modeNotImplemented(.dtls) }
    func open(_ record: Data) throws -> Data { throw LockError.modeNotImplemented(.dtls) }
}
