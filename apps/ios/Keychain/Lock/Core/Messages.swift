import CryptoKit
import Foundation

/// Lock protocol message (PROTOCOL.md §5):
/// `ver u8 | type u8 | seq u16 | len u16 | payload` (big-endian).
nonisolated struct LockMessage: Equatable {
    static let headerLength = 6

    var version: UInt8 = LockProtocol.version
    var type: UInt8
    var seq: UInt16
    var payload: Data = Data()

    func encoded() -> Data {
        var out = Data([version, type])
        out.appendU16(seq)
        out.appendU16(UInt16(payload.count))
        out.append(payload)
        return out
    }

    init(type: UInt8, seq: UInt16, payload: Data = Data()) {
        self.type = type
        self.seq = seq
        self.payload = payload
    }

    init(decoding raw: Data) throws {
        guard raw.count >= Self.headerLength else { throw LockError.malformedMessage("short header") }
        let length = Int(raw.readU16(at: 4))
        guard raw.count == Self.headerLength + length else { throw LockError.malformedMessage("length mismatch") }
        version = raw.byte(at: 0)
        type = raw.byte(at: 1)
        seq = raw.readU16(at: 2)
        payload = raw.suffix(from: Self.headerLength)
    }

    var isEvent: Bool { type == MessageType.event.rawValue }

    /// Response status (first payload byte); throws if missing or unknown.
    func status() throws -> ResponseStatus {
        guard let raw = payload.first, let status = ResponseStatus(rawValue: raw) else {
            throw LockError.malformedMessage("missing status")
        }
        return status
    }

    /// Payload after the status byte.
    var body: Data { payload.isEmpty ? Data() : payload.suffix(from: 1) }
}

nonisolated struct LockInfo: Equatable {
    var protocolVersion: UInt8
    var firmware: String
    var supportedModes: UInt8
    var activeMode: UInt8
    var lockState: LockState
    var model: String

    /// Parses the GET_INFO body (after the status byte).
    init(body: Data) throws {
        guard body.count >= 8 else { throw LockError.malformedMessage("short GET_INFO") }
        let modelLength = Int(body.byte(at: 7))
        guard body.count == 8 + modelLength, let state = LockState(rawValue: body.byte(at: 6)) else {
            throw LockError.malformedMessage("bad GET_INFO")
        }
        protocolVersion = body.byte(at: 0)
        firmware = "\(body.byte(at: 1)).\(body.byte(at: 2)).\(body.byte(at: 3))"
        supportedModes = body.byte(at: 4)
        activeMode = body.byte(at: 5)
        lockState = state
        model = String(decoding: body.slice(8, modelLength), as: UTF8.self)
    }
}

nonisolated enum Actuation {
    /// proof = HMAC-SHA256(k_user, challenge || type || seq || user_id)  (PROTOCOL.md §5.1)
    static func proof(userKey: SymmetricKey, challenge: Data, type: MessageType, seq: UInt16, userId: UInt16) -> Data {
        var signed = challenge
        signed.append(type.rawValue)
        signed.appendU16(seq)
        signed.appendU16(userId)
        return Data(HMAC<SHA256>.authenticationCode(for: signed, using: userKey))
    }

    static func payload(userKey: SymmetricKey, challenge: Data, type: MessageType, seq: UInt16, userId: UInt16) -> Data {
        var out = Data()
        out.appendU16(userId)
        out.append(proof(userKey: userKey, challenge: challenge, type: type, seq: seq, userId: userId))
        return out
    }
}
