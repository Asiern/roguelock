import CryptoKit
import Foundation
import os

/// One secure session with a lock: handshake + lock-protocol requests over a
/// connected BLELink (PROTOCOL.md §4-5).
@MainActor
final class LockSession {
    private let link: BLELink
    private let channel: SecureChannel
    private let log = Logger(subsystem: "asiern.Keychain", category: "session")
    private var seq: UInt16 = 0

    /// Unsolicited EVENT messages (lock state changes) received so far.
    private(set) var events: [LockMessage] = []
    var onMessage: ((_ outgoing: Bool, _ message: LockMessage) -> Void)?

    init(link: BLELink, mode: SecurityMode, psk: SymmetricKey) {
        self.link = link
        self.channel = SecureChannels.make(mode, psk: psk)
    }

    func handshake() async throws {
        guard let hello = try channel.clientHello() else { return }
        try await link.send(hello)
        let finished = try channel.handleServerHello(try await link.receive())
        try await link.send(finished)
        log.info("secure session established (\(self.channel.mode.name, privacy: .public))")
    }

    // MARK: Commands

    func getInfo() async throws -> LockInfo {
        let response = try await request(.getInfo)
        return try LockInfo(body: try Self.requireOK(response))
    }

    func getStatus() async throws -> LockState {
        try Self.lockState(of: try await request(.getStatus))
    }

    func unlock(userId: UInt16, key: SymmetricKey) async throws -> LockState {
        try await actuate(.unlock, userId: userId, key: key)
    }

    func lock(userId: UInt16, key: SymmetricKey) async throws -> LockState {
        try await actuate(.lock, userId: userId, key: key)
    }

    /// GET_CHALLENGE, then LOCK/UNLOCK with a proof bound to that challenge.
    private func actuate(_ type: MessageType, userId: UInt16, key: SymmetricKey) async throws -> LockState {
        let challenge = try Self.requireOK(try await request(.getChallenge))
        guard challenge.count == 16 else { throw LockError.malformedMessage("challenge length") }

        let seq = nextSeq()
        let payload = Actuation.payload(userKey: key, challenge: challenge, type: type, seq: seq, userId: userId)
        return try Self.lockState(of: try await exchange(LockMessage(type: type.rawValue, seq: seq, payload: payload)))
    }

    // MARK: Transport

    private func request(_ type: MessageType, payload: Data = Data()) async throws -> LockMessage {
        try await exchange(LockMessage(type: type.rawValue, seq: nextSeq(), payload: payload))
    }

    private func exchange(_ request: LockMessage) async throws -> LockMessage {
        onMessage?(true, request)
        try await link.send(try channel.seal(request.encoded()))
        let expectedType = request.type | MessageType.responseBit
        while true {
            let message = try LockMessage(decoding: try channel.open(try await link.receive()))
            onMessage?(false, message)
            guard message.version == LockProtocol.version else {
                throw LockError.unexpectedMessage("protocol version \(message.version)")
            }
            if message.isEvent {
                events.append(message)
                continue
            }
            guard message.type == expectedType, message.seq == request.seq else {
                throw LockError.unexpectedMessage(String(format: "type 0x%02x seq %d", message.type, message.seq))
            }
            return message
        }
    }

    private func nextSeq() -> UInt16 {
        seq &+= 1
        return seq
    }

    private static func requireOK(_ response: LockMessage) throws -> Data {
        let status = try response.status()
        guard status == .ok else { throw LockError.rejected(status) }
        return response.body
    }

    private static func lockState(of response: LockMessage) throws -> LockState {
        let body = try requireOK(response)
        guard let raw = body.first, let state = LockState(rawValue: raw) else {
            throw LockError.malformedMessage("missing lock state")
        }
        return state
    }
}
