import CryptoKit
import Foundation

/// PSK-authenticated ECDHE P-256 + HKDF-SHA256 + AES-128-GCM (PROTOCOL.md §4.3).
///
///     app  -> lock  ClientHello     16 01 | suite | app_pub[65] | app_random[16]
///     lock -> app   ServerHello     16 02 | lock_pub[65] | lock_random[16] | lock_mac[32]
///     app  -> lock  ClientFinished  16 03 | app_mac[32]
///     both          DATA            17 | ctr u32 | ciphertext | tag[16]
nonisolated final class AeadChannel: SecureChannel {
    private enum Handshake {
        static let clientHello: UInt8 = 0x01
        static let serverHello: UInt8 = 0x02
        static let clientFinished: UInt8 = 0x03
        static let suite: UInt8 = 0x01
        static let infoLabel = Data("roguelock/v1 aead".utf8)
        static let pubLength = 65
        static let randomLength = 16
        static let macLength = 32
        static let tagLength = 16
        static let serverHelloLength = 2 + pubLength + randomLength + macLength
    }

    let mode = SecurityMode.aead

    private let psk: Data
    private let ephemeral = P256.KeyAgreement.PrivateKey()
    private var hello = Data()
    private var txKey: SymmetricKey? // app -> lock
    private var rxKey: SymmetricKey? // lock -> app
    private var txCounter: UInt32 = 0
    private var rxLast: UInt32?

    var isEstablished: Bool { txKey != nil }

    init(psk: SymmetricKey) { self.psk = psk.withUnsafeBytes { Data($0) } }

    func clientHello() throws -> Data? {
        var record = Data([RecordType.handshake.rawValue, Handshake.clientHello, Handshake.suite])
        record.append(ephemeral.publicKey.x963Representation) // 04 | X | Y
        record.append(Self.random(Handshake.randomLength))
        hello = record
        return record
    }

    func handleServerHello(_ record: Data) throws -> Data {
        try SecureChannels.checkAlert(record)
        guard !hello.isEmpty, !isEstablished,
              record.count == Handshake.serverHelloLength,
              record.byte(at: 0) == RecordType.handshake.rawValue,
              record.byte(at: 1) == Handshake.serverHello
        else { throw LockError.handshakeFailed("malformed ServerHello") }

        let lockPub = record.slice(2, Handshake.pubLength)
        let lockRandom = record.slice(2 + Handshake.pubLength, Handshake.randomLength)
        let lockMac = record.suffix(from: 2 + Handshake.pubLength + Handshake.randomLength)

        let peer: P256.KeyAgreement.PublicKey
        do { peer = try P256.KeyAgreement.PublicKey(x963Representation: lockPub) }
        catch { throw LockError.handshakeFailed("invalid lock public key") }

        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: peer)
        let th = Data(SHA256.hash(data: hello + lockPub + lockRandom))
        let okm = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: psk, sharedInfo: Handshake.infoLabel + th, outputByteCount: 96
        ).withUnsafeBytes { Data($0) }

        let finApp = SymmetricKey(data: okm.slice(32, 32))
        let finLock = SymmetricKey(data: okm.slice(64, 32))

        // Authenticates the lock: only a holder of the PSK can produce lock_mac.
        // Without this check the ECDH exchange is open to a man in the middle.
        guard HMAC<SHA256>.isValidAuthenticationCode(lockMac, authenticating: th, using: finLock) else {
            throw LockError.handshakeFailed("lock failed PSK authentication")
        }

        txKey = SymmetricKey(data: okm.slice(0, 16))
        rxKey = SymmetricKey(data: okm.slice(16, 16))
        hello = Data()

        var finished = Data([RecordType.handshake.rawValue, Handshake.clientFinished])
        finished.append(Data(HMAC<SHA256>.authenticationCode(for: th, using: finApp)))
        return finished
    }

    func seal(_ message: Data) throws -> Data {
        guard let txKey else { throw LockError.handshakeFailed("session not established") }
        guard txCounter < UInt32.max else { throw LockError.handshakeFailed("counter exhausted") }
        let ctr = txCounter
        txCounter += 1

        var header = Data([RecordType.data.rawValue])
        header.appendU32(ctr)
        let box = try AES.GCM.seal(message, using: txKey, nonce: Self.nonce(ctr), authenticating: header)
        return header + box.ciphertext + box.tag
    }

    func open(_ record: Data) throws -> Data {
        try SecureChannels.checkAlert(record)
        guard let rxKey else { throw LockError.unexpectedRecord("DATA before handshake") }
        guard record.count >= 5 + Handshake.tagLength, record.first == RecordType.data.rawValue else {
            throw LockError.unexpectedRecord("malformed DATA")
        }
        let ctr = record.readU32(at: 1)
        if let last = rxLast, ctr <= last { throw LockError.replayDetected }

        let header = record.slice(0, 5)
        let ciphertext = record.slice(5, record.count - 5 - Handshake.tagLength)
        let tag = record.suffix(from: record.count - Handshake.tagLength)
        do {
            let box = try AES.GCM.SealedBox(nonce: Self.nonce(ctr), ciphertext: ciphertext, tag: tag)
            let message = try AES.GCM.open(box, using: rxKey, authenticating: header)
            rxLast = ctr
            return message
        } catch {
            throw LockError.decryptFailed
        }
    }

    // nonce = 00 x 8 || ctr (big-endian)
    private static func nonce(_ ctr: UInt32) throws -> AES.GCM.Nonce {
        var bytes = Data(count: 8)
        bytes.appendU32(ctr)
        return try AES.GCM.Nonce(data: bytes)
    }

    private static func random(_ count: Int) -> Data {
        var g = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &g) })
    }
}
