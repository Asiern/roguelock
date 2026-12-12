import Foundation
import Observation
import os

/// Drives one operation at a time against the lock and exposes its outcome to
/// the UI. Each operation uses a fresh BLE connection and secure session.
///
/// The outcome is also published for the HIL controller as `result`
/// (accessibility identifier "result" in the UI) and as a log line
/// `RESULT <action> <ok|error> <detail>` (subsystem asiern.Keychain, category result).
@MainActor
@Observable
final class LockController {
    struct LogEntry: Identifiable {
        let id = UUID()
        let time = Date()
        let text: String
        let outgoing: Bool
    }

    var securityMode: SecurityMode
    private(set) var busy = false
    private(set) var lockState: LockState?
    private(set) var info: LockInfo?
    private(set) var result = "idle"
    private(set) var errorMessage: String?
    private(set) var exchange: [LogEntry] = []

    private let link = BLELink()
    private let resultLog = Logger(subsystem: "asiern.Keychain", category: "result")

    init(config: AppConfig) {
        securityMode = config.securityMode
        link.onRecord = { [weak self] outgoing, record in
            self?.append(outgoing: outgoing, "rec \(record.hex)")
        }
    }

    func run(_ action: AppConfig.Action) async {
        guard !busy else { return }
        busy = true
        errorMessage = nil
        exchange.removeAll()
        result = "\(action.rawValue): running"
        defer {
            link.disconnect()
            busy = false
        }

        do {
            try CredentialStore.provisionDevelopmentCredentialsIfNeeded()
            let psk = try CredentialStore.key(.devicePSK)

            try await link.connect()
            let session = LockSession(link: link, mode: securityMode, psk: psk)
            session.onMessage = { [weak self] outgoing, message in
                self?.append(outgoing: outgoing, Self.describe(message))
            }
            try await session.handshake()

            let detail: String
            switch action {
            case .info:
                let info = try await session.getInfo()
                self.info = info
                lockState = info.lockState
                detail = "\(info.model) fw \(info.firmware) \(info.lockState.name)"
            case .unlock, .lock:
                let key = try CredentialStore.key(.userKey)
                let userId = CredentialStore.developmentUserId
                let state = action == .unlock
                    ? try await session.unlock(userId: userId, key: key)
                    : try await session.lock(userId: userId, key: key)
                lockState = state
                detail = state.name
            }
            finish(action, ok: true, detail: detail)
        } catch let error as LockError {
            errorMessage = error.localizedDescription
            finish(action, ok: false, detail: error.code)
        } catch {
            errorMessage = error.localizedDescription
            finish(action, ok: false, detail: "internal_error")
        }
    }

    private func finish(_ action: AppConfig.Action, ok: Bool, detail: String) {
        result = "\(action.rawValue): \(ok ? "ok" : "error") \(detail)"
        resultLog.notice("RESULT \(action.rawValue, privacy: .public) \(ok ? "ok" : "error", privacy: .public) \(detail, privacy: .public)")
        // Also on stdout, so `devicectl device process launch --console` captures it.
        print("RESULT \(action.rawValue) \(ok ? "ok" : "error") \(detail)\(errorMessage.map { " (\($0))" } ?? "")")
    }

    private func append(outgoing: Bool, _ text: String) {
        exchange.append(LogEntry(text: text, outgoing: outgoing))
    }

    private static func describe(_ m: LockMessage) -> String {
        let base = m.type & ~MessageType.responseBit
        let name = m.isEvent ? "EVENT" : (MessageType(rawValue: base).map { "\($0)".uppercased() } ?? String(format: "0x%02x", m.type))
        let kind = m.isEvent ? "" : (m.type & MessageType.responseBit != 0 ? " resp" : "")
        return "\(name)\(kind) seq=\(m.seq) \(m.payload.hex)"
    }
}
