import Foundation

/// App configuration. Values come from UserDefaults, which also picks up
/// launch arguments, so the HIL controller can start the app as e.g.
///
///     xcrun devicectl device process launch --device <id> asiern.Keychain -- \
///         -securityMode aead -autorun unlock
///
/// The security mode is a configuration choice of the app. It is never taken
/// from what the lock advertises or reports, which would allow a downgrade.
nonisolated struct AppConfig {
    enum Action: String {
        case info, unlock, lock
    }

    var securityMode: SecurityMode
    var autorun: Action?

    static func load(_ defaults: UserDefaults = .standard) -> AppConfig {
        AppConfig(
            securityMode: defaults.string(forKey: "securityMode").flatMap(SecurityMode.init(name:)) ?? .aead,
            autorun: defaults.string(forKey: "autorun").flatMap(Action.init(rawValue:))
        )
    }
}
