import Foundation
import GitSync

/// Reads enterprise MDM Managed Preferences (`/Library/Managed Preferences/de.convexio.passage.plist`
/// on macOS, or Managed App Configuration on iOS) for pre-seeding a corporate team vault.
struct ManagedPreferences: Equatable, Sendable {
    var teamStoreRemote: String?
    var teamStoreName: String?
    var teamStoreBranch: String?
    var relayURL: String?
    var pinnedSSHHostKeys: [HostKey]

    static var current: ManagedPreferences {
        load(from: .standard)
    }

    static func load(from defaults: UserDefaults) -> ManagedPreferences {
        let remote = nonEmpty(defaults.string(forKey: "TeamStoreRemote"))
        let name = nonEmpty(defaults.string(forKey: "TeamStoreName"))
        let branch = nonEmpty(defaults.string(forKey: "TeamStoreBranch"))
        let relay = nonEmpty(defaults.string(forKey: "RelayURL"))

        var pinned: [HostKey] = []
        if let rawKeys = defaults.array(forKey: "PinnedSSHHostKeys") as? [[String: Any]] {
            for item in rawKeys {
                guard let host = nonEmpty(item["host"] as? String),
                    let rawKey = nonEmpty(item["key"] as? String)
                else { continue }
                let fullKey: String
                if rawKey.contains(" ") {
                    fullKey = rawKey
                } else if let alg = nonEmpty(item["algorithm"] as? String) {
                    fullKey = "\(alg) \(rawKey)"
                } else {
                    continue
                }
                pinned.append(HostKey(host: host, key: fullKey))
            }
        }
        return ManagedPreferences(
            teamStoreRemote: remote,
            teamStoreName: name,
            teamStoreBranch: branch,
            relayURL: relay,
            pinnedSSHHostKeys: pinned
        )
    }

    private static func nonEmpty(_ s: String?) -> String? {
        guard let trimmed = s?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else { return nil }
        return trimmed
    }
}
