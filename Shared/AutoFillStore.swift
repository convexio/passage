import AuthenticationServices
import Foundation
import PassStore

/// Persists the AutoFill index in the App Group and publishes it to iOS's credential identity
/// store, which powers QuickType suggestions. Only domains, usernames and entry paths are
/// published; secrets are decrypted on selection.
enum AutoFillStore {
    static var url: URL {
        (FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppConfig.appGroup) ?? .applicationSupportDirectory)
            .appending(path: "autofill-index.json")
    }

    static func load() -> AutoFillIndex {
        loadIfReadable() ?? AutoFillIndex()
    }

    /// Nil if the index exists but can't be read, e.g. while the phone is locked (it has
    /// complete file protection) during a background refresh. Writers must not overwrite it
    /// then, or everything learned from decrypted entries would be lost.
    static func loadIfReadable() -> AutoFillIndex? {
        guard FileManager.default.fileExists(atPath: url.path) else { return AutoFillIndex() }
        guard let data = try? Data(contentsOf: url) else { return nil }
        return (try? JSONDecoder().decode(AutoFillIndex.self, from: data)) ?? AutoFillIndex()
    }

    static func save(_ index: AutoFillIndex) {
        guard let data = try? JSONEncoder().encode(index) else { return }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        #if os(iOS)
            try? data.write(to: url, options: [.atomic, .completeFileProtection])
        #else
            try? data.write(to: url, options: [.atomic])
        #endif
    }

    /// Updates the index for the current entries and republishes it.
    static func update(entries: [EntryPath]) async {
        guard let current = loadIfReadable() else { return }
        let index = current.updated(for: entries)
        save(index)
        await publish(index)
    }

    /// Records a decrypted entry's url/username/OTP and republishes.
    static func learn(_ entry: EntryPath, from content: Entry) async {
        guard var index = loadIfReadable() else { return }
        let before = index
        index.learn(entry, from: content)
        guard index != before else { return }
        save(index)
        await publish(index)
    }

    /// Applies a Signal API report and republishes.
    static func report(_ change: (inout AutoFillIndex) -> Void) async {
        guard var index = loadIfReadable() else { return }
        change(&index)
        save(index)
        await publish(index)
    }

    static func clear() async {
        try? FileManager.default.removeItem(at: url)
        try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
    }

    static func publish(_ index: AutoFillIndex) async {
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { return }
        var identities: [any ASCredentialIdentity] = []
        for item in index.items {
            if let p = item.passkey {
                if index.isStale(item) { continue }
                identities.append(ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: p.relyingParty, userName: p.userName, credentialID: p.credentialID,
                    userHandle: p.userHandle, recordIdentifier: item.path))
                continue
            }
            let user = item.username ?? EntryPath(item.path).name
            for domain in item.domains {
                let service = ASCredentialServiceIdentifier(identifier: domain, type: .domain)
                identities.append(ASPasswordCredentialIdentity(serviceIdentifier: service, user: user, recordIdentifier: item.path))
                if item.hasOTP {
                    identities.append(ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: item.path, recordIdentifier: item.path))
                }
            }
        }
        try? await store.replaceCredentialIdentities(identities)
    }
}
