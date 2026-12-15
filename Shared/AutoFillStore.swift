import AuthenticationServices
import Foundation
import PassStore

/// Identifies an entry within a specific store.
struct StoreEntryRef: Hashable, Codable, Sendable, Identifiable {
    let storeID: UUID
    let entry: EntryPath

    var id: String { encoded }

    var encoded: String { "\(storeID.uuidString):\(entry.path)" }

    static func decode(_ raw: String, fallbackStoreID: UUID? = nil) -> StoreEntryRef? {
        if let colon = raw.firstIndex(of: ":"),
            let uuid = UUID(uuidString: String(raw[..<colon]))
        {
            let path = String(raw[raw.index(after: colon)...])
            return StoreEntryRef(storeID: uuid, entry: EntryPath(path))
        }
        guard let fallbackStoreID else { return nil }
        return StoreEntryRef(storeID: fallbackStoreID, entry: EntryPath(raw))
    }
}

/// Lightweight store descriptor passed into `AutoFillStore` for publishing and labeling.
struct AutoFillStoreInfo: Sendable, Equatable {
    let id: UUID
    let name: String
}

/// Persists per-store AutoFill indexes in the App Group and publishes their union to the OS
/// credential identity store, which powers QuickType suggestions. Only domains, usernames and
/// entry paths are published; secrets are decrypted on selection.
enum AutoFillStore {
    private struct Container: Codable, Equatable, Sendable {
        var version: Int = 2
        var stores: [String: AutoFillIndex] = [:]
    }

    static var url: URL {
        (FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppConfig.appGroup) ?? .applicationSupportDirectory)
            .appending(path: "autofill-index.json")
    }

    static func load(storeID: UUID) -> AutoFillIndex {
        loadContainerIfReadable(fallbackStoreID: storeID)?.stores[storeID.uuidString] ?? AutoFillIndex()
    }

    static func loadAll(fallbackStoreID: UUID? = nil) -> [UUID: AutoFillIndex] {
        guard let container = loadContainerIfReadable(fallbackStoreID: fallbackStoreID) else { return [:] }
        var out: [UUID: AutoFillIndex] = [:]
        for (key, index) in container.stores {
            if let uuid = UUID(uuidString: key) { out[uuid] = index }
        }
        return out
    }

    /// Migrates a legacy single-store `autofill-index.json` into the v2 multi-store container
    /// under `storeID`, if a legacy file is present.
    static func migrateLegacyIfNeeded(to storeID: UUID) {
        guard FileManager.default.fileExists(atPath: url.path),
            let data = try? Data(contentsOf: url)
        else { return }
        if (try? JSONDecoder().decode(Container.self, from: data))?.version == 2 { return }
        if let legacy = try? JSONDecoder().decode(AutoFillIndex.self, from: data) {
            let migrated = Container(version: 2, stores: [storeID.uuidString: legacy])
            saveContainer(migrated)
        }
    }

    /// Nil if the index exists but can't be read, e.g. while the phone is locked (it has
    /// complete file protection) during a background refresh. Writers must not overwrite it
    /// then, or everything learned from decrypted entries would be lost.
    private static func loadContainerIfReadable(fallbackStoreID: UUID? = nil) -> Container? {
        guard FileManager.default.fileExists(atPath: url.path) else { return Container() }
        guard let data = try? Data(contentsOf: url) else { return nil }
        if let v2 = try? JSONDecoder().decode(Container.self, from: data), v2.version == 2 {
            return v2
        }
        if let legacy = try? JSONDecoder().decode(AutoFillIndex.self, from: data) {
            if let fallbackStoreID {
                return Container(version: 2, stores: [fallbackStoreID.uuidString: legacy])
            }
            return Container()
        }
        return Container()
    }

    private static func saveContainer(_ container: Container) {
        guard let data = try? JSONEncoder().encode(container) else { return }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        #if os(iOS)
            try? data.write(to: url, options: [.atomic, .completeFileProtection])
        #else
            try? data.write(to: url, options: [.atomic])
        #endif
    }

    /// Updates one store's index for its current entries and republishes all open stores.
    static func update(storeID: UUID, entries: [EntryPath], stores: [AutoFillStoreInfo]) async {
        guard var container = loadContainerIfReadable(fallbackStoreID: storeID) else { return }
        let current = container.stores[storeID.uuidString] ?? AutoFillIndex()
        container.stores[storeID.uuidString] = current.updated(for: entries)
        pruneClosedStores(&container, keeping: stores)
        saveContainer(container)
        await publish(container, stores: stores)
    }

    /// Records a decrypted entry's url/username/OTP in its store's index and republishes.
    static func learn(_ entry: EntryPath, in storeID: UUID, from content: Entry, stores: [AutoFillStoreInfo]) async {
        guard var container = loadContainerIfReadable(fallbackStoreID: storeID) else { return }
        var index = container.stores[storeID.uuidString] ?? AutoFillIndex()
        let before = index
        index.learn(entry, from: content)
        guard index != before else { return }
        container.stores[storeID.uuidString] = index
        saveContainer(container)
        await publish(container, stores: stores)
    }

    /// Applies a Signal API report across all stored indexes and republishes.
    static func report(stores: [AutoFillStoreInfo], _ change: (inout AutoFillIndex) -> Void) async {
        guard var container = loadContainerIfReadable(fallbackStoreID: stores.first?.id) else { return }
        for key in container.stores.keys {
            var index = container.stores[key] ?? AutoFillIndex()
            change(&index)
            container.stores[key] = index
        }
        saveContainer(container)
        await publish(container, stores: stores)
    }

    /// Removes one store's entries from the index and republishes remaining stores.
    static func remove(storeID: UUID, remainingStores: [AutoFillStoreInfo]) async {
        guard !remainingStores.isEmpty else {
            await clear()
            return
        }
        guard var container = loadContainerIfReadable(fallbackStoreID: storeID) else { return }
        container.stores.removeValue(forKey: storeID.uuidString)
        pruneClosedStores(&container, keeping: remainingStores)
        saveContainer(container)
        await publish(container, stores: remainingStores)
    }

    static func clear() async {
        try? FileManager.default.removeItem(at: url)
        try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
    }

    private static func pruneClosedStores(_ container: inout Container, keeping stores: [AutoFillStoreInfo]) {
        guard !stores.isEmpty else { return }
        let valid = Set(stores.map(\.id.uuidString))
        container.stores = container.stores.filter { valid.contains($0.key) }
    }

    private static func publish(_ container: Container, stores: [AutoFillStoreInfo]) async {
        let credentialStore = ASCredentialIdentityStore.shared
        guard await credentialStore.state().isEnabled else { return }
        let showStorePrefix = stores.count > 1
        let storeOrder: [AutoFillStoreInfo] = stores.isEmpty
            ? container.stores.keys.compactMap { UUID(uuidString: $0).map { AutoFillStoreInfo(id: $0, name: "") } }
            : stores

        var identities: [any ASCredentialIdentity] = []
        for info in storeOrder {
            guard let index = container.stores[info.id.uuidString] else { continue }
            for item in index.items {
                let recordID = StoreEntryRef(storeID: info.id, entry: EntryPath(item.path)).encoded
                if let p = item.passkey {
                    if index.isStale(item) { continue }
                    identities.append(ASPasskeyCredentialIdentity(
                        relyingPartyIdentifier: p.relyingParty, userName: p.userName, credentialID: p.credentialID,
                        userHandle: p.userHandle, recordIdentifier: recordID))
                    continue
                }
                let user = item.username ?? EntryPath(item.path).name
                let otpLabel = showStorePrefix && !info.name.isEmpty ? "\(info.name) · \(item.path)" : item.path
                for domain in item.domains {
                    let service = ASCredentialServiceIdentifier(identifier: domain, type: .domain)
                    identities.append(ASPasswordCredentialIdentity(serviceIdentifier: service, user: user, recordIdentifier: recordID))
                    if item.hasOTP {
                        identities.append(ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: otpLabel, recordIdentifier: recordID))
                    }
                }
            }
        }
        try? await credentialStore.replaceCredentialIdentities(identities)
    }
}
