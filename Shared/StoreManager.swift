import AgeCrypto
import Foundation
import GitSync
import KeyStore
import Observation
import PassStore

/// Persisted metadata for one configured password store.
struct StoreDescriptor: Codable, Equatable, Identifiable, Sendable {
    enum Kind: Codable, Equatable, Sendable {
        case git(GitStoreConfig)
        case folder(bookmark: Data)
    }

    var id: UUID
    var customName: String?
    var kind: Kind
}

/// Owns all open password stores, their persisted descriptors, shared SSH known hosts, and
/// active-store selection across the app, AutoFill extension, and App Intents.
@MainActor @Observable
final class StoreManager {
    private(set) var stores: [StoreModel] = []
    private(set) var activeStoreID: UUID?
    private(set) var knownHosts: KnownHosts
    private(set) var cloneProgress: GitProgress?
    var errorMessage: String?

    /// The app keeps the AutoFill index current; the AutoFill extension only reads it.
    var updatesAutoFill = true {
        didSet {
            for store in stores { store.updatesAutoFill = updatesAutoFill }
        }
    }

    /// Set by the app so every store can judge readability and add the device as a recipient.
    var identities: [StoredIdentity] = [] {
        didSet {
            guard identities != oldValue else { return }
            for store in stores { store.identities = identities }
        }
    }

    private let defaults: UserDefaults
    private let secrets: any SecretStore
    private var descriptors: [StoreDescriptor] = []
    private var restored = false

    private static let storesKey = "stores"
    private static let activeStoreKey = "activeStoreID"
    private static let knownHostsKey = "knownHosts"
    private static let sshKeyKey = "ssh.key"

    // Legacy single-store keys (migrated once on first restore).
    private static let legacyBookmarkKey = "storeBookmark"
    private static let legacyGitConfigKey = "gitStore"
    private static let legacyGitPasswordKey = "git.password"
    private static let legacyApprovedRecipientsKey = "approvedRecipients"

    var activeStore: StoreModel? {
        if let activeStoreID, let match = stores.first(where: { $0.id == activeStoreID }) {
            return match
        }
        return stores.first
    }

    var hasGitStores: Bool {
        stores.contains { $0.gitConfig != nil }
    }

    var isAnySyncing: Bool {
        stores.contains { $0.isSyncing }
    }

    var totalEntryCount: Int {
        stores.reduce(0) { $0 + $1.snapshot.entries.count }
    }

    var autoFillStoreInfos: [AutoFillStoreInfo] {
        stores.map { AutoFillStoreInfo(id: $0.id, name: $0.name) }
    }

    var conflictCopies: [String] {
        get { stores.flatMap(\.conflictCopies) }
        set {
            if newValue.isEmpty {
                for store in stores { store.conflictCopies = [] }
            }
        }
    }

    var firstStoreError: String? {
        get { errorMessage ?? stores.first(where: { $0.errorMessage != nil })?.errorMessage }
        set {
            if newValue == nil {
                errorMessage = nil
                for store in stores { store.errorMessage = nil }
            } else {
                errorMessage = newValue
            }
        }
    }

    init(defaults: UserDefaults, secrets: any SecretStore) {
        self.defaults = defaults
        self.secrets = secrets
        knownHosts = defaults.data(forKey: Self.knownHostsKey).flatMap { try? JSONDecoder().decode(KnownHosts.self, from: $0) }
            ?? KnownHosts()
    }

    func store(for id: UUID) -> StoreModel? {
        stores.first { $0.id == id }
    }

    func select(_ id: UUID) {
        guard stores.contains(where: { $0.id == id }) else { return }
        activeStoreID = id
        defaults.set(id.uuidString, forKey: Self.activeStoreKey)
    }

    func rename(_ id: UUID, to name: String) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let custom: String? = trimmed.isEmpty ? nil : trimmed
        if let i = descriptors.firstIndex(where: { $0.id == id }) {
            descriptors[i].customName = custom
            saveDescriptors()
        }
        if let store = store(for: id) {
            store.customName = custom
            if updatesAutoFill {
                let infos = autoFillStoreInfos
                let entries = store.snapshot.entries
                Task { await AutoFillStore.update(storeID: id, entries: entries, stores: infos) }
            }
        }
    }

    var effectiveKnownHosts: KnownHosts {
        var combined = knownHosts
        for key in ManagedPreferences.current.pinnedSSHHostKeys {
            combined.trust(key)
        }
        return combined
    }

    func updateGitAuthor(for id: UUID, name: String, email: String) {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let authorName: String? = trimmedName.isEmpty ? nil : trimmedName
        let authorEmail: String? = trimmedEmail.isEmpty ? nil : trimmedEmail
        if let i = descriptors.firstIndex(where: { $0.id == id }),
            case .git(var config) = descriptors[i].kind
        {
            config.authorName = authorName
            config.authorEmail = authorEmail
            descriptors[i].kind = .git(config)
            saveDescriptors()
        }
        store(for: id)?.setGitAuthor(name: authorName, email: authorEmail)
    }

    // MARK: SSH & Known Hosts

    func deviceSSHKey() throws -> SSHKey {
        if let data = try secrets.get(Self.sshKeyKey, context: nil), let key = try? JSONDecoder().decode(SSHKey.self, from: data) {
            return key
        }
        let key = (try? SSHKey.generateSecureEnclave()) ?? .generateEd25519()
        try secrets.setAvailableAfterFirstUnlock(try JSONEncoder().encode(key), for: Self.sshKeyKey)
        return key
    }

    func newStoreSSHKey() throws -> (key: SSHKey, name: String) {
        let key = (try? SSHKey.generateSecureEnclave()) ?? .generateEd25519()
        let name = "ssh.key.\(UUID().uuidString)"
        try secrets.setAvailableAfterFirstUnlock(try JSONEncoder().encode(key), for: name)
        return (key, name)
    }

    func deleteSSHKey(named name: String) {
        try? secrets.delete(name)
    }

    func sshKey(named name: String?) throws -> SSHKey {
        guard let name else { return try deviceSSHKey() }
        guard let data = try secrets.get(name, context: nil) else { throw StoreError.notFound("SSH key") }
        return try JSONDecoder().decode(SSHKey.self, from: data)
    }

    func trust(_ key: HostKey) {
        knownHosts.trust(key)
        saveKnownHosts()
    }

    func forget(_ key: HostKey) {
        knownHosts.remove(key)
        saveKnownHosts()
    }

    private func saveKnownHosts() {
        defaults.set(try? JSONEncoder().encode(knownHosts), forKey: Self.knownHostsKey)
    }

    // MARK: Restore & Migration

    func restore() {
        if restored {
            // Re-check for newly added stores written by the main app when called from an extension.
            reloadIfChanged()
            return
        }
        restored = true
        migrateLegacyIfNeeded()
        loadFromDefaults()
    }

    private func reloadIfChanged() {
        guard let data = defaults.data(forKey: Self.storesKey),
            let saved = try? JSONDecoder().decode([StoreDescriptor].self, from: data)
        else { return }
        if saved != descriptors {
            for store in stores { store.detach() }
            stores = []
            descriptors = []
            loadFromDefaults()
        }
    }

    private func migrateLegacyIfNeeded() {
        guard defaults.data(forKey: Self.storesKey) == nil else { return }

        if let data = defaults.data(forKey: Self.legacyGitConfigKey),
            let config = try? JSONDecoder().decode(GitStoreConfig.self, from: data)
        {
            let id = UUID()
            migrateLegacyPerStoreKeys(to: id)
            let descriptor = StoreDescriptor(id: id, customName: nil, kind: .git(config))
            descriptors = [descriptor]
            saveDescriptors()
            defaults.set(id.uuidString, forKey: Self.activeStoreKey)
            defaults.removeObject(forKey: Self.legacyGitConfigKey)
            return
        }

        if let bookmark = defaults.data(forKey: Self.legacyBookmarkKey) {
            let id = UUID()
            migrateLegacyPerStoreKeys(to: id)
            let descriptor = StoreDescriptor(id: id, customName: nil, kind: .folder(bookmark: bookmark))
            descriptors = [descriptor]
            saveDescriptors()
            defaults.set(id.uuidString, forKey: Self.activeStoreKey)
            defaults.removeObject(forKey: Self.legacyBookmarkKey)
        }
    }

    private func migrateLegacyPerStoreKeys(to id: UUID) {
        if let approved = defaults.data(forKey: Self.legacyApprovedRecipientsKey) {
            defaults.set(approved, forKey: StoreModel.approvedRecipientsKey(for: id))
            defaults.removeObject(forKey: Self.legacyApprovedRecipientsKey)
        }
        if let passwordData = try? secrets.get(Self.legacyGitPasswordKey, context: nil) {
            try? secrets.setAvailableAfterFirstUnlock(passwordData, for: StoreModel.gitPasswordKey(for: id))
            try? secrets.delete(Self.legacyGitPasswordKey)
        }
        AutoFillStore.migrateLegacyIfNeeded(to: id)
    }

    private func loadFromDefaults() {
        guard let data = defaults.data(forKey: Self.storesKey),
            let saved = try? JSONDecoder().decode([StoreDescriptor].self, from: data)
        else {
            descriptors = []
            stores = []
            activeStoreID = nil
            return
        }

        descriptors = saved
        var opened: [StoreModel] = []
        var updatedDescriptors = saved
        var descriptorsChanged = false

        for index in updatedDescriptors.indices {
            let descriptor = updatedDescriptors[index]
            let model = makeStoreModel(id: descriptor.id, customName: descriptor.customName)
            switch descriptor.kind {
            case .git(let config):
                do {
                    try model.attachGit(config)
                    opened.append(model)
                } catch {
                    errorMessage = error.localizedDescription
                }
            case .folder(let bookmark):
                do {
                    let (access, refreshed) = try FolderAccess.resolve(bookmark: bookmark)
                    if let refreshed {
                        updatedDescriptors[index].kind = .folder(bookmark: refreshed)
                        descriptorsChanged = true
                    }
                    model.attach(access)
                    opened.append(model)
                } catch {
                    errorMessage = StoreError.accessDenied.localizedDescription
                }
            }
        }

        if descriptorsChanged {
            descriptors = updatedDescriptors
            saveDescriptors()
        }

        stores = opened
        let savedActive = defaults.string(forKey: Self.activeStoreKey).flatMap(UUID.init(uuidString:))
        if let savedActive, stores.contains(where: { $0.id == savedActive }) {
            activeStoreID = savedActive
        } else {
            activeStoreID = stores.first?.id
        }
    }

    private func makeStoreModel(id: UUID, customName: String?) -> StoreModel {
        let model = StoreModel(
            id: id,
            customName: customName,
            defaults: defaults,
            secrets: secrets,
            knownHostsProvider: { [weak self] in self?.effectiveKnownHosts ?? KnownHosts() },
            sshKeyProvider: { [weak self] name in
                guard let self else { throw StoreError.notFound("SSH key") }
                return try self.sshKey(named: name)
            },
            allAutoFillStoresProvider: { [weak self] in self?.autoFillStoreInfos ?? [] }
        )
        model.updatesAutoFill = updatesAutoFill
        model.identities = identities
        return model
    }

    private func saveDescriptors() {
        defaults.set(try? JSONEncoder().encode(descriptors), forKey: Self.storesKey)
    }

    // MARK: Adding Stores

    @discardableResult
    func open(pickedURL url: URL, customName: String? = nil) -> StoreModel? {
        do {
            let (access, bookmark) = try FolderAccess.open(pickedURL: url)
            // If this exact folder is already open, select it rather than duplicating.
            if let existing = stores.first(where: { $0.store?.root.standardizedFileURL == access.url.standardizedFileURL }) {
                access.close()
                select(existing.id)
                return existing
            }
            let id = UUID()
            let descriptor = StoreDescriptor(id: id, customName: customName, kind: .folder(bookmark: bookmark))
            descriptors.append(descriptor)
            saveDescriptors()

            let model = makeStoreModel(id: id, customName: customName)
            model.attach(access)
            stores.append(model)
            select(id)
            return model
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    @discardableResult
    func openDemoStore(using model: AppModel, protection: KeyStore.KeyProtection? = nil) -> StoreModel? {
        guard let device = model.deviceIdentity ?? model.createDeviceIdentity(name: "This Device", protection: protection) else { return nil }
        do {
            let base: URL
            #if DEBUG
                if UserDefaults.standard.bool(forKey: "PassageDemo") {
                    base = FileManager.default.temporaryDirectory
                } else {
                    base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppConfig.appGroup)
                        ?? URL.applicationSupportDirectory
                }
            #else
                base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppConfig.appGroup)
                    ?? URL.applicationSupportDirectory
            #endif
            let root = base.appending(path: "Demo Store", directoryHint: .isDirectory)
            let entries = try DemoStore.create(at: root, recipients: [RecipientParser.parse(device.recommendedRecipient(alongside: []))])
            guard let opened = open(pickedURL: root) else { return nil }
            Task {
                await opened.refresh()
                let infos = autoFillStoreInfos
                for entry in entries {
                    await AutoFillStore.learn(entry.path, in: opened.id, from: Entry(entry.content), stores: infos)
                }
            }
            return opened
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    @discardableResult
    func clone(
        remote: String, branch: String?, username: String, password: String, sshKeyName: String? = nil,
        gitHub: GitStoreConfig.GitHubLink? = nil, customName: String? = nil
    ) async throws -> StoreModel {
        let id = UUID()
        let directory = id.uuidString
        let target = StoreModel.gitStoresRoot.appending(path: directory, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: StoreModel.gitStoresRoot, withIntermediateDirectories: true)
        StoreModel.relaxProtection(of: StoreModel.gitStoresRoot)

        let credentials: GitCredentials = if GitStoreConfig.isSSH(remote) {
            .ssh(username: username.isEmpty ? nil : username, key: try sshKey(named: sshKeyName))
        } else if password.isEmpty {
            .none
        } else {
            .userPassword(username: username, password: password)
        }

        cloneProgress = GitProgress(receivedObjects: 0, totalObjects: 0, receivedBytes: 0)
        defer { cloneProgress = nil }
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        StoreModel.relaxProtection(of: target)
        do {
            _ = try await GitRepo.clone(
                remote: remote, into: target, branch: branch, credentials: credentials, knownHosts: effectiveKnownHosts
            ) { [weak self] progress in
                Task { @MainActor in self?.cloneProgress = progress }
            }
        } catch {
            try? FileManager.default.removeItem(at: target)
            throw error
        }

        let config = GitStoreConfig(
            directory: directory, remote: remote, branch: branch, username: username, sshKeyName: sshKeyName, gitHub: gitHub)
        if !password.isEmpty && !config.usesSSH {
            try secrets.setAvailableAfterFirstUnlock(Data(password.utf8), for: StoreModel.gitPasswordKey(for: id))
        }

        let descriptor = StoreDescriptor(id: id, customName: customName, kind: .git(config))
        descriptors.append(descriptor)
        saveDescriptors()

        let model = makeStoreModel(id: id, customName: customName)
        try model.attachGit(config)
        stores.append(model)
        select(id)
        return model
    }

    // MARK: Closing & Syncing

    func close(_ id: UUID, keepingSSHKey keep: String? = nil) {
        guard let idx = stores.firstIndex(where: { $0.id == id }) else { return }
        let removed = stores.remove(at: idx)
        removed.cleanupFilesAndCredentials(keepingSSHKey: keep)
        descriptors.removeAll { $0.id == id }
        saveDescriptors()

        if activeStoreID == id {
            activeStoreID = stores.first?.id
            if let activeStoreID {
                defaults.set(activeStoreID.uuidString, forKey: Self.activeStoreKey)
            } else {
                defaults.removeObject(forKey: Self.activeStoreKey)
            }
        }

        if updatesAutoFill {
            let remaining = autoFillStoreInfos
            Task { await AutoFillStore.remove(storeID: id, remainingStores: remaining) }
        }
    }

    func closeAll() {
        for store in stores {
            store.cleanupFilesAndCredentials(keepingSSHKey: nil)
        }
        stores = []
        descriptors = []
        activeStoreID = nil
        defaults.removeObject(forKey: Self.storesKey)
        defaults.removeObject(forKey: Self.activeStoreKey)
        defaults.removeObject(forKey: Self.legacyGitConfigKey)
        defaults.removeObject(forKey: Self.legacyBookmarkKey)
        if updatesAutoFill { Task { await AutoFillStore.clear() } }
    }

    func syncAll(_ trigger: StoreModel.SyncTrigger = .user) async {
        for store in stores where store.gitConfig != nil {
            await store.sync(trigger)
        }
    }

    func refreshAllIfNeeded() async {
        for store in stores where store.snapshot.entries.isEmpty {
            await store.refresh()
        }
    }

    /// Searches across all open stores, returning `(store, entry)` pairs with active store first.
    func searchAll(_ query: String) -> [(store: StoreModel, entry: EntryPath)] {
        let ordered = orderedActiveFirst()
        var out: [(StoreModel, EntryPath)] = []
        for store in ordered {
            for entry in store.snapshot.search(query) {
                out.append((store, entry))
            }
        }
        return out
    }

    func allEntries() -> [(store: StoreModel, entry: EntryPath)] {
        let ordered = orderedActiveFirst()
        var out: [(StoreModel, EntryPath)] = []
        for store in ordered {
            for entry in store.snapshot.entries {
                out.append((store, entry))
            }
        }
        return out
    }

    private func orderedActiveFirst() -> [StoreModel] {
        guard let activeStoreID else { return stores }
        let active = stores.filter { $0.id == activeStoreID }
        let rest = stores.filter { $0.id != activeStoreID }
        return active + rest
    }
}
