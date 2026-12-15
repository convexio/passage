import AgeCrypto
import Foundation
import KeyStore
import LocalAuthentication
import Observation
import PassStore

enum AppConfig {
    static let keychainService = "de.convexio.passage"
    /// Team ID prefix + shared group, see Config/Passage.entitlements.
    static let keychainAccessGroup: String = {
        let prefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String ?? ""
        return "\(prefix)de.convexio.passage.shared"
    }()
    static let appGroup = "group.de.convexio.passage"
    /// The "Passage for iOS" GitHub App, https://github.com/apps/passage-for-ios (owner
    /// elohmeier). Public values; the app has no client secret or private key.
    static let gitHubClientID: String? = "Iv23liOwqYZ8vfmPGohG"
    static let gitHubAppSlug: String? = "passage-for-ios"
}

/// The unlock policy choices offered in Settings.
enum UnlockOption: String, CaseIterable, Identifiable {
    case everyTime, oneMinute, fiveMinutes, untilBackground

    var id: Self { self }

    var policy: UnlockPolicy {
        switch self {
        case .everyTime: .everyTime
        case .oneMinute: .reuse(seconds: 60)
        case .fiveMinutes: .reuse(seconds: 300)
        case .untilBackground: .untilBackground
        }
    }

    var title: LocalizedStringResource {
        switch self {
        case .everyTime: "Every Time"
        case .oneMinute: "After 1 Minute"
        case .fiveMinutes: "After 5 Minutes"
        case .untilBackground: "When Leaving the App"
        }
    }
}

@MainActor @Observable
final class AppModel {
    let identityStore: IdentityStore
    let sessions: UnlockSessionManager
    private let defaults: UserDefaults

    private(set) var identities: [StoredIdentity] = []
    /// Incremented whenever keys are explicitly locked (e.g. Cmd+L or screen lock), so open
    /// entry views drop plaintext immediately.
    private(set) var lockRevision = 0
    var errorMessage: String?
    /// Set by intents that open the app at a specific place.
    var pendingRoute: PendingRoute?

    /// Seconds until copied secrets are removed from the clipboard.
    var clipboardSeconds: Int {
        didSet { defaults.set(clipboardSeconds, forKey: "clipboardSeconds") }
    }

    var unlockOption: UnlockOption {
        didSet {
            defaults.set(unlockOption.rawValue, forKey: "unlockOption")
            sessions.policy = unlockOption.policy
        }
    }

    /// Hides entries this device can't decrypt (useful in shared team repos with restricted subfolders).
    var hideUnreadableEntries: Bool {
        didSet { defaults.set(hideUnreadableEntries, forKey: "hideUnreadableEntries") }
    }

    #if os(macOS)
        /// Sets `NSWindow.sharingType = .none` so screen sharing and recordings can't capture secrets.
        var hideFromScreenCapture: Bool {
            didSet { defaults.set(hideFromScreenCapture, forKey: "hideFromScreenCapture") }
        }

        /// Shows a quick-search menu bar icon for copying passwords without switching windows.
        var showMenuBarExtra: Bool {
            didSet { defaults.set(showMenuBarExtra, forKey: "showMenuBarExtra") }
        }
    #endif

    var deviceIdentity: StoredIdentity? {
        identities.first { $0.kind == .secureEnclave || $0.kind == .simulator }
    }

    init(secrets: any SecretStore, defaults: UserDefaults) {
        let option = defaults.string(forKey: "unlockOption").flatMap(UnlockOption.init) ?? .oneMinute
        identityStore = IdentityStore(store: secrets)
        sessions = UnlockSessionManager(policy: option.policy)
        unlockOption = option
        clipboardSeconds = defaults.object(forKey: "clipboardSeconds") as? Int ?? 30
        hideUnreadableEntries = defaults.bool(forKey: "hideUnreadableEntries")
        #if os(macOS)
            hideFromScreenCapture = defaults.object(forKey: "hideFromScreenCapture") as? Bool ?? true
            showMenuBarExtra = defaults.object(forKey: "showMenuBarExtra") as? Bool ?? true
        #endif
        self.defaults = defaults
        reload()
    }

    static func live() -> AppModel {
        AppModel(
            secrets: KeychainSecretStore(service: AppConfig.keychainService, accessGroup: AppConfig.keychainAccessGroup),
            defaults: sharedDefaults)
    }

    static var sharedDefaults: UserDefaults { UserDefaults(suiteName: AppConfig.appGroup) ?? .standard }

    static func preview() -> AppModel {
        AppModel(secrets: InMemorySecretStore(), defaults: UserDefaults(suiteName: "preview")!)
    }

    func reload() {
        attempt { identities = try identityStore.list() }
    }

    /// Creates this device's key. Biometry-only if Face ID / Touch ID is set up, otherwise
    /// biometry or passcode, so the key is usable on devices without enrolled biometry.
    @discardableResult
    func createDeviceIdentity(name: String, protection: KeyProtection? = nil) -> StoredIdentity? {
        let protection = protection ?? (LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            ? .biometryCurrentSet : .userPresence)
        var created: StoredIdentity?
        attempt { created = try identityStore.createDeviceIdentity(name: name, protection: protection) }
        reload()
        return created
    }

    func importIdentities(_ text: String, name: String, protection: KeyProtection) -> Bool {
        let ok = attempt { _ = try identityStore.importIdentities(text, name: name, protection: protection) }
        reload()
        return ok
    }

    func rename(_ identity: StoredIdentity, to name: String) {
        attempt { try identityStore.rename(identity.id, to: name) }
        reload()
    }

    func delete(_ identity: StoredIdentity) {
        attempt { try identityStore.delete(identity.id) }
        reload()
    }

    /// The YubiKey half of decryption; set by the app (extensions can't use NFC).
    var hardwareKeyAgreement: HardwareKeyAgreement?

    func decrypt(_ data: Data) async throws -> Data {
        try await decryptVerifying(data).plaintext
    }

    /// Also tells whether the user was verified (for a passkey's UV flag).
    func decryptVerifying(_ data: Data) async throws -> (plaintext: Data, userVerified: Bool) {
        try await identityStore.decryptVerifying(
            data, sessions: sessions, reason: String(localized: "Unlock your keys to decrypt"), hardware: hardwareKeyAgreement)
    }

    func addYubiKey(_ ref: StoredIdentity.YubiKeyRef, name: String) -> Bool {
        let ok = attempt { _ = try identityStore.addYubiKey(ref, name: name) }
        reload()
        return ok
    }

    /// Decrypts every entry once (one authentication) to learn URLs and usernames for AutoFill.
    func prepareAutoFill(store: StoreModel) async throws -> Int {
        try await prepareAutoFill(stores: [store])
    }

    /// Decrypts every entry across all open stores in one biometric session to learn URLs,
    /// usernames, OTPs, and passkeys for AutoFill.
    func prepareAutoFill(stores: [StoreModel]) async throws -> Int {
        let openStores = stores.filter { $0.store != nil }
        guard !openStores.isEmpty else { return 0 }
        let identities = try await identityStore.unlockAll(sessions: sessions, reason: String(localized: "Unlock your keys to prepare AutoFill"))
        var learned = 0
        for store in openStores {
            guard let local = store.store else { continue }
            for entry in store.snapshot.entries {
                guard let data = try? await local.read(entry), let plaintext = try? Age.decrypt(data, identities: identities) else { continue }
                await store.learnAutoFill(entry, from: Entry(String(decoding: plaintext, as: UTF8.self)))
                learned += 1
            }
        }
        return learned
    }

    /// Decrypts readable entries in one unlock session and runs local hygiene + optional HIBP k-anonymity audit.
    func auditStore(
        store: StoreModel,
        checkBreaches: Bool,
        breachChecker: BreachChecker = BreachChecker(),
        onProgress: ((Int, Int) -> Void)? = nil
    ) async throws -> AuditReport {
        guard let local = store.store else {
            return StoreAudit.evaluate(entries: [])
        }
        let entries = store.snapshot.entries
        let unlocked = try await identityStore.unlockAll(
            sessions: sessions,
            reason: String(localized: "Unlock your keys to run a security audit")
        )
        let hasYubiKey = identities.contains { $0.yubiKey != nil }

        var audited: [AuditedEntry] = []
        var unreadable: [EntryPath] = []
        var yubiKeySkipped = 0

        for (idx, path) in entries.enumerated() {
            onProgress?(idx + 1, entries.count)
            guard let data = try? await local.read(path) else {
                unreadable.append(path)
                continue
            }
            if let plaintext = try? Age.decrypt(data, identities: unlocked) {
                let text = String(decoding: plaintext, as: UTF8.self)
                audited.append(AuditedEntry(path: path, entry: Entry(text)))
            } else if hasYubiKey,
                let header = try? Age.header(of: data),
                header.stanzas.contains(where: { $0.type == "piv-p256" })
            {
                yubiKeySkipped += 1
            } else {
                unreadable.append(path)
            }
        }

        let recipientFindings = await StoreAudit.auditRecipients(in: local)
        var breachCounts: [String: Int] = [:]
        if checkBreaches {
            let hashes = StoreAudit.passwordSHA1Hashes(in: audited)
            breachCounts = try await breachChecker.check(sha1Hashes: hashes)
        }

        return StoreAudit.evaluate(
            entries: audited,
            unreadable: unreadable,
            yubiKeySkipped: yubiKeySkipped,
            recipientFindings: recipientFindings,
            breachCounts: breachCounts,
            breachCheckPerformed: checkBreaches
        )
    }

    func lock() {
        sessions.lock()
        lockRevision += 1
    }

    @discardableResult
    private func attempt(_ body: () throws -> Void) -> Bool {
        do {
            try body()
            return true
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
    }
}
