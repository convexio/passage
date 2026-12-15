import KeyStore
import PassStore
import SwiftUI
import os

private let log = Logger(subsystem: "de.convexio.passage", category: "AutoFill")

/// A passkey sign-in request: what's needed to build the assertion.
struct PasskeyRequest: Equatable {
    let relyingParty: String
    let clientDataHash: Data
    /// Credential IDs the site accepts; empty means any.
    let allowedCredentials: [Data]
}

enum PickerKind: Equatable {
    case password, oneTimeCode, text
    case passkey(PasskeyRequest)
}

enum PickerCompletion {
    case password(user: String, password: String)
    case oneTimeCode(String)
    case text(String)
    case passkey(Passkey, authenticatorData: Data, signature: Data, clientDataHash: Data)
}

/// Suggested entries for the requesting site, plus search over the whole store. Picking an
/// entry decrypts it (Face ID) and completes the request.
struct CredentialPickerView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    let kind: PickerKind
    let services: [String]
    let autoSelect: StoreEntryRef?
    let cancel: () -> Void
    let complete: (PickerCompletion) -> Void

    @State private var query = ""
    @State private var working: StoreEntryRef?
    @State private var error: String?
    @State private var textChoices: (EntryPath, Entry)?
    /// Set when Face ID couldn't be shown automatically; the user continues by tapping.
    @State private var needsTap: StoreEntryRef?

    private var indexesByStore: [(store: StoreModel, index: AutoFillIndex)] {
        let loaded = AutoFillStore.loadAll(fallbackStoreID: stores.activeStore?.id)
        return stores.stores.map { store in
            let current = loaded[store.id] ?? AutoFillIndex()
            return (store, current.updated(for: store.snapshot.entries))
        }
    }

    private var suggested: [StoreEntryRef] {
        let pairs = indexesByStore
        if case .passkey(let request) = kind {
            return pairs.flatMap { store, index in
                AutoFillMatcher.passkeys(
                    index.items, relyingParty: request.relyingParty, allowed: request.allowedCredentials, stale: index.staleCredentialIDs ?? []
                ).map { StoreEntryRef(storeID: store.id, entry: EntryPath($0.path)) }
            }
        }
        var seen = Set<StoreEntryRef>()
        var results: [StoreEntryRef] = []
        for (store, index) in pairs {
            for service in services {
                for item in AutoFillMatcher.match(index.items, service: service) {
                    guard item.passkey == nil else { continue }
                    guard kind != .oneTimeCode || item.hasOTP || !item.fromContent else { continue }
                    let ref = StoreEntryRef(storeID: store.id, entry: EntryPath(item.path))
                    if seen.insert(ref).inserted { results.append(ref) }
                }
            }
        }
        return results
    }

    private var allMatches: [StoreEntryRef] {
        stores.searchAll(query).map { StoreEntryRef(storeID: $0.store.id, entry: $0.entry) }
    }

    private var serviceHost: String? {
        if case .passkey(let request) = kind { return request.relyingParty }
        return services.first.flatMap { URLComponents(string: $0.contains("://") ? $0 : "https://" + $0)?.host }
    }

    private var isPasskey: Bool {
        if case .passkey = kind { return true }
        return false
    }

    /// While an entry picked in QuickType is being unlocked, show nothing but a neutral
    /// placeholder: the list only appears if that fails or needs a tap.
    @State private var autoSelecting = true

    var body: some View {
        Group {
            if let autoSelect, autoSelecting {
                UnlockingView(entry: autoSelect.entry, storeName: stores.stores.count > 1 ? stores.store(for: autoSelect.storeID)?.name : nil, isPasskey: isPasskey, cancel: cancel)
            } else {
                picker
            }
        }
        .task {
            // Face ID is refused until the extension's sheet is in the foreground ("Caller is
            // not running foreground", LAError.notInteractive). Poll briefly so Face ID starts
            // as soon as it's allowed, then ask for a tap.
            guard let autoSelect else { return }
            for attempt in 0..<30 {
                if attempt > 0 { try? await Task.sleep(for: .milliseconds(100)) }
                if await pick(autoSelect, automatic: true) {
                    // Completed, or failed with an error the list shows.
                    if error != nil { autoSelecting = false }
                    return
                }
            }
            needsTap = autoSelect
            autoSelecting = false
        }
    }

    private var picker: some View {
        NavigationStack {
            List {
                if let needsTap {
                    Section {
                        Button("Continue with \(DeviceInfo.biometryLabel)", systemImage: DeviceInfo.biometrySymbol) { Task { await pick(needsTap) } }
                            .bold()
                    } footer: {
                        Text(needsTap.entry.path)
                    }
                }
                if let error {
                    Section { Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.red) }
                }
                if query.isEmpty, !suggested.isEmpty {
                    Section(isPasskey ? "Passkeys for \(serviceHost ?? "this site")" : "Suggested for \(serviceHost ?? "this site")") {
                        ForEach(suggested) { row($0) }
                    }
                }
                if !isPasskey {
                    Section(query.isEmpty ? "All Passwords" : "Results") {
                        ForEach(allMatches) { row($0) }
                    }
                } else if suggested.isEmpty {
                    ContentUnavailableView(
                        "No Passkey", systemImage: "person.badge.key",
                        description: Text("Passage has no passkey for \(serviceHost ?? "this site"). If you created one elsewhere, open Passage and run Prepare AutoFill after syncing."))
                }
            }
            .overlay {
                if stores.stores.isEmpty {
                    ContentUnavailableView(
                        "No Password Store", systemImage: "lock.rectangle.stack",
                        description: Text("Open the Passage app and set up your store first."))
                }
            }
            // Passkeys are bound to the site, so there's nothing to search for.
            .modifier(OptionalSearch(enabled: !isPasskey, query: $query))
            .noAutocapitalization()
            .autocorrectionDisabled()
            .navigationTitle(title)
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel", role: .cancel, action: cancel) }
            }
            .sheet(isPresented: Binding(get: { textChoices != nil }, set: { if !$0 { textChoices = nil } })) {
                if let (entry, content) = textChoices {
                    TextChoiceView(entry: entry, content: content) { complete(.text($0)) }
                }
            }
        }
    }

    private var title: LocalizedStringKey {
        switch kind {
        case .password: "Passwords"
        case .oneTimeCode: "One-Time Codes"
        case .text: "Insert from Passage"
        case .passkey: "Sign In with a Passkey"
        }
    }

    private func row(_ ref: StoreEntryRef) -> some View {
        let storeName = stores.stores.count > 1 ? stores.store(for: ref.storeID)?.name : nil
        let subtitleParts = [storeName, ref.entry.folder.isEmpty ? nil : ref.entry.folder].compactMap { $0 }
        return Button {
            Task { await pick(ref) }
        } label: {
            HStack {
                VStack(alignment: .leading) {
                    Text(ref.entry.name)
                    if !subtitleParts.isEmpty {
                        Text(subtitleParts.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if working == ref { ProgressView() }
            }
        }
        .tint(.primary)
        .disabled(working != nil)
    }

    /// Decrypts `ref` and completes the request. Returns false if Face ID couldn't be shown
    /// yet (only reported when `automatic`, so the caller can retry).
    @discardableResult
    private func pick(_ ref: StoreEntryRef, automatic: Bool = false) async -> Bool {
        guard let store = stores.store(for: ref.storeID) else {
            error = String(localized: "This password store is no longer available.")
            return true
        }
        let entry = ref.entry
        working = ref
        error = nil
        defer { working = nil }
        do {
            let plaintext: Data, userVerified: Bool
            do {
                (plaintext, userVerified) = try await model.decryptVerifying(store.read(entry))
            } catch KeyStoreError.cancelled where automatic {
                // Face ID dismissed for a QuickType pick: back to the page, not to our list.
                cancel()
                return true
            } catch KeyStoreError.notInteractive where automatic {
                log.info("decrypt not interactive yet, will retry")
                return false
            }
            needsTap = nil
            let content = Entry(String(decoding: plaintext, as: UTF8.self))
            await store.learnAutoFill(entry, from: content)
            switch kind {
            case .password:
                guard let password = content.password else {
                    error = String(localized: "This entry has no password.")
                    return true
                }
                complete(.password(user: content.username ?? entry.name, password: password))
            case .oneTimeCode:
                guard let otp = content.otp else {
                    error = String(localized: "This entry has no one-time code.")
                    return true
                }
                complete(.oneTimeCode(otp.code()))
            case .text:
                textChoices = (entry, content)
            case .passkey(let request):
                guard let passkey = Passkey(entry: content), passkey.relyingParty.lowercased() == request.relyingParty.lowercased() else {
                    error = String(localized: "This entry has no passkey for \(request.relyingParty).")
                    return true
                }
                let (authenticatorData, signature) = try passkey.assertion(clientDataHash: request.clientDataHash, userVerified: userVerified)
                complete(.passkey(passkey, authenticatorData: authenticatorData, signature: signature, clientDataHash: request.clientDataHash))
            }
        } catch {
            log.error("pick failed: \(String(describing: error), privacy: .public)")
            self.error = error.localizedDescription
        }
        return true
    }
}

/// Shown while an entry picked in QuickType is unlocked: iOS only allows Face ID once this
/// sheet is up, so it's briefly visible before and during the prompt.
private struct UnlockingView: View {
    let entry: EntryPath
    let storeName: String?
    let isPasskey: Bool
    let cancel: () -> Void

    var body: some View {
        let subtitleParts = [storeName, entry.folder.isEmpty ? nil : entry.folder].compactMap { $0 }
        VStack(spacing: 20) {
            Spacer()
            Image(systemName: DeviceInfo.biometrySymbol)
                .font(.system(size: 56, weight: .light))
                .foregroundStyle(.tint)
                .symbolEffect(.pulse, options: .repeating)
            VStack(spacing: 6) {
                Text(isPasskey ? "Signing In with Passage" : "Filling from Passage")
                    .font(.headline)
                Label(entry.name, systemImage: isPasskey ? "person.badge.key" : "key.horizontal")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                if !subtitleParts.isEmpty {
                    Text(subtitleParts.joined(separator: " · "))
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
            }
            .multilineTextAlignment(.center)
            Spacer()
            Button("Cancel", role: .cancel, action: cancel)
                .buttonStyle(.bordered)
                .padding(.bottom)
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color.platformGroupedBackground.ignoresSafeArea())
        .accessibilityElement(children: .contain)
    }
}

/// For text insertion: choose which value of the entry to insert.
private struct TextChoiceView: View {
    let entry: EntryPath
    let content: Entry
    let choose: (String) -> Void

    var body: some View {
        NavigationStack {
            List {
                if let password = content.password { choice("Password", password, secret: true) }
                if let username = content.username { choice("Username", username) }
                if let otp = content.otp { choice("One-Time Code", otp.code()) }
                ForEach(content.fields) { field in
                    choice(field.key ?? String(localized: "Note"), field.value, secret: field.isSensitive)
                }
            }
            .navigationTitle(entry.name)
            .inlineNavigationTitle()
        }
        #if os(iOS)
            .presentationDetents([.medium, .large])
        #else
            .macSheetFrame(minWidth: 360, minHeight: 320)
        #endif
    }

    private func choice(_ label: String, _ value: String, secret: Bool = false) -> some View {
        Button { choose(value) } label: {
            VStack(alignment: .leading) {
                Text(label).font(.caption).foregroundStyle(.secondary)
                Text(secret ? String(repeating: "•", count: 10) : value).lineLimit(2)
            }
        }
        .tint(.primary)
    }
}

private struct OptionalSearch: ViewModifier {
    let enabled: Bool
    @Binding var query: String

    func body(content: Content) -> some View {
        if enabled {
            #if os(iOS)
                content.searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always))
            #else
                content.searchable(text: $query)
            #endif
        } else {
            content
        }
    }
}
