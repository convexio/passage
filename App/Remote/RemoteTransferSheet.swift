import KeyStore
import Observation
import PassStore
import RemoteTransfer
import SwiftUI

/// Coordinates presenting the terminal QR scanner and the remote transfer / pairing sheet
/// from anywhere in the app (Universal Links, custom `passage://` URLs, or toolbar buttons).
@MainActor @Observable
final class RemoteTransferCoordinator {
    var pendingQR: QRPayload?
    var showingScanner = false
    private var queuedQR: QRPayload?

    func present(_ qr: QRPayload) {
        if showingScanner {
            queuedQR = qr
            showingScanner = false
        } else {
            pendingQR = qr
        }
    }

    func open(_ url: URL) {
        guard let qr = try? QRPayload.parse(url: url) else { return }
        present(qr)
    }

    func handleScanned(_ code: String) -> Bool {
        guard let qr = try? QRPayload.parse(code) else { return false }
        queuedQR = qr
        return true
    }

    func scannerDismissed() {
        if let qr = queuedQR {
            queuedQR = nil
            pendingQR = qr
        }
    }
}

/// Top-level sheet for handling a scanned or opened `passage ask` / `passage pair` QR code.
/// Immediately fetches the session from the relay and verifies `SHA256(pk_cli) == qr.fp`
/// before showing any action UI.
struct RemoteTransferSheet: View {
    let qr: QRPayload

    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    @Environment(\.dismiss) private var dismiss

    private enum Phase {
        case loading
        case ready(FetchedSession)
        case failed(message: String, isSecurityError: Bool)
    }

    @State private var phase: Phase = .loading
    @State private var cloneRemote: String?
    @State private var storeCountBeforeClone = 0
    private let client = RelayClient()

    var body: some View {
        Group {
            switch phase {
            case .loading:
                NavigationStack {
                    VStack(spacing: 16) {
                        ProgressView()
                        Text("Connecting to terminal session…")
                            .foregroundStyle(.secondary)
                        SASBadge(code: qr.sas)
                    }
                    .padding()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .navigationTitle(qr.mode == .ask ? "Send Secret" : "Pair Device")
                    .inlineNavigationTitle()
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel", role: .cancel) { dismiss() }
                        }
                    }
                }

            case .ready(let session):
                switch qr.mode {
                case .ask:
                    RemoteSendView(qr: qr, session: session, client: client)
                case .pair:
                    PairDeviceView(qr: qr, session: session, client: client) { remote in
                        storeCountBeforeClone = stores.stores.count
                        cloneRemote = remote
                    }
                }

            case .failed(let message, let isSecurityError):
                NavigationStack {
                    ContentUnavailableView {
                        Label(
                            isSecurityError ? "Verification Failed" : "Couldn't Connect",
                            systemImage: isSecurityError ? "exclamationmark.shield.fill" : "wifi.exclamationmark"
                        )
                        .foregroundStyle(isSecurityError ? .red : .primary)
                    } description: {
                        Text(message)
                    } actions: {
                        if !isSecurityError {
                            Button("Try Again") { Task { await fetch() } }
                                .buttonStyle(.borderedProminent)
                        }
                        Button("Close", role: .cancel) { dismiss() }
                    }
                    .navigationTitle(qr.mode == .ask ? "Send Secret" : "Pair Device")
                    .inlineNavigationTitle()
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Close", role: .cancel) { dismiss() }
                        }
                    }
                }
            }
        }
        .macSheetFrame(minWidth: 480, minHeight: 500)
        .task(id: qr.id) {
            await fetch()
        }
        .sheet(
            isPresented: Binding(
                get: { cloneRemote != nil },
                set: { if !$0 { cloneRemote = nil } }
            ),
            onDismiss: {
                if stores.stores.count > storeCountBeforeClone { dismiss() }
            }
        ) {
            if let remote = cloneRemote {
                CloneView(remote: remote)
            }
        }
    }

    private func fetch() async {
        phase = .loading
        do {
            let session = try await client.fetchSession(qr)
            phase = .ready(session)
        } catch RemoteTransferError.fingerprintMismatch {
            phase = .failed(
                message: String(localized: "The terminal key doesn't match the QR code. Close this sheet and run the command again."),
                isSecurityError: true
            )
        } catch {
            phase = .failed(message: error.localizedDescription, isSecurityError: false)
        }
    }
}

// MARK: - Verification Code Badge

private struct SASBadge: View {
    let code: String
    var hostname: String?

    var body: some View {
        VStack(spacing: 6) {
            Text("Verification Code")
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(code)
                .font(.title.monospaced().bold())
                .tracking(2)
                .textSelection(.enabled)
            if let hostname, !hostname.isEmpty {
                Label(hostname, systemImage: "terminal")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Text("Check that this code matches your terminal.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
    }
}

// MARK: - Remote Secret Send (`passage ask`)

private struct RemoteSendView: View {
    let qr: QRPayload
    let session: FetchedSession
    let client: RelayClient

    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    @Environment(\.dismiss) private var dismiss

    enum FieldChoice: Hashable, Identifiable {
        case password
        case otp
        case username
        case custom(String)

        var id: String {
            switch self {
            case .password: "password"
            case .otp: "otp"
            case .username: "username"
            case .custom(let name): "custom:\(name)"
            }
        }

        var label: String {
            switch self {
            case .password: String(localized: "Password")
            case .otp: String(localized: "One-Time Code")
            case .username: String(localized: "Username")
            case .custom(let name): name
            }
        }

        var wireKind: String {
            switch self {
            case .password: "password"
            case .otp: "otp"
            case .username: "username"
            case .custom(let name): name
            }
        }
    }

    @State private var searchText: String
    @State private var selectedEntry: StoreEntryRef?
    @State private var selectedField: FieldChoice
    @State private var decryptedEntry: Entry?
    @State private var isUnlocking = false
    @State private var isSending = false
    @State private var sent = false
    @State private var error: String?

    init(qr: QRPayload, session: FetchedSession, client: RelayClient) {
        self.qr = qr
        self.session = session
        self.client = client
        _searchText = State(initialValue: qr.query ?? "")
        _selectedField = State(initialValue: Self.defaultField(for: qr))
    }

    private static func defaultField(for qr: QRPayload) -> FieldChoice {
        if qr.wantOTP { return .otp }
        if let raw = qr.field?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            switch raw.lowercased() {
            case "password", "pass": return .password
            case "otp", "totp", "code": return .otp
            case "username", "login", "user": return .username
            default: return .custom(raw)
            }
        }
        return .password
    }

    private var filteredEntries: [StoreEntryRef] {
        let trimmed = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let pairs = trimmed.isEmpty ? stores.allEntries() : stores.searchAll(trimmed)
        return pairs.map { StoreEntryRef(storeID: $0.store.id, entry: $0.entry) }
    }

    private var availableFields: [FieldChoice] {
        if let entry = decryptedEntry {
            var choices: [FieldChoice] = []
            if let pw = entry.password, !pw.isEmpty { choices.append(.password) }
            if entry.otp != nil { choices.append(.otp) }
            if entry.username != nil { choices.append(.username) }
            for field in entry.fields {
                guard let key = field.key, !key.isEmpty else { continue }
                let lower = key.lowercased()
                if ["username", "login", "user"].contains(lower) { continue }
                if key.uppercased().hasPrefix("KPEX_PASSKEY_") { continue }
                let choice = FieldChoice.custom(key)
                if !choices.contains(choice) { choices.append(choice) }
            }
            return choices
        } else {
            var choices: [FieldChoice] = [.password, .otp, .username]
            let requested = Self.defaultField(for: qr)
            if !choices.contains(requested) { choices.append(requested) }
            return choices
        }
    }

    private var requestedHintSummary: String? {
        var parts: [String] = []
        if let q = qr.query, !q.isEmpty { parts.append("entry “\(q)”") }
        if qr.wantOTP {
            parts.append("one-time code")
        } else if let f = qr.field, !f.isEmpty {
            parts.append("field “\(f)”")
        }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }

    var body: some View {
        NavigationStack {
            Group {
                if sent {
                    ContentUnavailableView {
                        Label("Secret Sent", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                    } description: {
                        if let hostname = session.cliMeta?.hostname, !hostname.isEmpty {
                            Text("Sent to \(hostname).")
                        } else {
                            Text("Sent to your terminal.")
                        }
                    }
                } else if stores.stores.isEmpty {
                    ContentUnavailableView(
                        "No Password Store",
                        systemImage: "tray",
                        description: Text("Open or clone a password store in Passage before sending a secret to a terminal.")
                    )
                } else {
                    formContent
                }
            }
            .navigationTitle("Send Secret")
            .inlineNavigationTitle()
            .interactiveDismissDisabled(isSending)
            .toolbar {
                if !sent {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", role: .cancel) { cancelAndDismiss() }
                            .disabled(isSending)
                    }
                }
            }
            .onAppear {
                if selectedEntry == nil {
                    let matches = filteredEntries
                    if !searchText.isEmpty, matches.count == 1 {
                        selectedEntry = matches[0]
                    }
                }
            }
            .onDisappear {
                decryptedEntry = nil
            }
        }
    }

    private var formContent: some View {
        Form {
            Section {
                SASBadge(code: qr.sas, hostname: session.cliMeta?.hostname)
            } footer: {
                if let hint = requestedHintSummary {
                    Text("Requested: \(hint).")
                }
            }

            Section("Password Entry") {
                HStack {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                    TextField("Search passwords", text: $searchText)
                        .noAutocapitalization()
                        .autocorrectionDisabled()
                    if !searchText.isEmpty {
                        Button {
                            searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }

                let matches = filteredEntries
                if matches.isEmpty {
                    Text("No matching passwords.")
                        .foregroundStyle(.secondary)
                } else {
                    let showStore = stores.stores.count > 1
                    ForEach(matches.prefix(50)) { ref in
                        let storeName = showStore ? stores.store(for: ref.storeID)?.name : nil
                        let subtitleParts = [storeName, ref.entry.folder.isEmpty ? nil : ref.entry.folder].compactMap { $0 }
                        Button {
                            if selectedEntry != ref {
                                selectedEntry = ref
                                decryptedEntry = nil
                                error = nil
                            }
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(ref.entry.name)
                                        .foregroundStyle(.primary)
                                    if !subtitleParts.isEmpty {
                                        Text(subtitleParts.joined(separator: " · "))
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                                if selectedEntry == ref {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(.tint)
                                        .fontWeight(.semibold)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                    if matches.count > 50 {
                        Text("Showing 50 of \(matches.count). Narrow your search to see more.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if let selectedEntry {
                Section {
                    let choices = availableFields
                    if choices.isEmpty {
                        Text("This entry has no sendable fields.")
                            .foregroundStyle(.secondary)
                    } else {
                        Picker("Field to Send", selection: $selectedField) {
                            ForEach(choices) { choice in
                                Text(choice.label).tag(choice)
                            }
                        }
                    }

                    if decryptedEntry == nil {
                        Button {
                            Task { await unlockFields(for: selectedEntry) }
                        } label: {
                            HStack {
                                Label("Inspect Custom Fields", systemImage: "list.bullet.rectangle")
                                if isUnlocking {
                                    Spacer()
                                    ProgressView()
                                }
                            }
                        }
                        .disabled(isUnlocking || isSending)
                    }
                } header: {
                    Text("Field")
                } footer: {
                    Text("Sends only this field of “\(selectedEntry.entry.path)”.")
                }

                Section {
                    Button {
                        Task { await send(entry: selectedEntry) }
                    } label: {
                        HStack {
                            Spacer()
                            if isSending {
                                ProgressView()
                                    .padding(.trailing, 6)
                                Text("Sending…")
                            } else {
                                Label("Send with \(DeviceInfo.biometryLabel)", systemImage: DeviceInfo.biometrySymbol)
                                    .fontWeight(.semibold)
                            }
                            Spacer()
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isSending || isUnlocking || availableFields.isEmpty)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }

            if let error {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                }
            }
        }
        .groupedFormStyle()
    }

    private func unlockFields(for ref: StoreEntryRef) async {
        guard let store = stores.store(for: ref.storeID) else { return }
        isUnlocking = true
        error = nil
        defer { isUnlocking = false }
        do {
            let ciphertext = try await store.read(ref.entry)
            let (plaintext, _) = try await model.decryptVerifying(ciphertext)
            let parsed = Entry(String(decoding: plaintext, as: UTF8.self))
            decryptedEntry = parsed
            syncSelectionToAvailableFields()
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func send(entry ref: StoreEntryRef) async {
        guard let store = stores.store(for: ref.storeID) else { return }
        let entryPath = ref.entry
        isSending = true
        error = nil
        defer { isSending = false }
        do {
            let parsed: Entry
            if let alreadyDecrypted = decryptedEntry {
                parsed = alreadyDecrypted
            } else {
                let ciphertext = try await store.read(entryPath)
                let (plaintext, _) = try await model.decryptVerifying(ciphertext)
                parsed = Entry(String(decoding: plaintext, as: UTF8.self))
            }

            guard let value = extractValue(for: selectedField, from: parsed) else {
                decryptedEntry = parsed
                let missingLabel = selectedField.label
                syncSelectionToAvailableFields()
                error = String(localized: "“\(entryPath.name)” doesn't have a \(missingLabel). Choose an available field below and try again.")
                return
            }

            let reply = AskReply.ok(secret: value, kind: selectedField.wireKind, entry: entryPath.path)
            try await client.sendAskReply(reply, session: session, qr: qr)
            decryptedEntry = nil
            sent = true
            try? await Task.sleep(for: .milliseconds(1200))
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func extractValue(for choice: FieldChoice, from entry: Entry) -> String? {
        switch choice {
        case .password:
            guard let pw = entry.password, !pw.isEmpty else { return nil }
            return pw
        case .otp:
            return entry.otp?.code()
        case .username:
            return entry.username
        case .custom(let name):
            return entry.fields.first { $0.key?.caseInsensitiveCompare(name) == .orderedSame }?.value
        }
    }

    private func syncSelectionToAvailableFields() {
        let choices = availableFields
        if !choices.contains(selectedField), let first = choices.first {
            selectedField = first
        }
    }

    private func cancelAndDismiss() {
        let client = self.client
        let session = self.session
        let qr = self.qr
        Task {
            try? await client.sendAskReply(.cancelled, session: session, qr: qr)
        }
        dismiss()
    }
}

// MARK: - Two-Way Device Pairing (`passage pair`)

private struct PairDeviceView: View {
    let qr: QRPayload
    let session: FetchedSession
    let client: RelayClient
    let onClone: (String) -> Void

    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    @Environment(\.dismiss) private var dismiss

    @State private var selectedStoreID: UUID?
    @State private var selectedFolder = ""
    @State private var phoneStoreMode: String?
    @State private var isWorking = false
    @State private var reencryptProgress: (done: Int, total: Int)?
    @State private var flowAComplete = false
    @State private var flowBResult: (reencrypted: Int, pushed: Bool)?
    @State private var error: String?

    private var targetStore: StoreModel? {
        if let selectedStoreID, let match = stores.store(for: selectedStoreID) { return match }
        return stores.activeStore
    }

    private var meta: CliMeta? { session.cliMeta }

    var body: some View {
        NavigationStack {
            Group {
                if let meta {
                    if flowAComplete {
                        flowACompleteView(meta: meta)
                    } else if let result = flowBResult {
                        flowBCompleteView(meta: meta, result: result)
                    } else if meta.hasStore {
                        flowAView(meta: meta)
                    } else if let store = targetStore {
                        flowBView(meta: meta, store: store)
                    } else {
                        ContentUnavailableView(
                            "Set Up a Store First",
                            systemImage: "tray",
                            description: Text("Neither this device nor \(meta.hostname) has a password store yet. Set up a store on either device first, then pair again.")
                        )
                    }
                } else {
                    ContentUnavailableView(
                        "Invalid Pairing Session",
                        systemImage: "exclamationmark.triangle",
                        description: Text("Missing pairing details from the terminal. Run `passage pair` again.")
                    )
                }
            }
            .navigationTitle("Pair Device")
            .inlineNavigationTitle()
            .interactiveDismissDisabled(isWorking)
            .toolbar {
                if flowAComplete || flowBResult != nil {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done", role: .confirm) { dismiss() }
                    }
                } else {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", role: .cancel) { cancelAndDismiss() }
                            .disabled(isWorking)
                    }
                }
            }
            .task(id: "\(targetStore?.id.uuidString ?? "")-\(selectedFolder)") {
                if let store = targetStore {
                    let folders = store.recipientFolders()
                    let target: String? = folders.count > 1 ? selectedFolder : nil
                    phoneStoreMode = await store.storeMode(folder: target)
                }
            }
        }
    }

    // MARK: Flow A — Desktop has store, Phone sends its Secure Enclave recipient

    private func flowAView(meta: CliMeta) -> some View {
        let wantsClassic = meta.storeMode == "classic"
        let existingDevice = model.deviceIdentity
        let previewRecipient: String? = existingDevice.map { device in
            selectedDeviceRecipient(from: device, wantsClassic: wantsClassic).primary
        }

        return Form {
            Section {
                SASBadge(code: qr.sas, hostname: meta.hostname)
            }

            Section {
                LabeledContent("Remote Store", value: wantsClassic ? "Classic" : "Post-Quantum")
                if let gitRemote = meta.gitRemote, !gitRemote.isEmpty {
                    LabeledContent("Repository") {
                        Text(gitRemote)
                            .font(.caption.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                if let previewRecipient {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("This Device's Recipient")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(previewRecipient)
                            .font(.caption.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                } else {
                    Text("Passage will create this device's Secure Enclave key and send its public recipient.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Share This Device's Key")
            } footer: {
                Text("Only your public age recipient is sent to \(meta.hostname) so it can add this device to .age-recipients and re-encrypt the store.")
            }

            Section {
                Button {
                    Task { await sendPhoneRecipient(meta: meta) }
                } label: {
                    HStack {
                        Spacer()
                        if isWorking {
                            ProgressView().padding(.trailing, 6)
                            Text("Sending…")
                        } else {
                            Label("Send Device Key", systemImage: "key.fill")
                                .fontWeight(.semibold)
                        }
                        Spacer()
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(isWorking)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }

            if let error {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                }
            }
        }
        .groupedFormStyle()
    }

    private func flowACompleteView(meta: CliMeta) -> some View {
        let remote = meta.gitRemote?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let alreadyCloned = !remote.isEmpty && stores.stores.contains { $0.gitConfig?.remote == remote }
        return ContentUnavailableView {
            Label("Device Key Sent", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
        } description: {
            if !remote.isEmpty, !alreadyCloned {
                Text("Sent to \(meta.hostname). Once your computer adds this device and pushes, clone the store here:\n\n\(remote)")
            } else {
                Text("Sent to \(meta.hostname). Finish adding this device and re-encrypting in your terminal, then sync Passage.")
            }
        } actions: {
            if !remote.isEmpty, !alreadyCloned {
                Button {
                    onClone(remote)
                } label: {
                    Label("Clone \(StoreModel.displayName(forRemote: remote))", systemImage: "arrow.triangle.branch")
                }
                .buttonStyle(.borderedProminent)
            }
            Button("Done") { dismiss() }
        }
    }

    // MARK: Flow B — Phone has store, Phone adds Desktop, re-encrypts & pushes

    private func flowBView(meta: CliMeta, store: StoreModel) -> some View {
        let mode = phoneStoreMode ?? "pq"
        let candidate = mode == "classic" ? meta.candidateClassic : meta.candidatePq

        return Form {
            Section {
                SASBadge(code: qr.sas, hostname: meta.hostname)
            }

            Section {
                if stores.stores.count > 1 {
                    Picker("Store", selection: Binding(get: { selectedStoreID ?? store.id }, set: { selectedStoreID = $0 })) {
                        ForEach(stores.stores) { candidateStore in
                            Text(candidateStore.name).tag(candidateStore.id)
                        }
                    }
                    .disabled(isWorking)
                } else {
                    LabeledContent("Store", value: store.name)
                }
                let folders = store.recipientFolders()
                if folders.count > 1 {
                    Picker("Target Folder", selection: $selectedFolder) {
                        ForEach(folders, id: \.self) { folder in
                            Text(folder.isEmpty ? "Root (.age-recipients)" : "\(folder)/.age-recipients").tag(folder)
                        }
                    }
                    .disabled(isWorking)
                }
                LabeledContent("Store Mode", value: mode == "classic" ? "Classic" : "Post-Quantum")
                LabeledContent("Entries to Re-encrypt", value: "\(store.snapshot.entries.count)")
                if let candidate {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("\(meta.hostname)'s Recipient")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(candidate)
                            .font(.caption.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
            } header: {
                Text("Add \(meta.hostname) to Your Store")
            } footer: {
                Text("\(meta.hostname) will be added to .age-recipients, every readable entry will be re-encrypted to include it, and the store will be synced.")
            }

            if let progress = reencryptProgress {
                Section {
                    ProgressView(value: Double(progress.done), total: Double(max(progress.total, 1))) {
                        Text("Re-encrypting store…")
                    } currentValueLabel: {
                        Text("\(progress.done) of \(progress.total) entries")
                    }
                }
            }

            if let candidate {
                Section {
                    Button {
                        Task { await addDesktopAndReencrypt(candidate: candidate, mode: mode, meta: meta, store: store) }
                    } label: {
                        HStack {
                            Spacer()
                            if isWorking {
                                ProgressView().padding(.trailing, 6)
                                Text("Re-encrypting & Syncing…")
                            } else {
                                Label("Add Device & Re-encrypt", systemImage: "person.badge.plus")
                                    .fontWeight(.semibold)
                            }
                            Spacer()
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isWorking || phoneStoreMode == nil)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            } else if phoneStoreMode != nil {
                Section {
                    Label(
                        "\(meta.hostname) did not provide a \(mode == "classic" ? "classic" : "post-quantum") recipient compatible with this store.",
                        systemImage: "exclamationmark.triangle"
                    )
                    .foregroundStyle(.orange)
                }
            }

            if let error {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                }
            }
        }
        .groupedFormStyle()
    }

    private func flowBCompleteView(meta: CliMeta, result: (reencrypted: Int, pushed: Bool)) -> some View {
        ContentUnavailableView {
            Label("\(meta.hostname) Paired", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
        } description: {
            if !result.pushed, targetStore?.gitConfig != nil {
                Text("Added \(meta.hostname) and re-encrypted \(result.reencrypted) entries locally, but pushing to the remote failed. Sync Passage once you're back online.")
            } else {
                Text("Added \(meta.hostname) as a recipient and re-encrypted \(result.reencrypted) entries.")
            }
        } actions: {
            Button("Done") { dismiss() }
                .buttonStyle(.borderedProminent)
        }
    }

    // MARK: Actions

    private func selectedDeviceRecipient(
        from device: StoredIdentity, wantsClassic: Bool
    ) -> (primary: String, pq: String?, classic: String?) {
        let pq = device.recipients.first { $0.hasPrefix("age1tagpq1") || $0.hasPrefix("age1pq1") }
        let classic = device.recipients.first { !($0.hasPrefix("age1tagpq1") || $0.hasPrefix("age1pq1")) }
        let primary = (wantsClassic ? (classic ?? pq) : (pq ?? classic)) ?? device.recipients.first ?? ""
        return (primary, pq, classic)
    }

    private func sendPhoneRecipient(meta: CliMeta) async {
        isWorking = true
        error = nil
        defer { isWorking = false }
        guard let device = model.deviceIdentity ?? model.createDeviceIdentity(name: DeviceInfo.name) else {
            error = model.errorMessage ?? String(localized: "Couldn't create this device's key.")
            return
        }
        let chosen = selectedDeviceRecipient(from: device, wantsClassic: meta.storeMode == "classic")
        let reply = PairReply.ok(
            .addPhoneRecipient(
                deviceName: DeviceInfo.name,
                recipient: chosen.primary,
                recipientPq: chosen.pq,
                recipientClassic: chosen.classic
            )
        )
        do {
            try await client.sendPairReply(reply, session: session, qr: qr)
            flowAComplete = true
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func addDesktopAndReencrypt(candidate: String, mode: String, meta: CliMeta, store: StoreModel) async {
        isWorking = true
        error = nil
        reencryptProgress = (0, store.snapshot.entries.count)
        defer {
            isWorking = false
            reencryptProgress = nil
        }
        do {
            let folders = store.recipientFolders()
            let targetFolder: String? = folders.count > 1 ? selectedFolder : nil
            let result = try await store.addExternalRecipient(
                candidate,
                label: meta.hostname,
                folder: targetFolder,
                reencryptWith: model
            ) { done, total in
                reencryptProgress = (done, total)
            }
            let branch = await store.currentBranch()
            let gitRemote = store.gitConfig?.remote ?? ""
            let reply = PairReply.ok(
                .addedToPhoneStore(
                    deviceName: DeviceInfo.name,
                    storeMode: mode,
                    gitRemote: gitRemote,
                    branch: branch,
                    reencrypted: result.reencrypted
                )
            )
            try await client.sendPairReply(reply, session: session, qr: qr)
            flowBResult = result
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func cancelAndDismiss() {
        let client = self.client
        let session = self.session
        let qr = self.qr
        Task {
            try? await client.sendPairReply(.cancelled, session: session, qr: qr)
        }
        dismiss()
    }
}
