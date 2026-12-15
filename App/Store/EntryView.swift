import PassStore
import SwiftUI

/// Decrypts and shows one entry. The plaintext lives only in this view's state and is dropped
/// when the view disappears or the app leaves the foreground.
struct EntryView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreModel.self) private var store
    @Environment(\.scenePhase) private var scenePhase
    let entry: EntryPath

    private enum Phase {
        case locked
        case decrypting
        case decrypted(Entry, text: String)
        case failed(String)
    }

    enum BreachStatus: Equatable {
        case idle
        case checking
        case clean
        case breached(Int)
        case failed(String)
    }

    @State private var phase = Phase.locked
    @State private var breachStatus = BreachStatus.idle
    @State private var copied: String?
    @State private var editing: EntryEditorView.Mode?
    @State private var confirmingDelete = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.entryMoved) private var entryMoved

    /// Leaves the entry after it was deleted (nil) or renamed: the split view selects the new
    /// path, the stack pops back.
    private func leave(to entry: EntryPath?) {
        if let entryMoved { entryMoved(entry) } else { dismiss() }
    }

    var body: some View {
        Group {
            switch phase {
            case .locked:
                #if os(macOS)
                    ContentUnavailableView {
                        Label("Locked", systemImage: "lock.fill")
                    } description: {
                        Text("Authenticate to view this entry.")
                    } actions: {
                        Button("Unlock") { Task { await decrypt() } }
                            .buttonStyle(.borderedProminent)
                    }
                #else
                    ProgressView()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                #endif
            case .decrypting:
                ProgressView()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .decrypted(let e, _):
                EntryDetail(storeID: store.id, entry: e, breachStatus: breachStatus, copy: copy)
            case .failed(let message):
                ContentUnavailableView {
                    Label("Can't Decrypt", systemImage: "lock.trianglebadge.exclamationmark")
                } description: {
                    Text(message)
                } actions: {
                    Button("Try Again") { Task { await decrypt() } }
                }
            }
        }
        .navigationTitle(entry.name)
        .inlineNavigationTitle()
        .toolbar {
            if case .decrypted(_, let text) = phase {
                ToolbarItem(placement: .primaryAction) {
                    Button("Edit") { editing = .edit(entry, text: text) }
                        .keyboardShortcut("e")
                }
            }
            ToolbarItem(placement: .automatic) {
                Menu("More", systemImage: "ellipsis") {
                    if case .decrypted(let e, _) = phase,
                        Passkey(entry: e) == nil,
                        let pw = e.password, !pw.isEmpty
                    {
                        Button("Check for Breach", systemImage: "checkmark.shield") {
                            Task { await checkBreach(pw) }
                        }
                        .disabled(breachStatus == .checking)
                    }
                    Button("Delete", systemImage: "trash", role: .destructive) { confirmingDelete = true }
                }
            }
        }
        .sheet(item: $editing) { mode in
            EntryEditorView(mode: mode) { saved in
                if saved != entry { leave(to: saved) }
                Task { await decrypt() }
            }
        }
        .confirmationDialog("Delete \(entry.name)?", isPresented: $confirmingDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                Task {
                    do {
                        try await store.delete(entry)
                        leave(to: nil)
                    } catch {
                        phase = .failed(error.localizedDescription)
                    }
                }
            }
        } message: {
            Text(store.gitConfig != nil ? "The deletion is committed and synced. It stays in the git history." : "This deletes the file from the folder.")
        }
        .overlay(alignment: .bottom) {
            if let copied {
                Label("\(copied) copied, clears in \(model.clipboardSeconds) s", systemImage: "doc.on.doc")
                    .font(.footnote)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .glassEffect()
                    .padding()
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .sensoryFeedback(.success, trigger: copied) { _, new in new != nil }
        .task(id: entry) {
            breachStatus = .idle
            await decrypt()
        }
        .onChange(of: model.lockRevision) { _, _ in
            phase = .locked
            breachStatus = .idle
        }
        #if os(iOS)
            .onChange(of: scenePhase) { _, newPhase in
                // Not on .inactive: the Face ID sheet itself makes the scene inactive.
                if newPhase == .background {
                    phase = .locked
                    breachStatus = .idle
                }
                if newPhase == .active, case .locked = phase { Task { await decrypt() } }
            }
        #endif
        .onDisappear {
            phase = .locked
            breachStatus = .idle
        }
    }

    private func decrypt() async {
        #if os(iOS)
            guard scenePhase == .active else { return }
        #endif
        phase = .decrypting
        do {
            let ciphertext = try await store.read(entry)
            let plaintext = try await model.decrypt(ciphertext)
            let text = String(decoding: plaintext, as: UTF8.self)
            let parsed = Entry(text)
            phase = .decrypted(parsed, text: text)
            await store.learnAutoFill(entry, from: parsed)
        } catch {
            if store.readability?.unreadable.contains(entry) == true {
                phase = .failed(String(localized: "This entry isn't encrypted to this device yet. Add the device as a recipient and run passage reencrypt on your computer."))
            } else {
                phase = .failed(error.localizedDescription)
            }
        }
    }

    private func checkBreach(_ password: String) async {
        breachStatus = .checking
        do {
            let count = try await BreachChecker().check(password: password)
            breachStatus = count > 0 ? .breached(count) : .clean
        } catch {
            breachStatus = .failed(error.localizedDescription)
        }
    }

    private func copy(_ label: String, _ value: String) {
        SecurePasteboard.copy(value, expiresAfter: model.clipboardSeconds)
        withAnimation { copied = label }
        Task {
            try? await Task.sleep(for: .seconds(2))
            withAnimation { if copied == label { copied = nil } }
        }
    }
}

private struct EntryDetail: View {
    let storeID: UUID
    let entry: Entry
    let breachStatus: EntryView.BreachStatus
    let copy: (String, String) -> Void

    var body: some View {
        List {
            if let passkey = Passkey(entry: entry) {
                Section {
                    LabeledContent("Website", value: passkey.relyingParty)
                    LabeledContent("Account", value: passkey.userName.isEmpty ? "—" : passkey.userName)
                    LabeledContent("Credential ID") {
                        Text(Base64URL.encode(passkey.credentialID)).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle)
                    }
                } header: {
                    Label("Passkey", systemImage: "person.badge.key")
                } footer: {
                    if AutoFillStore.load(storeID: storeID).staleCredentialIDs?.contains(passkey.credentialID) == true {
                        Text("\(passkey.relyingParty) reported that it no longer knows this passkey, so AutoFill doesn't offer it. If you deleted it on the website, you can delete this entry.")
                            .foregroundStyle(.orange)
                    } else {
                        Text("Used through AutoFill when \(passkey.relyingParty) asks for a passkey. The private key is stored in this entry, encrypted like your passwords.")
                    }
                }
            }
            Section {
                if let password = entry.password, !password.isEmpty {
                    SecretRow(label: "Password", value: password, copy: copy)
                }
                switch breachStatus {
                case .idle:
                    EmptyView()
                case .checking:
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("Checking Have I Been Pwned…")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                case .clean:
                    Label("Not found in known data breaches", systemImage: "checkmark.shield.fill")
                        .font(.subheadline)
                        .foregroundStyle(.green)
                case .breached(let count):
                    Label(
                        "Found in \(count.formatted()) data \(count == 1 ? "breach" : "breaches"). Change this password.",
                        systemImage: "exclamationmark.shield.fill"
                    )
                    .font(.subheadline)
                    .foregroundStyle(.red)
                case .failed(let message):
                    Label(message, systemImage: "exclamationmark.triangle")
                        .font(.subheadline)
                        .foregroundStyle(.orange)
                }
                if let username = entry.username {
                    ValueRow(label: "Username", value: username, copy: copy)
                }
                if let url = entry.url {
                    ValueRow(label: "Website", value: url, copy: copy)
                }
                if let otp = entry.otp {
                    OTPRow(otp: otp, copy: copy)
                }
            }

            let others = entry.fields.filter { f in
                (!["username", "login", "user", "url"].contains(f.key?.lowercased() ?? "") || f.value != value(for: f.key))
                    && !(f.key?.uppercased().hasPrefix("KPEX_PASSKEY_") ?? false)
            }
            if !others.isEmpty {
                Section("Fields") {
                    ForEach(others) { field in
                        let label = field.key ?? String(localized: "Note")
                        if field.isSensitive {
                            SecretRow(label: label, value: field.value, copy: copy)
                        } else {
                            ValueRow(label: label, value: field.value, copy: copy)
                        }
                    }
                }
            }
        }
    }

    /// The value shown in the top section for a well-known key, so it isn't repeated below.
    private func value(for key: String?) -> String? {
        switch key?.lowercased() {
        case "username", "login", "user": entry.username
        case "url": entry.url
        default: nil
        }
    }
}

private struct ValueRow: View {
    let label: String
    let value: String
    let copy: (String, String) -> Void

    var body: some View {
        Button {
            copy(label, value)
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(label).font(.caption).foregroundStyle(.secondary)
                Text(value).foregroundStyle(.primary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .tint(.primary)
        .contextMenu {
            Button("Copy", systemImage: "doc.on.doc") { copy(label, value) }
            if let url = URL(string: value), url.scheme == "https" || url.scheme == "http" {
                Link(destination: url) { Label("Open", systemImage: "safari") }
            }
        }
    }
}

private struct SecretRow: View {
    let label: String
    let value: String
    let copy: (String, String) -> Void
    @State private var revealed = false

    var body: some View {
        HStack {
            Button {
                copy(label, value)
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text(label).font(.caption).foregroundStyle(.secondary)
                    Text(revealed ? value : String(repeating: "•", count: 12))
                        .font(.body.monospaced())
                        .foregroundStyle(.primary)
                        .privacySensitive()
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .tint(.primary)
            Spacer()
            Button(revealed ? "Hide" : "Show", systemImage: revealed ? "eye.slash" : "eye") { revealed.toggle() }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
        }
        .contextMenu {
            Button("Copy", systemImage: "doc.on.doc") { copy(label, value) }
        }
    }
}

private struct OTPRow: View {
    let otp: OTP
    let copy: (String, String) -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let code = otp.code(at: context.date)
            Button {
                copy(String(localized: "Code"), code)
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("One-Time Code").font(.caption).foregroundStyle(.secondary)
                        Text(code.count == 6 ? "\(code.prefix(3)) \(code.suffix(3))" : code)
                            .font(.title3.monospacedDigit())
                            .foregroundStyle(.primary)
                            .contentTransition(.numericText())
                            .privacySensitive()
                        if case .hotp(let counter) = otp.kind {
                            Text("HOTP counter \(counter) (read-only)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    if let remaining = otp.secondsRemaining(at: context.date), let period = otp.period {
                        Gauge(value: remaining, in: 0...Double(period)) {
                            Text(Int(remaining.rounded(.up)), format: .number)
                        }
                        .gaugeStyle(.accessoryCircularCapacity)
                        .tint(remaining < 6 ? .red : .accentColor)
                        .scaleEffect(0.6)
                        .frame(width: 36, height: 36)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .tint(.primary)
        }
    }
}
