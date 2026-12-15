import GitSync
import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    @State private var closingStore: StoreModel?
    /// Changes only in the local clone, which closing would delete.
    @State private var unpushed = 0
    @State private var removingDeployKey: (storeID: UUID, link: GitStoreConfig.GitHubLink)?
    @State private var renamingStore: StoreModel?
    @State private var renameText = ""
    @State private var editingAuthorStore: StoreModel?
    @State private var authorNameText = ""
    @State private var authorEmailText = ""
    @State private var reencryptingStoreID: UUID?
    @State private var reencryptMessages: [UUID: String] = [:]
    @State private var addingStore = false
    @State private var sshKey: String?
    @State private var autoFillStatus: String?
    @State private var preparing = false

    var body: some View {
        @Bindable var model = model
        Form {
            Section {
                Picker("Require \(DeviceInfo.biometryLabel)", selection: $model.unlockOption) {
                    ForEach(UnlockOption.allCases) { Text($0.title).tag($0) }
                }
            } footer: {
                #if os(macOS)
                    Text("How long one authentication keeps your keys unlocked. Locking your Mac always locks them.")
                #else
                    Text("How long one authentication keeps your keys unlocked. Leaving the app always locks them.")
                #endif
            }

            Section {
                Picker("Clear Clipboard", selection: $model.clipboardSeconds) {
                    ForEach([15, 30, 60, 120], id: \.self) { Text(Duration.seconds($0), format: .units(allowed: [.seconds, .minutes])).tag($0) }
                }
                Toggle("Hide Unreadable Entries", isOn: $model.hideUnreadableEntries)
            } footer: {
                Text("Copied passwords stay on this device only and are removed after this time. Hiding unreadable entries filters out team subfolders not encrypted to your keys.")
            }

            #if os(macOS)
                Section {
                    Toggle("Hide Window from Screen Sharing", isOn: $model.hideFromScreenCapture)
                    Toggle("Show in Menu Bar", isOn: $model.showMenuBarExtra)
                } header: {
                    Text("macOS")
                } footer: {
                    Text("Hiding prevents screen sharing and screen recording from capturing the Passage window. The menu bar icon lets you search and copy entries from anywhere.")
                }
            #endif

            if !stores.stores.isEmpty {
                Section {
                    Button(preparing ? "Preparing…" : "Prepare AutoFill", systemImage: "key.viewfinder") {
                        Task {
                            preparing = true
                            defer { preparing = false }
                            do {
                                let n = try await model.prepareAutoFill(stores: stores.stores)
                                autoFillStatus = String(localized: "Indexed \(n) entries.")
                            } catch {
                                autoFillStatus = error.localizedDescription
                            }
                        }
                    }
                    .disabled(preparing)
                } header: {
                    Text("AutoFill")
                } footer: {
                    #if os(macOS)
                        Text((autoFillStatus.map { $0 + " " } ?? "") + "Turn on Passage in System Settings › General › AutoFill & Passwords. Preparing decrypts every entry once to learn websites and usernames; only those are shared with macOS for suggestions. Note: in the Mac App Store sandbox, AutoFill requires a git-cloned store.")
                    #else
                        Text((autoFillStatus.map { $0 + " " } ?? "") + "Turn on Passage in Settings › General › AutoFill & Passwords. Preparing decrypts every entry once, after one Face ID, to learn websites and usernames; only those are shared with iOS for suggestions. Entries you open are learned automatically.")
                    #endif
                }
            }

            Section {
                if let sshKey {
                    LabeledContent("SSH Key") {
                        Text(sshKey).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle)
                    }
                    Button("Copy Public Key", systemImage: "doc.on.doc") { Pasteboard.copyPlain(sshKey) }
                }
                NavigationLink("Known Hosts") { KnownHostsView() }
            } header: {
                Text("SSH")
            } footer: {
                Text("This device's key is in the Secure Enclave. GitHub's host keys are built in.")
            }

            ForEach(stores.stores) { store in
                storeSection(for: store)
            }

            Section {
                Button("Add Store…", systemImage: "plus.rectangle.on.folder") { addingStore = true }
            }
        }
        .groupedFormStyle()
        .navigationTitle("Settings")
        .task { sshKey = try? stores.deviceSSHKey().publicKeyLine(comment: DeviceInfo.sshComment) }
        .sheet(isPresented: $addingStore) { AddStoreSheet() }
        .alert(
            "Rename Store",
            isPresented: Binding(get: { renamingStore != nil }, set: { if !$0 { renamingStore = nil } }),
            presenting: renamingStore
        ) { target in
            TextField("Store Name", text: $renameText)
            Button("Save") { stores.rename(target.id, to: renameText) }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("Leave empty to use the repository or folder name.")
        }
        .alert(
            "Git Commit Author",
            isPresented: Binding(get: { editingAuthorStore != nil }, set: { if !$0 { editingAuthorStore = nil } }),
            presenting: editingAuthorStore
        ) { target in
            TextField("Full Name", text: $authorNameText)
            TextField("Email Address", text: $authorEmailText)
            Button("Save") { stores.updateGitAuthor(for: target.id, name: authorNameText, email: authorEmailText) }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("Used as the Git commit author for this store. Leave empty to use the default device identity.")
        }
        .confirmationDialog(
            "Close \(closingStore?.name ?? "Store")?",
            isPresented: Binding(get: { closingStore != nil }, set: { if !$0 { closingStore = nil } }),
            titleVisibility: .visible,
            presenting: closingStore
        ) { target in
            if unpushed > 0 {
                Button("Sync Now") { Task { await target.sync() } }
            }
            if let link = target.gitConfig?.gitHub {
                Button("Close and Remove Deploy Key…") { removingDeployKey = (target.id, link) }
            }
            Button(unpushed > 0 ? "Close and Discard Changes" : "Close Store", role: .destructive) {
                stores.close(target.id)
            }
        } message: { _ in
            if unpushed > 0 {
                Text("^[\(unpushed) change](inflect: true) on this device hasn't reached the remote yet and will be lost. Sync first to keep it.")
            }
        }
        .sheet(
            isPresented: Binding(get: { removingDeployKey != nil }, set: { if !$0 { removingDeployKey = nil } })
        ) {
            if let removal = removingDeployKey {
                RemoveDeployKeyView(storeID: removal.storeID, link: removal.link)
            }
        }
    }

    @ViewBuilder
    private func storeSection(for store: StoreModel) -> some View {
        Section {
            if let git = store.gitConfig {
                LabeledContent("Repository", value: git.gitHub?.fullName ?? git.remote)
                if let gitHub = git.gitHub, let url = URL(string: "https://github.com/\(gitHub.fullName)/settings/keys") {
                    Link(destination: url) { Label("Deploy Keys on GitHub", systemImage: "arrow.up.forward.app") }
                }
                if let commit = store.lastCommit {
                    LabeledContent("Last Commit") {
                        VStack(alignment: .trailing) {
                            Text(commit.summary)
                            Text(commit.date, format: .relative(presentation: .named))
                                .font(.caption)
                        }
                    }
                }
                Button(store.isSyncing ? "Syncing…" : "Sync Now", systemImage: "arrow.triangle.2.circlepath") {
                    Task { await store.sync() }
                }
                .disabled(store.isSyncing)
            } else {
                LabeledContent("Folder", value: store.store?.root.lastPathComponent ?? store.name)
            }
            LabeledContent("Entries", value: store.snapshot.entries.count, format: .number)
            if let git = store.gitConfig {
                Button("Git Commit Author…", systemImage: "person.text.rectangle") {
                    authorNameText = git.authorName ?? ""
                    authorEmailText = git.authorEmail ?? ""
                    editingAuthorStore = store
                }
            }
            Button(
                reencryptingStoreID == store.id ? "Re-encrypting…" : "Re-encrypt Store",
                systemImage: "arrow.triangle.2.circlepath.circle"
            ) {
                Task { await reencrypt(store) }
            }
            .disabled(reencryptingStoreID != nil)
            if let msg = reencryptMessages[store.id] {
                Text(msg).font(.caption).foregroundStyle(.secondary)
            }
            Button("Rename…", systemImage: "pencil") {
                renameText = store.customName ?? store.name
                renamingStore = store
            }
            Button("Close Store", role: .destructive) {
                Task {
                    unpushed = await store.unpushedChangeCount()
                    closingStore = store
                }
            }
        } header: {
            Text(stores.stores.count > 1 ? store.name : "Store")
        } footer: {
            if store.gitConfig?.gitHub != nil {
                Text("Closing deletes the local clone and this store's SSH key. Also remove the \"Passage on …\" deploy key on GitHub; the key itself is gone either way.")
            } else if store.gitConfig != nil {
                Text("Closing deletes the local clone and the saved token. The remote repository is not touched.")
            } else {
                Text("Closing only forgets the folder. Nothing is deleted.")
            }
        }
    }

    private func reencrypt(_ store: StoreModel) async {
        reencryptingStoreID = store.id
        reencryptMessages[store.id] = nil
        defer { reencryptingStoreID = nil }
        do {
            let result = try await store.reencryptAll(using: model)
            reencryptMessages[store.id] = result.pushed
                ? String(localized: "Re-encrypted \(result.reencrypted) entries and synced.")
                : String(localized: "Re-encrypted \(result.reencrypted) entries locally.")
        } catch {
            reencryptMessages[store.id] = error.localizedDescription
        }
    }
}

struct KnownHostsView: View {
    @Environment(StoreManager.self) private var stores

    private var managedKeys: [HostKey] {
        ManagedPreferences.current.pinnedSSHHostKeys.sorted { $0.host < $1.host }
    }

    var body: some View {
        List {
            if !managedKeys.isEmpty {
                Section {
                    ForEach(managedKeys, id: \.self) { HostKeyRow(key: $0) }
                } header: {
                    Text("Managed (MDM)")
                } footer: {
                    Text("Pinned by your organization's configuration profile.")
                }
            }
            Section("Trusted") {
                ForEach(stores.knownHosts.keys.sorted { $0.host < $1.host }, id: \.self) { key in
                    HostKeyRow(key: key)
                        .swipeActions {
                            Button("Remove", role: .destructive) { stores.forget(key) }
                        }
                }
            }
            Section {
                ForEach(KnownHosts.pinned.sorted { $0.key < $1.key }, id: \.self) { HostKeyRow(key: $0) }
            } header: {
                Text("Built In")
            } footer: {
                Text("From GitHub's published host keys.")
            }
        }
        .overlay {
            if stores.knownHosts.keys.isEmpty && KnownHosts.pinned.isEmpty { ContentUnavailableView("No Known Hosts", systemImage: "server.rack") }
        }
        .navigationTitle("Known Hosts")
    }
}

private struct HostKeyRow: View {
    let key: HostKey

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(key.host)
            Text("\(key.algorithm) \(key.fingerprint)")
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
        }
    }
}
