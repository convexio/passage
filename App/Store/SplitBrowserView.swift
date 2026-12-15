import KeyStore
import PassStore
import SwiftUI

/// What an entry view does after its entry was deleted (nil) or renamed. In the iPad split view
/// it updates the selection; elsewhere the entry view dismisses itself.
struct EntryMovedAction {
    let handler: (EntryPath?) -> Void
    func callAsFunction(_ entry: EntryPath?) { handler(entry) }
}

extension EnvironmentValues {
    @Entry var entryMoved: EntryMovedAction?
}

/// The iPad layout: folders in the sidebar, the folder's passwords (or search results) in
/// the middle, the selected password on the right. Keys and Settings open as sheets.
struct SplitBrowserView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    @Environment(StoreModel.self) private var store
    @Environment(RemoteTransferCoordinator.self) private var remoteTransfer
    @Environment(\.scenePhase) private var scenePhase

    enum SidebarItem: Hashable {
        case all
        case folder(String)
    }

    enum Sheet: String, Identifiable {
        case keys, settings, decryptFile, audit, addStore
        var id: String { rawValue }
    }

    @State private var sidebar: SidebarItem? = .all
    @State private var selection: EntryPath?
    @State private var query = ""
    @State private var sheet: Sheet?
    @FocusState private var searchFocused: Bool
    @State private var focusSearchWhenActive = false
    @State private var debugAutoFill: String?
    @State private var columns = NavigationSplitViewVisibility.all

    var body: some View {
        NavigationSplitView(columnVisibility: $columns) {
            FolderSidebar(selection: $sidebar)
                .navigationTitle(store.name)
                #if os(macOS)
                    .navigationSplitViewColumnWidth(min: 180, ideal: 210)
                #endif
                .toolbar {
                    #if os(macOS)
                        if store.gitConfig != nil {
                            ToolbarItem(placement: .automatic) {
                                Button("Sync", systemImage: "arrow.triangle.2.circlepath") {
                                    Task { await store.sync() }
                                }
                                .disabled(store.isSyncing)
                                .help("Sync with git remote (⌘R)")
                            }
                        }
                    #endif
                    ToolbarItem(placement: .automatic) {
                        Button("Scan Terminal QR", systemImage: "qrcode.viewfinder") {
                            remoteTransfer.showingScanner = true
                        }
                        #if os(macOS)
                            .help("Scan a terminal QR code (⇧⌘K)")
                        #endif
                    }
                    ToolbarItem(placement: .automatic) {
                        Menu("More", systemImage: "ellipsis") {
                            Button("Add Store…", systemImage: "plus.rectangle.on.folder") { sheet = .addStore }
                            Toggle("Hide Unreadable Entries", systemImage: "eye.slash", isOn: Binding(
                                get: { model.hideUnreadableEntries },
                                set: { model.hideUnreadableEntries = $0 }
                            ))
                            Divider()
                            Button("Security Audit", systemImage: "checkmark.shield") { sheet = .audit }
                            Button("Keys", systemImage: "key") { sheet = .keys }
                            Button("Decrypt a File", systemImage: "doc.badge.ellipsis") { sheet = .decryptFile }
                            #if os(macOS)
                                SettingsLink {
                                    Label("Settings…", systemImage: "gear")
                                }
                            #else
                                Button("Settings", systemImage: "gear") { sheet = .settings }
                            #endif
                        }
                    }
                }
        } content: {
            EntryListColumn(scope: sidebar ?? .all, query: query, selection: $selection)
                #if os(macOS)
                    .navigationSplitViewColumnWidth(min: 220, ideal: 260)
                #endif
                .searchable(text: $query, prompt: "Search \(store.snapshot.entries.count) Passwords")
                .searchFocused($searchFocused)
                .noAutocapitalization()
                .autocorrectionDisabled()
        } detail: {
            if let selection {
                NavigationStack {
                    EntryView(entry: selection)
                        .id(selection)
                }
            } else {
                ContentUnavailableView(
                    "No Password Selected", systemImage: "key.horizontal",
                    description: Text("Choose a password to see it here."))
            }
        }
        .environment(\.entryMoved, EntryMovedAction { selection = $0 })
        // A deleted or synced-away entry shouldn't stay on screen.
        .onChange(of: store.snapshot) { _, snapshot in
            if let selection, !snapshot.entries.contains(selection) { self.selection = nil }
        }
        .sheet(item: $sheet) { sheet in
            if sheet == .addStore {
                AddStoreSheet()
            } else {
                NavigationStack {
                    Group {
                        switch sheet {
                        case .keys: KeysView()
                        case .settings: SettingsView()
                        case .decryptFile: DecryptFileView()
                        case .audit:
                            SecurityAuditView { entry in
                                self.sheet = nil
                                self.sidebar = .all
                                self.selection = entry
                            }
                        case .addStore:
                            EmptyView()
                        }
                    }
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Done", role: .confirm) { self.sheet = nil }
                        }
                    }
                }
                .macSheetFrame(minWidth: 480, minHeight: 440)
            }
        }
        .onChange(of: model.pendingRoute, initial: true) { _, route in
            guard let route else { return }
            switch route {
            case .entry(let ref):
                guard ref.storeID == store.id else { return }
                model.pendingRoute = nil
                sidebar = .all
                selection = ref.entry
            case .search:
                model.pendingRoute = nil
                focusSearchWhenActive = true
                focusSearchIfActive()
            }
        }
        .onChange(of: scenePhase) { _, _ in focusSearchIfActive() }
        #if DEBUG
            .onAppear(perform: applyDebugRoute)
            .modifier(DebugAutoFillSheet(target: $debugAutoFill))
        #endif
    }

    private func focusSearchIfActive() {
        guard focusSearchWhenActive, scenePhase == .active else { return }
        focusSearchWhenActive = false
        Task {
            try? await Task.sleep(for: .milliseconds(300))
            searchFocused = true
        }
    }

    #if DEBUG
        /// The iPad subset of `-PassageRoute`: `entry:`, `folder:`, `search:`, `keys`,
        /// `settings`, `autofill:`.
        private func applyDebugRoute() {
            guard let route = UserDefaults.standard.string(forKey: "PassageRoute") else { return }
            let parts = route.split(separator: ":", maxSplits: 1).map(String.init)
            let arg = parts.count > 1 ? parts[1] : ""
            switch parts.first {
            case "entry":
                sidebar = .folder(EntryPath(arg).folder)
                selection = EntryPath(arg)
            case "folder":
                sidebar = .folder(arg)
                // Show the folder tree, also in portrait where it's collapsed by default.
                Task {
                    try? await Task.sleep(for: .seconds(1))
                    columns = .all
                }
            case "search":
                query = arg
                Task {
                    try? await Task.sleep(for: .milliseconds(400))
                    if selection == nil, let first = store.snapshot.search(arg).first {
                        selection = first
                    }
                }
            case "keys":
                selection = EntryPath("social/mastodon")
                sheet = .keys
            case "audit":
                selection = EntryPath("social/mastodon")
                sheet = .audit
            case "settings": sheet = .settings
            case "autofill": debugAutoFill = arg
            default: break
            }
        }
    #endif
}

/// All Passwords, store switcher (when multiple stores are open), and the folder tree.
private struct FolderSidebar: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    @Environment(StoreModel.self) private var store
    @Binding var selection: SplitBrowserView.SidebarItem?

    struct Node: Identifiable {
        let path: String
        var children: [Node]?
        var id: String { path }
        var name: String { EntryPath(path).name }
    }

    private var visibleEntries: [EntryPath] {
        store.visibleEntries(hidingUnreadable: model.hideUnreadableEntries)
    }

    private var tree: [Node] {
        let visible = model.hideUnreadableEntries ? visibleEntries : []
        func hasVisible(_ folder: String) -> Bool {
            guard model.hideUnreadableEntries else { return true }
            let prefix = folder + "/"
            return visible.contains { $0.path.hasPrefix(prefix) }
        }
        func nodes(in folder: String) -> [Node]? {
            let subfolders = store.snapshot.contents(of: folder).folders.filter(hasVisible)
            guard !subfolders.isEmpty else { return nil }
            return subfolders.map { Node(path: $0, children: nodes(in: $0)) }
        }
        return nodes(in: "") ?? []
    }

    private var listContent: some View {
        List(selection: $selection) {
            if stores.stores.count > 1 {
                Section("Stores") {
                    ForEach(stores.stores) { candidate in
                        Button {
                            stores.select(candidate.id)
                        } label: {
                            HStack {
                                Label(
                                    candidate.name,
                                    systemImage: candidate.gitConfig != nil ? "arrow.triangle.branch" : "folder"
                                )
                                Spacer()
                                if candidate.id == store.id {
                                    Image(systemName: "checkmark")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tint)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .badge(candidate.visibleEntries(hidingUnreadable: model.hideUnreadableEntries).count)
                    }
                }
            }
            Label("All Passwords", systemImage: "key.horizontal")
                .badge(visibleEntries.count)
                .tag(SplitBrowserView.SidebarItem.all)
            if !tree.isEmpty {
                Section("Folders") {
                    OutlineGroup(tree, children: \.children) { node in
                        Label(node.name, systemImage: "folder")
                            .tag(SplitBrowserView.SidebarItem.folder(node.path))
                    }
                }
            }
        }
    }

    var body: some View {
        Group {
            #if os(macOS) && DEBUG
                if UserDefaults.standard.string(forKey: "PassageSnapshot") != nil {
                    listContent.listStyle(.inset)
                } else {
                    listContent.listStyle(.sidebar)
                }
            #else
                listContent.listStyle(.sidebar)
            #endif
        }
        .refreshable { await store.sync() }
    }
}

/// The passwords in a folder (and its subfolders), or search results across the store.
private struct EntryListColumn: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreModel.self) private var store
    let scope: SplitBrowserView.SidebarItem
    let query: String
    @Binding var selection: EntryPath?
    @State private var creating: EntryEditorView.Mode?
    @State private var settingUp = false

    private var folder: String {
        if case .folder(let f) = scope { return f }
        return ""
    }

    private var entries: [EntryPath] {
        let base: [EntryPath] = if !query.isEmpty {
            store.snapshot.search(query)
        } else if folder.isEmpty {
            store.snapshot.entries
        } else {
            store.snapshot.entries.filter { $0.path.hasPrefix(folder + "/") }
        }
        guard model.hideUnreadableEntries else { return base }
        return base.filter { !store.isUnreadable($0) }
    }

    private var title: String {
        if !query.isEmpty { return String(localized: "Results") }
        return folder.isEmpty ? String(localized: "All Passwords") : EntryPath(folder).name
    }

    var body: some View {
        let entries = entries
        List(selection: $selection) {
            if query.isEmpty, folder.isEmpty {
                SyncStatusSection()
                RecipientChangesSection()
                SetUpStoreSection(settingUp: $settingUp)
                RecipientStatusSection()
            }
            Section {
                ForEach(entries) { entry in
                    VStack(alignment: .leading, spacing: 2) {
                        EntryLabel(entry: entry, title: entry.name)
                        let subfolder = relativeFolder(of: entry)
                        if !subfolder.isEmpty {
                            Text(subfolder)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .tag(entry)
                }
            }
        }
        .overlay {
            if !query.isEmpty, entries.isEmpty {
                ContentUnavailableView.search(text: query)
            } else if query.isEmpty, entries.isEmpty, !store.isLoading, !store.needsSetup {
                ContentUnavailableView("No Passwords", systemImage: "tray", description: Text("This folder is empty."))
            }
        }
        .navigationTitle(title)
        .refreshable { await store.sync() }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("New Password", systemImage: "plus") { creating = .new(folder: folder) }
                    .keyboardShortcut("n")
                    .disabled(store.needsSetup)
            }
        }
        .sheet(item: $creating) { mode in
            EntryEditorView(mode: mode) { saved in selection = saved }
        }
        .sheet(isPresented: $settingUp) { SetUpStoreView() }
    }

    /// The entry's folder below the current one, e.g. `work/vpn` in `work` shows nothing,
    /// `work/clients/acme` shows `clients`.
    private func relativeFolder(of entry: EntryPath) -> String {
        guard query.isEmpty, !folder.isEmpty else { return entry.folder }
        return entry.folder == folder ? "" : String(entry.folder.dropFirst(folder.count + 1))
    }
}
