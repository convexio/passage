import KeyStore
import PassStore
import SwiftUI

enum Route: Hashable {
    case folder(String)
    case entry(EntryPath)
    case keys
    case identity(StoredIdentity)
    case settings
    case decryptFile
    case audit
}

/// The store: a split view on macOS and iPad (regular width), a navigation stack on iPhone.
struct BrowserView: View {
    #if os(iOS)
        @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    var body: some View {
        #if os(macOS)
            SplitBrowserView()
        #else
            if sizeClass == .regular {
                SplitBrowserView()
            } else {
                StackBrowserView()
            }
        #endif
    }
}

/// The iPhone layout: folders drill down, entries push onto the stack.
struct StackBrowserView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    @Environment(StoreModel.self) private var store
    @Environment(RemoteTransferCoordinator.self) private var remoteTransfer
    @State private var path = NavigationPath()
    @State private var query = ""
    @FocusState private var searchFocused: Bool
    @State private var focusSearchWhenActive = false
    @State private var addingStore = false
    @Environment(\.scenePhase) private var scenePhase

    private func focusSearchIfActive() {
        guard focusSearchWhenActive, scenePhase == .active else { return }
        focusSearchWhenActive = false
        Task {
            try? await Task.sleep(for: .milliseconds(300))
            searchFocused = true
        }
    }
    @State private var debugEditor: EntryEditorView.Mode?
    @State private var debugAutoFill: String?

    var body: some View {
        NavigationStack(path: $path) {
            // One view for both browsing and searching: swapping views when the query becomes
            // non-empty would drop the search field's focus after the first keystroke.
            FolderView(folder: "", query: query)
            .navigationTitle(store.name)
            .searchable(text: $query, prompt: "Search \(store.snapshot.entries.count) Passwords")
            .noAutocapitalization()
            .autocorrectionDisabled()
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    Button("Scan Terminal QR", systemImage: "qrcode.viewfinder") {
                        remoteTransfer.showingScanner = true
                    }
                }
                ToolbarItem(placement: .automatic) {
                    Menu("More", systemImage: "ellipsis") {
                        if stores.stores.count > 1 {
                            Menu("Switch Store", systemImage: "tray.2") {
                                ForEach(stores.stores) { candidate in
                                    Button {
                                        stores.select(candidate.id)
                                    } label: {
                                        if candidate.id == store.id {
                                            Label(candidate.name, systemImage: "checkmark")
                                        } else {
                                            Text(candidate.name)
                                        }
                                    }
                                }
                            }
                        }
                        Button("Add Store…", systemImage: "plus.rectangle.on.folder") { addingStore = true }
                        Toggle("Hide Unreadable Entries", systemImage: "eye.slash", isOn: Binding(
                            get: { model.hideUnreadableEntries },
                            set: { model.hideUnreadableEntries = $0 }
                        ))
                        Divider()
                        Button("Security Audit", systemImage: "checkmark.shield") { path.append(Route.audit) }
                        Button("Keys", systemImage: "key") { path.append(Route.keys) }
                        Button("Decrypt a File", systemImage: "doc.badge.ellipsis") { path.append(Route.decryptFile) }
                        Button("Settings", systemImage: "gear") { path.append(Route.settings) }
                    }
                }
            }
            .sheet(isPresented: $addingStore) { AddStoreSheet() }
            .onChange(of: model.pendingRoute, initial: true) { _, route in
                guard let route else { return }
                switch route {
                case .entry(let ref):
                    guard ref.storeID == store.id else { return }
                    model.pendingRoute = nil
                    path = NavigationPath()
                    path.append(Route.entry(ref.entry))
                case .search:
                    model.pendingRoute = nil
                    path = NavigationPath()
                    focusSearchWhenActive = true
                    focusSearchIfActive()
                }
            }
            // An intent can set the route while the app is still coming back from the
            // background, when focusing does nothing. Apply it once the scene is active.
            .onChange(of: scenePhase) { _, _ in focusSearchIfActive() }
            .searchFocused($searchFocused)
            #if DEBUG
                .onAppear(perform: applyDebugRoute)
                .sheet(item: $debugEditor) { EntryEditorView(mode: $0) }
                .modifier(DebugAutoFillSheet(target: $debugAutoFill))
            #endif
            .navigationDestination(for: Route.self) { route in
                switch route {
                case .folder(let f): FolderView(folder: f)
                case .entry(let e): EntryView(entry: e)
                case .keys: KeysView()
                case .identity(let identity): IdentityDetailView(identity: identity)
                case .settings: SettingsView()
                case .decryptFile: DecryptFileView()
                case .audit: SecurityAuditView { path.append(Route.entry($0)) }
                }
            }
        }
    }
}

#if DEBUG
    /// The AutoFill extension's picker, hosted in the app for screenshots. `target` is a
    /// service URL, `passkey:<rp>` or `select:<entry>`.
    struct DebugAutoFillSheet: ViewModifier {
        @Environment(StoreManager.self) private var stores
        @Binding var target: String?

        func body(content: Content) -> some View {
            content.sheet(isPresented: Binding(get: { target != nil }, set: { if !$0 { target = nil } })) {
                let target = target ?? ""
                let kind: PickerKind = target.hasPrefix("passkey:")
                    ? .passkey(PasskeyRequest(relyingParty: String(target.dropFirst(8)), clientDataHash: Data(count: 32), allowedCredentials: []))
                    : .password
                let select: StoreEntryRef? = if target.hasPrefix("select:"), let id = stores.activeStore?.id {
                    StoreEntryRef(storeID: id, entry: EntryPath(String(target.dropFirst(7))))
                } else {
                    nil
                }
                CredentialPickerView(
                    kind: kind, services: select == nil ? [target] : [], autoSelect: select, cancel: { self.target = nil },
                    complete: { _ in self.target = nil })
            }
        }
    }

    extension StackBrowserView {
        /// `-PassageRoute entry:path`, `folder:path`, `search:query`, `keys` or `settings`.
        fileprivate func applyDebugRoute() {
            guard path.isEmpty, let route = UserDefaults.standard.string(forKey: "PassageRoute") else { return }
            let (kind, arg) = route.split(separator: ":", maxSplits: 1).map(String.init).splitFirst()
            switch kind {
            case "entry": path.append(Route.entry(EntryPath(arg)))
            case "folder": path.append(Route.folder(arg))
            case "search": query = arg
            case "keys": path.append(Route.keys)
            case "audit": path.append(Route.audit)
            case "new": debugEditor = .new(folder: arg)
            case "autofill": debugAutoFill = arg
            case "autofillpasskey": debugAutoFill = "passkey:" + arg
            case "autofillselect": debugAutoFill = "select:" + arg
            case "identity":
                if let device = model.deviceIdentity { path.append(Route.identity(device)) }
            case "settings": path.append(Route.settings)
            default: break
            }
        }
    }

    extension Array where Element == String {
        fileprivate func splitFirst() -> (String, String) { (first ?? "", count > 1 ? self[1] : "") }
    }
#endif

struct FolderView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreModel.self) private var store
    let folder: String
    /// Non-empty: show search results across the store instead of the folder.
    var query: String = ""
    @State private var creating: EntryEditorView.Mode?
    #if DEBUG
        @State private var settingUp = UserDefaults.standard.bool(forKey: "PassageDebugSetUpSheet")
    #else
        @State private var settingUp = false
    #endif

    private func folderHasVisibleEntries(_ path: String) -> Bool {
        guard model.hideUnreadableEntries else { return true }
        let prefix = path + "/"
        return store.visibleEntries(hidingUnreadable: true).contains { $0.path.hasPrefix(prefix) }
    }

    var body: some View {
        let rawContents = store.snapshot.contents(of: folder)
        let folders = rawContents.folders.filter(folderHasVisibleEntries)
        let entries = model.hideUnreadableEntries ? rawContents.entries.filter { !store.isUnreadable($0) } : rawContents.entries
        let results: [EntryPath] = query.isEmpty
            ? []
            : store.snapshot.search(query).filter { !model.hideUnreadableEntries || !store.isUnreadable($0) }
        List {
            if !query.isEmpty {
                ForEach(results) { SearchResultRow(entry: $0) }
            } else {
                if folder.isEmpty {
                    SyncStatusSection()
                    RecipientChangesSection()
                    SetUpStoreSection(settingUp: $settingUp)
                    RecipientStatusSection()
                }
                ForEach(folders, id: \.self) { f in
                    NavigationLink(value: Route.folder(f)) {
                        Label(EntryPath(f).name, systemImage: "folder")
                    }
                }
                ForEach(entries) { entry in
                    NavigationLink(value: Route.entry(entry)) { EntryLabel(entry: entry, title: entry.name) }
                }
            }
        }
        .overlay {
            if !query.isEmpty {
                if results.isEmpty { ContentUnavailableView.search(text: query) }
            } else if folders.isEmpty && entries.isEmpty && !store.isLoading && !(folder.isEmpty && store.needsSetup) {
                ContentUnavailableView(
                    "No Passwords", systemImage: "tray",
                    description: Text("This folder is empty."))
            }
        }
        .navigationTitle(folder.isEmpty ? store.name : EntryPath(folder).name)
        .refreshable { await store.sync() }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("New Password", systemImage: "plus") { creating = .new(folder: folder) }
                    .disabled(store.needsSetup)
            }
        }
        .sheet(item: $creating) { EntryEditorView(mode: $0) }
        .sheet(isPresented: $settingUp) { SetUpStoreView() }
    }
}

struct SearchResultRow: View {
    let entry: EntryPath

    var body: some View {
        NavigationLink(value: Route.entry(entry)) {
            VStack(alignment: .leading) {
                EntryLabel(entry: entry, title: entry.name)
                if !entry.folder.isEmpty {
                    Text(entry.folder)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

/// An entry row; dimmed with a lock-slash icon if it isn't encrypted to this device.
struct EntryLabel: View {
    @Environment(StoreModel.self) private var store
    let entry: EntryPath
    let title: String

    var body: some View {
        let unreadable = store.readability?.unreadable.contains(entry) == true
        Label(title, systemImage: unreadable ? "lock.slash" : "key.horizontal")
            .foregroundStyle(unreadable ? .secondary : .primary)
            .accessibilityHint(unreadable ? Text("Not encrypted to this device yet") : Text(""))
    }
}
