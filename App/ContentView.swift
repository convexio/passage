import KeyStore
import SwiftUI

struct ContentView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores

    var body: some View {
        Group {
            if let active = stores.activeStore {
                BrowserView()
                    .id(active.id)
                    .environment(active)
            } else {
                WelcomeView()
            }
        }
        .onChange(of: model.pendingRoute, initial: true) { _, route in
            if case .entry(let ref) = route, stores.store(for: ref.storeID) != nil, stores.activeStoreID != ref.storeID {
                stores.select(ref.storeID)
            }
        }
    }
}

/// Sheet for adding another password store without closing existing ones.
struct AddStoreSheet: View {
    @Environment(StoreManager.self) private var stores
    @Environment(\.dismiss) private var dismiss
    @State private var showingPicker = false
    @State private var showingClone = false
    @State private var showingManagedClone = false
    @State private var showingGitHub = false
    @State private var initialCount = -1

    private var managed: ManagedPreferences { ManagedPreferences.current }
    private var showManagedTeamStore: Bool {
        guard let remote = managed.teamStoreRemote else { return false }
        return !stores.stores.contains { $0.gitConfig?.remote == remote }
    }

    var body: some View {
        NavigationStack {
            List {
                if showManagedTeamStore, let remote = managed.teamStoreRemote {
                    Section("Organization Vault") {
                        Button {
                            showingManagedClone = true
                        } label: {
                            Label(
                                "Connect \(managed.teamStoreName ?? StoreModel.displayName(forRemote: remote))",
                                systemImage: "building.2"
                            )
                        }
                    }
                }
                Section {
                    if AppConfig.gitHubClientID != nil {
                        Button("Connect GitHub", systemImage: "link") { showingGitHub = true }
                    }
                    Button("Clone Git Repository…", systemImage: "arrow.triangle.branch") { showingClone = true }
                    Button("Open Folder…", systemImage: "folder") { showingPicker = true }
                } footer: {
                    Text("You can keep multiple stores open side by side — for example a personal GitHub store and a self-hosted team vault. Your Secure Enclave key works across all of them.")
                }
            }
            .navigationTitle("Add Store")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                }
            }
            .sheet(isPresented: $showingClone, onDismiss: { dismissIfAdded() }) {
                CloneView()
            }
            .sheet(isPresented: $showingManagedClone, onDismiss: { dismissIfAdded() }) {
                CloneView(
                    remote: managed.teamStoreRemote ?? "",
                    branch: managed.teamStoreBranch ?? "",
                    displayName: managed.teamStoreName ?? ""
                )
            }
            .sheet(isPresented: $showingGitHub, onDismiss: { dismissIfAdded() }) {
                if let id = AppConfig.gitHubClientID, let slug = AppConfig.gitHubAppSlug {
                    GitHubConnectView(clientID: id, appSlug: slug)
                }
            }
            .fileImporter(isPresented: $showingPicker, allowedContentTypes: [.folder]) { result in
                if case .success(let url) = result, stores.open(pickedURL: url) != nil {
                    dismiss()
                }
            }
            .macSheetFrame(minWidth: 420, minHeight: 280)
            .onAppear { initialCount = stores.stores.count }
        }
    }

    private func dismissIfAdded() {
        if initialCount >= 0, stores.stores.count > initialCount { dismiss() }
    }
}

/// Shown when no store is open.
struct WelcomeView: View {
    private var debugCloneURL: String {
        #if DEBUG
            UserDefaults.standard.string(forKey: "PassageCloneURL") ?? ""
        #else
            ""
        #endif
    }

    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    @Environment(RemoteTransferCoordinator.self) private var remoteTransfer
    @State private var showingPicker = false
    @State private var showingClone = false
    @State private var showingManagedClone = false
    @State private var showingGitHub = false

    private var managed: ManagedPreferences { ManagedPreferences.current }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(spacing: 12) {
                        Image(systemName: "lock.rectangle.stack")
                            .font(.system(size: 52))
                            .foregroundStyle(.tint)
                        Text("No Password Store")
                            .font(.title2.bold())
                        #if os(macOS)
                            Text("Open a local passage folder (such as ~/.passage/store or iCloud Drive), or clone it from a git repository. Git stores also work with Safari AutoFill.")
                                .multilineTextAlignment(.center)
                                .foregroundStyle(.secondary)
                        #else
                            Text("Open the folder that contains your passage store, for example in iCloud Drive, or clone it from a git repository.")
                                .multilineTextAlignment(.center)
                                .foregroundStyle(.secondary)
                        #endif
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical)
                    .listRowBackground(Color.clear)
                }
                if let remote = managed.teamStoreRemote {
                    Section("Organization Vault") {
                        Button("Connect \(managed.teamStoreName ?? StoreModel.displayName(forRemote: remote))", systemImage: "building.2") {
                            showingManagedClone = true
                        }
                    }
                }
                Section {
                    if AppConfig.gitHubClientID != nil {
                        Button("Connect GitHub", systemImage: "link") { showingGitHub = true }
                    }
                    Button("Open Folder…", systemImage: "folder") { showingPicker = true }
                    Button("Clone Git Repository…", systemImage: "arrow.triangle.branch") { showingClone = true }
                    Button("Scan Terminal QR…", systemImage: "qrcode.viewfinder") { remoteTransfer.showingScanner = true }
                    Button("Try Demo Store", systemImage: "play.circle") { stores.openDemoStore(using: model) }
                }
                Section {
                    NavigationLink {
                        KeysView()
                    } label: {
                        Label("Keys", systemImage: "key")
                            .badge(model.identities.count)
                    }
                } footer: {
                    if model.deviceIdentity == nil {
                        Text("Create this device's key first, and add its recipient to your store's .age-recipients.")
                    }
                }
            }
            .navigationTitle("Passage")
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    #if os(macOS)
                        SettingsLink {
                            Label("Settings", systemImage: "gear")
                        }
                    #else
                        NavigationLink {
                            SettingsView()
                        } label: {
                            Label("Settings", systemImage: "gear")
                        }
                    #endif
                }
            }
            .sheet(isPresented: $showingClone) { CloneView(remote: debugCloneURL) }
            .sheet(isPresented: $showingManagedClone) {
                CloneView(
                    remote: managed.teamStoreRemote ?? "",
                    branch: managed.teamStoreBranch ?? "",
                    displayName: managed.teamStoreName ?? ""
                )
            }
            .sheet(isPresented: $showingGitHub) {
                if let id = AppConfig.gitHubClientID, let slug = AppConfig.gitHubAppSlug {
                    GitHubConnectView(clientID: id, appSlug: slug)
                }
            }
            #if DEBUG
                .onAppear {
                    if UserDefaults.standard.string(forKey: "PassageRoute") == "clone" { showingClone = true }
                    if UserDefaults.standard.string(forKey: "PassageRoute") == "github" { showingGitHub = true }
                }
            #endif
            .fileImporter(isPresented: $showingPicker, allowedContentTypes: [.folder]) { result in
                if case .success(let url) = result { stores.open(pickedURL: url) }
            }
        }
    }
}

#Preview {
    ContentView()
        .environment(AppModel.preview())
        .environment(StoreManager(defaults: UserDefaults(suiteName: "preview")!, secrets: InMemorySecretStore()))
        .environment(RemoteTransferCoordinator())
}
