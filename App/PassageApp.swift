import AuthenticationServices
import KeyStore
import PassStore
import RemoteTransfer
import SwiftUI

#if os(iOS)
import BackgroundTasks
#elseif os(macOS)
import AppKit
#endif

@main
struct PassageApp: App {
    #if os(iOS)
        static let refreshTask = "de.convexio.passage.refresh"

        static func scheduleRefresh() async {
            let request = BGAppRefreshTaskRequest(identifier: refreshTask)
            request.earliestBeginDate = .now.addingTimeInterval(60 * 60)
            try? BGTaskScheduler.shared.submit(request)
        }
    #endif

    init() {
        PassageEnvironment.model.hardwareKeyAgreement = { identity, share in
            try await YubiKeyService.shared.keyAgreement(for: identity, share: share)
        }
        YubiKeyService.shared.unlockPolicy = { PassageEnvironment.model.sessions.policy }
        #if os(iOS)
            StoreModel.beginBackgroundTask = {
                let id = UIApplication.shared.beginBackgroundTask(withName: "Sync")
                return { UIApplication.shared.endBackgroundTask(id) }
            }
        #elseif os(macOS)
            StoreModel.beginBackgroundTask = {
                let token = ProcessInfo.processInfo.beginActivity(options: .suddenTerminationDisabled, reason: "Sync")
                return { ProcessInfo.processInfo.endActivity(token) }
            }
            MacLifecycle.shared.start()
        #endif
    }

    @State private var model = PassageEnvironment.model
    @State private var stores = PassageEnvironment.stores
    @State private var remoteTransfer = RemoteTransferCoordinator()
    @Environment(\.scenePhase) private var scenePhase
    #if os(iOS)
        @State private var screenCaptured = false
    #endif

    var body: some Scene {
        WindowGroup(id: "main") {
            rootContent
        }
        #if os(macOS)
            .defaultSize(width: 960, height: 640)
            .commands {
                CommandGroup(after: .newItem) {
                    Button("Scan Terminal QR…") {
                        remoteTransfer.showingScanner = true
                    }
                    .keyboardShortcut("k", modifiers: [.command, .shift])

                    Button(stores.stores.count > 1 ? "Sync All Stores" : "Sync Now") {
                        Task { await stores.syncAll() }
                    }
                    .keyboardShortcut("r")
                    .disabled(!stores.hasGitStores || stores.isAnySyncing)

                    Button("Lock Keys") {
                        model.lock()
                        YubiKeyService.shared.forgetPIN()
                    }
                    .keyboardShortcut("l")
                }
            }
        #endif
        #if os(iOS)
            // Background refresh: sync the git store now and then, so AutoFill and the app open
            // with current data. Fetch, merge and push need no keys; nothing is decrypted.
            .backgroundTask(.appRefresh(Self.refreshTask)) {
                await Self.scheduleRefresh()
                await MainActor.run { PassageEnvironment.stores.restore() }
                await PassageEnvironment.stores.syncAll(.automatic)
            }
            .onChange(of: scenePhase) { _, phase in
                switch phase {
                case .background:
                    Task { await Self.scheduleRefresh() }
                    model.lock()
                    YubiKeyService.shared.forgetPIN()
                case .active:
                    // A Control Center button may have left a route for us.
                    if let route = PendingRoute.take(fallbackStoreID: stores.activeStore?.id) { model.pendingRoute = route }
                    // Pick up changes from other devices whenever the app comes back.
                    if stores.hasGitStores { Task { await stores.syncAll(.automatic) } }
                default: break
                }
            }
        #endif

        #if os(macOS)
            Settings {
                MacSettingsView()
                    .environment(model)
                    .environment(stores)
            }

            MenuBarExtra(
                isInserted: Binding(get: { model.showMenuBarExtra }, set: { model.showMenuBarExtra = $0 })
            ) {
                MenuBarQuickView()
                    .environment(model)
                    .environment(stores)
            } label: {
                Image(nsImage: PassageMenuBarIcon.image)
                    .accessibilityLabel("Passage")
            }
            .menuBarExtraStyle(.window)
        #endif
    }

    private var rootContent: some View {
        ContentView()
            .environment(model)
            .environment(stores)
            .environment(remoteTransfer)
            .onOpenURL { url in
                if let qr = try? QRPayload.parse(url: url) {
                    remoteTransfer.present(qr)
                }
            }
            .sheet(
                isPresented: Binding(
                    get: { remoteTransfer.showingScanner },
                    set: { remoteTransfer.showingScanner = $0 }
                ),
                onDismiss: { remoteTransfer.scannerDismissed() }
            ) {
                QRScannerView(title: "Scan Terminal QR") { code in
                    remoteTransfer.handleScanned(code)
                }
            }
            .sheet(
                item: Binding(
                    get: { remoteTransfer.pendingQR },
                    set: { remoteTransfer.pendingQR = $0 }
                )
            ) { qr in
                RemoteTransferSheet(qr: qr)
                    .environment(model)
                    .environment(stores)
            }
            .onChange(of: model.identities, initial: true) { _, identities in stores.identities = identities }
            .onAppear {
                #if DEBUG
                    if UserDefaults.standard.bool(forKey: "PassageReset") { stores.closeAll() }
                    // Screenshot/automation hook: `-PassageDemo YES` opens the demo store with an
                    // unprotected key (the Simulator can't answer Face ID prompts unattended).
                    if UserDefaults.standard.bool(forKey: "PassageDemo"), stores.stores.isEmpty {
                        stores.openDemoStore(using: model, protection: .unprotected)
                        return
                    }
                #endif
                stores.restore()
                #if DEBUG
                    // `-PassageDebugAddRecipient YES` taps "Add This Device as Recipient" after the first sync.
                    if UserDefaults.standard.bool(forKey: "PassageDebugAddRecipient") {
                        Task {
                            try? await Task.sleep(for: .seconds(4))
                            guard let store = stores.activeStore else { return }
                            do { try await store.addDeviceAsRecipient() } catch { store.errorMessage = error.localizedDescription }
                        }
                    }
                    // `-PassageDebugPasskey <rp>` creates a passkey through the extension's save path.
                    if let rp = UserDefaults.standard.string(forKey: "PassageDebugPasskey") {
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            guard let store = stores.activeStore else { return }
                            let passkey = Passkey.create(relyingParty: rp, userName: "simulator", userHandle: Data("sim-user".utf8))
                            do {
                                let synced = try await store.save(
                                    passkey.suggestedPath, text: passkey.entryText, isNew: true,
                                    message: "Add passkey for simulator at \(rp).")
                                await store.learnAutoFill(passkey.suggestedPath, from: Entry(passkey.entryText))
                                print("PASSKEY_SAVED synced=\(synced)")
                            } catch {
                                store.errorMessage = error.localizedDescription
                            }
                        }
                    }
                    // `-PassageDebugSave <path>` writes a test entry through the normal save path.
                    if let path = UserDefaults.standard.string(forKey: "PassageDebugSave") {
                        Task {
                            guard let store = stores.activeStore else { return }
                            do {
                                try await store.save(EntryPath(path), text: "debug-\(Int(Date.now.timeIntervalSince1970))\nusername: simulator\n", isNew: true)
                            } catch {
                                store.errorMessage = error.localizedDescription
                            }
                        }
                    }
                    // `-PassageDebugSetUp YES` sets up an empty store with a throwaway recovery key.
                    if UserDefaults.standard.bool(forKey: "PassageDebugSetUp") {
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            guard let store = stores.activeStore, store.needsSetup, let device = model.deviceIdentity else { return print("SETUP_SKIPPED") }
                            do {
                                try await store.setUpNewStore(device: device, recovery: RecoveryKit(postQuantum: true))
                            } catch {
                                store.errorMessage = error.localizedDescription
                            }
                        }
                    }
                    // `-PassageClone <url>` clones a repository on launch.
                    if let remote = UserDefaults.standard.string(forKey: "PassageClone"),
                        !stores.stores.contains(where: { $0.gitConfig?.remote == remote })
                    {
                        Task {
                            do {
                                try await stores.clone(remote: remote, branch: nil, username: "", password: "")
                            } catch {
                                stores.errorMessage = error.localizedDescription
                            }
                        }
                    }
                #endif
            }
            #if os(iOS)
                // Hide content in the app switcher.
                .overlay {
                    if scenePhase != .active {
                        PrivacyCover()
                    } else if screenCaptured {
                        PrivacyCover(message: "Hidden while the screen is recorded or mirrored")
                    }
                }
                .background(SceneCaptureObserver(isCaptured: $screenCaptured))
            #elseif os(macOS)
                #if DEBUG
                    .background(WindowSharingObserver(hide: model.hideFromScreenCapture && UserDefaults.standard.string(forKey: "PassageSnapshot") == nil))
                    .background(MacSnapshotObserver())
                #else
                    .background(WindowSharingObserver(hide: model.hideFromScreenCapture))
                #endif
            #endif
            .alert(
                "Error", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })
            ) {
                Button("OK") {}
            } message: {
                Text(model.errorMessage ?? "")
            }
            .modifier(PINPrompt(service: YubiKeyService.shared))
            // Credential Exchange: another app (e.g. Apple Passwords) hands over credentials.
            .onContinueUserActivity(ASCredentialExchangeActivity) { activity in
                Task { await CredentialExchangeImport.shared.handle(activity) }
            }
            .sheet(isPresented: Binding(
                get: { CredentialExchangeImport.shared.pending != nil },
                set: { if !$0 { CredentialExchangeImport.shared.pending = nil } })
            ) {
                if let pending = CredentialExchangeImport.shared.pending { CredentialImportView(pending: pending) }
            }
            .alert(
                "Conflicting Edits", isPresented: Binding(get: { !stores.conflictCopies.isEmpty }, set: { if !$0 { stores.conflictCopies = [] } })
            ) {
                Button("OK") {}
            } message: {
                Text("Another device changed the same entries. Their version is kept, and yours was saved alongside as:\n\n\(stores.conflictCopies.joined(separator: "\n"))\n\nCompare them and delete the one you don't need.")
            }
            .alert(
                "Store Error", isPresented: Binding(get: { stores.firstStoreError != nil }, set: { if !$0 { stores.firstStoreError = nil } })
            ) {
                Button("OK") {}
            } message: {
                Text(stores.firstStoreError ?? "")
            }
    }
}

#if os(iOS)
struct PrivacyCover: View {
    var message: LocalizedStringKey?

    var body: some View {
        ZStack {
            Rectangle().fill(.regularMaterial)
            VStack(spacing: 16) {
                Image(systemName: "lock.fill")
                    .font(.system(size: 48))
                if let message { Text(message).multilineTextAlignment(.center) }
            }
            .foregroundStyle(.secondary)
            .padding()
        }
        .ignoresSafeArea()
    }
}

/// Reports whether the scene is being recorded, mirrored or AirPlayed, so secrets aren't
/// broadcast. (Screenshots can't be prevented.)
private struct SceneCaptureObserver: UIViewRepresentable {
    @Binding var isCaptured: Bool

    func makeUIView(context: Context) -> UIView {
        let view = UIView()
        view.isUserInteractionEnabled = false
        view.registerForTraitChanges([UITraitSceneCaptureState.self]) { (view: UIView, _: UITraitCollection) in
            update(view)
        }
        DispatchQueue.main.async { update(view) }
        return view
    }

    func updateUIView(_ view: UIView, context: Context) {}

    private func update(_ view: UIView) {
        let captured = view.traitCollection.sceneCaptureState == .active
        if captured != isCaptured { isCaptured = captured }
    }
}
#endif

/// The YubiKey PIN alert.
private struct PINPrompt: ViewModifier {
    @Bindable var service: YubiKeyService
    @State private var pin = ""

    func body(content: Content) -> some View {
        content.alert(
            "YubiKey PIN", isPresented: Binding(get: { service.pinRequest != nil }, set: { if !$0 { finish(nil) } }),
            presenting: service.pinRequest
        ) { _ in
            SecureField("PIN", text: $pin)
                .numberPadKeyboard()
                .textContentType(.oneTimeCode)
            Button("Continue") { finish(pin) }
            Button("Cancel", role: .cancel) { finish(nil) }
        } message: { request in
            Text(request.message)
        }
    }

    private func finish(_ value: String?) {
        guard let request = service.pinRequest else { return }
        service.pinRequest = nil
        pin = ""
        request.continuation.resume(returning: value)
    }
}
