#if os(macOS)
import AppKit
import KeyStore
import PassStore
import SwiftUI

/// Native macOS Settings window (⌘,).
struct MacSettingsView: View {
    var body: some View {
        TabView {
            Tab("General", systemImage: "gear") {
                NavigationStack {
                    SettingsView()
                }
            }
            Tab("Keys", systemImage: "key") {
                NavigationStack {
                    KeysView()
                }
            }
        }
        .frame(width: 540, height: 500)
    }
}

/// Quick search & copy popover for the macOS menu bar icon.
struct MenuBarQuickView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreModel.self) private var store
    @Environment(\.openWindow) private var openWindow
    @State private var query = ""
    @State private var selected: (path: EntryPath, entry: Entry)?
    @State private var working: EntryPath?
    @State private var error: String?
    @State private var copied: String?
    @FocusState private var searchFocused: Bool

    private var matches: [EntryPath] {
        Array(store.snapshot.search(query).prefix(12))
    }

    var body: some View {
        VStack(spacing: 0) {
            if store.store == nil {
                ContentUnavailableView(
                    "No Password Store", systemImage: "lock.rectangle.stack",
                    description: Text("Open Passage to connect or choose your store."))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let selected {
                selectedEntryView(selected.path, entry: selected.entry)
            } else {
                searchView
            }

            Divider()

            HStack {
                Button("Open Passage") {
                    openWindow(id: "main")
                    NSApp.activate()
                }
                .buttonStyle(.borderless)

                Spacer()

                if store.gitConfig != nil {
                    Button {
                        Task { await store.sync() }
                    } label: {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    .buttonStyle(.borderless)
                    .disabled(store.isSyncing)
                    .help("Sync Now")
                }

                Button {
                    model.lock()
                    YubiKeyService.shared.forgetPIN()
                    selected = nil
                } label: {
                    Image(systemName: "lock")
                }
                .buttonStyle(.borderless)
                .help("Lock Keys")

                Button("Quit") {
                    SecurePasteboard.clearIfOwned()
                    NSApp.terminate(nil)
                }
                .buttonStyle(.borderless)
            }
            .font(.callout)
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .frame(width: 320, height: 380)
        .onChange(of: model.lockRevision) { _, _ in selected = nil }
        .onAppear {
            store.restore()
            searchFocused = true
        }
        .onDisappear {
            selected = nil
            error = nil
        }
    }

    private var searchView: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("Search \(store.snapshot.entries.count) Passwords", text: $query)
                    .textFieldStyle(.plain)
                    .focused($searchFocused)
                if !query.isEmpty {
                    Button {
                        query = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(10)

            Divider()

            if let error {
                Label(error, systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .padding(8)
            }

            if matches.isEmpty {
                ContentUnavailableView.search(text: query)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(matches) { entry in
                    Button {
                        Task { await open(entry) }
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(entry.name)
                                    .lineLimit(1)
                                if !entry.folder.isEmpty {
                                    Text(entry.folder)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                            Spacer()
                            if working == entry {
                                ProgressView()
                                    .controlSize(.small)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(working != nil)
                }
                .listStyle(.plain)
            }
        }
    }

    private func selectedEntryView(_ path: EntryPath, entry: Entry) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Button {
                    selected = nil
                } label: {
                    Label("Back", systemImage: "chevron.left")
                }
                .buttonStyle(.borderless)
                Spacer()
                Text(path.name)
                    .font(.headline)
                    .lineLimit(1)
            }
            .padding(10)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if let password = entry.password, !password.isEmpty {
                        quickCopyRow(label: "Password", display: String(repeating: "•", count: 12), value: password, secret: true)
                        Divider()
                    }
                    if let username = entry.username {
                        quickCopyRow(label: "Username", display: username, value: username)
                        Divider()
                    }
                    if let otp = entry.otp {
                        TimelineView(.periodic(from: .now, by: 1)) { context in
                            let code = otp.code(at: context.date)
                            let formatted = code.count == 6 ? "\(code.prefix(3)) \(code.suffix(3))" : code
                            quickCopyRow(label: "One-Time Code", display: formatted, value: code, secret: true)
                        }
                        Divider()
                    }
                    if let url = entry.url {
                        quickCopyRow(label: "Website", display: url, value: url)
                    }
                }
            }

            if let copied {
                Label("\(copied) copied (clears in \(model.clipboardSeconds) s)", systemImage: "checkmark.circle.fill")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.bottom, 8)
            }
        }
    }

    private func quickCopyRow(label: String, display: String, value: String, secret: Bool = false) -> some View {
        Button {
            SecurePasteboard.copy(value, expiresAfter: model.clipboardSeconds)
            copied = label
            Task {
                try? await Task.sleep(for: .seconds(2))
                if copied == label { copied = nil }
            }
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(label)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(display)
                        .font(secret ? .body.monospaced() : .body)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Image(systemName: "doc.on.doc")
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func open(_ entry: EntryPath) async {
        working = entry
        error = nil
        defer { working = nil }
        do {
            let ciphertext = try await store.read(entry)
            let plaintext = try await model.decrypt(ciphertext)
            let parsed = Entry(String(decoding: plaintext, as: UTF8.self))
            selected = (entry, parsed)
            await AutoFillStore.learn(entry, from: parsed)
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// Applies `NSWindow.sharingType` to keep secrets out of screen sharing and recordings.
struct WindowSharingObserver: NSViewRepresentable {
    let hide: Bool

    func makeNSView(context: Context) -> ObserverView {
        let view = ObserverView()
        view.hide = hide
        return view
    }

    func updateNSView(_ nsView: ObserverView, context: Context) {
        nsView.hide = hide
        nsView.apply()
    }

    final class ObserverView: NSView {
        var hide = true

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            apply()
        }

        func apply() {
            window?.sharingType = hide ? .none : .readOnly
        }
    }
}

/// Observes macOS system lock/sleep, activation, termination and runs periodic git sync.
@MainActor
final class MacLifecycle {
    static let shared = MacLifecycle()
    private var started = false
    private var periodicSyncTask: Task<Void, Never>?

    func start() {
        guard !started else { return }
        started = true

        let lockHandler: @Sendable (Notification) -> Void = { _ in
            Task { @MainActor in
                PassageEnvironment.model.lock()
                YubiKeyService.shared.forgetPIN()
            }
        }
        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main, using: lockHandler)
        DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main, using: lockHandler)

        NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification, object: nil, queue: .main
        ) { _ in
            Task { @MainActor in
                SecurePasteboard.clearIfOwned()
            }
        }

        NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { _ in
            Task { @MainActor in
                if let route = PendingRoute.take() { PassageEnvironment.model.pendingRoute = route }
                if PassageEnvironment.store.gitConfig != nil {
                    await PassageEnvironment.store.sync(.automatic)
                }
            }
        }

        periodicSyncTask = Task { @MainActor in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30 * 60))
                guard !Task.isCancelled else { break }
                if PassageEnvironment.store.gitConfig != nil {
                    await PassageEnvironment.store.sync(.automatic)
                }
            }
        }
    }
}
#endif
