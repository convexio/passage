#if os(macOS)
import AppKit
import ImageIO
import KeyStore
import PassStore
import SwiftUI
import UniformTypeIdentifiers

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

/// Renders Passage's arched doorway and keyhole mark as a crisp macOS template menu-bar icon.
@MainActor
enum PassageMenuBarIcon {
    static let image: NSImage = render()

    private static func render() -> NSImage {
        let canvas = NSSize(width: 18, height: 18)
        let image = NSImage(size: canvas, flipped: true) { _ in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            NSGraphicsContext.current?.shouldAntialias = true

            // Map Passage's 1024x1024 Design/AppIcon.svg coordinates (outer arch y: 190...860)
            // into a 14.5 pt optically-sized icon centered in the 18x18 pt menu-bar slot.
            let scale: CGFloat = 14.5 / 670.0
            let ox: CGFloat = 9.0 - 512.0 * scale
            let oy: CGFloat = 1.75 - 190.0 * scale
            func pt(_ x: CGFloat, _ y: CGFloat) -> NSPoint {
                NSPoint(x: ox + x * scale, y: oy + y * scale)
            }

            // Receding outer passage arch at 45% opacity.
            let arch = NSBezierPath()
            arch.move(to: pt(282, 860))
            arch.line(to: pt(282, 430))
            arch.appendArc(
                withCenter: pt(512, 430),
                radius: 230.0 * scale,
                startAngle: 180,
                endAngle: 360,
                clockwise: false
            )
            arch.line(to: pt(742, 860))
            arch.lineWidth = 46.0 * scale
            NSColor.black.withAlphaComponent(0.45).setStroke()
            arch.stroke()

            // Solid arched doorway.
            let door = NSBezierPath()
            door.move(to: pt(352, 860))
            door.line(to: pt(352, 440))
            door.appendArc(
                withCenter: pt(512, 440),
                radius: 160.0 * scale,
                startAngle: 180,
                endAngle: 360,
                clockwise: false
            )
            door.line(to: pt(672, 860))
            door.close()
            NSColor.black.setFill()
            door.fill()

            // Punch out the keyhole cleanly so circle and slot merge seamlessly.
            ctx.saveGState()
            ctx.setBlendMode(.clear)
            let keyholeCenter = pt(512, 520)
            let keyholeRadius = 70.0 * scale
            let circleRect = NSRect(
                x: keyholeCenter.x - keyholeRadius,
                y: keyholeCenter.y - keyholeRadius,
                width: keyholeRadius * 2,
                height: keyholeRadius * 2
            )
            NSBezierPath(ovalIn: circleRect).fill()

            let slot = NSBezierPath()
            slot.move(to: pt(480, 560))
            slot.line(to: pt(544, 560))
            slot.line(to: pt(572, 712))
            slot.line(to: pt(452, 712))
            slot.close()
            slot.fill()
            ctx.restoreGState()

            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = "Passage"
        return image
    }
}

/// Quick search & copy popover for the macOS menu bar icon.
struct MenuBarQuickView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreManager.self) private var stores
    @Environment(\.openWindow) private var openWindow
    @State private var query = ""
    @State private var selected: (ref: StoreEntryRef, storeName: String?, entry: Entry)?
    @State private var working: StoreEntryRef?
    @State private var error: String?
    @State private var copied: String?
    @FocusState private var searchFocused: Bool

    private var matches: [StoreEntryRef] {
        stores.searchAll(query)
            .filter { !model.hideUnreadableEntries || !$0.store.isUnreadable($0.entry) }
            .prefix(12)
            .map { StoreEntryRef(storeID: $0.store.id, entry: $0.entry) }
    }

    var body: some View {
        VStack(spacing: 0) {
            if stores.stores.isEmpty {
                ContentUnavailableView(
                    "No Password Store", systemImage: "lock.rectangle.stack",
                    description: Text("Open Passage to connect or choose your store."))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let selected {
                selectedEntryView(selected.ref.entry, storeName: selected.storeName, entry: selected.entry)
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

                if stores.hasGitStores {
                    Button {
                        Task { await stores.syncAll() }
                    } label: {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    .buttonStyle(.borderless)
                    .disabled(stores.isAnySyncing)
                    .help(stores.stores.count > 1 ? "Sync All Stores" : "Sync Now")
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
            stores.restore()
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
                TextField("Search \(stores.totalEntryCount) Passwords", text: $query)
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
                let showStore = stores.stores.count > 1
                List(matches) { ref in
                    let store = stores.store(for: ref.storeID)
                    let subtitleParts = [showStore ? store?.name : nil, ref.entry.folder.isEmpty ? nil : ref.entry.folder].compactMap { $0 }
                    Button {
                        if let store { Task { await open(ref, in: store) } }
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(ref.entry.name)
                                    .lineLimit(1)
                                if !subtitleParts.isEmpty {
                                    Text(subtitleParts.joined(separator: " · "))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                            Spacer()
                            if working == ref {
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

    private func selectedEntryView(_ path: EntryPath, storeName: String?, entry: Entry) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Button {
                    selected = nil
                } label: {
                    Label("Back", systemImage: "chevron.left")
                }
                .buttonStyle(.borderless)
                Spacer()
                VStack(alignment: .trailing, spacing: 1) {
                    Text(path.name)
                        .font(.headline)
                        .lineLimit(1)
                    if let storeName {
                        Text(storeName)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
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

    private func open(_ ref: StoreEntryRef, in store: StoreModel) async {
        working = ref
        error = nil
        defer { working = nil }
        do {
            let ciphertext = try await store.read(ref.entry)
            let plaintext = try await model.decrypt(ciphertext)
            let parsed = Entry(String(decoding: plaintext, as: UTF8.self))
            selected = (ref, stores.stores.count > 1 ? store.name : nil, parsed)
            await store.learnAutoFill(ref.entry, from: parsed)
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

#if DEBUG
/// Automated App Store screenshot capture for headless/CI macOS runs.
/// Pass `-PassageSnapshot /path/to/out.png` (optionally `-PassageSnapshotDelay 2.5`
/// and `-PassageAppearance light|dark`) to render the window + any attached sheet as
/// an exact 2560×1600 opaque RGB PNG and terminate.
struct MacSnapshotObserver: NSViewRepresentable {
    func makeNSView(context: Context) -> SnapshotView { SnapshotView() }
    func updateNSView(_ nsView: SnapshotView, context: Context) {}

    final class SnapshotView: NSView {
        private var scheduled = false

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard !scheduled, let window,
                let path = UserDefaults.standard.string(forKey: "PassageSnapshot"), !path.isEmpty
            else { return }
            scheduled = true
            Task { @MainActor in
                await Self.capture(window: window, to: path)
            }
        }

        @MainActor
        private static func capture(window: NSWindow, to path: String) async {
            let appearanceName: NSAppearance.Name =
                UserDefaults.standard.string(forKey: "PassageAppearance") == "dark" ? .darkAqua : .aqua
            if let appearance = NSAppearance(named: appearanceName) {
                NSApp.appearance = appearance
                window.appearance = appearance
            }

            window.sharingType = .readOnly
            NSApp.setActivationPolicy(.regular)
            let targetSize = NSSize(width: 1280, height: 800)
            let origin: NSPoint
            if let visible = window.screen?.visibleFrame {
                origin = NSPoint(
                    x: max(visible.minX, visible.midX - targetSize.width / 2),
                    y: max(visible.minY, visible.midY - targetSize.height / 2)
                )
            } else {
                origin = NSPoint(x: 40, y: 40)
            }
            window.setFrame(NSRect(origin: origin, size: targetSize), display: true)
            NSApp.activate(ignoringOtherApps: true)
            window.makeKeyAndOrderFront(nil)

            let delay = UserDefaults.standard.double(forKey: "PassageSnapshotDelay")
            try? await Task.sleep(for: .seconds(delay > 0 ? delay : 2.5))

            window.layoutIfNeeded()
            guard let frameView = window.contentView?.superview ?? window.contentView else {
                fputs("SNAPSHOT_ERROR=no_frame_view\n", stderr)
                NSApp.terminate(nil)
                return
            }
            frameView.layoutSubtreeIfNeeded()

            let outWidth = 2560
            let outHeight = 1600
            let scaleX = CGFloat(outWidth) / max(frameView.bounds.width, 1)
            let scaleY = CGFloat(outHeight) / max(frameView.bounds.height, 1)

            guard let mainImage = renderView(frameView, scaleX: scaleX, scaleY: scaleY) else {
                fputs("SNAPSHOT_ERROR=render_main_failed\n", stderr)
                NSApp.terminate(nil)
                return
            }

            let colorSpace = CGColorSpaceCreateDeviceRGB()
            guard let ctx = CGContext(
                data: nil,
                width: outWidth,
                height: outHeight,
                bitsPerComponent: 8,
                bytesPerRow: 0,
                space: colorSpace,
                bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
            ) else {
                fputs("SNAPSHOT_ERROR=cgcontext_failed\n", stderr)
                NSApp.terminate(nil)
                return
            }

            ctx.interpolationQuality = .high
            ctx.setFillColor(NSColor.windowBackgroundColor.cgColor)
            ctx.fill(CGRect(x: 0, y: 0, width: outWidth, height: outHeight))
            ctx.draw(mainImage, in: CGRect(x: 0, y: 0, width: outWidth, height: outHeight))

            if let sheet = window.attachedSheet,
                let sheetView = sheet.contentView?.superview ?? sheet.contentView
            {
                sheet.layoutIfNeeded()
                sheetView.layoutSubtreeIfNeeded()
                if let sheetImage = renderView(sheetView, scaleX: scaleX, scaleY: scaleY) {
                    ctx.setFillColor(CGColor(gray: 0, alpha: 0.22))
                    ctx.fill(CGRect(x: 0, y: 0, width: outWidth, height: outHeight))

                    let relX = (sheet.frame.minX - window.frame.minX) * scaleX
                    let relY = (sheet.frame.minY - window.frame.minY) * scaleY
                    let relW = sheet.frame.width * scaleX
                    let relH = sheet.frame.height * scaleY
                    ctx.saveGState()
                    ctx.setShadow(
                        offset: CGSize(width: 0, height: -18),
                        blur: 48,
                        color: CGColor(gray: 0, alpha: 0.35)
                    )
                    ctx.draw(sheetImage, in: CGRect(x: relX, y: relY, width: relW, height: relH))
                    ctx.restoreGState()
                }
            }

            guard let finalImage = ctx.makeImage() else {
                fputs("SNAPSHOT_ERROR=make_image_failed\n", stderr)
                NSApp.terminate(nil)
                return
            }

            let url = URL(fileURLWithPath: path)
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            guard let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else {
                fputs("SNAPSHOT_ERROR=destination_failed\n", stderr)
                NSApp.terminate(nil)
                return
            }
            CGImageDestinationAddImage(dest, finalImage, nil)
            if CGImageDestinationFinalize(dest) {
                print("SNAPSHOT_WRITTEN=\(path)")
            } else {
                fputs("SNAPSHOT_ERROR=finalize_failed\n", stderr)
            }
            NSApp.terminate(nil)
        }

        @MainActor
        private static func renderView(_ view: NSView, scaleX: CGFloat, scaleY: CGFloat) -> CGImage? {
            let pw = max(1, Int((view.bounds.width * scaleX).rounded()))
            let ph = max(1, Int((view.bounds.height * scaleY).rounded()))
            guard let rep = NSBitmapImageRep(
                bitmapDataPlanes: nil,
                pixelsWide: pw,
                pixelsHigh: ph,
                bitsPerSample: 8,
                samplesPerPixel: 4,
                hasAlpha: true,
                isPlanar: false,
                colorSpaceName: .deviceRGB,
                bytesPerRow: 0,
                bitsPerPixel: 0
            ) else { return nil }
            rep.size = view.bounds.size
            view.cacheDisplay(in: view.bounds, to: rep)
            return rep.cgImage
        }
    }
}
#endif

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
                if let route = PendingRoute.take(fallbackStoreID: PassageEnvironment.stores.activeStore?.id) {
                    PassageEnvironment.model.pendingRoute = route
                }
                if PassageEnvironment.stores.hasGitStores {
                    await PassageEnvironment.stores.syncAll(.automatic)
                }
            }
        }

        periodicSyncTask = Task { @MainActor in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30 * 60))
                guard !Task.isCancelled else { break }
                if PassageEnvironment.stores.hasGitStores {
                    await PassageEnvironment.stores.syncAll(.automatic)
                }
            }
        }
    }
}
#endif
