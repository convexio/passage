import Foundation
import UniformTypeIdentifiers

#if os(macOS)
import AppKit
#else
import UIKit
#endif

@MainActor
enum SecurePasteboard {
    #if os(macOS)
        private static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
        private static let transientType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")
        private static var clearTask: Task<Void, Never>?
        private static var ownedChangeCount: Int?
    #endif

    /// Copies a secret: device-local (no Universal Clipboard), expiring, and marked as
    /// concealed so clipboard managers that honor the convention skip it.
    static func copy(_ string: String, expiresAfter seconds: Int) {
        #if os(macOS)
            let pasteboard = NSPasteboard.general
            pasteboard.prepareForNewContents(with: .currentHostOnly)
            pasteboard.setString(string, forType: .string)
            pasteboard.setData(Data(), forType: concealedType)
            pasteboard.setData(Data(), forType: transientType)

            let expected = pasteboard.changeCount
            ownedChangeCount = expected
            clearTask?.cancel()
            clearTask = Task { @MainActor in
                try? await Task.sleep(for: .seconds(seconds))
                guard !Task.isCancelled else { return }
                clearIfUnchanged(expected)
            }
        #else
            UIPasteboard.general.setItems(
                [[UTType.utf8PlainText.identifier: string, "org.nspasteboard.ConcealedType": string]],
                options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(TimeInterval(seconds))])
        #endif
    }

    /// Clears the clipboard on macOS if it still holds the secret we last copied (e.g. on quit).
    static func clearIfOwned() {
        #if os(macOS)
            clearTask?.cancel()
            clearTask = nil
            if let expected = ownedChangeCount {
                clearIfUnchanged(expected)
            }
        #endif
    }

    #if os(macOS)
        private static func clearIfUnchanged(_ expected: Int) {
            let pasteboard = NSPasteboard.general
            if pasteboard.changeCount == expected {
                pasteboard.clearContents()
            }
            if ownedChangeCount == expected {
                ownedChangeCount = nil
            }
        }
    #endif
}
