import Foundation
import LocalAuthentication
import SwiftUI

#if os(macOS)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

/// Platform-specific device metadata and biometry labels.
@MainActor
enum DeviceInfo {
    static var name: String {
        #if os(macOS)
            Host.current().localizedName ?? "Mac"
        #else
            UIDevice.current.name
        #endif
    }

    /// Host part for synthetic git commit author emails.
    static var emailHost: String {
        #if os(macOS)
            "mac"
        #else
            UIDevice.current.model.lowercased()
        #endif
    }

    static var sshComment: String {
        #if os(macOS)
            "passage-macos"
        #else
            "passage-ios"
        #endif
    }

    static var symbolName: String {
        #if os(macOS)
            "laptopcomputer"
        #else
            "iphone"
        #endif
    }

    static var deviceKind: String {
        #if os(macOS)
            String(localized: "Mac")
        #else
            String(localized: "iPhone")
        #endif
    }

    static var biometryType: LABiometryType {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType
    }

    static var biometryLabel: String {
        switch biometryType {
        case .faceID: String(localized: "Face ID")
        case .touchID: String(localized: "Touch ID")
        case .opticID: String(localized: "Optic ID")
        default:
            #if os(macOS)
                String(localized: "Password")
            #else
                String(localized: "Passcode")
            #endif
        }
    }

    static var biometrySymbol: String {
        switch biometryType {
        case .faceID: "faceid"
        case .touchID: "touchid"
        case .opticID: "opticid"
        default: "lock.shield"
        }
    }
}

/// Copies non-secret text (public keys, recipient strings, commands, device codes).
@MainActor
enum Pasteboard {
    static func copyPlain(_ string: String) {
        #if os(macOS)
            let pasteboard = NSPasteboard.general
            pasteboard.clearContents()
            pasteboard.setString(string, forType: .string)
        #else
            UIPasteboard.general.string = string
        #endif
    }
}

extension Color {
    static var platformGroupedBackground: Color {
        #if os(macOS)
            Color(nsColor: .windowBackgroundColor)
        #else
            Color(uiColor: .systemGroupedBackground)
        #endif
    }
}

extension View {
    @ViewBuilder
    func inlineNavigationTitle() -> some View {
        #if os(iOS)
            self.navigationBarTitleDisplayMode(.inline)
        #else
            self
        #endif
    }

    @ViewBuilder
    func noAutocapitalization() -> some View {
        #if os(iOS)
            self.textInputAutocapitalization(.never)
        #else
            self
        #endif
    }

    @ViewBuilder
    func characterAutocapitalization() -> some View {
        #if os(iOS)
            self.textInputAutocapitalization(.characters)
        #else
            self
        #endif
    }

    @ViewBuilder
    func urlKeyboard() -> some View {
        #if os(iOS)
            self.keyboardType(.URL)
        #else
            self
        #endif
    }

    @ViewBuilder
    func numberPadKeyboard() -> some View {
        #if os(iOS)
            self.keyboardType(.numberPad)
        #else
            self
        #endif
    }

    /// Gives modal sheets a comfortable minimum size on macOS, where sheets otherwise
    /// shrink-wrap their content.
    @ViewBuilder
    func macSheetFrame(minWidth: CGFloat = 460, minHeight: CGFloat = 420) -> some View {
        #if os(macOS)
            self.frame(minWidth: minWidth, minHeight: minHeight)
        #else
            self
        #endif
    }

    /// Uses grouped form styling on macOS to match System Settings and iOS Forms.
    @ViewBuilder
    func groupedFormStyle() -> some View {
        #if os(macOS)
            self.formStyle(.grouped)
        #else
            self
        #endif
    }
}
