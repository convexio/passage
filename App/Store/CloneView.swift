import GitSync
import SwiftUI

struct CloneView: View {
    @Environment(StoreManager.self) private var stores
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var remote = ""
    @State private var branch = ""
    @State private var displayName = ""
    @State private var username = ""
    @State private var password = ""
    @State private var useDedicatedSSHKey = false
    @State private var dedicatedSSHKeyName: String?
    @State private var error: String?
    @State private var cloning = false
    @State private var hostToTrust: HostKey?
    @State private var publicKey: String?
    @State private var scanning = false
    @State private var didClone = false

    init(remote: String = "", branch: String = "", displayName: String = "") {
        _remote = State(initialValue: remote)
        _branch = State(initialValue: branch)
        _displayName = State(initialValue: displayName)
    }

    private var trimmedRemote: String { remote.trimmingCharacters(in: .whitespaces) }
    private var isSSH: Bool { GitStoreConfig.isSSH(trimmedRemote) }

    private var canClone: Bool {
        !cloning && (isSSH || trimmedRemote.hasPrefix("https://") || trimmedRemote.hasPrefix("file://") || trimmedRemote.hasPrefix("/"))
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Repository") {
                    TextField("git@github.com:you/password-store.git", text: $remote)
                        .urlKeyboard()
                    TextField("Branch (optional)", text: $branch)
                    TextField("Display Name (optional)", text: $displayName)
                    Button("Scan QR Code", systemImage: "qrcode.viewfinder") { scanning = true }
                }

                if isSSH {
                    sshKeySection
                } else {
                    Section {
                        TextField("Username", text: $username)
                            .textContentType(.username)
                        SecureField("Access Token or Password", text: $password)
                            .textContentType(.password)
                    } header: {
                        Text("Credentials")
                    } footer: {
                        Text("For GitHub, create a fine-grained token limited to this repository with \"Contents: Read and write\". The token stays in this device's keychain. Leave empty for public repositories.")
                    }
                }

                if let progress = stores.cloneProgress {
                    Section {
                        ProgressView(value: progress.fraction) {
                            Text("Cloning…")
                        } currentValueLabel: {
                            if progress.totalObjects > 0 {
                                Text("\(progress.receivedObjects) of \(progress.totalObjects) objects")
                            }
                        }
                    }
                }

                if let error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                    }
                }
            }
            .groupedFormStyle()
            .noAutocapitalization()
            .autocorrectionDisabled()
            .navigationTitle("Clone Repository")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                        .disabled(cloning)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Clone", role: .confirm) { Task { await clone() } }
                        .disabled(!canClone)
                }
            }
            .macSheetFrame(minWidth: 460, minHeight: 420)
            .interactiveDismissDisabled(cloning)
            .sheet(isPresented: $scanning) {
                QRScannerView(title: "Scan Repository") { code in
                    guard GitStoreConfig.isSSH(code) || code.hasPrefix("https://") else { return false }
                    remote = code
                    return true
                }
            }
            .alert(
                "Trust \(hostToTrust?.host ?? "")?", isPresented: Binding(get: { hostToTrust != nil }, set: { if !$0 { hostToTrust = nil } }),
                presenting: hostToTrust
            ) { key in
                Button("Trust and Connect") {
                    stores.trust(key)
                    Task { await clone() }
                }
                Button("Cancel", role: .cancel) {}
            } message: { key in
                Text("This is the first connection to \(key.host). Check that its \(key.algorithm) key fingerprint matches what the server's operator publishes:\n\n\(key.fingerprint)")
            }
            .task(id: "\(isSSH)-\(useDedicatedSSHKey)") {
                guard isSSH else { return }
                if useDedicatedSSHKey {
                    if let existing = dedicatedSSHKeyName, let key = try? stores.sshKey(named: existing) {
                        publicKey = try? key.publicKeyLine(comment: DeviceInfo.sshComment)
                    } else if let created = try? stores.newStoreSSHKey() {
                        dedicatedSSHKeyName = created.name
                        publicKey = try? created.key.publicKeyLine(comment: DeviceInfo.sshComment)
                    }
                } else {
                    publicKey = try? stores.deviceSSHKey().publicKeyLine(comment: DeviceInfo.sshComment)
                }
            }
            .onDisappear {
                if !didClone, let name = dedicatedSSHKeyName {
                    stores.deleteSSHKey(named: name)
                }
            }
        }
    }

    private var sshKeySection: some View {
        Section {
            Toggle("Dedicated Key for This Store", isOn: $useDedicatedSSHKey)
            if let publicKey {
                Text(publicKey)
                    .font(.caption.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack {
                    Button("Copy", systemImage: "doc.on.doc") { Pasteboard.copyPlain(publicKey) }
                    Spacer()
                    ShareLink(item: publicKey)
                }
                .buttonStyle(.borderless)
                if let repo = GitStoreConfig.gitHubRepository(trimmedRemote), let url = URL(string: "https://github.com/\(repo)/settings/keys/new") {
                    Button("Add as Deploy Key on GitHub", systemImage: "arrow.up.forward.app") {
                        Pasteboard.copyPlain(publicKey)
                        openURL(url)
                    }
                }
            }
        } header: {
            Text(useDedicatedSSHKey ? "Dedicated Store SSH Key" : "This Device's SSH Key")
        } footer: {
            Text(useDedicatedSSHKey
                ? "A separate Secure Enclave key used only for this repository — ideal for a repository deploy key."
                : "The key lives in the Secure Enclave and can't be copied off this device. Add the public key to your Forgejo/GitHub account or enable a dedicated key for repo-scoped deploy keys.")
        }
    }

    private func clone() async {
        cloning = true
        error = nil
        defer { cloning = false }
        do {
            let trimmedBranch = branch.trimmingCharacters(in: .whitespaces)
            let trimmedName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
            let keyName = isSSH && useDedicatedSSHKey ? dedicatedSSHKeyName : nil
            try await stores.clone(
                remote: trimmedRemote, branch: trimmedBranch.isEmpty ? nil : trimmedBranch,
                username: username.trimmingCharacters(in: .whitespaces), password: password,
                sshKeyName: keyName,
                customName: trimmedName.isEmpty ? nil : trimmedName)
            didClone = true
            dismiss()
        } catch let gitError as GitError {
            if case .unknownHostKey(let key) = gitError.kind {
                hostToTrust = key
            } else {
                error = gitError.localizedDescription
            }
        } catch {
            self.error = error.localizedDescription
        }
    }
}
