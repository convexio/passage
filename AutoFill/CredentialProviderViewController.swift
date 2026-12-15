import AuthenticationServices
import KeyStore
import PassStore
import SwiftUI
import os

#if os(macOS)
import AppKit
#endif

private let log = Logger(subsystem: "de.convexio.passage", category: "AutoFill")

/// The AutoFill extension. It reads the store the app already has (git clone or Files folder)
/// and never syncs; decryption asks for Face ID inside the extension.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = AppModel.live()
    private let stores: StoreManager = {
        let stores = StoreManager(
            defaults: AppModel.sharedDefaults,
            secrets: KeychainSecretStore(service: AppConfig.keychainService + ".git", accessGroup: AppConfig.keychainAccessGroup))
        stores.updatesAutoFill = false
        return stores
    }()

    // MARK: Requests

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        log.info("prepareCredentialList")
        show(.password, services: serviceIdentifiers)
    }

    /// A site asks for a passkey (and possibly passwords): offer our passkeys for its RP ID.
    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        log.info("prepareCredentialList (passkey)")
        let request = PasskeyRequest(
            relyingParty: requestParameters.relyingPartyIdentifier, clientDataHash: requestParameters.clientDataHash,
            allowedCredentials: requestParameters.allowedCredentials)
        show(.passkey(request), services: serviceIdentifiers)
    }

    /// A site wants to create a passkey: generate it, save it to the store (commit and push), and
    /// return the attestation.
    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        log.info("prepareInterface(forPasskeyRegistration:)")
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
            let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        else {
            extensionContext.cancelRequest(withError: ASExtensionError(.failed))
            return
        }
        guard request.supportedAlgorithms.contains(ASCOSEAlgorithmIdentifier.ES256) else {
            extensionContext.cancelRequest(withError: ASExtensionError(.failed))
            return
        }
        stores.restore()
        // The site already has one of our passkeys for this account.
        let excluded = Set((request.excludedCredentials ?? []).map(\.credentialID))
        let allItems = AutoFillStore.loadAll(fallbackStoreID: stores.activeStore?.id).values.flatMap(\.items)
        let ours = AutoFillMatcher.passkeys(allItems, relyingParty: identity.relyingPartyIdentifier)
        if ours.contains(where: { excluded.contains($0.passkey!.credentialID) }) {
            extensionContext.cancelRequest(withError: ASExtensionError(.matchedExcludedCredential))
            return
        }
        let registration = PasskeyRegistrationView(
            relyingParty: identity.relyingPartyIdentifier, userName: identity.userName, userHandle: identity.userHandle,
            cancel: { [weak self] in self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled)) },
            complete: { [weak self] passkey in
                self?.extensionContext.completeRegistrationRequest(using: ASPasskeyRegistrationCredential(
                    relyingParty: passkey.relyingParty, clientDataHash: request.clientDataHash, credentialID: passkey.credentialID,
                    attestationObject: passkey.attestationObject()))
            })
            .environment(model)
            .environment(stores)
        host(registration)
    }

    // MARK: Signal API (iOS 26): websites report changes to their passkeys
    //
    // Disabled: `SupportsCredentialUpdate` is off in AutoFill-Info.plist. iOS delivers these
    // reports to every provider after sign-ins (also ones filled by Apple Passwords), and
    // starting the extension for them flashed an empty sheet in Safari.

    override func reportUnknownPublicKeyCredential(forRelyingParty relyingParty: String, credentialID: Data) {
        log.info("reportUnknownPublicKeyCredential")
        stores.restore()
        let infos = stores.autoFillStoreInfos
        Task { await AutoFillStore.report(stores: infos) { $0.markUnknown(relyingParty: relyingParty, credentialID: credentialID) } }
    }

    override func reportAllAcceptedPublicKeyCredentials(
        forRelyingParty relyingParty: String, userHandle: Data, acceptedCredentialIDs: [Data]
    ) {
        log.info("reportAllAcceptedPublicKeyCredentials")
        stores.restore()
        let infos = stores.autoFillStoreInfos
        Task {
            await AutoFillStore.report(stores: infos) {
                $0.markAccepted(relyingParty: relyingParty, userHandle: userHandle, accepted: acceptedCredentialIDs)
            }
        }
    }

    override func reportPublicKeyCredentialUpdate(forRelyingParty relyingParty: String, userHandle: Data, newName: String) {
        log.info("reportPublicKeyCredentialUpdate")
        stores.restore()
        let infos = stores.autoFillStoreInfos
        Task { await AutoFillStore.report(stores: infos) { $0.rename(relyingParty: relyingParty, userHandle: userHandle, to: newName) } }
    }

    #if os(macOS)
        override func loadView() {
            view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 480))
        }
    #endif

    override func viewDidLoad() {
        super.viewDidLoad()
        log.info("viewDidLoad")
    }

    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        log.info("prepareOneTimeCodeCredentialList")
        show(.oneTimeCode, services: serviceIdentifiers)
    }

    #if os(iOS)
        override func prepareInterfaceForUserChoosingTextToInsert() {
            log.info("prepareInterfaceForUserChoosingTextToInsert")
            show(.text, services: [])
        }
    #endif

    /// A credential picked in QuickType or the system passkey sheet. Serve it directly: the
    /// system Face ID prompt is allowed here (it isn't extension UI). Passkey sign-ins in
    /// particular aren't retried with UI if this answers "user interaction required"; the
    /// website just gets an error. So that answer is only for entries that need our UI, e.g.
    /// a YubiKey tap.
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        log.info("provideCredentialWithoutUserInteraction type=\(credentialRequest.type.rawValue, privacy: .public)")
        guard let recordID = credentialRequest.credentialIdentity.recordIdentifier else {
            extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
            return
        }
        Task { @MainActor in
            stores.restore()
            guard let ref = StoreEntryRef.decode(recordID, fallbackStoreID: stores.activeStore?.id),
                let store = stores.store(for: ref.storeID)
            else {
                extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
                return
            }
            let entry = ref.entry
            let content: Entry, userVerified: Bool
            do {
                let plaintext: Data
                (plaintext, userVerified) = try await model.decryptVerifying(store.read(entry))
                content = Entry(String(decoding: plaintext, as: UTF8.self))
            } catch KeyStoreError.cancelled {
                extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
                return
            } catch {
                log.info("silent decrypt failed, asking for UI: \(String(describing: error), privacy: .public)")
                extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
                return
            }
            await store.learnAutoFill(entry, from: content)

            if let request = credentialRequest as? ASPasskeyCredentialRequest {
                guard let passkey = Passkey(entry: content),
                    let (authenticatorData, signature) = try? passkey.assertion(clientDataHash: request.clientDataHash, userVerified: userVerified)
                else {
                    extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
                    return
                }
                complete(.passkey(passkey, authenticatorData: authenticatorData, signature: signature, clientDataHash: request.clientDataHash))
            } else if credentialRequest.type == .oneTimeCode {
                guard let otp = content.otp else {
                    extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
                    return
                }
                complete(.oneTimeCode(otp.code()))
            } else {
                guard let password = content.password, !password.isEmpty else {
                    extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
                    return
                }
                complete(.password(user: content.username ?? entry.name, password: password))
            }
        }
    }

    /// A QuickType suggestion was picked: decrypt that entry directly.
    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        log.info("prepareInterfaceToProvideCredential type=\(credentialRequest.type.rawValue, privacy: .public)")
        stores.restore()
        let fallbackID = stores.activeStore?.id
        if let request = credentialRequest as? ASPasskeyCredentialRequest,
            let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        {
            let passkey = PasskeyRequest(
                relyingParty: identity.relyingPartyIdentifier, clientDataHash: request.clientDataHash,
                allowedCredentials: [identity.credentialID])
            let ref = identity.recordIdentifier.flatMap { StoreEntryRef.decode($0, fallbackStoreID: fallbackID) }
            show(.passkey(passkey), services: [], autoSelect: ref)
            return
        }
        let kind: PickerKind = credentialRequest.type == .oneTimeCode ? .oneTimeCode : .password
        guard let recordID = credentialRequest.credentialIdentity.recordIdentifier,
            let ref = StoreEntryRef.decode(recordID, fallbackStoreID: fallbackID)
        else {
            show(kind, services: [credentialRequest.credentialIdentity.serviceIdentifier])
            return
        }
        show(kind, services: [credentialRequest.credentialIdentity.serviceIdentifier], autoSelect: ref)
    }

    // MARK: UI

    private func show(_ kind: PickerKind, services: [ASCredentialServiceIdentifier], autoSelect: StoreEntryRef? = nil) {
        stores.restore()
        let picker = CredentialPickerView(
            kind: kind, services: services.map(\.identifier), autoSelect: autoSelect,
            cancel: { [weak self] in
                self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
            },
            complete: { [weak self] completion in
                self?.complete(completion)
            })
            .environment(model)
            .environment(stores)
        host(picker)
    }

    private func host(_ root: some View) {
        #if os(macOS)
            let host = NSHostingController(rootView: root)
            for child in children {
                child.view.removeFromSuperview()
                child.removeFromParent()
            }
            addChild(host)
            host.view.translatesAutoresizingMaskIntoConstraints = false
            view.addSubview(host.view)
            NSLayoutConstraint.activate([
                host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
                host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
                host.view.topAnchor.constraint(equalTo: view.topAnchor),
                host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            ])
            preferredContentSize = NSSize(width: 420, height: 480)
        #else
            let host = UIHostingController(rootView: root)
            for child in children {
                child.view.removeFromSuperview()
                child.removeFromParent()
            }
            addChild(host)
            host.view.frame = view.bounds
            host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            view.addSubview(host.view)
            host.didMove(toParent: self)
        #endif
    }

    private func complete(_ completion: PickerCompletion) {
        switch completion {
        case .password(let user, let password):
            extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password))
        case .oneTimeCode(let code):
            extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code))
        case .text(let text):
            #if os(iOS)
                extensionContext.completeRequest(withTextToInsert: text)
            #else
                _ = text
                extensionContext.cancelRequest(withError: ASExtensionError(.failed))
            #endif
        case .passkey(let passkey, let authenticatorData, let signature, let clientDataHash):
            extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(
                userHandle: passkey.userHandle, relyingParty: passkey.relyingParty, signature: signature,
                clientDataHash: clientDataHash, authenticatorData: authenticatorData, credentialID: passkey.credentialID))
        }
    }
}
