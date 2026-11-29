import Foundation

extension URLSession {
    /// Ephemeral session for remote transfer relay calls: no cache, no cookies, nothing on disk.
    public static let remoteTransfer: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.httpCookieStorage = nil
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        return URLSession(configuration: config)
    }()
}

/// Verified session fetched from the relay: `pk_cli` has already been verified against `qr.fp`.
public struct FetchedSession: Sendable, Equatable {
    public let publicKey: Data
    public let cliMeta: CliMeta?

    public init(publicKey: Data, cliMeta: CliMeta?) {
        self.publicKey = publicKey
        self.cliMeta = cliMeta
    }
}

/// Client for the stateless Passage PQ-E2EE relay API (`/v1/sessions`).
public struct RelayClient: Sendable {
    private let session: URLSession

    public init(session: URLSession = .remoteTransfer) {
        self.session = session
    }

    /// Fetches `GET {relay}/v1/sessions/{sid}`, immediately verifies `SHA256(pk_cli) == qr.fp`,
    /// and decrypts `cli_meta` if present.
    public func fetchSession(_ qr: QRPayload) async throws -> FetchedSession {
        let url = try sessionURL(for: qr, suffix: "")
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let (data, response) = try await session.data(for: request)
        try validateHTTPStatus(response, data: data)

        let decoded: SessionGetResponse
        do {
            decoded = try JSONDecoder().decode(SessionGetResponse.self, from: data)
        } catch {
            throw RemoteTransferError.decodingFailure(error.localizedDescription)
        }

        guard let pkCli = RemoteBase64URL.decode(decoded.pkCli) else {
            throw RemoteTransferError.decodingFailure("invalid base64url pk_cli")
        }
        guard pkCli.count == RemoteCrypto.xwingPublicKeySize,
            RemoteCrypto.verifyPublicKey(pkCli, fingerprint: qr.fp)
        else {
            throw RemoteTransferError.fingerprintMismatch
        }

        let meta: CliMeta?
        if let metaB64 = decoded.cliMeta {
            guard let metaCT = RemoteBase64URL.decode(metaB64) else {
                throw RemoteTransferError.decodingFailure("invalid base64url cli_meta")
            }
            meta = try RemoteCrypto.openCliMeta(metaCT, qr: qr)
        } else {
            meta = nil
        }

        return FetchedSession(publicKey: pkCli, cliMeta: meta)
    }

    /// Posts an encrypted HPKE reply blob to `POST {relay}/v1/sessions/{sid}/reply`
    /// authenticated with `Authorization: Bearer <b64u(wtok)>`.
    public func sendReply(_ replyBlob: Data, qr: QRPayload) async throws {
        let url = try sessionURL(for: qr, suffix: "/reply")
        let wtok = RemoteCrypto.writeToken(psk: qr.psk, sid: qr.sid)

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(RemoteBase64URL.encode(wtok))", forHTTPHeaderField: "Authorization")

        let body = SessionReplyPost(reply: RemoteBase64URL.encode(replyBlob))
        request.httpBody = try JSONEncoder().encode(body)

        let (data, response) = try await session.data(for: request)
        try validateHTTPStatus(response, data: data)
    }

    /// Encrypts and sends an `AskReply` for the fetched session.
    public func sendAskReply(_ reply: AskReply, session fetched: FetchedSession, qr: QRPayload) async throws {
        let blob = try RemoteCrypto.sealReplyJSON(reply, publicKey: fetched.publicKey, qr: qr)
        try await sendReply(blob, qr: qr)
    }

    /// Encrypts and sends a `PairReply` for the fetched session.
    public func sendPairReply(_ reply: PairReply, session fetched: FetchedSession, qr: QRPayload) async throws {
        let blob = try RemoteCrypto.sealReplyJSON(reply, publicKey: fetched.publicKey, qr: qr)
        try await sendReply(blob, qr: qr)
    }

    // MARK: URL & HTTP validation

    /// Validates that the relay base URL uses HTTPS (or localhost/127.0.0.1 HTTP for local testing)
    /// and constructs `{base}/v1/sessions/{sid}{suffix}`.
    static func validatedBaseURL(_ raw: String) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
            let scheme = url.scheme?.lowercased(),
            let host = url.host?.lowercased(),
            !host.isEmpty
        else {
            throw RemoteTransferError.insecureRelayURL(raw)
        }

        let isLocalLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"
        guard scheme == "https" || (scheme == "http" && isLocalLoopback) else {
            throw RemoteTransferError.insecureRelayURL(raw)
        }
        return url
    }

    private func sessionURL(for qr: QRPayload, suffix: String) throws -> URL {
        let base = try Self.validatedBaseURL(qr.effectiveRelayURL)
        let baseString = base.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: "\(baseString)/v1/sessions/\(qr.sidBase64URL)\(suffix)") else {
            throw RemoteTransferError.invalidURL("could not construct relay endpoint URL")
        }
        return url
    }

    private func validateHTTPStatus(_ response: URLResponse, data: Data) throws {
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if (200..<300).contains(status) { return }
        if status == 404 { throw RemoteTransferError.sessionNotFound }
        if status == 409 { throw RemoteTransferError.sessionAlreadyUsed }
        let message = String(decoding: data.prefix(200), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        throw RemoteTransferError.httpError(status: status, message: message)
    }
}
