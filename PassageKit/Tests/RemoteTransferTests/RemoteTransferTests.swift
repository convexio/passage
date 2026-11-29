import CryptoKit
import Foundation
import Testing

@testable import RemoteTransfer

// MARK: - Test Vector Schema (v1.json)

struct VectorFile: Decodable, Sendable {
    let vectors: [Vector]
}

struct Vector: Decodable, Sendable, CustomTestStringConvertible {
    let name: String
    let version: UInt8
    let mode: UInt8
    let xwingSeedHex: String
    let eseedHex: String
    let sidHex: String
    let pskHex: String
    let rtokHex: String
    let wantOtp: Bool
    let relay: String?
    let query: String?
    let field: String?
    let pkCliB64u: String
    let fpHex: String
    let wtokHex: String
    let wtokHashHex: String
    let rtokHashHex: String
    let sas: String
    let qrBinaryHex: String
    let qrUrl: String
    let aadHex: String
    let cliMetaJson: String?
    let cliMetaCtB64u: String?
    let replyJson: String
    let replyWireB64u: String

    var testDescription: String { name }

    enum CodingKeys: String, CodingKey {
        case name, version, mode, relay, query, field, sas
        case xwingSeedHex = "xwing_seed_hex"
        case eseedHex = "eseed_hex"
        case sidHex = "sid_hex"
        case pskHex = "psk_hex"
        case rtokHex = "rtok_hex"
        case wantOtp = "want_otp"
        case pkCliB64u = "pk_cli_b64u"
        case fpHex = "fp_hex"
        case wtokHex = "wtok_hex"
        case wtokHashHex = "wtok_hash_hex"
        case rtokHashHex = "rtok_hash_hex"
        case qrBinaryHex = "qr_binary_hex"
        case qrUrl = "qr_url"
        case aadHex = "aad_hex"
        case cliMetaJson = "cli_meta_json"
        case cliMetaCtB64u = "cli_meta_ct_b64u"
        case replyJson = "reply_json"
        case replyWireB64u = "reply_wire_b64u"
    }

    static let all: [Vector] = {
        let url = Bundle.module.url(forResource: "v1", withExtension: "json")!
        let data = try! Data(contentsOf: url)
        return try! JSONDecoder().decode(VectorFile.self, from: data).vectors
    }()
}

private extension Data {
    init?(hex: String) {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(hex.count / 2)
        var it = hex.makeIterator()
        while let a = it.next(), let b = it.next() {
            guard let v = UInt8(String([a, b]), radix: 16) else { return nil }
            bytes.append(v)
        }
        guard bytes.count * 2 == hex.count else { return nil }
        self.init(bytes)
    }
}

// MARK: - Stub URLProtocol for RelayClient tests

private final class RelayStubProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var responses: [String: (Int, Data)] = [:]
    nonisolated(unsafe) static var requests: [URLRequest] = []
    static let lock = NSLock()

    static func reset(_ map: [String: (Int, Data)]) {
        lock.withLock {
            responses = map
            requests = []
        }
    }

    static func makeSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [RelayStubProtocol.self]
        return URLSession(configuration: config)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var request = self.request
        if request.httpBody == nil, let stream = request.httpBodyStream {
            stream.open()
            var data = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                data.append(buffer, count: n)
            }
            stream.close()
            request.httpBody = data
        }
        let key = "\(request.httpMethod ?? "GET") \(request.url!.path)"
        let (status, body) = Self.lock.withLock { () -> (Int, Data) in
            Self.requests.append(request)
            return Self.responses[key] ?? (404, Data())
        }
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: status,
            httpVersion: nil,
            headerFields: nil
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

// MARK: - Interop & Unit Tests

@Suite struct RemoteTransferVectorTests {
    @Test(arguments: Vector.all)
    func crossLanguageVector(_ v: Vector) throws {
        // 1. URL detection & parsing
        #expect(QRPayload.isRemoteTransferURL(v.qrUrl))
        let qr = try QRPayload.parse(v.qrUrl)
        #expect(qr.version == v.version)
        #expect(qr.mode.rawValue == v.mode)
        #expect(qr.sid == Data(hex: v.sidHex))
        #expect(qr.fp == Data(hex: v.fpHex))
        #expect(qr.psk == Data(hex: v.pskHex))
        #expect(qr.wantOTP == v.wantOtp)
        #expect(qr.relay == v.relay)
        #expect(qr.query == v.query)
        #expect(qr.field == v.field)

        // 2. Binary & URL round-trip
        #expect(try qr.encodeBinary() == Data(hex: v.qrBinaryHex))
        #expect(try qr.toURL() == v.qrUrl)
        #expect(qr.aad == Data(hex: v.aadHex))

        // 3. SAS & relay auth tokens
        #expect(qr.sas == v.sas)
        let wtok = RemoteCrypto.writeToken(psk: qr.psk, sid: qr.sid)
        #expect(wtok == Data(hex: v.wtokHex))
        #expect(RemoteCrypto.tokenHash(wtok) == Data(hex: v.wtokHashHex))
        let rtok = try #require(Data(hex: v.rtokHex))
        #expect(RemoteCrypto.tokenHash(rtok) == Data(hex: v.rtokHashHex))

        // 4. X-Wing seed -> public key derivation & fingerprint verification
        let xwingSeed = try #require(Data(hex: v.xwingSeedHex))
        let pkCli = try #require(RemoteBase64URL.decode(v.pkCliB64u))
        #expect(pkCli.count == RemoteCrypto.xwingPublicKeySize)
        let derivedKey = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: xwingSeed, publicKey: nil)
        #expect(derivedKey.publicKey.rawRepresentation == pkCli)
        #expect(RemoteCrypto.publicKeyFingerprint(pkCli) == qr.fp)
        #expect(RemoteCrypto.verifyPublicKey(pkCli, fingerprint: qr.fp))

        // 5. cli_meta AEAD decryption (and deterministic encryption match)
        if let metaCtB64u = v.cliMetaCtB64u, let metaJson = v.cliMetaJson {
            let metaCt = try #require(RemoteBase64URL.decode(metaCtB64u))
            let decryptedMetaRaw = try RemoteCrypto.openCliMetaRaw(metaCt, qr: qr)
            #expect(decryptedMetaRaw == Data(metaJson.utf8))
            let meta = try RemoteCrypto.openCliMeta(metaCt, qr: qr)
            let expectedMeta = try JSONDecoder().decode(CliMeta.self, from: Data(metaJson.utf8))
            #expect(meta == expectedMeta)

            let reencrypted = try RemoteCrypto.sealCliMetaRaw(Data(metaJson.utf8), qr: qr)
            #expect(reencrypted == metaCt)
        }

        // 6. Open Rust-generated HPKE Mode PSK reply_wire_b64u with Swift CryptoKit
        let rustWire = try #require(RemoteBase64URL.decode(v.replyWireB64u))
        let openedRust = try RemoteCrypto.openReply(rustWire, privateKeySeed: xwingSeed, qr: qr)
        #expect(openedRust == Data(v.replyJson.utf8))

        // Verify typed DTO decoding of decrypted reply
        switch qr.mode {
        case .ask:
            let reply = try JSONDecoder().decode(AskReply.self, from: openedRust)
            if case .ok = reply {} else { Issue.record("Expected AskReply.ok for \(v.name)") }
        case .pair:
            let reply = try JSONDecoder().decode(PairReply.self, from: openedRust)
            if case .ok = reply {} else { Issue.record("Expected PairReply.ok for \(v.name)") }
        }

        // 7. Seal a fresh reply in Swift and open it back with HPKE.Recipient
        let swiftWire = try RemoteCrypto.sealReply(Data(v.replyJson.utf8), publicKey: pkCli, qr: qr)
        #expect(swiftWire.count == RemoteCrypto.xwingEncapsulatedKeySize + v.replyJson.utf8.count + 16)
        let openedSwift = try RemoteCrypto.openReply(swiftWire, privateKeySeed: xwingSeed, qr: qr)
        #expect(openedSwift == Data(v.replyJson.utf8))
    }

    @Test func tamperedPublicKeyRejected() throws {
        let v = Vector.all[0]
        let qr = try QRPayload.parse(v.qrUrl)
        var tampered = try #require(RemoteBase64URL.decode(v.pkCliB64u))
        tampered[0] ^= 0xFF
        #expect(!RemoteCrypto.verifyPublicKey(tampered, fingerprint: qr.fp))
        #expect(throws: RemoteTransferError.fingerprintMismatch) {
            _ = try RemoteCrypto.sealReply(Data("secret".utf8), publicKey: tampered, qr: qr)
        }
    }

    @Test func invalidQRPayloadsRejected() throws {
        #expect(!QRPayload.isRemoteTransferURL("https://example.com/r#abc"))
        #expect(!QRPayload.isRemoteTransferURL("otpauth://totp/Example?secret=ABC"))
        #expect(throws: RemoteTransferError.self) {
            _ = try QRPayload.parse("https://passage.convexio.de/r#")
        }
        #expect(throws: RemoteTransferError.self) {
            _ = try QRPayload.parse("https://passage.convexio.de/r#not+valid+b64u=")
        }
        // Trailing bytes rejected
        let v = Vector.all[0]
        var binary = try #require(Data(hex: v.qrBinaryHex))
        binary.append(0x00)
        #expect(throws: RemoteTransferError.self) {
            _ = try QRPayload.decodeBinary(binary)
        }
        // Reserved flag bit rejected
        var badFlags = try #require(Data(hex: v.qrBinaryHex))
        badFlags[66] |= 0x80
        #expect(throws: RemoteTransferError.self) {
            _ = try QRPayload.decodeBinary(badFlags)
        }
    }

    @Test func relayURLValidation() throws {
        #expect(try RelayClient.validatedBaseURL("https://passage.convexio.de").host == "passage.convexio.de")
        #expect(try RelayClient.validatedBaseURL("http://127.0.0.1:8080").host == "127.0.0.1")
        #expect(try RelayClient.validatedBaseURL("http://localhost:3000").host == "localhost")
        #expect(throws: RemoteTransferError.insecureRelayURL("http://relay.example.com")) {
            _ = try RelayClient.validatedBaseURL("http://relay.example.com")
        }
        #expect(throws: RemoteTransferError.insecureRelayURL("ftp://relay.example.com")) {
            _ = try RelayClient.validatedBaseURL("ftp://relay.example.com")
        }
    }

    @Test func replyJSONWireFormat() throws {
        let askOk = try JSONEncoder().encode(AskReply.ok(secret: "s3cr3t", kind: "password", entry: "github/pat"))
        let askOkObj = try JSONSerialization.jsonObject(with: askOk) as? [String: Any]
        #expect(askOkObj?["status"] as? String == "ok")
        #expect(askOkObj?["secret"] as? String == "s3cr3t")
        #expect(askOkObj?["kind"] as? String == "password")
        #expect(askOkObj?["entry"] as? String == "github/pat")
        #expect(try JSONDecoder().decode(AskReply.self, from: askOk) == .ok(secret: "s3cr3t", kind: "password", entry: "github/pat"))

        let askCancel = try JSONEncoder().encode(AskReply.cancelled)
        let askCancelObj = try JSONSerialization.jsonObject(with: askCancel) as? [String: Any]
        #expect(askCancelObj?["status"] as? String == "cancelled")
        #expect(try JSONDecoder().decode(AskReply.self, from: askCancel) == .cancelled)

        let pairFlowA = PairReply.ok(
            .addPhoneRecipient(
                deviceName: "Gordon's iPhone",
                recipient: "age1tagpq1abc",
                recipientPq: "age1tagpq1abc",
                recipientClassic: "age1tag1def"
            )
        )
        let pairAData = try JSONEncoder().encode(pairFlowA)
        let pairAObj = try JSONSerialization.jsonObject(with: pairAData) as? [String: Any]
        #expect(pairAObj?["status"] as? String == "ok")
        #expect(pairAObj?["action"] as? String == "add_phone_recipient")
        #expect(pairAObj?["device_name"] as? String == "Gordon's iPhone")
        #expect(pairAObj?["recipient"] as? String == "age1tagpq1abc")
        #expect(pairAObj?["recipient_pq"] as? String == "age1tagpq1abc")
        #expect(pairAObj?["recipient_classic"] as? String == "age1tag1def")
        #expect(try JSONDecoder().decode(PairReply.self, from: pairAData) == pairFlowA)

        let pairFlowB = PairReply.ok(
            .addedToPhoneStore(
                deviceName: "Gordon's iPhone",
                storeMode: "pq",
                gitRemote: "git@github.com:user/passwords.git",
                branch: "main",
                reencrypted: 42
            )
        )
        let pairBData = try JSONEncoder().encode(pairFlowB)
        let pairBObj = try JSONSerialization.jsonObject(with: pairBData) as? [String: Any]
        #expect(pairBObj?["status"] as? String == "ok")
        #expect(pairBObj?["action"] as? String == "added_to_phone_store")
        #expect(pairBObj?["store_mode"] as? String == "pq")
        #expect(pairBObj?["git_remote"] as? String == "git@github.com:user/passwords.git")
        #expect(pairBObj?["branch"] as? String == "main")
        #expect(pairBObj?["reencrypted"] as? Int == 42)
        #expect(try JSONDecoder().decode(PairReply.self, from: pairBData) == pairFlowB)

        let pairCancel = try JSONEncoder().encode(PairReply.cancelled)
        let pairCancelObj = try JSONSerialization.jsonObject(with: pairCancel) as? [String: Any]
        #expect(pairCancelObj?["status"] as? String == "cancelled")
        #expect(try JSONDecoder().decode(PairReply.self, from: pairCancel) == .cancelled)
    }
}

@Suite(.serialized) struct RelayClientTests {
    @Test func fetchAndSendReply() async throws {
        let v = Vector.all[1]  // pair_v1_custom_relay with cli_meta
        let qr = try QRPayload.parse(v.qrUrl)
        let getResponse = try JSONEncoder().encode(SessionGetResponse(pkCli: v.pkCliB64u, cliMeta: v.cliMetaCtB64u))

        RelayStubProtocol.reset([
            "GET /v1/sessions/\(qr.sidBase64URL)": (200, getResponse),
            "POST /v1/sessions/\(qr.sidBase64URL)/reply": (204, Data()),
        ])

        let client = RelayClient(session: RelayStubProtocol.makeSession())
        let fetched = try await client.fetchSession(qr)
        #expect(fetched.publicKey == RemoteBase64URL.decode(v.pkCliB64u))
        #expect(fetched.cliMeta?.hostname == "macbook-pro")
        #expect(fetched.cliMeta?.hasStore == true)
        #expect(fetched.cliMeta?.storeMode == "pq")

        let reply = PairReply.ok(
            .addPhoneRecipient(deviceName: "Test iPhone", recipient: "age1tagpq1test")
        )
        try await client.sendPairReply(reply, session: fetched, qr: qr)

        let postRequest = try #require(RelayStubProtocol.requests.last)
        let expectedWtok = RemoteBase64URL.encode(RemoteCrypto.writeToken(psk: qr.psk, sid: qr.sid))
        #expect(postRequest.value(forHTTPHeaderField: "Authorization") == "Bearer \(expectedWtok)")

        let postBody = try JSONDecoder().decode(SessionReplyPost.self, from: try #require(postRequest.httpBody))
        let wireBlob = try #require(RemoteBase64URL.decode(postBody.reply))
        let xwingSeed = try #require(Data(hex: v.xwingSeedHex))
        let decrypted = try RemoteCrypto.openReply(wireBlob, privateKeySeed: xwingSeed, qr: qr)
        #expect(try JSONDecoder().decode(PairReply.self, from: decrypted) == reply)
    }

    @Test func fetchRejectsTamperedPublicKey() async throws {
        let v = Vector.all[0]
        let qr = try QRPayload.parse(v.qrUrl)
        var badPk = try #require(RemoteBase64URL.decode(v.pkCliB64u))
        badPk[5] ^= 0x01
        let body = try JSONEncoder().encode(SessionGetResponse(pkCli: RemoteBase64URL.encode(badPk), cliMeta: nil))

        RelayStubProtocol.reset(["GET /v1/sessions/\(qr.sidBase64URL)": (200, body)])
        let client = RelayClient(session: RelayStubProtocol.makeSession())

        await #expect(throws: RemoteTransferError.fingerprintMismatch) {
            _ = try await client.fetchSession(qr)
        }
    }

    @Test func httpErrorMapping() async throws {
        let v = Vector.all[0]
        let qr = try QRPayload.parse(v.qrUrl)
        let client = RelayClient(session: RelayStubProtocol.makeSession())

        RelayStubProtocol.reset(["GET /v1/sessions/\(qr.sidBase64URL)": (404, Data())])
        await #expect(throws: RemoteTransferError.sessionNotFound) {
            _ = try await client.fetchSession(qr)
        }

        RelayStubProtocol.reset(["GET /v1/sessions/\(qr.sidBase64URL)": (409, Data())])
        await #expect(throws: RemoteTransferError.sessionAlreadyUsed) {
            _ = try await client.fetchSession(qr)
        }
    }
}
