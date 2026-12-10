import AgeCrypto
import Foundation
import Testing

@testable import PassStore

/// Stub `URLProtocol` for offline HIBP range client tests under Swift 6 strict concurrency.
final class AuditStubProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: (@Sendable (URLRequest) -> (Int, String))?
    nonisolated(unsafe) static var requests: [URLRequest] = []
    static let lock = NSLock()

    static func reset(handler: @escaping @Sendable (URLRequest) -> (Int, String)) {
        lock.withLock {
            self.handler = handler
            self.requests = []
        }
    }

    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [AuditStubProtocol.self]
        return URLSession(configuration: config)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let (status, body) = Self.lock.withLock { () -> (Int, String) in
            Self.requests.append(request)
            return Self.handler?(request) ?? (500, "")
        }
        let response = HTTPURLResponse(
            url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

@Suite(.serialized) struct StoreAuditTests {
    @Test func passwordStrengthMatchesRustParity() {
        #expect(PasswordStrengthEvaluator.assess("password").strength == .veryWeak)
        #expect(PasswordStrengthEvaluator.assess("Passwort2025!").strength == .veryWeak)
        #expect(PasswordStrengthEvaluator.assess("12345678").strength == .veryWeak)
        #expect(PasswordStrengthEvaluator.assess("qwerty123").strength == .veryWeak)
        #expect(PasswordStrengthEvaluator.assess("short1!").strength == .veryWeak)
        #expect(PasswordStrengthEvaluator.assess("k8m3p9x2z").strength == .weak)
        #expect(PasswordStrengthEvaluator.assess("copper-lantern-velvet-orbit").strength == .fair)
        #expect(PasswordStrengthEvaluator.assess("copper-lantern-velvet-orbit-mango").strength == .strong)
        #expect(PasswordStrengthEvaluator.assess("K9#mP2$vL8@nQ4!xR7%w").strength == .strong)
    }

    @Test func hibpRangeParserIgnoresZeroPadding() {
        let sha1 = BreachChecker.sha1HexUpper("password")
        #expect(sha1 == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")

        let body = """
            1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r
            FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r
            00000000000000000000000000000000000:0\r
            """
        let parsed = BreachChecker.parseRangeResponse(prefix: "5BAA6", body: body)
        #expect(parsed.count == 1)
        #expect(parsed[sha1] == 9_545_824)
    }

    @Test func breachCheckerSendsPaddingDedupAndDummyPrefixes() async throws {
        let leaked = "Tr0ub4dor&3-MockLeaked!"
        let leakedSHA1 = BreachChecker.sha1HexUpper(leaked)
        let leakedPrefix = String(leakedSHA1.prefix(5))
        let leakedSuffix = String(leakedSHA1.dropFirst(5))

        AuditStubProtocol.reset { request in
            let prefix = request.url?.lastPathComponent.uppercased() ?? ""
            var lines = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0"]
            if prefix == leakedPrefix {
                lines.append("\(leakedSuffix):42137")
            }
            return (200, lines.joined(separator: "\r\n"))
        }

        let checker = BreachChecker(
            session: AuditStubProtocol.session(),
            baseURL: URL(string: "https://hibp.test")!
        )
        let count = try await checker.check(password: leaked)
        #expect(count == 42_137)

        let requests = AuditStubProtocol.lock.withLock { AuditStubProtocol.requests }
        #expect(requests.count >= 4)
        #expect(requests.allSatisfy { $0.value(forHTTPHeaderField: "Add-Padding") == "true" })
        let queriedPrefixes = requests.compactMap { $0.url?.lastPathComponent.uppercased() }
        #expect(Set(queriedPrefixes).count == queriedPrefixes.count)
    }

    @Test func storeAuditEvaluatesHygieneReuseAndBreaches() {
        let reused = "R9!xK4#mP7$qW2@nL6%v"
        let entries: [AuditedEntry] = [
            AuditedEntry(
                path: EntryPath("strong/service.example"),
                entry: Entry("copper-lantern-velvet-orbit-mango\nusername: alice\notpauth://totp/S:a?secret=JBSWY3DPEHPK3PXP\n")
            ),
            AuditedEntry(
                path: EntryPath("legacy/weak.example"),
                entry: Entry("password\nusername: legacy\nurl: https://weak.example\n")
            ),
            AuditedEntry(
                path: EntryPath("github.com/alice"),
                entry: Entry("\(reused)\nusername: alice\nurl: https://github.com\n")
            ),
            AuditedEntry(
                path: EntryPath("work/gitlab.example"),
                entry: Entry("\(reused)\nusername: alice\nurl: https://gitlab.example\n")
            ),
            AuditedEntry(
                path: EntryPath("passkeys/github.com/alice"),
                entry: Entry("passkey\nKPEX_PASSKEY_RELYING_PARTY: github.com\nKPEX_PASSKEY_CREDENTIAL_ID: abc\n")
            ),
            AuditedEntry(
                path: EntryPath("otp/bank"),
                entry: Entry("otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP\n")
            ),
        ]

        let breachCounts = [BreachChecker.sha1HexUpper("password"): 9_545_824]
        let report = StoreAudit.evaluate(
            entries: entries,
            unreadable: [EntryPath("desktop/secret")],
            yubiKeySkipped: 2,
            breachCounts: breachCounts,
            breachCheckPerformed: true
        )

        #expect(report.entriesScanned == 9)
        #expect(report.passwordsAudited == 4)
        #expect(report.passkeysSkipped == 1)
        #expect(report.otpOnlySkipped == 1)
        #expect(report.unreadableEntries == 1)
        #expect(report.yubiKeySkipped == 2)
        #expect(report.findings(of: .breachedPassword).count == 1)
        #expect(report.findings(of: .veryWeakPassword).count == 1)
        #expect(report.findings(of: .reusedPassword).count == 1)
        #expect(report.findings(of: .reusedPassword).first?.relatedEntries == [
            EntryPath("github.com/alice"), EntryPath("work/gitlab.example"),
        ])
        // github.com/alice is covered by passkey; work/gitlab.example is not
        let missing2FA = report.findings(of: .missingSecondFactor).map(\.target)
        #expect(!missing2FA.contains("github.com/alice"))
        #expect(missing2FA.contains("work/gitlab.example"))
        #expect(report.findings(of: .unreadableEntry).map(\.target) == ["desktop/secret"])
    }

    @Test func auditRecipientsDetectsSingleMixedAndInvalid() async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "passage-audit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let pq1 = try HybridIdentity().recipient.encoded
        let classic1 = X25519Identity().recipient.encoded

        // Root: single recipient -> Medium warning
        try "\(pq1)\n".write(to: dir.appending(path: ".age-recipients"), atomically: true, encoding: .utf8)

        // Subfolder `mixed`: PQ + classic -> High warning
        let mixedDir = dir.appending(path: "mixed", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: mixedDir, withIntermediateDirectories: true)
        try "\(pq1)\n\(classic1)\n".write(to: mixedDir.appending(path: ".age-recipients"), atomically: true, encoding: .utf8)

        // Subfolder `broken`: invalid syntax -> High warning
        let brokenDir = dir.appending(path: "broken", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: brokenDir, withIntermediateDirectories: true)
        try "not-a-valid-recipient\n".write(to: brokenDir.appending(path: ".age-recipients"), atomically: true, encoding: .utf8)

        let store = LocalStore(root: dir)
        let findings = await StoreAudit.auditRecipients(in: store)

        #expect(findings.contains { $0.kind == .singleRecipient && $0.target == "." })
        #expect(findings.contains { $0.kind == .incompatibleRecipients && $0.target == "mixed" })
        #expect(findings.contains { $0.kind == .invalidRecipients && $0.target == "broken" })
    }
}
