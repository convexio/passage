import AgeCrypto
import CryptoKit
import Foundation

public enum AuditSeverity: Int, Comparable, Sendable, Codable, CaseIterable {
    case info = 0
    case low = 1
    case medium = 2
    case high = 3
    case critical = 4

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var label: String {
        switch self {
        case .critical: "Critical"
        case .high: "High"
        case .medium: "Medium"
        case .low: "Low"
        case .info: "Info"
        }
    }
}

public enum AuditFindingKind: String, Comparable, Sendable, Codable, CaseIterable {
    case breachedPassword
    case veryWeakPassword
    case weakPassword
    case reusedPassword
    case missingSecondFactor
    case unreadableEntry
    case invalidRecipients
    case incompatibleRecipients
    case singleRecipient

    private var sortOrder: Int {
        switch self {
        case .breachedPassword: 0
        case .veryWeakPassword: 1
        case .weakPassword: 2
        case .reusedPassword: 3
        case .unreadableEntry: 4
        case .invalidRecipients: 5
        case .incompatibleRecipients: 6
        case .singleRecipient: 7
        case .missingSecondFactor: 8
        }
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.sortOrder < rhs.sortOrder
    }
}

/// One actionable audit finding. Never contains plaintext passwords.
public struct AuditFinding: Identifiable, Equatable, Sendable {
    public let id: String
    public let severity: AuditSeverity
    public let kind: AuditFindingKind
    /// Entry path (e.g. `github.com/alice`) or folder path (`"."` for root).
    public let target: String
    /// Set for entry-scoped findings so UI can navigate directly to the entry.
    public let entryPath: EntryPath?
    public let message: String
    public let breachCount: Int?
    public let relatedEntries: [EntryPath]

    public init(
        severity: AuditSeverity,
        kind: AuditFindingKind,
        target: String,
        entryPath: EntryPath? = nil,
        message: String,
        breachCount: Int? = nil,
        relatedEntries: [EntryPath] = []
    ) {
        self.id = "\(kind.rawValue):\(target)"
        self.severity = severity
        self.kind = kind
        self.target = target
        self.entryPath = entryPath
        self.message = message
        self.breachCount = breachCount
        self.relatedEntries = relatedEntries
    }
}

public struct AuditedEntry: Sendable {
    public let path: EntryPath
    public let entry: Entry

    public init(path: EntryPath, entry: Entry) {
        self.path = path
        self.entry = entry
    }
}

public struct AuditReport: Equatable, Sendable {
    public let entriesScanned: Int
    public let passwordsAudited: Int
    public let passkeysSkipped: Int
    public let otpOnlySkipped: Int
    public let unreadableEntries: Int
    public let yubiKeySkipped: Int
    public let breachCheckPerformed: Bool
    public let findings: [AuditFinding]

    public var isClean: Bool { findings.isEmpty }

    public var criticalCount: Int { findings.filter { $0.severity == .critical }.count }
    public var highCount: Int { findings.filter { $0.severity == .high }.count }
    public var mediumCount: Int { findings.filter { $0.severity == .medium }.count }
    public var infoCount: Int { findings.filter { $0.severity == .info }.count }

    public func findings(of kind: AuditFindingKind) -> [AuditFinding] {
        findings.filter { $0.kind == kind }
    }
}

/// Pure, testable security audit engine for a Passage store.
public enum StoreAudit {
    /// Computes lowercase 64-char SHA-256 hex digest (in-memory only, for password reuse grouping).
    public static func sha256Hex(_ password: String) -> String {
        let digest = SHA256.hash(data: Data(password.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Collects the set of unique uppercase SHA-1 hashes for all auditable passwords in `entries`.
    public static func passwordSHA1Hashes(in entries: [AuditedEntry]) -> Set<String> {
        var hashes = Set<String>()
        for item in entries {
            guard !isPasskeyEntry(item),
                let pw = item.entry.password,
                !pw.isEmpty
            else { continue }
            hashes.insert(BreachChecker.sha1HexUpper(pw))
        }
        return hashes
    }

    /// Evaluates local hygiene (strength, reuse, missing 2FA/passkey, recipients) plus optional breach counts.
    public static func evaluate(
        entries: [AuditedEntry],
        unreadable: [EntryPath] = [],
        yubiKeySkipped: Int = 0,
        recipientFindings: [AuditFinding] = [],
        breachCounts: [String: Int] = [:],
        breachCheckPerformed: Bool = false,
        skipMissingSecondFactor: Bool = false
    ) -> AuditReport {
        var findings = recipientFindings
        var passwordsAudited = 0
        var passkeysSkipped = 0
        var otpOnlySkipped = 0

        // Track passkey relying parties so password entries covered by a passkey don't trigger missing-2FA.
        var passkeyRPs = Set<String>()
        for item in entries {
            if let rp = passkeyRelyingParty(of: item) {
                passkeyRPs.insert(rp)
            }
        }

        var reuseGroups: [String: [EntryPath]] = [:]

        for item in entries {
            if isPasskeyEntry(item) {
                passkeysSkipped += 1
                continue
            }
            if item.entry.password == nil && item.entry.otp != nil {
                otpOnlySkipped += 1
                continue
            }
            guard let pw = item.entry.password, !pw.isEmpty else {
                continue
            }
            passwordsAudited += 1

            // 1. Breach check findings
            if breachCheckPerformed {
                let sha1 = BreachChecker.sha1HexUpper(pw)
                if let count = breachCounts[sha1], count > 0 {
                    findings.append(AuditFinding(
                        severity: .critical,
                        kind: .breachedPassword,
                        target: item.path.path,
                        entryPath: item.path,
                        message: "Password appeared in \(count.formatted()) known data \(count == 1 ? "breach" : "breaches").",
                        breachCount: count
                    ))
                }
            }

            // 2. Password strength
            let assessment = PasswordStrengthEvaluator.assess(pw)
            switch assessment.strength {
            case .veryWeak:
                let detail = assessment.reasons.isEmpty ? "~\(Int(assessment.entropyBits)) bits" : assessment.reasons.joined(separator: ", ")
                findings.append(AuditFinding(
                    severity: .high,
                    kind: .veryWeakPassword,
                    target: item.path.path,
                    entryPath: item.path,
                    message: "Very weak password (\(detail))."
                ))
            case .weak:
                let detail = assessment.reasons.isEmpty ? "~\(Int(assessment.entropyBits)) bits" : assessment.reasons.joined(separator: ", ")
                findings.append(AuditFinding(
                    severity: .medium,
                    kind: .weakPassword,
                    target: item.path.path,
                    entryPath: item.path,
                    message: "Weak password (\(detail))."
                ))
            case .fair, .strong:
                break
            }

            // 3. Reuse grouping
            let digest = sha256Hex(pw)
            reuseGroups[digest, default: []].append(item.path)

            // 4. Missing 2FA / passkey hint (informational)
            if !skipMissingSecondFactor && item.entry.otp == nil {
                let domain = resolvedDomain(of: item)
                let hasLoginMeta = item.entry.username != nil || domain != nil
                if hasLoginMeta {
                    let coveredByPasskey = domain.map { passkeyRPs.contains($0) } ?? false
                    if !coveredByPasskey {
                        findings.append(AuditFinding(
                            severity: .info,
                            kind: .missingSecondFactor,
                            target: item.path.path,
                            entryPath: item.path,
                            message: "Login entry has no OTP or passkey configured."
                        ))
                    }
                }
            }
        }

        // Emit reuse clusters
        for paths in reuseGroups.values where paths.count >= 2 {
            let sorted = paths.sorted()
            findings.append(AuditFinding(
                severity: .medium,
                kind: .reusedPassword,
                target: sorted[0].path,
                entryPath: sorted[0],
                message: "Password is reused across \(sorted.count) entries.",
                relatedEntries: sorted
            ))
        }

        // Emit unreadable entries
        for path in unreadable.sorted() {
            findings.append(AuditFinding(
                severity: .high,
                kind: .unreadableEntry,
                target: path.path,
                entryPath: path,
                message: "Entry could not be decrypted with this device's unlocked keys."
            ))
        }

        findings.sort { a, b in
            if a.severity != b.severity { return a.severity > b.severity }
            if a.kind != b.kind { return a.kind < b.kind }
            return a.target < b.target
        }

        return AuditReport(
            entriesScanned: entries.count + unreadable.count + yubiKeySkipped,
            passwordsAudited: passwordsAudited,
            passkeysSkipped: passkeysSkipped,
            otpOnlySkipped: otpOnlySkipped,
            unreadableEntries: unreadable.count,
            yubiKeySkipped: yubiKeySkipped,
            breachCheckPerformed: breachCheckPerformed,
            findings: findings
        )
    }

    /// Inspects every `.age-recipients` file in `store` for syntax errors, PQ/classic mixing,
    /// and single-recipient folders lacking a recovery key.
    public static func auditRecipients(in store: LocalStore) async -> [AuditFinding] {
        var findings: [AuditFinding] = []
        for folder in store.recipientsFiles() {
            let target = folder.isEmpty ? "." : folder
            let dir = folder.isEmpty ? store.root : store.root.appending(path: folder, directoryHint: .isDirectory)
            let file = dir.appending(path: ".age-recipients")
            let text: String
            do {
                text = try await store.coordinated(reading: file) { try String(contentsOf: $0, encoding: .utf8) }
            } catch {
                findings.append(AuditFinding(
                    severity: .high,
                    kind: .invalidRecipients,
                    target: target,
                    message: "Could not read .age-recipients: \(error.localizedDescription)"
                ))
                continue
            }

            let recipients: [any AgeRecipient]
            do {
                recipients = try RecipientParser.parseFile(text)
            } catch {
                findings.append(AuditFinding(
                    severity: .high,
                    kind: .invalidRecipients,
                    target: target,
                    message: "Invalid .age-recipients: \(error.localizedDescription)"
                ))
                continue
            }

            if let first = recipients.first {
                let incompatible = recipients.contains { $0.labels != first.labels }
                if incompatible {
                    findings.append(AuditFinding(
                        severity: .high,
                        kind: .incompatibleRecipients,
                        target: target,
                        message: "Incompatible recipients in .age-recipients (cannot mix post-quantum and classic keys)."
                    ))
                }
            }

            if recipients.count == 1 {
                findings.append(AuditFinding(
                    severity: .medium,
                    kind: .singleRecipient,
                    target: target,
                    message: "Folder has only 1 recipient in .age-recipients (add a recovery key)."
                ))
            }
        }
        return findings
    }

    private static func isPasskeyEntry(_ item: AuditedEntry) -> Bool {
        if item.path.path.hasPrefix("passkeys/") { return true }
        if Passkey(entry: item.entry) != nil { return true }
        return item.entry.fields.contains { field in
            guard let key = field.key?.uppercased() else { return false }
            return key == "KPEX_PASSKEY_RELYING_PARTY" || key == "KPEX_PASSKEY_CREDENTIAL_ID"
        }
    }

    private static func passkeyRelyingParty(of item: AuditedEntry) -> String? {
        guard isPasskeyEntry(item) else { return nil }
        if let passkey = Passkey(entry: item.entry) {
            return normalizeHost(passkey.relyingParty)
        }
        if let rp = item.entry.fields.first(where: { $0.key?.uppercased() == "KPEX_PASSKEY_RELYING_PARTY" })?.value,
            !rp.isEmpty
        {
            return normalizeHost(rp)
        }
        return resolvedDomain(of: item)
    }

    private static func resolvedDomain(of item: AuditedEntry) -> String? {
        if let url = item.entry.url, let host = extractHost(url) {
            return host
        }
        for segment in item.path.path.split(separator: "/") {
            let lower = String(segment).lowercased()
            if looksLikeDomain(lower) {
                return normalizeHost(lower)
            }
        }
        return nil
    }

    private static func extractHost(_ raw: String) -> String? {
        let candidate = raw.contains("://") ? raw : "https://\(raw)"
        guard let url = URL(string: candidate), let host = url.host() else { return nil }
        let lower = host.lowercased()
        return lower.contains(".") ? normalizeHost(lower) : nil
    }

    private static func normalizeHost(_ host: String) -> String {
        let lower = host.lowercased()
        return lower.hasPrefix("www.") ? String(lower.dropFirst(4)) : lower
    }

    private static func looksLikeDomain(_ s: String) -> Bool {
        guard s.contains("."), !s.hasPrefix("."), !s.hasSuffix("."), !s.contains(" ") else { return false }
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2, let tld = parts.last, tld.count >= 2,
            tld.unicodeScalars.allSatisfy({ ($0.value >= 65 && $0.value <= 90) || ($0.value >= 97 && $0.value <= 122) })
        else { return false }
        return parts.allSatisfy { part in
            !part.isEmpty && part.unicodeScalars.allSatisfy { s in
                (s.value >= 48 && s.value <= 57) || (s.value >= 65 && s.value <= 90)
                    || (s.value >= 97 && s.value <= 122) || s == "-" || s == "_"
            }
        }
    }
}
