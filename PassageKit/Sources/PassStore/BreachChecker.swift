import CryptoKit
import Foundation

extension URLSession {
    /// Ephemeral session for opt-in HIBP range lookups: no disk cache, no cookies.
    public static let breachCheck: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.httpCookieStorage = nil
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        return URLSession(configuration: config)
    }()
}

public enum BreachCheckError: Error, LocalizedError, Sendable {
    case httpStatus(Int, url: URL)
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case .httpStatus(let code, let url):
            "Breach check endpoint \(url.host() ?? url.absoluteString) returned HTTP \(code)."
        case .invalidResponse:
            "Breach check returned an unreadable response."
        }
    }
}

/// Opt-in Have I Been Pwned k-anonymity range client (`api.pwnedpasswords.com/range/{5-hex}`).
///
/// Privacy hardening:
/// - Always sends `Add-Padding: true` to defeat response-size fingerprinting.
/// - Deduplicates 5-character SHA-1 prefixes across a store and shuffles query order.
/// - Pads small lookups (< 4 unique prefixes) with random dummy prefixes.
/// - Uses an ephemeral, cache-less `URLSession` with no cookies.
public struct BreachChecker: Sendable {
    public static let defaultBaseURL = URL(string: "https://api.pwnedpasswords.com")!
    private static let minBatchPrefixes = 4

    private let session: URLSession
    private let baseURL: URL

    public init(session: URLSession = .breachCheck, baseURL: URL = defaultBaseURL) {
        self.session = session
        self.baseURL = baseURL
    }

    /// Computes uppercase 40-character SHA-1 hex digest (used for HIBP k-anonymity).
    public static func sha1HexUpper(_ password: String) -> String {
        let digest = Insecure.SHA1.hash(data: Data(password.utf8))
        return digest.map { String(format: "%02X", $0) }.joined()
    }

    /// Parses an HIBP `/range/{prefix}` response into `[full40CharUpperSHA1: breachCount]`.
    /// Entries with count `0` (added by `Add-Padding: true`) are ignored.
    public static func parseRangeResponse(prefix: String, body: String) -> [String: Int] {
        let upperPrefix = prefix.uppercased()
        var out: [String: Int] = [:]
        for line in body.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let colon = trimmed.firstIndex(of: ":") else { continue }
            let suffix = trimmed[..<colon].trimmingCharacters(in: .whitespaces)
            let countStr = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard suffix.count == 35,
                suffix.unicodeScalars.allSatisfy(isASCIIHexDigit),
                let count = Int(countStr),
                count > 0
            else { continue }
            out[upperPrefix + suffix.uppercased()] = count
        }
        return out
    }

    /// Checks a single password. Returns the number of known breaches (`0` if not found).
    public func check(password: String) async throws -> Int {
        guard !password.isEmpty else { return 0 }
        let hash = Self.sha1HexUpper(password)
        let matches = try await check(sha1Hashes: [hash])
        return matches[hash] ?? 0
    }

    /// Checks a set of uppercase 40-char SHA-1 hashes with bounded concurrency.
    public func check(sha1Hashes: Set<String>, maxConcurrency: Int = 6) async throws -> [String: Int] {
        let validHashes = Set(sha1Hashes.filter { $0.count == 40 }.map { $0.uppercased() })
        guard !validHashes.isEmpty else { return [:] }

        var prefixSet = Set(validHashes.map { String($0.prefix(5)) })
        while prefixSet.count < Self.minBatchPrefixes {
            let dummy = UInt32.random(in: 0...0xFFFFF)
            prefixSet.insert(String(format: "%05X", dummy))
        }

        var prefixes = Array(prefixSet)
        prefixes.shuffle()

        let limit = max(1, maxConcurrency)
        var matches: [String: Int] = [:]

        try await withThrowingTaskGroup(of: [String: Int].self) { group in
            var iterator = prefixes.makeIterator()
            for _ in 0..<min(limit, prefixes.count) {
                if let prefix = iterator.next() {
                    group.addTask { try await fetchPrefix(prefix) }
                }
            }
            for try await rangeMap in group {
                for (hash, count) in rangeMap where validHashes.contains(hash) {
                    matches[hash] = count
                }
                if let nextPrefix = iterator.next() {
                    group.addTask { try await fetchPrefix(nextPrefix) }
                }
            }
        }

        return matches
    }

    private func fetchPrefix(_ prefix: String) async throws -> [String: Int] {
        let url = baseURL.appending(path: "range").appending(path: prefix)
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.setValue("Passage-Apple", forHTTPHeaderField: "User-Agent")

        var attempt = 0
        while true {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                throw BreachCheckError.invalidResponse
            }
            if (200..<300).contains(http.statusCode) {
                guard let body = String(data: data, encoding: .utf8) else {
                    throw BreachCheckError.invalidResponse
                }
                return Self.parseRangeResponse(prefix: prefix, body: body)
            }
            if (http.statusCode == 429 || http.statusCode >= 500) && attempt < 2 {
                attempt += 1
                let retryAfter = http.value(forHTTPHeaderField: "Retry-After").flatMap(UInt64.init) ?? UInt64(attempt)
                try await Task.sleep(for: .seconds(min(retryAfter, 5)))
                continue
            }
            throw BreachCheckError.httpStatus(http.statusCode, url: url)
        }
    }

    private static func isASCIIHexDigit(_ s: UnicodeScalar) -> Bool {
        (s.value >= 48 && s.value <= 57) || (s.value >= 65 && s.value <= 70) || (s.value >= 97 && s.value <= 102)
    }
}
