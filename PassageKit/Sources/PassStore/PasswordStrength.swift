import Foundation

/// Password strength classification (mirrored 1-for-1 in `passage-cli` `audit.rs`).
public enum PasswordStrength: Int, Comparable, Sendable, Codable, CaseIterable {
    case veryWeak = 0
    case weak = 1
    case fair = 2
    case strong = 3

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var label: String {
        switch self {
        case .veryWeak: "Very Weak"
        case .weak: "Weak"
        case .fair: "Fair"
        case .strong: "Strong"
        }
    }
}

/// Deterministic strength assessment shared across `PassageKit` and `passage-cli`.
public struct StrengthAssessment: Equatable, Sendable, Codable {
    public let strength: PasswordStrength
    public let entropyBits: Double
    public let reasons: [String]

    public init(strength: PasswordStrength, entropyBits: Double, reasons: [String]) {
        self.strength = strength
        self.entropyBits = entropyBits
        self.reasons = reasons
    }
}

public enum PasswordStrengthEvaluator {
    private static let commonPasswords: Set<String> = [
        "password", "passwort", "123456", "1234567", "12345678", "123456789", "1234567890",
        "0123456789", "987654321", "111111", "000000", "123123", "1234", "12345",
        "qwerty", "qwertyuiop", "qwertz", "qwertzuiop", "asdfgh", "asdfghjkl",
        "zxcvbn", "zxcvbnm", "yxcvbnm", "1q2w3e4r", "1q2w3e4r5t", "1qaz2wsx", "qaywsx",
        "admin", "administrator", "root", "toor", "letmein", "welcome", "willkommen",
        "geheim", "secret", "hallo", "hello", "test", "testing", "guest", "default",
        "changeme", "changeit", "iloveyou", "ichliebedich", "sunshine", "princess",
        "monkey", "dragon", "football", "fussball", "baseball", "soccer", "shadow",
        "master", "superman", "batman", "trustno1", "starwars", "pokemon",
        "michael", "jennifer", "jessica", "daniel", "thomas", "stefan", "andreas",
        "markus", "christian", "alexander", "schatz", "schatzi",
        "sommer", "winter", "fruehling", "herbst", "summer", "spring", "autumn",
        "berlin", "hamburg", "muenchen", "deutschland", "germany",
        "abc123", "abcdef", "abcdefg", "abcdefgh", "abcd1234",
        "p@ssw0rd", "p@ssword", "passw0rd", "pa$$word", "p4ssw0rd",
        "access", "login", "server", "service", "backup", "office", "company",
        "internet", "computer", "security", "monitor", "network", "database",
        "postgres", "oracle", "ubuntu", "debian", "linux", "windows", "apple",
        "iphone", "google", "amazon", "facebook", "hunter2",
        "correcthorsebatterystaple", "myvoiceismypassport",
        "zaq12wsx", "xsw21qaz", "qazwsx", "qazwsxedc", "rfvtgb", "tgbnhy",
        "654321", "666666", "888888", "999999", "112233", "121212", "7777777",
        "1q2w3e", "a1b2c3", "qwerty123", "qwertz123", "password1", "password123",
        "passwort1", "passwort123", "admin123", "welcome1", "letmein1", "iloveyou1",
        "start123", "initial", "temp", "temporary", "demo", "sample", "example",
    ]

    private static let keyboardRows: [String] = [
        "qwertyuiop",
        "qwertzuiop",
        "asdfghjkl",
        "zxcvbnm",
        "yxcvbnm",
        "1234567890",
        "0987654321",
        "abcdefghijklmnopqrstuvwxyz",
        "zyxwvutsrqponmlkjihgfedcba",
    ]

    public static func assess(_ password: String) -> StrengthAssessment {
        let scalars = Array(password.unicodeScalars)
        let len = scalars.count
        var reasons: [String] = []

        if len == 0 {
            return StrengthAssessment(strength: .veryWeak, entropyBits: 0, reasons: ["empty password"])
        }

        let lower = asciiLowercased(password)
        let strippedBase = stripCommonAffixes(lower)
        let leetBase = deleet(strippedBase)

        if commonPasswords.contains(lower) {
            return StrengthAssessment(strength: .veryWeak, entropyBits: 8.0, reasons: ["common breached password"])
        }

        let isCommonBase = !strippedBase.isEmpty
            && (commonPasswords.contains(strippedBase) || commonPasswords.contains(leetBase))

        if let passphraseBits = detectPassphraseEntropy(scalarCount: len, password: password), !isCommonBase {
            let strength = classify(bits: passphraseBits, length: len)
            if passphraseBits < 60.0 {
                reasons.append("short passphrase")
            }
            return StrengthAssessment(strength: strength, entropyBits: round1(passphraseBits), reasons: reasons)
        }

        var hasLower = false
        var hasUpper = false
        var hasDigit = false
        var hasSymbol = false
        var hasUnicode = false
        var uniqueScalars = Set<UnicodeScalar>()

        for s in scalars {
            uniqueScalars.insert(s)
            if s.value >= 97 && s.value <= 122 {
                hasLower = true
            } else if s.value >= 65 && s.value <= 90 {
                hasUpper = true
            } else if s.value >= 48 && s.value <= 57 {
                hasDigit = true
            } else if s.isASCII {
                hasSymbol = true
            } else {
                hasUnicode = true
            }
        }

        var pool = 0
        if hasLower { pool += 26 }
        if hasUpper { pool += 26 }
        if hasDigit { pool += 10 }
        if hasSymbol { pool += 33 }
        if hasUnicode { pool += 64 }
        pool = max(pool, 1)

        var effectiveLen = Double(len)

        var repeatExcess = 0
        if len >= 2 {
            for i in 1..<len where scalars[i] == scalars[i - 1] {
                repeatExcess += 1
            }
        }
        if repeatExcess > 0 {
            effectiveLen -= Double(repeatExcess) * 0.75
            if repeatExcess >= 3 {
                reasons.append("repeated characters")
            }
        }

        let seqPenalty = keyboardAndSequencePenalty(lower)
        if seqPenalty > 0 {
            effectiveLen -= seqPenalty
            reasons.append("keyboard or sequential pattern")
        }

        if len >= 6 {
            let half = len / 2
            if scalars[..<half].elementsEqual(scalars[(len - half)...]) {
                effectiveLen = min(effectiveLen * 0.55, Double(half) + 1.0)
                reasons.append("repeated pattern")
            }
        }

        if uniqueScalars.count <= 3 {
            effectiveLen = min(effectiveLen, Double(uniqueScalars.count) + 1.0)
            if !reasons.contains(where: { $0.contains("repeated") }) {
                reasons.append("very few unique characters")
            }
        }

        effectiveLen = max(effectiveLen, 1.0)
        var bits = effectiveLen * log2(Double(pool))

        if isCommonBase {
            let extra = max(0, len - strippedBase.unicodeScalars.count)
            bits = min(bits, 18.0 + Double(extra) * 3.5)
            reasons.append("based on a common password")
        }

        if len < 8 {
            reasons.append("shorter than 8 characters")
        } else if len < 10 && bits < 60.0 {
            reasons.append("shorter than 10 characters")
        }

        var strength = classify(bits: bits, length: len)
        if isCommonBase && strength > .weak {
            strength = .weak
        }

        return StrengthAssessment(strength: strength, entropyBits: round1(bits), reasons: reasons)
    }

    private static func classify(bits: Double, length: Int) -> PasswordStrength {
        if length < 8 || bits < 36.0 {
            .veryWeak
        } else if length < 10 || bits < 48.0 {
            .weak
        } else if bits < 60.0 {
            .fair
        } else {
            .strong
        }
    }

    private static func detectPassphraseEntropy(scalarCount: Int, password: String) -> Double? {
        guard scalarCount >= 16 else { return nil }
        let separators: [Character] = ["-", "_", " ", "."]
        guard let sep = separators.first(where: { c in password.filter { $0 == c }.count >= 3 }) else {
            return nil
        }
        let words = password.split(separator: sep, omittingEmptySubsequences: true)
        guard words.count >= 4 else { return nil }

        var distinct = Set<String>()
        var totalLen = 0
        for rawWord in words {
            totalLen += rawWord.count
            let trimmed = String(rawWord).trimmingTrailingASCIIDigits()
            guard trimmed.count >= 3,
                trimmed.unicodeScalars.allSatisfy({ ($0.value >= 65 && $0.value <= 90) || ($0.value >= 97 && $0.value <= 122) })
            else {
                return nil
            }
            distinct.insert(asciiLowercased(trimmed))
        }
        guard distinct.count >= 3 else { return nil }
        let avgLen = Double(totalLen) / Double(words.count)
        let bitsPerWord = avgLen >= 4.0 ? 12.9 : 10.5
        return Double(distinct.count) * bitsPerWord
    }

    private static func asciiLowercased(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.map { scalar in
            if scalar.value >= 65 && scalar.value <= 90 {
                UnicodeScalar(scalar.value + 32)!
            } else {
                scalar
            }
        }))
    }

    private static func stripCommonAffixes(_ lower: String) -> String {
        let scalars = Array(lower.unicodeScalars)
        var start = 0
        var end = scalars.count
        while start < end && isAffixScalar(scalars[start]) { start += 1 }
        while end > start && isAffixScalar(scalars[end - 1]) { end -= 1 }
        return String(String.UnicodeScalarView(scalars[start..<end]))
    }

    private static func isAffixScalar(_ s: UnicodeScalar) -> Bool {
        guard s.isASCII else { return false }
        let v = s.value
        let isAlpha = (v >= 65 && v <= 90) || (v >= 97 && v <= 122)
        return !isAlpha
    }

    private static func deleet(_ s: String) -> String {
        String(s.map { c in
            switch c {
            case "@", "4": "a"
            case "3": "e"
            case "1", "!": "i"
            case "0": "o"
            case "$", "5": "s"
            case "7": "t"
            default: c
            }
        })
    }

    private static func keyboardAndSequencePenalty(_ lower: String) -> Double {
        let bytes = Array(lower.utf8)
        guard bytes.count >= 4 else { return 0 }
        var matched = Array(repeating: false, count: bytes.count)
        for row in keyboardRows {
            let rowBytes = Array(row.utf8)
            guard rowBytes.count >= 4 else { continue }
            for i in 0...(bytes.count - 4) {
                let slice = bytes[i..<(i + 4)]
                var found = false
                for j in 0...(rowBytes.count - 4) {
                    if rowBytes[j..<(j + 4)].elementsEqual(slice) {
                        found = true
                        break
                    }
                }
                if found {
                    for k in i..<(i + 4) { matched[k] = true }
                }
            }
        }
        let count = matched.filter { $0 }.count
        return count >= 4 ? Double(count - 2) * 0.75 : 0
    }

    private static func round1(_ v: Double) -> Double {
        (v * 10.0).rounded() / 10.0
    }
}

private extension String {
    func trimmingTrailingASCIIDigits() -> String {
        var scalars = Array(self.unicodeScalars)
        while let last = scalars.last, last.value >= 48 && last.value <= 57 {
            scalars.removeLast()
        }
        return String(String.UnicodeScalarView(scalars))
    }
}
