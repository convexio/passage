import Foundation

/// Errors thrown while parsing QR payloads, verifying cryptographic envelopes, or talking to a relay.
public enum RemoteTransferError: Error, LocalizedError, Equatable, Sendable {
    case invalidURL(String)
    case unsupportedVersion(UInt8)
    case invalidMode(UInt8)
    case invalidPayload(String)
    case fingerprintMismatch
    case cryptoFailure(String)
    case insecureRelayURL(String)
    case sessionNotFound
    case sessionAlreadyUsed
    case httpError(status: Int, message: String)
    case decodingFailure(String)

    public var errorDescription: String? {
        switch self {
        case .invalidURL(let msg):
            "Invalid terminal QR code: \(msg)"
        case .unsupportedVersion(let v):
            "Unsupported protocol version (\(v)). Update Passage to continue."
        case .invalidMode(let m):
            "Unknown transfer mode (0x\(String(m, radix: 16)))."
        case .invalidPayload(let msg):
            "Malformed terminal QR payload: \(msg)"
        case .fingerprintMismatch:
            "Public key verification failed. The relay returned a key that doesn't match the QR code."
        case .cryptoFailure(let msg):
            "Encryption error: \(msg)"
        case .insecureRelayURL(let url):
            "Refusing to connect to insecure relay URL: \(url)"
        case .sessionNotFound:
            "This terminal session has expired or does not exist. Run the command again."
        case .sessionAlreadyUsed:
            "This terminal session has already received a reply."
        case .httpError(let status, let msg):
            msg.isEmpty ? "Relay returned HTTP \(status)." : "Relay returned HTTP \(status): \(msg)"
        case .decodingFailure(let msg):
            "Unexpected response from relay: \(msg)"
        }
    }
}

/// Operation encoded in a remote transfer QR code.
public enum TransferMode: UInt8, Sendable, Equatable, Hashable {
    case ask = 0x01
    case pair = 0x02
}

/// Decoded binary QR payload carried exclusively in the URL `#fragment`.
public struct QRPayload: Sendable, Equatable, Hashable, Identifiable {
    public static let protocolVersion: UInt8 = 0x01
    public static let defaultRelayURL = "https://passage.convexio.de"
    public static let universalLinkPrefix = "https://passage.convexio.de/r#"
    public static let customSchemePrefix = "passage://r#"

    public static let fixedHeaderSize = 67
    public static let maxRelayURLLength = 512
    public static let maxQueryLength = 128
    public static let maxFieldLength = 64

    public static let flagHasRelay: UInt8 = 1 << 0
    public static let flagHasQuery: UInt8 = 1 << 1
    public static let flagWantOTP: UInt8 = 1 << 2
    public static let flagHasField: UInt8 = 1 << 3
    private static let knownFlagsMask: UInt8 = flagHasRelay | flagHasQuery | flagWantOTP | flagHasField

    public let version: UInt8
    public let mode: TransferMode
    /// Random 128-bit session ID (16 bytes).
    public let sid: Data
    /// `SHA256(pk_cli)` pinning the CLI's X-Wing public key (32 bytes).
    public let fp: Data
    /// Random 128-bit pre-shared key carried only in the QR fragment (16 bytes).
    public let psk: Data
    public let wantOTP: Bool
    public let relay: String?
    public let query: String?
    public let field: String?

    public var id: Data { sid }

    public init(
        version: UInt8 = QRPayload.protocolVersion,
        mode: TransferMode,
        sid: Data,
        fp: Data,
        psk: Data,
        wantOTP: Bool = false,
        relay: String? = nil,
        query: String? = nil,
        field: String? = nil
    ) {
        self.version = version
        self.mode = mode
        self.sid = sid
        self.fp = fp
        self.psk = psk
        self.wantOTP = wantOTP
        self.relay = relay
        self.query = query
        self.field = field
    }

    /// Effective relay base URL (defaults to `https://passage.convexio.de`).
    public var effectiveRelayURL: String {
        relay ?? Self.defaultRelayURL
    }

    /// Unpadded base64url-encoded session ID used in relay endpoint paths.
    public var sidBase64URL: String {
        RemoteBase64URL.encode(sid)
    }

    /// Flags byte for the binary wire layout.
    public var flags: UInt8 {
        var f: UInt8 = 0
        if relay != nil { f |= Self.flagHasRelay }
        if query != nil { f |= Self.flagHasQuery }
        if wantOTP { f |= Self.flagWantOTP }
        if field != nil { f |= Self.flagHasField }
        return f
    }

    /// Additional authenticated data bound to both `cli_meta` and the HPKE reply:
    /// `[version, mode] || sid[16] || fp[32]` (50 bytes).
    public var aad: Data {
        var out = Data(capacity: 50)
        out.append(version)
        out.append(mode.rawValue)
        out.append(sid)
        out.append(fp)
        return out
    }

    /// 6-character Crockford Base32 verification code (`XXX-XXX`).
    public var sas: String {
        RemoteCrypto.computeSAS(sid: sid, fingerprint: fp, psk: psk)
    }

    /// Returns true if `string` starts with a Passage remote transfer prefix.
    public static func isRemoteTransferURL(_ string: String) -> Bool {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.hasPrefix(universalLinkPrefix) || trimmed.hasPrefix(customSchemePrefix)
    }

    /// Parses either `https://passage.convexio.de/r#<b64u>` or `passage://r#<b64u>`.
    public static func parse(_ string: String) throws -> QRPayload {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        let fragment: Substring
        if trimmed.hasPrefix(universalLinkPrefix) {
            fragment = trimmed.dropFirst(universalLinkPrefix.count)
        } else if trimmed.hasPrefix(customSchemePrefix) {
            fragment = trimmed.dropFirst(customSchemePrefix.count)
        } else {
            throw RemoteTransferError.invalidURL(
                "URL must start with https://passage.convexio.de/r# or passage://r#"
            )
        }
        guard !fragment.isEmpty else {
            throw RemoteTransferError.invalidURL("empty URL fragment")
        }
        guard let binary = RemoteBase64URL.decode(String(fragment)) else {
            throw RemoteTransferError.invalidURL("invalid base64url fragment")
        }
        return try decodeBinary(binary)
    }

    /// Parses a `URL` delivered by Universal Links or the `passage://` custom URL scheme.
    public static func parse(url: URL) throws -> QRPayload {
        try parse(url.absoluteString)
    }

    /// Encodes the binary QR payload (67-byte fixed header + optional length-prefixed UTF-8 TLVs).
    public func encodeBinary() throws -> Data {
        guard version == Self.protocolVersion else {
            throw RemoteTransferError.unsupportedVersion(version)
        }
        guard sid.count == 16 else {
            throw RemoteTransferError.invalidPayload("sid must be 16 bytes")
        }
        guard fp.count == 32 else {
            throw RemoteTransferError.invalidPayload("fp must be 32 bytes")
        }
        guard psk.count == 16 else {
            throw RemoteTransferError.invalidPayload("psk must be 16 bytes")
        }
        if let relay {
            let count = relay.utf8.count
            guard count >= 1 && count <= Self.maxRelayURLLength else {
                throw RemoteTransferError.invalidPayload("relay URL length must be 1..=\(Self.maxRelayURLLength)")
            }
        }
        if let query, query.utf8.count > Self.maxQueryLength {
            throw RemoteTransferError.invalidPayload("query exceeds \(Self.maxQueryLength) bytes")
        }
        if let field, field.utf8.count > Self.maxFieldLength {
            throw RemoteTransferError.invalidPayload("field exceeds \(Self.maxFieldLength) bytes")
        }

        var out = Data(capacity: Self.fixedHeaderSize)
        out.append(version)
        out.append(mode.rawValue)
        out.append(sid)
        out.append(fp)
        out.append(psk)
        out.append(flags)

        if let relay { Self.writeTLVString(relay, into: &out) }
        if let query { Self.writeTLVString(query, into: &out) }
        if let field { Self.writeTLVString(field, into: &out) }
        return out
    }

    /// Formats the QR URL:
    /// - `https://passage.convexio.de/r#<b64u>` when using the default relay (`relay == nil`)
    /// - `passage://r#<b64u>` when using a custom relay override (`relay != nil`)
    public func toURL() throws -> String {
        let bin = try encodeBinary()
        let b64 = RemoteBase64URL.encode(bin)
        let prefix = relay != nil ? Self.customSchemePrefix : Self.universalLinkPrefix
        return prefix + b64
    }

    /// Decodes a binary QR payload.
    public static func decodeBinary(_ data: Data) throws -> QRPayload {
        let bytes = [UInt8](data)
        guard bytes.count >= fixedHeaderSize else {
            throw RemoteTransferError.invalidPayload("payload too short: \(bytes.count) < \(fixedHeaderSize)")
        }

        let version = bytes[0]
        guard version == protocolVersion else {
            throw RemoteTransferError.unsupportedVersion(version)
        }
        guard let mode = TransferMode(rawValue: bytes[1]) else {
            throw RemoteTransferError.invalidMode(bytes[1])
        }

        let sid = Data(bytes[2..<18])
        let fp = Data(bytes[18..<50])
        let psk = Data(bytes[50..<66])
        let flags = bytes[66]

        guard (flags & ~knownFlagsMask) == 0 else {
            throw RemoteTransferError.invalidPayload(
                "unknown reserved flag bits: 0x\(String(flags, radix: 16))"
            )
        }

        var offset = fixedHeaderSize

        let relay: String?
        if (flags & flagHasRelay) != 0 {
            let value = try readTLVString(bytes, offset: &offset, maxLength: maxRelayURLLength, name: "relay")
            guard !value.isEmpty else {
                throw RemoteTransferError.invalidPayload("empty relay URL")
            }
            relay = value
        } else {
            relay = nil
        }

        let query: String?
        if (flags & flagHasQuery) != 0 {
            query = try readTLVString(bytes, offset: &offset, maxLength: maxQueryLength, name: "query")
        } else {
            query = nil
        }

        let field: String?
        if (flags & flagHasField) != 0 {
            field = try readTLVString(bytes, offset: &offset, maxLength: maxFieldLength, name: "field")
        } else {
            field = nil
        }

        guard offset == bytes.count else {
            throw RemoteTransferError.invalidPayload("unexpected trailing bytes: \(bytes.count - offset)")
        }

        return QRPayload(
            version: version,
            mode: mode,
            sid: sid,
            fp: fp,
            psk: psk,
            wantOTP: (flags & flagWantOTP) != 0,
            relay: relay,
            query: query,
            field: field
        )
    }

    private static func writeTLVString(_ string: String, into out: inout Data) {
        let utf8 = [UInt8](string.utf8)
        let len = UInt16(utf8.count)
        out.append(UInt8(len >> 8))
        out.append(UInt8(len & 0xFF))
        out.append(contentsOf: utf8)
    }

    private static func readTLVString(
        _ bytes: [UInt8], offset: inout Int, maxLength: Int, name: String
    ) throws -> String {
        guard offset + 2 <= bytes.count else {
            throw RemoteTransferError.invalidPayload("truncated \(name) length")
        }
        let len = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
        offset += 2
        guard len <= maxLength else {
            throw RemoteTransferError.invalidPayload("\(name) length \(len) exceeds maximum \(maxLength)")
        }
        guard offset + len <= bytes.count else {
            throw RemoteTransferError.invalidPayload("truncated \(name) value")
        }
        let slice = bytes[offset..<(offset + len)]
        guard let string = String(bytes: slice, encoding: .utf8) else {
            throw RemoteTransferError.invalidPayload("\(name) is not valid UTF-8")
        }
        offset += len
        return string
    }
}
