import Foundation

/// Strict unpadded URL-safe Base64 (RFC 4648 §5) matching Rust `base64::URL_SAFE_NO_PAD`.
enum RemoteBase64URL {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)

    static func encode(_ data: Data) -> String {
        let bytes = [UInt8](data)
        var out: [UInt8] = []
        out.reserveCapacity((bytes.count * 4 + 2) / 3)

        var i = 0
        while i + 3 <= bytes.count {
            let n = (UInt32(bytes[i]) << 16) | (UInt32(bytes[i + 1]) << 8) | UInt32(bytes[i + 2])
            out.append(alphabet[Int((n >> 18) & 0x3F)])
            out.append(alphabet[Int((n >> 12) & 0x3F)])
            out.append(alphabet[Int((n >> 6) & 0x3F)])
            out.append(alphabet[Int(n & 0x3F)])
            i += 3
        }
        let rem = bytes.count - i
        if rem == 1 {
            let n = UInt32(bytes[i]) << 16
            out.append(alphabet[Int((n >> 18) & 0x3F)])
            out.append(alphabet[Int((n >> 12) & 0x3F)])
        } else if rem == 2 {
            let n = (UInt32(bytes[i]) << 16) | (UInt32(bytes[i + 1]) << 8)
            out.append(alphabet[Int((n >> 18) & 0x3F)])
            out.append(alphabet[Int((n >> 12) & 0x3F)])
            out.append(alphabet[Int((n >> 6) & 0x3F)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func decode(_ string: String) -> Data? {
        let chars = Array(string.utf8)
        let rem = chars.count % 4
        if rem == 1 { return nil }

        var out: [UInt8] = []
        out.reserveCapacity((chars.count * 3) / 4)

        var i = 0
        while i + 4 <= chars.count {
            guard let a = value(of: chars[i]),
                let b = value(of: chars[i + 1]),
                let c = value(of: chars[i + 2]),
                let d = value(of: chars[i + 3])
            else { return nil }
            let n = (UInt32(a) << 18) | (UInt32(b) << 12) | (UInt32(c) << 6) | UInt32(d)
            out.append(UInt8((n >> 16) & 0xFF))
            out.append(UInt8((n >> 8) & 0xFF))
            out.append(UInt8(n & 0xFF))
            i += 4
        }

        if rem == 2 {
            guard let a = value(of: chars[i]), let b = value(of: chars[i + 1]) else { return nil }
            if (b & 0x0F) != 0 { return nil }
            out.append((a << 2) | (b >> 4))
        } else if rem == 3 {
            guard let a = value(of: chars[i]), let b = value(of: chars[i + 1]), let c = value(of: chars[i + 2]) else {
                return nil
            }
            if (c & 0x03) != 0 { return nil }
            out.append((a << 2) | (b >> 4))
            out.append((b << 4) | (c >> 2))
        }

        return Data(out)
    }

    private static func value(of byte: UInt8) -> UInt8? {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"): byte - UInt8(ascii: "A")
        case UInt8(ascii: "a")...UInt8(ascii: "z"): byte - UInt8(ascii: "a") + 26
        case UInt8(ascii: "0")...UInt8(ascii: "9"): byte - UInt8(ascii: "0") + 52
        case UInt8(ascii: "-"): 62
        case UInt8(ascii: "_"): 63
        default: nil
        }
    }
}
