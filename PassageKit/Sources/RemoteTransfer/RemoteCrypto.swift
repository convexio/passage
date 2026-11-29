import CryptoKit
import Foundation

/// Cryptographic primitives for Passage Remote Transfer v1, matching Rust `passage-protocol`
/// byte-for-byte (X-Wing HPKE Mode PSK, HKDF-SHA256, ChaCha20-Poly1305, Crockford SAS).
public enum RemoteCrypto {
    public static let pskID = Data("passage-remote-v1".utf8)
    public static let xwingPublicKeySize = 1216
    public static let xwingEncapsulatedKeySize = 1120

    private static let replyInfoPrefix = Data("passage-remote-v1-reply".utf8)
    private static let metaKeyInfoPrefix = Data("passage-remote-v1-meta".utf8)
    private static let metaNonceInfoPrefix = Data("passage-remote-v1-meta-nonce".utf8)
    private static let writeTokenInfo = Data("passage-remote-v1-write-token".utf8)
    private static let sasPrefix = Data("passage-remote-v1-sas".utf8)
    private static let crockfordAlphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    /// HPKE suite_id for KEM=X-Wing (0x647a), KDF=HKDF-SHA256 (0x0001), AEAD=ChaCha20Poly1305 (0x0003).
    private static let hpkeSuiteID = Data("HPKE".utf8) + Data([0x64, 0x7a, 0x00, 0x01, 0x00, 0x03])
    private static let hpkeModePSK: UInt8 = 0x02

    /// Computes `fp = SHA256(pk_cli)` (32 bytes).
    public static func publicKeyFingerprint(_ pk: Data) -> Data {
        Data(SHA256.hash(data: pk))
    }

    /// Constant-time check that `SHA256(pk) == fingerprint`.
    public static func verifyPublicKey(_ pk: Data, fingerprint: Data) -> Bool {
        guard fingerprint.count == 32 else { return false }
        let actual = publicKeyFingerprint(pk)
        return constantTimeEqual(actual, fingerprint)
    }

    /// Computes the 6-character Crockford Base32 SAS formatted as `XXX-XXX`:
    /// `SHA256("passage-remote-v1-sas" || sid[16] || fp[32] || psk[16])`,
    /// taking the top 30 bits (MSB-first) as six 5-bit symbols.
    public static func computeSAS(sid: Data, fingerprint: Data, psk: Data) -> String {
        var hasher = SHA256()
        hasher.update(data: sasPrefix)
        hasher.update(data: sid)
        hasher.update(data: fingerprint)
        hasher.update(data: psk)
        let digest = Array(hasher.finalize())

        let top32 =
            (UInt32(digest[0]) << 24)
            | (UInt32(digest[1]) << 16)
            | (UInt32(digest[2]) << 8)
            | UInt32(digest[3])

        var out = ""
        out.reserveCapacity(7)
        for i in 0..<6 {
            if i == 3 { out.append("-") }
            let shift = 27 - i * 5
            let idx = Int((top32 >> shift) & 0x1F)
            out.append(crockfordAlphabet[idx])
        }
        return out
    }

    /// Derives `wtok = HKDF-SHA256(ikm: psk, salt: sid, info: "passage-remote-v1-write-token")[0..32]`.
    public static func writeToken(psk: Data, sid: Data) -> Data {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: psk),
            salt: sid,
            info: writeTokenInfo,
            outputByteCount: 32
        )
        return key.withUnsafeBytes { Data($0) }
    }

    /// Computes `SHA256(token)` (used for `wtok_hash` and `rtok_hash`).
    public static func tokenHash(_ token: Data) -> Data {
        Data(SHA256.hash(data: token))
    }

    /// Decrypts raw `cli_meta` ciphertext bytes with ChaCha20-Poly1305.
    public static func openCliMetaRaw(_ ciphertext: Data, qr: QRPayload) throws -> Data {
        guard ciphertext.count >= 16 else {
            throw RemoteTransferError.cryptoFailure("cli_meta ciphertext too short")
        }
        let (key, nonceData) = deriveMetaKeyAndNonce(qr: qr)
        do {
            let nonce = try ChaChaPoly.Nonce(data: nonceData)
            let ct = ciphertext.prefix(ciphertext.count - 16)
            let tag = ciphertext.suffix(16)
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
            return try ChaChaPoly.open(box, using: key, authenticating: qr.aad)
        } catch {
            throw RemoteTransferError.cryptoFailure("cli_meta decryption failed: \(error.localizedDescription)")
        }
    }

    /// Decrypts and JSON-decodes `CliMeta` from the `cli_meta` AEAD envelope.
    public static func openCliMeta(_ ciphertext: Data, qr: QRPayload) throws -> CliMeta {
        let plaintext = try openCliMetaRaw(ciphertext, qr: qr)
        do {
            return try JSONDecoder().decode(CliMeta.self, from: plaintext)
        } catch {
            throw RemoteTransferError.decodingFailure("cli_meta JSON: \(error.localizedDescription)")
        }
    }

    /// Encrypts raw `cli_meta` bytes with ChaCha20-Poly1305 (used for deterministic testing).
    public static func sealCliMetaRaw(_ plaintext: Data, qr: QRPayload) throws -> Data {
        let (key, nonceData) = deriveMetaKeyAndNonce(qr: qr)
        do {
            let nonce = try ChaChaPoly.Nonce(data: nonceData)
            let box = try ChaChaPoly.seal(plaintext, using: key, nonce: nonce, authenticating: qr.aad)
            return box.ciphertext + box.tag
        } catch {
            throw RemoteTransferError.cryptoFailure("cli_meta encryption failed: \(error.localizedDescription)")
        }
    }

    /// Seals a reply (App -> CLI) using HPKE Mode PSK (`0x02`) with X-Wing (`0x647a`),
    /// HKDF-SHA256, and ChaCha20-Poly1305. Verifies `SHA256(publicKey) == qr.fp` before sealing.
    /// Returns wire blob `enc[1120] || ciphertext`.
    public static func sealReply(_ plaintext: Data, publicKey: Data, qr: QRPayload) throws -> Data {
        guard verifyPublicKey(publicKey, fingerprint: qr.fp) else {
            throw RemoteTransferError.fingerprintMismatch
        }
        guard publicKey.count == xwingPublicKeySize else {
            throw RemoteTransferError.cryptoFailure("invalid X-Wing public key length: \(publicKey.count)")
        }
        do {
            let recipientKey = try XWingMLKEM768X25519.PublicKey(rawRepresentation: publicKey)
            let encap = try recipientKey.encapsulate()
            let sharedSecret = encap.sharedSecret.withUnsafeBytes { Data($0) }
            let info = replyInfo(sid: qr.sid, fp: qr.fp)
            let (key, nonce) = try hpkeKeySchedulePSK(
                sharedSecret: sharedSecret, info: info, psk: qr.psk, pskID: pskID
            )
            let box = try ChaChaPoly.seal(plaintext, using: key, nonce: nonce, authenticating: qr.aad)
            return encap.encapsulated + box.ciphertext + box.tag
        } catch let err as RemoteTransferError {
            throw err
        } catch {
            throw RemoteTransferError.cryptoFailure("HPKE seal failed: \(error.localizedDescription)")
        }
    }

    /// JSON-encodes and seals a typed reply (`AskReply` or `PairReply`) into the HPKE wire blob.
    public static func sealReplyJSON<T: Encodable>(_ reply: T, publicKey: Data, qr: QRPayload) throws -> Data {
        let json: Data
        do {
            json = try JSONEncoder().encode(reply)
        } catch {
            throw RemoteTransferError.cryptoFailure("JSON encoding failed: \(error.localizedDescription)")
        }
        return try sealReply(json, publicKey: publicKey, qr: qr)
    }

    /// Opens an HPKE Mode PSK wire blob (`enc[1120] || ciphertext`) using a 32-byte X-Wing seed.
    public static func openReply(_ wireBlob: Data, privateKeySeed: Data, qr: QRPayload) throws -> Data {
        guard wireBlob.count >= xwingEncapsulatedKeySize + 16 else {
            throw RemoteTransferError.cryptoFailure("reply ciphertext too short")
        }
        guard privateKeySeed.count == 32 else {
            throw RemoteTransferError.cryptoFailure("invalid X-Wing seed length: \(privateKeySeed.count)")
        }
        do {
            let privateKey = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: privateKeySeed, publicKey: nil)
            let enc = Data(wireBlob.prefix(xwingEncapsulatedKeySize))
            let ciphertextAndTag = Data(wireBlob.dropFirst(xwingEncapsulatedKeySize))
            let sharedSecret = try privateKey.decapsulate(enc).withUnsafeBytes { Data($0) }
            let info = replyInfo(sid: qr.sid, fp: qr.fp)
            let (key, nonce) = try hpkeKeySchedulePSK(
                sharedSecret: sharedSecret, info: info, psk: qr.psk, pskID: pskID
            )
            let ct = ciphertextAndTag.prefix(ciphertextAndTag.count - 16)
            let tag = ciphertextAndTag.suffix(16)
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
            return try ChaChaPoly.open(box, using: key, authenticating: qr.aad)
        } catch let err as RemoteTransferError {
            throw err
        } catch {
            throw RemoteTransferError.cryptoFailure("HPKE open failed: \(error.localizedDescription)")
        }
    }

    // MARK: Internals

    /// RFC 9180 §5.1.2 HPKE Mode PSK (0x02) KeySchedule for X-Wing + HKDF-SHA256 + ChaCha20-Poly1305.
    /// CryptoKit's `HPKE.Sender` restricts its PSK initializer to `HPKEDiffieHellmanPublicKey`,
    /// so we run the 20-line RFC 9180 schedule directly on top of `XWingMLKEM768X25519`'s `KEM` API.
    private static func hpkeKeySchedulePSK(
        sharedSecret: Data, info: Data, psk: Data, pskID: Data
    ) throws -> (SymmetricKey, ChaChaPoly.Nonce) {
        let pskIDHash = hpkeLabeledExtract(salt: Data(), label: "psk_id_hash", ikm: pskID)
        let infoHash = hpkeLabeledExtract(salt: Data(), label: "info_hash", ikm: info)
        var ksContext = Data(capacity: 1 + pskIDHash.count + infoHash.count)
        ksContext.append(hpkeModePSK)
        ksContext.append(pskIDHash)
        ksContext.append(infoHash)

        let secret = hpkeLabeledExtract(salt: sharedSecret, label: "secret", ikm: psk)
        let keyData = hpkeLabeledExpand(prk: secret, label: "key", info: ksContext, length: 32)
        let nonceData = hpkeLabeledExpand(prk: secret, label: "base_nonce", info: ksContext, length: 12)
        return (SymmetricKey(data: keyData), try ChaChaPoly.Nonce(data: nonceData))
    }

    private static func hpkeLabeledExtract(salt: Data, label: String, ikm: Data) -> Data {
        var labeled = Data("HPKE-v1".utf8)
        labeled.append(hpkeSuiteID)
        labeled.append(Data(label.utf8))
        labeled.append(ikm)
        return Data(HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: labeled), salt: salt))
    }

    private static func hpkeLabeledExpand(prk: Data, label: String, info: Data, length: Int) -> Data {
        var labeled = Data([UInt8(length >> 8), UInt8(length & 0xFF)])
        labeled.append(Data("HPKE-v1".utf8))
        labeled.append(hpkeSuiteID)
        labeled.append(Data(label.utf8))
        labeled.append(info)
        let key = HKDF<SHA256>.expand(
            pseudoRandomKey: SymmetricKey(data: prk), info: labeled, outputByteCount: length
        )
        return key.withUnsafeBytes { Data($0) }
    }

    private static func deriveMetaKeyAndNonce(qr: QRPayload) -> (SymmetricKey, Data) {
        var keyInfo = metaKeyInfoPrefix
        keyInfo.append(qr.fp)
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: qr.psk),
            salt: qr.sid,
            info: keyInfo,
            outputByteCount: 32
        )

        var nonceInfo = metaNonceInfoPrefix
        nonceInfo.append(qr.fp)
        let nonceKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: qr.psk),
            salt: qr.sid,
            info: nonceInfo,
            outputByteCount: 12
        )
        let nonceData = nonceKey.withUnsafeBytes { Data($0) }
        return (key, nonceData)
    }

    private static func replyInfo(sid: Data, fp: Data) -> Data {
        var info = Data(capacity: replyInfoPrefix.count + sid.count + fp.count)
        info.append(replyInfoPrefix)
        info.append(sid)
        info.append(fp)
        return info
    }

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        return zip(a, b).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }
}
