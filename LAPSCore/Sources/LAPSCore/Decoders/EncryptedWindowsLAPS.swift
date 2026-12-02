/*
===============================================================================
 LAPSLens | Core | EncryptedWindowsLAPS.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     Decrypts Windows LAPS encrypted passwords (msLAPS-EncryptedPassword):
     parses the blob (16-byte header + DPAPI-NG CMS EnvelopedData), builds
     the MS-GKDI GetKey request, and, given the group key envelope a domain
     controller returns for the signed-in tech, derives the KEK (SP800-108,
     DH / ECDH + SP800-56A), unwraps the content key and opens AES-256-GCM.
     Written from [MS-GKDI] and [MS-ADA2] 2.66, cross-checked against
     dpapi-ng (MIT, Jordan Borean), impacket and xpn's "LAPSv2
     Internals"; the public-key KEK step was found by G. Tworek and
     M. Grzegorzewski (via dpapi-ng). See docs/credits.md. No networking.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file.
                        claude
===============================================================================
*/

import BigInt
import Crypto
import Foundation

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ----------------------- //
// | The encrypted value | //
// ----------------------- //
// msLAPS-EncryptedPassword: a 16-byte header (update time, length, flags),  //
// then a DPAPI-NG CMS EnvelopedData whose ciphertext follows the DER.       //
// Parsing, the GetKey request it needs, and decryption once the DC's key is //
// in hand.                                                                  //
/// A parsed `msLAPS-EncryptedPassword` value.
public struct EncryptedLAPSBlob: Sendable {
    /// When the device set this password (from the attribute's header).
    public let updateTime: Date?
    public let keyIdentifier: GKDIKeyIdentifier
    /// The group allowed to decrypt (the GPO's ADPasswordEncryptionPrincipal).
    public let protectionSID: String
    let wrappedKey: [UInt8]
    let nonce: [UInt8]
    let ciphertext: [UInt8]

    /// `raw` is the attribute's bytes, or the same bytes as base64 text (pasted).
    public init(_ raw: Data) throws {
        var bytes = [UInt8](raw)
        if let text = String(data: raw, encoding: .utf8),
           let decoded = Data(base64Encoded: text, options: .ignoreUnknownCharacters) {
            bytes = [UInt8](decoded)
        }
        var header = LittleEndianReader(bytes)
        let low = try header.u32(), high = try header.u32(), length = Int(try header.u32())
        _ = try header.u32() // flags
        guard bytes.count >= 16 + length else { throw malformed("The encrypted value is truncated.") }
        try self.init(dpapiNG: Array(bytes[16..<16 + length]),
                      updateTime: WindowsFileTime.date(from: UInt64(high) << 32 | UInt64(low)))
    }

    /// The DPAPI-NG part alone (CMS EnvelopedData with a KEK recipient).
    init(dpapiNG blob: [UInt8], updateTime: Date?) throws {
        self.updateTime = updateTime
        var outer = DERReader(blob)
        var contentInfo = DERReader(try outer.read(0x30))
        let detachedContent = Array(blob[outer.index...]) // LAPS puts the ciphertext after the DER
        guard try contentInfo.read(0x06) == OID.envelopedData else { throw malformed("Not a CMS EnvelopedData.") }
        var explicit = DERReader(try contentInfo.read(0xA0))
        var envelope = DERReader(try explicit.read(0x30))
        guard try envelope.read(0x02) == [2] else { throw malformed("Unexpected EnvelopedData version.") }
        if envelope.peekTag == 0xA0 { _ = try envelope.read(0xA0) } // originatorInfo
        var recipients = DERReader(try envelope.read(0x31))
        var recipient = DERReader(try recipients.read(0xA2)) // [2] KEKRecipientInfo
        guard recipients.atEnd, try recipient.read(0x02) == [4] else { throw malformed("Expected one KEK recipient.") }

        var kekID = DERReader(try recipient.read(0x30))
        keyIdentifier = try GKDIKeyIdentifier(try kekID.read(0x04))
        if kekID.peekTag == 0x18 { _ = try kekID.read(0x18) } // date
        var other = DERReader(try kekID.read(0x30))
        guard try other.read(0x06) == OID.microsoftSoftware else { throw malformed("Not a DPAPI-NG key identifier.") }
        var descriptor = DERReader(try other.read(0x30))
        guard try descriptor.read(0x06) == OID.sidDescriptor else {
            throw LAPSDecodeError.unsupported(.windowsLAPSEncrypted, reason: "Only SID protection descriptors are supported.")
        }
        var l1 = DERReader(try descriptor.read(0x30))
        var l2 = DERReader(try l1.read(0x30))
        var pair = DERReader(try l2.read(0x30))
        guard try String(decoding: pair.read(0x0C), as: UTF8.self) == "SID" else { throw malformed("Unexpected protection descriptor.") }
        protectionSID = try String(decoding: pair.read(0x0C), as: UTF8.self)

        var keyAlgorithm = DERReader(try recipient.read(0x30))
        guard try keyAlgorithm.read(0x06) == OID.aes256Wrap else {
            throw LAPSDecodeError.unsupported(.windowsLAPSEncrypted, reason: "Unknown key-wrap algorithm.")
        }
        wrappedKey = try recipient.read(0x04)

        var contentInfoEncrypted = DERReader(try envelope.read(0x30))
        _ = try contentInfoEncrypted.read(0x06) // id-data
        var contentAlgorithm = DERReader(try contentInfoEncrypted.read(0x30))
        guard try contentAlgorithm.read(0x06) == OID.aes256GCM else {
            throw LAPSDecodeError.unsupported(.windowsLAPSEncrypted, reason: "Unknown content encryption algorithm.")
        }
        var gcm = DERReader(try contentAlgorithm.read(0x30))
        nonce = try gcm.read(0x04)
        if contentInfoEncrypted.peekTag == 0x80 {
            ciphertext = try contentInfoEncrypted.read(0x80)
        } else {
            ciphertext = detachedContent
        }
        guard nonce.count == 12, ciphertext.count >= 16 else { throw malformed("Bad AES-GCM parameters.") }
    }

    /// Security descriptor for GetKey: owner/group SYSTEM, DACL allowing the
    /// protection SID (mask 3) and Everyone (mask 2), as Windows builds it.
    public var targetSecurityDescriptor: Data {
        get throws { Data(try GKDI.securityDescriptor(for: protectionSID)) }
    }

    /// NDR stub for MS-GKDI GetKey (opnum 0) asking for this blob's key.
    public var getKeyRequest: Data {
        get throws {
            Data(GKDI.getKeyRequest(targetSD: try GKDI.securityDescriptor(for: protectionSID),
                                    rootKeyID: keyIdentifier.rootKeyID,
                                    l0: keyIdentifier.l0, l1: keyIdentifier.l1, l2: keyIdentifier.l2))
        }
    }

    /// Decrypts with the group key envelope the domain controller returned.
    public func decrypt(with key: GroupKeyEnvelope) throws -> Data {
        let kek = SymmetricKey(data: try key.kek(for: keyIdentifier))
        let contentKey: SymmetricKey
        do {
            contentKey = try AES.KeyWrap.unwrap(wrappedKey, using: kek)
        } catch {
            throw malformed("The domain controller's key doesn't unlock this password.")
        }
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                            ciphertext: Array(ciphertext.dropLast(16)),
                                            tag: Array(ciphertext.suffix(16)))
            return try AES.GCM.open(box, using: contentKey)
        } catch {
            throw malformed("The encrypted password failed its integrity check.")
        }
    }

    /// Decrypts and decodes the `{"n","t","p"}` JSON inside.
    public func credential(with key: GroupKeyEnvelope) throws -> LAPSCredential {
        try Self.credential(fromPlaintext: [UInt8](try decrypt(with: key)))
    }

    /// The plaintext is UTF-16LE JSON with a trailing NUL.
    static func credential(fromPlaintext plaintext: [UInt8]) throws -> LAPSCredential {
        var units = stride(from: 0, to: plaintext.count - 1, by: 2).map {
            UInt16(plaintext[$0]) | UInt16(plaintext[$0 + 1]) << 8
        }
        while units.last == 0 { units.removeLast() }
        var credential = try WindowsLAPSJSONDecoder.decode(Data(String(decoding: units, as: UTF16.self).utf8))
        credential.format = .windowsLAPSEncrypted
        return credential
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ---------------------- //
// | MS-GKDI structures | //
// ---------------------- //
// The key identifier inside the blob, and the group key envelope a domain   //
// controller returns ([MS-GKDI] 2.2.4), with the key derivation from one to //
// the other.                                                                //
/// The key identifier inside a DPAPI-NG blob (which root key / L0-L1-L2
/// key encrypted it, and for public-key blobs the encryptor's public key).
public struct GKDIKeyIdentifier: Sendable, Equatable {
    public let flags: UInt32
    public let l0: Int32, l1: Int32, l2: Int32
    /// 16 bytes in GUID wire order.
    public let rootKeyID: [UInt8]
    let keyInfo: [UInt8]
    public let domainName: String
    public let forestName: String
    var isPublicKey: Bool { flags & 1 != 0 }

    /// Parses a key identifier ([MS-GKDI] 2.2.4 layout).
    init(_ bytes: [UInt8]) throws {
        var r = LittleEndianReader(bytes)
        _ = try r.u32() // version
        guard try r.bytes(4) == GKDI.magic else { throw malformed("Bad key identifier.") }
        flags = try r.u32()
        l0 = try r.i32(); l1 = try r.i32(); l2 = try r.i32()
        rootKeyID = try r.bytes(16)
        let infoLength = Int(try r.u32()), domainLength = Int(try r.u32()), forestLength = Int(try r.u32())
        keyInfo = try r.bytes(infoLength)
        domainName = utf16String(try r.bytes(domainLength))
        forestName = utf16String(try r.bytes(forestLength))
    }
}

/// [MS-GKDI] 2.2.4 Group Key Envelope: what GetKey returns. Holds seed keys
/// only when the caller is an authorized decryptor.
public struct GroupKeyEnvelope: Sendable {
    var flags: UInt32
    var l0: Int32, l1: Int32, l2: Int32
    var rootKeyID: [UInt8]
    var kdfAlgorithm: String
    var kdfParameters: [UInt8]
    var secretAlgorithm: String
    var secretParameters: [UInt8]
    var privateKeyLength: UInt32
    var publicKeyLength: UInt32
    var l1Key: [UInt8]
    var l2Key: [UInt8]

    /// Only the public key came back: the DC decided this user may encrypt, not decrypt.
    var isPublicKey: Bool { flags & 1 != 0 }

    /// Derives the KEK for a blob's key identifier ([MS-GKDI] 3.1.4.1.2 / 3.1.4.1.3).
    func kek(for id: GKDIKeyIdentifier) throws -> [UInt8] {
        guard !isPublicKey else {
            throw LAPSDecodeError.unsupported(.windowsLAPSEncrypted, reason:
                "You're not an authorized decryptor for this password. Ask your AD admins to add you to the group in the LAPS policy's ADPasswordEncryptionPrincipal.")
        }
        // Indexes come from the DC and the blob: bound them so the key walk always ends.
        guard rootKeyID == id.rootKeyID, l0 == id.l0,
              (0...31).contains(l1), (0...31).contains(l2),
              (0...31).contains(id.l1), (0...31).contains(id.l2),
              l1 > id.l1 || (l1 == id.l1 && l2 >= id.l2) else {
            throw malformed("The domain controller returned a key for a different period.")
        }
        guard kdfAlgorithm == "SP800_108_CTR_HMAC" else {
            throw LAPSDecodeError.unsupported(.windowsLAPSEncrypted, reason: "Unknown KDF \(kdfAlgorithm).")
        }
        let hash = try KDSHash(parameters: kdfParameters)
        let seed = derivedL2Key(hash, l1: id.l1, l2: id.l2)
        guard id.isPublicKey else { return GKDI.kdf(hash, seed, GKDI.label, id.keyInfo, 32) }

        let curveBits = ["ECDH_P256": 256, "ECDH_P384": 384, "ECDH_P521": 521]
        let validLength = curveBits[secretAlgorithm].map { $0 == Int(privateKeyLength) }
            ?? (secretAlgorithm == "DH" && (1...8192).contains(Int(privateKeyLength)))
        guard validLength else { throw malformed("Bad private key length for \(secretAlgorithm).") }
        let privateKey = GKDI.kdf(hash, seed, GKDI.label, utf16z(secretAlgorithm), (Int(privateKeyLength) + 7) / 8)
        let (shared, secretHash) = try GKDI.agree(secretAlgorithm, privateKey: privateKey, peer: id.keyInfo)
        // SP800-56A concat KDF as BCryptDeriveKey does it (undocumented; per dpapi-ng).
        let publicContext = utf16z("KDS public key")
        let secret = GKDI.concatKDF(secretHash, shared, otherInfo: utf16z("SHA512") + publicContext + GKDI.label)
        return GKDI.kdf(hash, secret, GKDI.label, publicContext, 32)
    }

    /// Walks the L1/L2 key tree down from what the DC returned to the blob's L1/L2.
    func derivedL2Key(_ hash: KDSHash, l1 requestL1: Int32, l2 requestL2: Int32) -> [UInt8] {
        var l1 = self.l1, l1Key = self.l1Key, l2 = self.l2, l2Key = self.l2Key
        var reseed = l2 == 31 || l1 != requestL1
        // With L2 != 31 the envelope's L1 key is for L1 - 1 ([MS-GKDI] 2.2.4).
        if l2 != 31, l1 != requestL1 { l1 -= 1 }
        while l1 != requestL1 {
            reseed = true
            l1 -= 1
            l1Key = GKDI.kdf(hash, l1Key, GKDI.label, GKDI.context(rootKeyID, l0, l1, -1), 64)
        }
        if reseed {
            l2 = 31
            l2Key = GKDI.kdf(hash, l1Key, GKDI.label, GKDI.context(rootKeyID, l0, l1, l2), 64)
        }
        while l2 != requestL2 {
            l2 -= 1
            l2Key = GKDI.kdf(hash, l2Key, GKDI.label, GKDI.context(rootKeyID, l0, l1, l2), 64)
        }
        return l2Key
    }
}

/// Building envelopes from bytes.
extension GroupKeyEnvelope {
    /// From the stub of a GetKey response; a failing HRESULT becomes an error.
    public init(getKeyResponse stub: Data) throws {
        self = try GKDI.groupKey(fromGetKeyResponse: [UInt8](stub))
    }

    /// Parses [MS-GKDI] 2.2.4 bytes.
    public init(_ data: Data) throws {
        var r = LittleEndianReader([UInt8](data))
        _ = try r.u32() // version
        guard try r.bytes(4) == GKDI.magic else { throw malformed("Bad group key envelope.") }
        flags = try r.u32()
        l0 = try r.i32(); l1 = try r.i32(); l2 = try r.i32()
        rootKeyID = try r.bytes(16)
        let lengths = try (0..<10).map { _ in Int(try r.u32()) }
        privateKeyLength = UInt32(lengths[4]); publicKeyLength = UInt32(lengths[5])
        kdfAlgorithm = utf16String(try r.bytes(lengths[0]))
        kdfParameters = try r.bytes(lengths[1])
        secretAlgorithm = utf16String(try r.bytes(lengths[2]))
        secretParameters = try r.bytes(lengths[3])
        _ = try r.bytes(lengths[8]) // domain
        _ = try r.bytes(lengths[9]) // forest
        l1Key = try r.bytes(lengths[6])
        l2Key = try r.bytes(lengths[7])
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------------ //
// | Crypto and NDR | //
// ------------------ //
// The KDFs, key agreement, the target security descriptor and GetKey's NDR  //
// stub. Every algorithm is in [MS-GKDI] except the SP800-56A step, found by //
// others (see docs/credits.md).                                             //
/// The hash a root key's KDF parameters name.
enum KDSHash {
    case sha1, sha256, sha384, sha512

    /// [MS-GKDI] 2.2.1 KDF parameters: magic, hash name length, UTF-16 name.
    init(parameters p: [UInt8]) throws {
        guard p.count >= 16, p[0..<8] == [0, 0, 0, 0, 1, 0, 0, 0] else { throw malformed("Bad KDF parameters.") }
        switch utf16String(Array(p[16...])) {
        case "SHA1": self = .sha1
        case "SHA256": self = .sha256
        case "SHA384": self = .sha384
        case "SHA512": self = .sha512
        case let other: throw LAPSDecodeError.unsupported(.windowsLAPSEncrypted, reason: "Unknown KDF hash \(other).")
        }
    }

    /// HMAC with this hash.
    func hmac(key: [UInt8], data: [UInt8]) -> [UInt8] {
        let key = SymmetricKey(data: key)
        switch self {
        case .sha1: return Array(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: key))
        case .sha256: return Array(HMAC<SHA256>.authenticationCode(for: data, using: key))
        case .sha384: return Array(HMAC<SHA384>.authenticationCode(for: data, using: key))
        case .sha512: return Array(HMAC<SHA512>.authenticationCode(for: data, using: key))
        }
    }

    /// A digest with this hash.
    func hash(_ data: [UInt8]) -> [UInt8] {
        switch self {
        case .sha1: return Array(Insecure.SHA1.hash(data: data))
        case .sha256: return Array(SHA256.hash(data: data))
        case .sha384: return Array(SHA384.hash(data: data))
        case .sha512: return Array(SHA512.hash(data: data))
        }
    }
}

/// MS-GKDI constants and algorithms.
enum GKDI {
    static let magic: [UInt8] = Array("KDSK".utf8)
    static let label = utf16z("KDS service")

    /// NIST SP800-108 counter mode with HMAC: HMAC(K, i || label || 0x00 || context || L).
    static func kdf(_ hash: KDSHash, _ secret: [UInt8], _ label: [UInt8], _ context: [UInt8], _ length: Int) -> [UInt8] {
        let fixed = label + [0] + context + bigEndian32(UInt32(length * 8))
        var out: [UInt8] = [], counter: UInt32 = 1
        while out.count < length {
            out += hash.hmac(key: secret, data: bigEndian32(counter) + fixed)
            counter += 1
        }
        return Array(out.prefix(length))
    }

    /// NIST SP800-56A concat KDF, one digest of output.
    static func concatKDF(_ hash: KDSHash, _ shared: [UInt8], otherInfo: [UInt8]) -> [UInt8] {
        hash.hash(bigEndian32(1) + shared + otherInfo)
    }

    /// KDF context for a key in the tree: root key ID, then L0, L1, L2 (little-endian).
    static func context(_ rootKeyID: [UInt8], _ l0: Int32, _ l1: Int32, _ l2: Int32) -> [UInt8] {
        rootKeyID + littleEndian32(l0) + littleEndian32(l1) + littleEndian32(l2)
    }

    /// Shared secret with the encryptor's public key, and the hash for the concat KDF.
    static func agree(_ algorithm: String, privateKey: [UInt8], peer: [UInt8]) throws -> ([UInt8], KDSHash) {
        var r = LittleEndianReader(peer)
        if algorithm == "DH" {
            // [MS-GKDI] 2.2.3.1: "DHPB", key length, p, g, y (big-endian).
            guard try r.bytes(4) == Array("DHPB".utf8) else { throw malformed("Bad DH public key.") }
            let length = Int(try r.u32())
            guard (1...1024).contains(length) else { throw malformed("Bad DH key length.") }
            let p = BigUInt(Data(try r.bytes(length)))
            _ = try r.bytes(length) // g
            let y = BigUInt(Data(try r.bytes(length)))
            // p first: p - 1 would trap on a zero modulus.
            guard p > 3, y > 1, y < p - 1 else { throw malformed("Bad DH public key.") }
            let shared = [UInt8](y.power(BigUInt(Data(privateKey)), modulus: p).serialize())
            return ([UInt8](repeating: 0, count: length - shared.count) + shared, .sha256)
        }
        // [MS-GKDI] 2.2.3.2: curve magic "ECK1/3/5", length, x, y.
        let curve = try r.bytes(4)
        let length = Int(try r.u32())
        let x = try r.bytes(length), y = try r.bytes(length)
        let point = [0x04] + x + y
        do {
            switch (algorithm, curve) {
            case ("ECDH_P256", Array("ECK1".utf8)):
                let shared = try P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
                    .sharedSecretFromKeyAgreement(with: .init(x963Representation: point))
                return (shared.withUnsafeBytes { Array($0) }, .sha256)
            case ("ECDH_P384", Array("ECK3".utf8)):
                let shared = try P384.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
                    .sharedSecretFromKeyAgreement(with: .init(x963Representation: point))
                return (shared.withUnsafeBytes { Array($0) }, .sha384)
            case ("ECDH_P521", Array("ECK5".utf8)):
                let shared = try P521.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
                    .sharedSecretFromKeyAgreement(with: .init(x963Representation: point))
                return (shared.withUnsafeBytes { Array($0) }, .sha512)
            default:
                break
            }
        } catch {
            throw malformed("Bad ECDH key.")
        }
        throw LAPSDecodeError.unsupported(.windowsLAPSEncrypted, reason: "Unknown key agreement \(algorithm).")
    }

    /// Self-relative security descriptor naming the protection SID (as dpapi-ng / Windows build it).
    static func securityDescriptor(for sid: String) throws -> [UInt8] {
        let system = try sidBytes("S-1-5-18")
        let aces = try ace(sid, mask: 3) + ace("S-1-1-0", mask: 2)
        var dacl: [UInt8] = [2, 0] + littleEndian16(UInt16(8 + aces.count))
        dacl += littleEndian16(2) + [0, 0] + aces
        let ownerOffset = UInt32(20 + dacl.count), groupOffset = ownerOffset + UInt32(system.count)
        var sd: [UInt8] = [1, 0] + littleEndian16(0x8004)                // self-relative, DACL present
        sd += littleEndian32(ownerOffset) + littleEndian32(groupOffset)
        sd += littleEndian32(UInt32(0)) + littleEndian32(UInt32(20))     // no SACL; DACL right after the header
        return sd + dacl + system + system
    }

    /// An ACCESS_ALLOWED ACE for `sid`.
    static func ace(_ sid: String, mask: UInt32) throws -> [UInt8] {
        let bytes = try sidBytes(sid)
        let header: [UInt8] = [0, 0] + littleEndian16(UInt16(8 + bytes.count))
        return header + littleEndian32(mask) + bytes
    }

    /// A SID string (S-1-5-21-…) in binary: revision, count, 48-bit authority, sub-authorities.
    static func sidBytes(_ sid: String) throws -> [UInt8] {
        let parts = sid.split(separator: "-")
        guard parts.count >= 4, parts.count <= 18, parts[0] == "S",
              let revision = UInt8(parts[1]), let authority = UInt64(parts[2]), authority < 1 << 48 else {
            throw malformed("Bad SID \(sid).")
        }
        let subAuthorities = try parts.dropFirst(3).map {
            guard let value = UInt32($0) else { throw malformed("Bad SID \(sid).") }
            return littleEndian32(value)
        }
        var bytes: [UInt8] = [revision, UInt8(subAuthorities.count)]
        bytes += bigEndian64(authority).suffix(6)
        return bytes + subAuthorities.flatMap { $0 }
    }

    /// [MS-GKDI] 3.1.4.1 GetKey request stub (NDR, as Windows and dpapi-ng send it).
    static func getKeyRequest(targetSD: [UInt8], rootKeyID: [UInt8]?, l0: Int32, l1: Int32, l2: Int32) -> [UInt8] {
        let length = littleEndian64(UInt64(targetSD.count))
        let padding = [UInt8](repeating: 0, count: (8 - targetSD.count % 8) % 8)
        let root: [UInt8] = rootKeyID.map { [0, 0, 2, 0, 0, 0, 0, 0] + $0 } ?? [UInt8](repeating: 0, count: 8)
        var stub: [UInt8] = length + length
        stub += targetSD + padding + root
        return stub + littleEndian32(l0) + littleEndian32(l1) + littleEndian32(l2)
    }

    /// GetKey response stub → envelope, or the HRESULT as an error.
    static func groupKey(fromGetKeyResponse stub: [UInt8]) throws -> GroupKeyEnvelope {
        guard stub.count >= 4 else { throw malformed("Empty GetKey response.") }
        var tail = LittleEndianReader(Array(stub.suffix(4)))
        let hresult = try tail.u32()
        switch hresult {
        case 0: break
        case 0x8007_0005:
            throw LAPSDecodeError.unsupported(.windowsLAPSEncrypted, reason:
                "The domain controller refused the key (access denied). You may not be an authorized decryptor.")
        default:
            throw malformed(String(format: "GetKey failed 0x%08X.", hresult))
        }
        var head = LittleEndianReader(stub)
        let length = Int(try head.u32())
        guard stub.count >= 24 + length + 4 else { throw malformed("Truncated GetKey response.") }
        return try GroupKeyEnvelope(Data(stub[24..<24 + length]))
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ---------------------------- //
// | Readers and byte helpers | //
// ---------------------------- //
// Bounds-checked readers for DER and little-endian structures (both throw   //
// on truncated input from the DC or the blob), and the byte-order helpers   //
// the rest of LAPSCore uses.                                                //
/// DER content bytes of the OIDs we check.
enum OID {
    static let envelopedData: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03] // 1.2.840.113549.1.7.3
    static let microsoftSoftware: [UInt8] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x4A, 0x01] // 1.3.6.1.4.1.311.74.1
    static let sidDescriptor = microsoftSoftware + [0x01] // .1
    static let aes256Wrap: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2D] // 2.16.840.1.101.3.4.1.45
    static let aes256GCM: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2E] // .46
}

/// Minimal DER reader: one TLV at a time, definite lengths only.
struct DERReader {
    let bytes: [UInt8]
    var index = 0
    /// A reader positioned at the first byte.
    init(_ bytes: [UInt8]) { self.bytes = bytes }
    var atEnd: Bool { index >= bytes.count }
    var peekTag: UInt8? { atEnd ? nil : bytes[index] }

    /// The content of the next TLV, which must have `tag`.
    mutating func read(_ tag: UInt8) throws -> [UInt8] {
        guard index + 2 <= bytes.count, bytes[index] == tag else { throw malformed("Unexpected structure in the encrypted value.") }
        var length = Int(bytes[index + 1]), start = index + 2
        if length & 0x80 != 0 {
            let count = length & 0x7F
            guard (1...4).contains(count), start + count <= bytes.count else { throw malformed("Bad DER length.") }
            length = bytes[start..<start + count].reduce(0) { $0 << 8 | Int($1) }
            start += count
        }
        guard start + length <= bytes.count else { throw malformed("Truncated DER value.") }
        index = start + length
        return Array(bytes[start..<index])
    }
}

/// Reads little-endian fields in order; throws on truncated input.
struct LittleEndianReader {
    let storage: [UInt8]
    var index = 0
    /// A reader positioned at the first byte.
    init(_ bytes: [UInt8]) { storage = bytes }

    /// The next `count` bytes.
    mutating func bytes(_ count: Int) throws -> [UInt8] {
        guard count >= 0, index + count <= storage.count else { throw malformed("Truncated encrypted-password structure.") }
        defer { index += count }
        return Array(storage[index..<index + count])
    }
    /// The next unsigned 32-bit value.
    mutating func u32() throws -> UInt32 {
        try bytes(4).reversed().reduce(0) { $0 << 8 | UInt32($1) }
    }
    /// The next signed 32-bit value.
    mutating func i32() throws -> Int32 { Int32(bitPattern: try u32()) }
}

/// An error for a value that isn't valid encrypted Windows LAPS.
private func malformed(_ reason: String) -> LAPSDecodeError { .malformed(.windowsLAPSEncrypted, reason: reason) }
/// `string` as NUL-terminated UTF-16LE, the way MS-GKDI labels are spelled.
func utf16z(_ string: String) -> [UInt8] { (string + "\0").utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] } }
/// UTF-16LE bytes as a string, trailing NULs dropped.
private func utf16String(_ bytes: [UInt8]) -> String {
    var units = stride(from: 0, to: bytes.count - 1, by: 2).map { UInt16(bytes[$0]) | UInt16(bytes[$0 + 1]) << 8 }
    while units.last == 0 { units.removeLast() }
    return String(decoding: units, as: UTF16.self)
}
/// Byte-order helpers.
func bigEndian32(_ value: UInt32) -> [UInt8] { withUnsafeBytes(of: value.bigEndian, Array.init) }
private func bigEndian64(_ value: UInt64) -> [UInt8] { withUnsafeBytes(of: value.bigEndian, Array.init) }
func littleEndian16(_ value: UInt16) -> [UInt8] { withUnsafeBytes(of: value.littleEndian, Array.init) }
func littleEndian32(_ value: UInt32) -> [UInt8] { withUnsafeBytes(of: value.littleEndian, Array.init) }
func littleEndian32(_ value: Int32) -> [UInt8] { littleEndian32(UInt32(bitPattern: value)) }
