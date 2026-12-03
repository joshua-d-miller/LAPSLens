/*
===============================================================================
 LAPSLens | Tests | EncryptedWindowsLAPSTests.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     Decrypts DPAPI-NG blobs made on Windows (Spec/vectors/
     windows-laps-encrypted.json, from dpapi-ng) for every KDF hash and
     key type: symmetric, DH, ECDH P-256 and P-384. The test plays the
     domain controller: it derives the group key envelope GetKey would
     return from the vector's KDS root key, then the app's own code path
     decrypts. Also: the LAPS header, detection, plaintext JSON, GetKey NDR
     and the refusal paths.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file.
                        claude
===============================================================================
*/

import Foundation
import XCTest
@testable import LAPSCore

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// -------------------------- //
// | Encrypted Windows LAPS | //
// -------------------------- //
// Windows-made blobs decrypt with the key a DC would return (derived here   //
// from their root keys), plus the header, detection, plaintext, GetKey NDR  //
// and refusals.                                                             //
final class EncryptedWindowsLAPSTests: XCTestCase {

    /// Spec/vectors/windows-laps-encrypted.json.
    private struct VectorFile: Decodable { let vectors: [Vector] }
    /// One blob, its KDS root key, and the expected plaintext.
    private struct Vector: Decodable {
        /// A KDS root key as Get-KdsRootKey reports it.
        struct RootKey: Decodable {
            let KdfAlgorithm: String, KdfParameters: String
            let SecretAgreementAlgorithm: String, SecretAgreementParameters: String
            let PrivateKeyLength: UInt32, PublicKeyLength: UInt32, RootKeyData: String
        }
        let name: String, rootKey: RootKey, dpapiNGBlob: String, plaintext: String
    }

    private static let vectors: [Vector] = {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Spec/vectors/windows-laps-encrypted.json")
        // swiftlint:disable:next force_try
        return try! JSONDecoder().decode(VectorFile.self, from: Data(contentsOf: url)).vectors
    }()

    /// What a DC's GetKey returns to an authorized decryptor: the L1 seed for
    /// (L0, 31) of this target SD ([MS-GKDI] 3.1.4.1.1), as dpapi-ng's cache does.
    private func groupKey(for blob: EncryptedLAPSBlob, rootKey rk: Vector.RootKey) throws -> GroupKeyEnvelope {
        let hash = try KDSHash(parameters: hex(rk.KdfParameters))
        let id = blob.keyIdentifier
        let l0Seed = GKDI.kdf(hash, hex(rk.RootKeyData), GKDI.label, GKDI.context(id.rootKeyID, id.l0, -1, -1), 64)
        let sd = try GKDI.securityDescriptor(for: blob.protectionSID)
        let l1Seed = GKDI.kdf(hash, l0Seed, GKDI.label, GKDI.context(id.rootKeyID, id.l0, 31, -1) + sd, 64)
        return GroupKeyEnvelope(flags: 2, l0: id.l0, l1: 31, l2: 31, rootKeyID: id.rootKeyID,
                                kdfAlgorithm: rk.KdfAlgorithm, kdfParameters: hex(rk.KdfParameters),
                                secretAlgorithm: rk.SecretAgreementAlgorithm,
                                secretParameters: hex(rk.SecretAgreementParameters),
                                privateKeyLength: rk.PrivateKeyLength, publicKeyLength: rk.PublicKeyLength,
                                l1Key: l1Seed, l2Key: [])
    }

    func testDecryptsEveryWindowsVector() throws {
        XCTAssertEqual(Self.vectors.count, 16)
        for vector in Self.vectors {
            let blob = try EncryptedLAPSBlob(dpapiNG: hex(vector.dpapiNGBlob), updateTime: nil)
            XCTAssertTrue(blob.protectionSID.hasPrefix("S-1-"), "\(vector.name): \(blob.protectionSID)")
            let plaintext = try blob.decrypt(with: groupKey(for: blob, rootKey: vector.rootKey))
            XCTAssertEqual([UInt8](plaintext), hex(vector.plaintext), vector.name)
        }
    }

    func testKeyFromALaterL2StillDecrypts() throws {
        // A DC usually returns its current key, later than the blob's: walk down to it.
        let vector = try XCTUnwrap(Self.vectors.first { $0.name == "kdf_sha512_dh" })
        let blob = try EncryptedLAPSBlob(dpapiNG: hex(vector.dpapiNGBlob), updateTime: nil)
        try XCTSkipIf(blob.keyIdentifier.l2 > 29, "blob already at the last L2 index")
        var key = try groupKey(for: blob, rootKey: vector.rootKey)
        let laterL2 = blob.keyIdentifier.l2 + 2
        key.l2Key = key.derivedL2Key(try KDSHash(parameters: key.kdfParameters), l1: blob.keyIdentifier.l1, l2: laterL2)
        key.l1 = blob.keyIdentifier.l1
        key.l2 = laterL2
        XCTAssertEqual([UInt8](try blob.decrypt(with: key)), [0])
    }

    func testLAPSHeaderAndDetection() throws {
        let vector = try XCTUnwrap(Self.vectors.first { $0.name == "kdf_sha256_ecdh_p256" })
        let dpapi = hex(vector.dpapiNGBlob)
        let fileTime: UInt64 = 134_116_992_000_000_000 // 2026-01-01T00:00:00Z
        var header = littleEndian32(UInt32(fileTime & 0xFFFF_FFFF)) + littleEndian32(UInt32(fileTime >> 32))
        header += littleEndian32(UInt32(dpapi.count)) + littleEndian32(UInt32(0))
        let attribute = Data(header + dpapi)

        for raw in [attribute, Data(attribute.base64EncodedString().utf8)] {
            XCTAssertEqual(FormatDecoder.detect(raw), .windowsLAPSEncrypted)
            let blob = try EncryptedLAPSBlob(raw)
            XCTAssertEqual(blob.updateTime, Date(timeIntervalSince1970: 1_767_225_600))
            XCTAssertEqual([UInt8](try blob.decrypt(with: groupKey(for: blob, rootKey: vector.rootKey))), [0])
        }
        // A bare DPAPI-NG blob without the LAPS header is not mistaken for it.
        XCTAssertNotEqual(FormatDecoder.detect(Data(dpapi)), .windowsLAPSEncrypted)
    }

    func testPlaintextIsUTF16JSON() throws {
        let json = #"{"n":"Administrator","t":"1d8161b41c41cde","p":"Enc-Pass-1!"}"#
        let plaintext = utf16z(json)
        let credential = try EncryptedLAPSBlob.credential(fromPlaintext: plaintext)
        XCTAssertEqual(credential.password, "Enc-Pass-1!")
        XCTAssertEqual(credential.account, "Administrator")
        XCTAssertEqual(credential.format, .windowsLAPSEncrypted)
        XCTAssertNotNil(credential.setDate)
    }

    func testRefusesPublicOnlyAndStaleKeys() throws {
        let vector = try XCTUnwrap(Self.vectors.first { $0.name == "kdf_sha512_dh" })
        let blob = try EncryptedLAPSBlob(dpapiNG: hex(vector.dpapiNGBlob), updateTime: nil)
        var key = try groupKey(for: blob, rootKey: vector.rootKey)

        var publicOnly = key
        publicOnly.flags |= 1
        XCTAssertThrowsError(try blob.decrypt(with: publicOnly)) { error in
            guard case .unsupported(.windowsLAPSEncrypted, _)? = error as? LAPSDecodeError else { return XCTFail("\(error)") }
        }

        key.l1 = blob.keyIdentifier.l1 - 1 // older than the blob
        XCTAssertThrowsError(try blob.decrypt(with: key)) { error in
            guard case .malformed(.windowsLAPSEncrypted, _)? = error as? LAPSDecodeError else { return XCTFail("\(error)") }
        }
    }

    func testGetKeyNDR() throws {
        // Expected bytes from dpapi-ng tests/test_gkdi.py (MIT).
        let rootKeyID: [UInt8] = [0x20, 0x44, 0x29, 0x73, 0x7F, 0x91, 0x6A, 0x41, 0x9E, 0xC3, 0x86, 0x08, 0x2A, 0xFA, 0xFB, 0x9E]
        let request = GKDI.getKeyRequest(targetSD: [1, 2, 3, 4], rootKeyID: rootKeyID, l0: -1, l1: 1, l2: 31)
        var expected: [UInt8] = [4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0]
        expected += [0, 0, 2, 0, 0, 0, 0, 0] + rootKeyID
        expected += [0xFF, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0, 0x1F, 0, 0, 0]
        XCTAssertEqual(request, expected)
        XCTAssertEqual(GKDI.getKeyRequest(targetSD: [1, 2, 3, 4], rootKeyID: nil, l0: -1, l1: 1, l2: 31).count, 44)

        XCTAssertThrowsError(try GKDI.groupKey(fromGetKeyResponse: [UInt8](repeating: 0, count: 16) + [0x57, 0x00, 0x07, 0x80])) { error in
            XCTAssertTrue("\(error)".contains("0x80070057"), "\(error)")
        }
        XCTAssertThrowsError(try GKDI.groupKey(fromGetKeyResponse: [UInt8](repeating: 0, count: 16) + [0x05, 0x00, 0x07, 0x80])) { error in
            guard case .unsupported(.windowsLAPSEncrypted, _)? = error as? LAPSDecodeError else { return XCTFail("\(error)") }
        }
    }

    func testZeroDHModulusIsMalformedNotACrash() {
        let length: [UInt8] = [1, 0, 0, 0]
        let peer = Array("DHPB".utf8) + length + [0x00] + [0x02] + [0x05] // p = 0, g = 2, y = 5
        XCTAssertThrowsError(try GKDI.agree("DH", privateKey: [1], peer: peer)) { error in
            guard case .malformed? = error as? LAPSDecodeError else { return XCTFail("\(error)") }
        }
    }

    func testSecurityDescriptorLayout() throws {
        let sd = try GKDI.securityDescriptor(for: "S-1-5-21-1-2-3-1103")
        XCTAssertEqual(Array(sd.prefix(4)), [1, 0, 0x04, 0x80]) // revision, self-relative + DACL
        XCTAssertEqual(Array(sd.suffix(12)), [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]) // S-1-5-18 group
        XCTAssertThrowsError(try GKDI.securityDescriptor(for: "not-a-sid"))
    }

    /// Hex text to bytes.
    private func hex(_ string: String) -> [UInt8] {
        var bytes: [UInt8] = [], chars = Array(string.utf8)
        while chars.count >= 2 {
            bytes.append(UInt8(String(decoding: chars.prefix(2), as: UTF8.self), radix: 16)!)
            chars.removeFirst(2)
        }
        return bytes
    }
}
