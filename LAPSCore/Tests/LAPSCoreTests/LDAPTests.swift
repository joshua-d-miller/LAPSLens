/*
===============================================================================
 LAPSLens | Tests | LDAPTests.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     LDAP client against a scripted server (bind, RootDSE, computer search,
     errors), BER encoding, and picking the LAPS value from an AD entry.
     ADIntegrationTests runs the same client against the CI's Samba DC.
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
// ------------------------ //
// | Scripted LDAP server | //
// ------------------------ //
// A fake DC for unit tests: each request gets the next scripted replies,    //
// with the request's message ID.                                            //
/// Answers each request with the next scripted reply set (message IDs are rewritten).
actor ScriptedLDAPServer: LDAPTransport {
    private var replies: [[(tag: UInt8, body: [UInt8])]]
    private var inbox: [UInt8] = []
    private(set) var requests: [[UInt8]] = []

    /// Replies for each request, in order.
    init(_ replies: [[(tag: UInt8, body: [UInt8])]]) { self.replies = replies }

    /// Records the request and queues its scripted replies.
    func send(_ bytes: [UInt8]) async throws {
        requests.append(bytes)
        guard bytes.count > 4, !replies.isEmpty else { return }
        var message = DERReader(bytes)
        var fields = DERReader(try message.read(0x30))
        let id = try BER.int(fields.read(0x02))
        if fields.peekTag == 0x42 { return } // unbind
        for reply in replies.removeFirst() {
            inbox += BER.tlv(0x30, BER.integer(id) + BER.tlv(reply.tag, reply.body))
        }
    }

    /// Hands back queued reply bytes.
    func receive(_ count: Int) async throws -> [UInt8] {
        guard inbox.count >= count else { throw LDAPError.protocolError("server closed") }
        defer { inbox.removeFirst(count) }
        return Array(inbox.prefix(count))
    }

    /// An LDAPResult body: code, empty matched DN, message.
    nonisolated static func result(_ code: Int, _ message: String = "") -> [UInt8] {
        [0x0A, 0x01, UInt8(code)] + BER.octets([]) + BER.octets(Array(message.utf8))
    }

    /// A SearchResultEntry body.
    nonisolated static func entry(_ dn: String, _ attributes: [(String, [UInt8])]) -> [UInt8] {
        let list = attributes.flatMap { BER.tlv(0x30, BER.octets(Array($0.0.utf8)) + BER.tlv(0x31, BER.octets($0.1))) }
        return BER.octets(Array(dn.utf8)) + BER.tlv(0x30, list)
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// --------------- //
// | LDAP client | //
// --------------- //
// BER, bind bytes, wrong and empty passwords, searches, and which LAPS      //
// attribute wins.                                                           //
final class LDAPTests: XCTestCase {

    /// XCTUnwrap for a value read with `await`.
    private func XCTUnwrapAsync<T>(_ value: T?) throws -> T { try XCTUnwrap(value) }

    func testBERBasics() throws {
        XCTAssertEqual(BER.integer(3), [0x02, 0x01, 0x03])
        XCTAssertEqual(BER.integer(128), [0x02, 0x02, 0x00, 0x80])
        XCTAssertEqual(BER.integer(0), [0x02, 0x01, 0x00])
        XCTAssertEqual(BER.enumerated(2), [0x0A, 0x01, 0x02])
        XCTAssertEqual(Array(BER.tlv(0x04, [UInt8](repeating: 1, count: 200)).prefix(3)), [0x04, 0x81, 0xC8])
        XCTAssertEqual(try BER.int([0xFF]), -1)
        XCTAssertEqual(try BER.int([0x01, 0x00]), 256)
    }

    func testBindRequestBytes() async throws {
        let server = ScriptedLDAPServer([[(0x61, ScriptedLDAPServer.result(0))]])
        try await LDAPClient(transport: server).bind(user: "a@b", password: "pw")
        // RFC 4511: SEQUENCE { id 1, [APPLICATION 0] { version 3, name, [0] simple } }
        let sent = await server.requests.first
        XCTAssertEqual(sent, [0x30, 0x11, 0x02, 0x01, 0x01, 0x60, 0x0C, 0x02, 0x01, 0x03,
                              0x04, 0x03, 0x61, 0x40, 0x62, 0x80, 0x02, 0x70, 0x77])
    }

    func testWrongPasswordAndEmptyPassword() async {
        let server = ScriptedLDAPServer([[(0x61, ScriptedLDAPServer.result(49, "80090308: LdapErr"))]])
        do {
            try await LDAPClient(transport: server).bind(user: "a@b", password: "nope")
            XCTFail("bind should fail")
        } catch {
            XCTAssertEqual(error as? LDAPError, .result(code: 49, message: "80090308: LdapErr"))
            XCTAssertEqual(error.localizedDescription, "The user name or password is wrong.")
        }
        let silent = ScriptedLDAPServer([])
        do {
            try await LDAPClient(transport: silent).bind(user: "a@b", password: "")
            XCTFail("empty password must not become an anonymous bind")
        } catch {
            XCTAssertEqual(error as? LDAPError, .protocolError("Enter your password."))
        }
        let sent = await silent.requests
        XCTAssertTrue(sent.isEmpty, "nothing may reach the server")
    }

    func testFindComputerAndReadLegacyLAPS() async throws {
        let entry = ScriptedLDAPServer.entry("CN=MAC-01,CN=Computers,DC=corp,DC=example,DC=com", [
            ("ms-Mcs-AdmPwd", Array("Legacy-Pass-1".utf8)),
            ("ms-Mcs-AdmPwdExpirationTime", Array("134116992000000000".utf8))
        ])
        let server = ScriptedLDAPServer([
            [(0x64, ScriptedLDAPServer.entry("", [("defaultNamingContext", Array("DC=corp,DC=example,DC=com".utf8))])),
             (0x65, ScriptedLDAPServer.result(0))],
            [(0x64, entry), (0x65, ScriptedLDAPServer.result(0))]
        ])
        let client = LDAPClient(transport: server)
        let base = try await client.defaultNamingContext()
        XCTAssertEqual(base, "DC=corp,DC=example,DC=com")
        let found = try await client.findComputer(named: "mac-01.corp.example.com", base: base,
                                                  attributes: ActiveDirectoryLAPS.attributes)
        let request = try await XCTUnwrapAsync(server.requests.last)
        XCTAssertNotNil(request.firstRange(of: Array("mac-01$".utf8))) // short name + $, FQDN stripped
        guard case .credential(let credential) = try ActiveDirectoryLAPS.value(from: XCTUnwrap(found)) else {
            return XCTFail("expected a credential")
        }
        XCTAssertEqual(credential.password, "Legacy-Pass-1")
        XCTAssertEqual(credential.expiration, Date(timeIntervalSince1970: 1_767_225_600))
    }

    func testComputerNotFound() async throws {
        let server = ScriptedLDAPServer([[(0x65, ScriptedLDAPServer.result(0))]])
        let found = try await LDAPClient(transport: server).findComputer(named: "nope", base: "DC=x", attributes: [])
        XCTAssertNil(found)
    }

    func testValuePreference() throws {
        let json = #"{"n":"Administrator","t":"1d8161b41c41cde","p":"Win-Pass-2"}"#
        let both = LDAPEntry(dn: "CN=PC", attributes: [
            "mslaps-password": [Array(json.utf8)],
            "mslaps-passwordexpirationtime": [Array("134116992000000000".utf8)],
            "ms-mcs-admpwd": [Array("older".utf8)]
        ])
        guard case .credential(let credential) = try ActiveDirectoryLAPS.value(from: both) else { return XCTFail() }
        XCTAssertEqual(credential.password, "Win-Pass-2")
        XCTAssertEqual(credential.account, "Administrator")
        XCTAssertNotNil(credential.expiration)

        XCTAssertThrowsError(try ActiveDirectoryLAPS.value(from: LDAPEntry(dn: "CN=PC", attributes: [:])))
    }

    func testReplaceRequestBytesAndAccessDenied() async throws {
        let server = ScriptedLDAPServer([[(0x67, ScriptedLDAPServer.result(0))],
                                         [(0x67, ScriptedLDAPServer.result(50, "00002098: SecErr"))]])
        let client = LDAPClient(transport: server)
        try await client.replace(dn: "CN=A", attribute: "x", with: "1")
        // RFC 4511: SEQUENCE { id 1, [APPLICATION 6] { object, SEQUENCE OF { SEQUENCE { replace(2), { type, SET { value } } } } } }
        let sent = await server.requests.first
        XCTAssertEqual(sent, [0x30, 0x1C, 0x02, 0x01, 0x01, 0x66, 0x17, 0x04, 0x04, 0x43, 0x4E, 0x3D, 0x41,
                              0x30, 0x0F, 0x30, 0x0D, 0x0A, 0x01, 0x02, 0x30, 0x08, 0x04, 0x01, 0x78,
                              0x31, 0x03, 0x04, 0x01, 0x31])
        do {
            try await client.replace(dn: "CN=A", attribute: "x", with: "1")
            XCTFail("replace should fail")
        } catch {
            XCTAssertEqual(error as? LDAPError, .result(code: 50, message: "00002098: SecErr"))
            XCTAssertEqual(error.localizedDescription, "Your account doesn't have permission to do that.")
        }
    }

    func testExpirationAttributeFollowsTheSchemaInUse() {
        func attribute(_ names: [String]) -> String? {
            ActiveDirectoryLAPS.expirationAttribute(for: LDAPEntry(dn: "CN=PC", attributes:
                Dictionary(uniqueKeysWithValues: names.map { ($0.lowercased(), [[UInt8(0x31)]]) })))
        }
        XCTAssertEqual(attribute(["msLAPS-EncryptedPassword", "ms-Mcs-AdmPwd"]), "msLAPS-PasswordExpirationTime")
        XCTAssertEqual(attribute(["msLAPS-Password"]), "msLAPS-PasswordExpirationTime")
        XCTAssertEqual(attribute(["ms-Mcs-AdmPwd", "ms-Mcs-AdmPwdExpirationTime"]), "ms-Mcs-AdmPwdExpirationTime")
        XCTAssertEqual(attribute(["ms-Mcs-AdmPwdExpirationTime"]), "ms-Mcs-AdmPwdExpirationTime") // may reset, can't read
        // Shows the legacy password (Windows LAPS's isn't readable), so rotates legacy.
        XCTAssertEqual(attribute(["ms-Mcs-AdmPwd", "msLAPS-PasswordExpirationTime", "ms-Mcs-AdmPwdExpirationTime"]),
                       "ms-Mcs-AdmPwdExpirationTime")
        XCTAssertEqual(attribute(["msLAPS-PasswordExpirationTime", "ms-Mcs-AdmPwdExpirationTime"]), "msLAPS-PasswordExpirationTime")
        XCTAssertNil(attribute([]))
    }
}
