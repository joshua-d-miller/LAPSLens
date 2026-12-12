/*
===============================================================================
 LAPSLens | Tests | ADIntegrationTests.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     The LDAP client against the real Samba AD DC that ad-tests.yml
     provisions (fixtures from verify-readers.sh): the helpdesk user reads
     legacy and Windows LAPS JSON passwords by computer name, a wrong
     password is refused, an ordinary user finds no readable password.
     Skipped unless LAPSLENS_TEST_DC is set. Plain TCP to 389 (the job
     allows simple binds without TLS only for this test); the app uses
     LDAPS.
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
#if canImport(Glibc)
import Glibc
#else
import Darwin
#endif

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------- //
// | Plain TCP | //
// ------------- //
// A blocking socket transport so the LDAP client can reach the Samba DC     //
// from Linux.                                                               //
/// Blocking POSIX TCP, for tests only.
final class PlainTCP: LDAPTransport, @unchecked Sendable {
    private let fd: Int32

    /// Connects to `host`:`port` (IPv4).
    init(host: String, port: UInt16) throws {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        #if canImport(Glibc)
        hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
        #else
        hints.ai_socktype = SOCK_STREAM
        #endif
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &result) == 0, let info = result else { throw LDAPError.protocolError("resolve \(host)") }
        defer { freeaddrinfo(result) }
        fd = socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
        guard fd >= 0, connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 else { throw LDAPError.protocolError("connect \(host):\(port)") }
    }

    deinit { close(fd) }

    /// Writes every byte.
    func send(_ bytes: [UInt8]) async throws {
        var sent = 0
        while sent < bytes.count {
            let n = bytes[sent...].withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
            guard n > 0 else { throw LDAPError.protocolError("send failed") }
            sent += n
        }
    }

    /// Reads exactly `count` bytes.
    func receive(_ count: Int) async throws -> [UInt8] {
        var buffer = [UInt8](repeating: 0, count: count)
        var got = 0
        while got < count {
            let n = buffer[got...].withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            guard n > 0 else { throw LDAPError.protocolError("connection closed") }
            got += n
        }
        return buffer
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------------------ //
// | Against the Samba DC | //
// ------------------------ //
// verify-readers.sh's fixtures, read by the real client: by name, wrong     //
// password, ordinary user.                                                  //
final class ADIntegrationTests: XCTestCase {
    /// The DC to test against; empty skips the tests.
    private var host: String { ProcessInfo.processInfo.environment["LAPSLENS_TEST_DC"] ?? "" }

    /// A client bound as `user`, and the domain's base DN.
    private func client(_ user: String, _ password: String) async throws -> (LDAPClient, String) {
        let client = LDAPClient(transport: try PlainTCP(host: host, port: 389))
        try await client.bind(user: user, password: password)
        return (client, try await client.defaultNamingContext())
    }

    override func setUp() async throws {
        try XCTSkipIf(host.isEmpty, "LAPSLENS_TEST_DC not set (runs in ad-tests.yml)")
    }

    func testHelpdeskReadsBothSchemasByName() async throws {
        let (ldap, base) = try await client("helpdesk@laps.test", "Help-Desk-7781!")
        XCTAssertEqual(base, "DC=laps,DC=test")

        let mac = try await ldap.findComputer(named: "mactest01", base: base, attributes: ActiveDirectoryLAPS.attributes)
        guard case .credential(let legacy) = try ActiveDirectoryLAPS.value(from: XCTUnwrap(mac)) else { return XCTFail("legacy") }
        XCTAssertEqual(legacy.password, "Mac-Legacy-4410!")
        XCTAssertEqual(legacy.format, .plaintext)

        let win = try await ldap.findComputer(named: "WINTEST01.laps.test", base: base, attributes: ActiveDirectoryLAPS.attributes)
        guard case .credential(let windows) = try ActiveDirectoryLAPS.value(from: XCTUnwrap(win)) else { return XCTFail("windows") }
        XCTAssertEqual(windows.password, "Win-LAPS-9921#")
        XCTAssertEqual(windows.account, "Administrator")
        XCTAssertNotNil(windows.expiration)

        let missing = try await ldap.findComputer(named: "NOSUCHPC", base: base, attributes: ActiveDirectoryLAPS.attributes)
        XCTAssertNil(missing)
        await ldap.unbind()
    }

    func testWrongPasswordIsRefused() async throws {
        do {
            _ = try await client("helpdesk@laps.test", "wrong-password")
            XCTFail("bind should fail")
        } catch {
            guard case .result(49, _)? = error as? LDAPError else { return XCTFail("\(error)") }
        }
    }

    func testHelpdeskCanRotateAndOrdinaryUserCannot() async throws {
        let (ldap, base) = try await client("helpdesk@laps.test", "Help-Desk-7781!")
        let found = try await ldap.findComputer(named: "WINTEST01", base: base, attributes: ActiveDirectoryLAPS.attributes)
        let win = try XCTUnwrap(found)
        let attribute = try XCTUnwrap(ActiveDirectoryLAPS.expirationAttribute(for: win))
        XCTAssertEqual(attribute, "msLAPS-PasswordExpirationTime")
        let now = String(try XCTUnwrap(WindowsFileTime.fileTime(from: Date())))
        try await ldap.replace(dn: win.dn, attribute: attribute, with: now)
        let after = try await ldap.findComputer(named: "WINTEST01", base: base, attributes: ActiveDirectoryLAPS.attributes)
        XCTAssertEqual(after?.string(attribute), now)
        await ldap.unbind()

        let (plain, _) = try await client("plainuser@laps.test", "Plain-User-5521!")
        do {
            try await plain.replace(dn: win.dn, attribute: attribute, with: "0")
            XCTFail("an ordinary user must not reset LAPS")
        } catch {
            guard case .result(50, _)? = error as? LDAPError else { return XCTFail("\(error)") }
        }
    }

    func testOrdinaryUserCannotReadPasswords() async throws {
        let (ldap, base) = try await client("plainuser@laps.test", "Plain-User-5521!")
        let entry = try await ldap.findComputer(named: "MACTEST01", base: base, attributes: ActiveDirectoryLAPS.attributes)
        XCTAssertThrowsError(try ActiveDirectoryLAPS.value(from: XCTUnwrap(entry)))
    }
}
