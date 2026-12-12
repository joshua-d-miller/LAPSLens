/*
===============================================================================
 LAPSLens | Core | LDAP.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-10

 Purpose:
     A small LDAP v3 client ([RFC 4511]) for LAPS in Active Directory:
     simple bind, RootDSE, a computer search, and replacing one attribute
     (the expiration, to make the computer rotate its password). Filters
     are encoded as BER data, never built from strings, so a computer name
     can't inject filter syntax. The transport (TLS on the Mac, plain TCP
     in the Samba integration test) is passed in.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file.
                        claude
 3.0.0     2026-12-10   joshua    Replace one attribute (Rotate now).
                        claude
===============================================================================
*/

import Foundation

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------------------- //
// | Transport and results | //
// ------------------------- //
// The connection is passed in (TLS on the Mac, plain TCP in the Samba       //
// test); entries come back as attribute name -> values; LDAP failures carry //
// their result code.                                                        //
/// Bytes in, bytes out: TLS on the Mac, plain TCP in tests.
public protocol LDAPTransport: Sendable {
    /// Sends every byte.
    func send(_ bytes: [UInt8]) async throws
    /// Returns exactly `count` bytes, or throws.
    func receive(_ count: Int) async throws -> [UInt8]
}

/// An entry's attributes, by lower-cased name.
public struct LDAPEntry: Sendable {
    public let dn: String
    public let attributes: [String: [[UInt8]]]

    /// The first value of `name` as UTF-8 text.
    public func string(_ name: String) -> String? {
        attributes[name.lowercased()]?.first.map { String(decoding: $0, as: UTF8.self) }
    }
    /// The first value of `name` as raw bytes (binary attributes such as msLAPS-EncryptedPassword).
    public func bytes(_ name: String) -> [UInt8]? { attributes[name.lowercased()]?.first }
}

/// An LDAP result code from the DC, or a reply LAPSLens couldn't read.
public enum LDAPError: LocalizedError, Equatable {
    case result(code: Int, message: String)
    case protocolError(String)

    public var errorDescription: String? {
        switch self {
        case .result(49, _): "The user name or password is wrong."
        case .result(8, _): "The domain controller requires an encrypted connection (LDAPS)."
        case .result(50, _): "Your account doesn't have permission to do that."
        case .result(let code, let message): "The domain controller returned LDAP error \(code)\(message.isEmpty ? "" : ": \(message)")."
        case .protocolError(let reason): reason
        }
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ---------- //
// | Client | //
// ---------- //
// Bind, read the domain's base DN, find one computer, replace one          //
// attribute. One request at a time on one connection.                       //
/// An LDAP v3 session over `transport`.
public final class LDAPClient {
    private let transport: LDAPTransport
    private var nextID = 1

    /// A client that hasn't bound yet.
    public init(transport: LDAPTransport) { self.transport = transport }

    /// Simple bind as `user` (a UPN such as tech@corp.example.com).
    public func bind(user: String, password: String) async throws {
        guard !password.isEmpty else { throw LDAPError.protocolError("Enter your password.") } // an empty password is an anonymous bind
        let bind = BER.tlv(0x60, BER.integer(3) + BER.octets(Array(user.utf8)) + BER.tlv(0x80, Array(password.utf8)))
        let reply = try await exchange(bind)
        try Self.checkResult(reply.first, expecting: 0x61)
    }

    /// The domain's base DN from the RootDSE.
    public func defaultNamingContext() async throws -> String {
        let entries = try await search(base: "", scope: 0, filter: BER.tlv(0x87, Array("objectClass".utf8)),
                                       attributes: ["defaultNamingContext"])
        guard let base = entries.first?.string("defaultNamingContext"), !base.isEmpty else {
            throw LDAPError.protocolError("The domain controller didn't report its domain.")
        }
        return base
    }

    /// The computer whose sAMAccountName is `name$` (a FQDN or trailing `$` is accepted).
    public func findComputer(named name: String, base: String, attributes: [String]) async throws -> LDAPEntry? {
        var short = name.trimmingCharacters(in: .whitespacesAndNewlines)
        short = String(short.split(separator: ".").first ?? "")
        if short.hasSuffix("$") { short.removeLast() }
        guard !short.isEmpty else { return nil }
        let filter = BER.tlv(0xA0, BER.equality("objectClass", "computer") + BER.equality("sAMAccountName", short + "$"))
        return try await search(base: base, scope: 2, filter: filter, attributes: attributes).first
    }

    /// Replaces every value of `attribute` on `dn` with `value`.
    public func replace(dn: String, attribute: String, with value: String) async throws {
        // ModifyRequest: object, changes { change { operation replace(2), { type, vals { value } } } }
        let change = BER.enumerated(2) + BER.tlv(0x30, BER.octets(Array(attribute.utf8)) + BER.tlv(0x31, BER.octets(Array(value.utf8))))
        let reply = try await exchange(BER.tlv(0x66, BER.octets(Array(dn.utf8)) + BER.tlv(0x30, BER.tlv(0x30, change))))
        try Self.checkResult(reply.first, expecting: 0x67)
    }

    /// Unbind (best effort; the caller closes the connection).
    public func unbind() async {
        try? await transport.send(BER.tlv(0x30, BER.integer(nextID) + [0x42, 0x00]))
    }

    // ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
    // ------------ //
    // | Messages | //
    // ------------ //
    // Searches, request/response matching by message ID, reading one whole  //
    // LDAPMessage, and decoding results and entries.                        //
    /// A search (scope 0 base, 2 subtree, at most 2 entries in 15 s): its entries, or the DC's error.
    private func search(base: String, scope: Int, filter: [UInt8], attributes: [String]) async throws -> [LDAPEntry] {
        var request = BER.octets(Array(base.utf8)) + BER.enumerated(scope) + BER.enumerated(0)
        request += BER.integer(2) + BER.integer(15) + [0x01, 0x01, 0x00] + filter
        request += BER.tlv(0x30, attributes.flatMap { BER.octets(Array($0.utf8)) })
        let replies = try await exchange(BER.tlv(0x63, request), until: 0x65)
        try Self.checkResult(replies.last, expecting: 0x65)
        return try replies.filter { $0.tag == 0x64 }.map { try Self.entry($0.body) }
    }

    /// Sends one request and collects responses (one, or up to the `until` op).
    private func exchange(_ op: [UInt8], until done: UInt8? = nil) async throws -> [(tag: UInt8, body: [UInt8])] {
        let id = nextID
        nextID += 1
        try await transport.send(BER.tlv(0x30, BER.integer(id) + op))
        var replies: [(tag: UInt8, body: [UInt8])] = []
        repeat {
            var message = DERReader(try await readMessage())
            var fields = DERReader(try message.read(0x30))
            guard try BER.int(fields.read(0x02)) == id, let tag = fields.peekTag else {
                throw LDAPError.protocolError("Unexpected LDAP reply.")
            }
            replies.append((tag, try fields.read(tag)))
            if replies.count > 1000 { throw LDAPError.protocolError("Too many LDAP replies.") }
        } while done != nil && replies.last?.tag != done
        return replies
    }

    /// One LDAPMessage: tag, BER length, then exactly that many bytes (at most 16 MB).
    private func readMessage() async throws -> [UInt8] {
        let head = try await transport.receive(2)
        guard head[0] == 0x30 else { throw LDAPError.protocolError("Not an LDAP message.") }
        var lengthBytes: [UInt8] = []
        var length = Int(head[1])
        if length & 0x80 != 0 {
            let count = length & 0x7F
            guard (1...4).contains(count) else { throw LDAPError.protocolError("Bad LDAP length.") }
            lengthBytes = try await transport.receive(count)
            length = lengthBytes.reduce(0) { $0 << 8 | Int($1) }
        }
        guard length <= 16 << 20 else { throw LDAPError.protocolError("LDAP reply too large.") }
        let body = length > 0 ? try await transport.receive(length) : []
        return head + lengthBytes + body
    }

    /// Throws the LDAPResult's code unless it's success.
    private static func checkResult(_ reply: (tag: UInt8, body: [UInt8])?, expecting tag: UInt8) throws {
        guard let reply, reply.tag == tag else { throw LDAPError.protocolError("Unexpected LDAP reply.") }
        var r = DERReader(reply.body)
        let code = try BER.int(r.read(0x0A))
        _ = try r.read(0x04) // matched DN
        let message = String(decoding: try r.read(0x04), as: UTF8.self)
        guard code == 0 else { throw LDAPError.result(code: code, message: message) }
    }

    /// A SearchResultEntry's DN and attributes (names lower-cased).
    private static func entry(_ body: [UInt8]) throws -> LDAPEntry {
        var r = DERReader(body)
        let dn = String(decoding: try r.read(0x04), as: UTF8.self)
        var list = DERReader(try r.read(0x30))
        var attributes: [String: [[UInt8]]] = [:]
        while !list.atEnd {
            var attribute = DERReader(try list.read(0x30))
            let name = String(decoding: try attribute.read(0x04), as: UTF8.self).lowercased()
            var values = DERReader(try attribute.read(0x31))
            var collected: [[UInt8]] = []
            while !values.atEnd { collected.append(try values.read(0x04)) }
            attributes[name] = collected
        }
        return LDAPEntry(dn: dn, attributes: attributes)
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------- //
// | BER | //
// ------- //
// The handful of BER encodings LDAP requests need. Filters are built from   //
// these, never from strings.                                                //
/// BER encoding for LDAP (definite lengths).
enum BER {
    /// Tag, definite length (short or long form), content.
    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        let n = content.count
        let length: [UInt8]
        if n < 0x80 {
            length = [UInt8(n)]
        } else {
            let bytes = withUnsafeBytes(of: UInt32(n).bigEndian, Array.init).drop { $0 == 0 }
            length = [0x80 | UInt8(bytes.count)] + bytes
        }
        return [tag] + length + content
    }
    /// INTEGER, shortest two's-complement form.
    static func integer(_ value: Int) -> [UInt8] {
        var bytes = Array(withUnsafeBytes(of: Int32(value).bigEndian, Array.init).drop { $0 == 0 })
        if bytes.isEmpty || bytes[0] & 0x80 != 0 { bytes.insert(0, at: 0) }
        return tlv(0x02, bytes)
    }
    /// ENUMERATED (an INTEGER with tag 0x0A).
    static func enumerated(_ value: Int) -> [UInt8] { [0x0A] + Array(integer(value).dropFirst()) }
    /// OCTET STRING.
    static func octets(_ bytes: [UInt8]) -> [UInt8] { tlv(0x04, bytes) }
    /// The filter (attribute=value), as data.
    static func equality(_ attribute: String, _ value: String) -> [UInt8] {
        tlv(0xA3, octets(Array(attribute.utf8)) + octets(Array(value.utf8)))
    }
    /// An INTEGER / ENUMERATED's value (1-4 bytes, signed).
    static func int(_ bytes: [UInt8]) throws -> Int {
        guard (1...4).contains(bytes.count) else { throw LDAPError.protocolError("Bad LDAP integer.") }
        return bytes.dropFirst().reduce(Int(Int8(bitPattern: bytes[0]))) { $0 << 8 | Int($1) }
    }
}
