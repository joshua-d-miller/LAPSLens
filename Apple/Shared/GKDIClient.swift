/*
===============================================================================
 LAPSLens | App | GKDIClient.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     Asks a domain controller for the key to an encrypted Windows LAPS
     password, as the signed-in tech ([MS-GKDI] GetKey): the endpoint
     mapper on 135 gives the key service's port, then an RPC bind
     authenticated with Kerberos through SPNEGO (GSS.framework, DCE style,
     the user's existing ticket), then GetKey sealed at packet privacy.
     The bytes come from LAPSCore (DCERPC, GKDI); this file only moves
     them and seals / unseals them.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    Public gss_wrap / gss_unwrap only (App Store
                        claude    safe); refuses non-Kerberos, no mutual auth,
                                  unencrypted messages, IPs as DC names.
 3.0.0     2026-12-02   joshua    New file.
                        claude
===============================================================================
*/

import Foundation
import GSS
import LAPSCore
import Network

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// --------------- //
// | Key request | //
// --------------- //
// Asks the DC for an encrypted password's key, signed in as the tech with   //
// Kerberos: ept_map on 135 for the port, a Kerberos bind, then GetKey       //
// sealed with packet privacy. Fails closed at every step                    //
// (docs/research/encrypted-windows-laps.md).                                //
/// MS-GKDI GetKey from macOS.
enum GKDIClient {
    /// The group key envelope for `blob`, from `domainController` (its FQDN, for Kerberos).
    static func groupKey(for blob: EncryptedLAPSBlob, domainController: String) async throws -> GroupKeyEnvelope {
        // Kerberos proves the DC's identity by name; an IP or short name can't be verified.
        guard domainController.contains("."), IPv4Address(domainController) == nil, IPv6Address(domainController) == nil else {
            throw ClientError("Use the domain controller's full DNS name (like dc01.corp.example.com), so Kerberos can prove it's the real DC.")
        }
        let port = try await keyServicePort(domainController)
        let connection = try await RPCConnection.open(host: domainController, port: port)
        defer { connection.close() }

        let gss = try GSSContext(service: "host@\(domainController)")
        var input: [UInt8]?
        var sentFirst = false
        while true {
            let (complete, token) = try gss.step(input)
            if !token.isEmpty {
                let reply = try await connection.exchange(DCERPC.bind(DCERPC.isdKey, authToken: token, alter: sentFirst))
                let result = try DCERPC.bindResult(reply)
                guard result.accepted else { throw ClientError("The domain controller didn't accept the key-service binding.") }
                sentFirst = true
                input = result.authToken
            }
            if complete { break }
            guard !token.isEmpty else { throw ClientError("Kerberos sign-in to the domain controller didn't finish.") }
        }

        // The header isn't signed, so seal the padded stub first, then size the PDU for the signature.
        let stub = [UInt8](try blob.getKeyRequest)
        let draft = DCERPC.request(opnum: 0, stub: stub, interface: DCERPC.isdKey, signatureLength: 0)
        let sealed = try gss.seal(Array(draft.bytes[draft.stubRange]))
        var request = DCERPC.request(opnum: 0, stub: stub, interface: DCERPC.isdKey, signatureLength: sealed.signature.count)
        request.bytes.replaceSubrange(request.stubRange, with: sealed.data)
        request.bytes.replaceSubrange(request.trailerRange.upperBound..<request.bytes.count, with: sealed.signature)

        var reply = try await connection.exchange(request.bytes)
        let sections = try DCERPC.responseSections(reply)
        let plain = try gss.unseal(signature: Array(reply[sections.signature]), data: Array(reply[sections.stub]))
        reply.replaceSubrange(sections.stub, with: plain)
        return try GroupKeyEnvelope(getKeyResponse: Data(DCERPC.responseStub(reply)))
    }

    /// ept_map on 135 (unauthenticated) for the key service's dynamic port.
    private static func keyServicePort(_ host: String) async throws -> UInt16 {
        let connection = try await RPCConnection.open(host: host, port: 135)
        defer { connection.close() }
        let ack = try await connection.exchange(DCERPC.bind(DCERPC.endpointMapper, authToken: nil))
        guard try DCERPC.bindResult(ack).accepted else { throw ClientError("The endpoint mapper refused the binding.") }
        let request = DCERPC.request(opnum: 3, stub: DCERPC.eptMapRequest(for: DCERPC.isdKey),
                                     interface: DCERPC.endpointMapper, signatureLength: nil)
        let reply = try await connection.exchange(request.bytes)
        return try DCERPC.tcpPort(fromEptMapResponse: DCERPC.plainResponseStub(reply))
    }
}

/// An error with a message written for the tech.
struct ClientError: LocalizedError {
    let errorDescription: String?
    /// An error showing `message`.
    init(_ message: String) { errorDescription = message }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// -------------- //
// | Connection | //
// -------------- //
// One TCP connection (TLS for LDAPS) on Network.framework: whole RPC PDUs   //
// for GetKey, raw bytes for LDAP.                                           //
/// One TCP (or TLS, for LDAPS) connection: whole RPC PDUs, or raw bytes for LDAP.
final class RPCConnection: LDAPTransport, @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "LAPSLens.rpc")

    /// Seconds a connection may stay open before it's closed, answered or not.
    static let lifetime: TimeInterval = 30

    /// Wraps a connection that hasn't started.
    private init(_ connection: NWConnection) { self.connection = connection }

    /// Connects to `host`:`port` (10 s timeout); with `tls`, verifies the server's certificate and name.
    static func open(host: String, port: UInt16, tls: Bool = false) async throws -> RPCConnection {
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = 10
        // TLS uses the system trust store, so the org's AD certificate authority must be trusted (usually by profile).
        let parameters = NWParameters(tls: tls ? NWProtocolTLS.Options() : nil, tcp: tcp)
        let rpc = RPCConnection(NWConnection(host: .init(host), port: .init(rawValue: port)!, using: parameters))
        // A cancelled lookup closes the socket, which ends every wait below at once.
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                nonisolated(unsafe) var resumed = false // only touched on rpc.queue
                rpc.connection.stateUpdateHandler = { state in
                    guard !resumed else { return }
                    switch state {
                    case .ready:
                        resumed = true
                        continuation.resume()
                    case .failed(let error), .waiting(let error):
                        resumed = true
                        continuation.resume(throwing: ClientError("Can't reach \(host) on port \(port): \(error.localizedDescription)"))
                    case .cancelled:
                        resumed = true
                        continuation.resume(throwing: ClientError("Timed out reaching \(host) on port \(port)."))
                    default:
                        break
                    }
                }
                rpc.connection.start(queue: rpc.queue)
                // A lookup is a few round trips: a DC that accepts TCP but never answers
                // must not hang it. Cancelling fails any pending receive.
                rpc.queue.asyncAfter(deadline: .now() + lifetime) { [weak rpc] in rpc?.close() }
                // Cancelled before start: onCancel already ran on an unstarted connection.
                if Task.isCancelled { rpc.close() }
            }
        } onCancel: { rpc.close() }
        return rpc
    }

    /// Closes the connection.
    func close() { connection.cancel() }

    /// Sends `bytes` and waits until the system has taken them.
    func send(_ bytes: [UInt8]) async throws {
        try Task.checkCancellation()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                connection.send(content: Data(bytes), completion: .contentProcessed { error in
                    if let error { continuation.resume(throwing: error) } else { continuation.resume() }
                })
            }
        } onCancel: { close() }
    }

    /// Sends a PDU and returns the reply PDU (single fragment).
    func exchange(_ pdu: [UInt8]) async throws -> [UInt8] {
        try await send(pdu)
        let header = try await receive(16)
        let length = try DCERPC.header(header).fragmentLength
        guard length >= 16 else { throw ClientError("Bad RPC reply.") }
        // shortcut: GetKey and ept_map replies fit one fragment (< 5840 bytes); reassemble if a DC ever splits them.
        guard header[3] & 0x02 != 0 else { throw ClientError("Fragmented RPC replies aren't supported yet.") }
        let rest = try await receive(length - 16)
        return header + rest
    }

    /// Exactly `count` bytes, or an error if the peer closes first.
    func receive(_ count: Int) async throws -> [UInt8] {
        guard count > 0 else { return [] }
        try Task.checkCancellation()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, _, error in
                    if let error {
                        continuation.resume(throwing: error)
                    } else if let data, data.count == count {
                        continuation.resume(returning: [UInt8](data))
                    } else {
                        continuation.resume(throwing: ClientError("The domain controller closed the connection."))
                    }
                }
            }
        } onCancel: { close() }
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------ //
// | Kerberos | //
// ------------ //
// The tech's Kerberos ticket through public GSS-API calls: SPNEGO in DCE    //
// style with mutual authentication, then gss_wrap / gss_unwrap for packet   //
// privacy. Anything weaker than Kerberos with encryption is refused.        //
/// A GSS security context to the DC, using the user's Kerberos ticket.
final class GSSContext: @unchecked Sendable {
    /// The security context, once the handshake starts.
    private var context: gss_ctx_id_t?
    /// The DC's service name, host@<fqdn>.
    private var target: gss_name_t?

    // OIDs as DER content, so no C globals are touched.
    nonisolated(unsafe) private static let hostBasedService = oid([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x01, 0x04]) // 1.2.840.113554.1.2.1.4
    nonisolated(unsafe) private static let spnego = oid([0x2B, 0x06, 0x01, 0x05, 0x05, 0x02])                                    // 1.3.6.1.5.5.2
    // Kerberos (1.2.840.113554.1.2.2) and Microsoft's alias for it (1.2.840.48018.1.2.2): never NTLM.
    private static let kerberosMechs: [[UInt8]] = [[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02],
                                                   [0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02]]
    private static let required: OM_uint32 = 0x02 | 0x10 | 0x20 // mutual, confidentiality, integrity

    private static let flags: OM_uint32 = 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x1000 // mutual, replay, sequence, conf, integ, DCE style

    /// A context for `service` ("host@dc01.corp.example.com").
    init(service: String) throws {
        var minor: OM_uint32 = 0
        var name = Array(service.utf8)
        let major = name.withUnsafeMutableBytes { bytes in
            var buffer = gss_buffer_desc(length: bytes.count, value: bytes.baseAddress)
            return gss_import_name(&minor, &buffer, Self.hostBasedService, &target)
        }
        try Self.check(major, "Bad domain controller name")
    }

    deinit {
        var minor: OM_uint32 = 0
        if context != nil { gss_delete_sec_context(&minor, &context, nil) }
        if target != nil { gss_release_name(&minor, &target) }
    }

    /// One leg of the handshake: returns whether it's complete and the token to send.
    func step(_ input: [UInt8]?) throws -> (complete: Bool, token: [UInt8]) {
        var minor: OM_uint32 = 0
        var output = gss_buffer_desc(length: 0, value: nil)
        var inputBytes = input ?? []
        var mech: gss_OID?
        var granted: OM_uint32 = 0
        guard let target else { throw ClientError("Bad domain controller name.") }
        let major = inputBytes.withUnsafeMutableBytes { bytes in
            var inputBuffer = gss_buffer_desc(length: bytes.count, value: bytes.baseAddress)
            return withUnsafeMutablePointer(to: &inputBuffer) { pointer in
                gss_init_sec_context(&minor, nil, &context, target, Self.spnego, Self.flags, 0, nil,
                                     input == nil ? nil : pointer, &mech, &output, &granted, nil)
            }
        }
        defer { gss_release_buffer(&minor, &output) }
        try Self.check(major, "Kerberos sign-in to the domain controller failed. Make sure you have a Kerberos ticket (Platform SSO, the Kerberos SSO extension, or kinit)")
        let token = output.value.map { [UInt8](UnsafeRawBufferPointer(start: $0, count: output.length)) } ?? []
        let complete = major & 0x1 == 0 // GSS_S_CONTINUE_NEEDED is bit 0
        if complete {
            // Refuse a context that isn't Kerberos, didn't authenticate the DC, or can't encrypt.
            let mechBytes = mech.map { [UInt8](UnsafeRawBufferPointer(start: $0.pointee.elements, count: Int($0.pointee.length))) }
            guard let mechBytes, Self.kerberosMechs.contains(mechBytes) else {
                throw ClientError("The domain controller didn't use Kerberos, so LAPSLens stopped. NTLM is never used for keys.")
            }
            guard granted & Self.required == Self.required else {
                throw ClientError("Kerberos didn't grant mutual authentication and encryption, so LAPSLens stopped.")
            }
        }
        return (complete, token)
    }

    /// Encrypts `data` (gss_wrap, DCE style) and splits the token: signature first, then
    /// ciphertext the same length as `data`, as Windows RPC lays out packet privacy.
    func seal(_ data: [UInt8]) throws -> (signature: [UInt8], data: [UInt8]) {
        guard let context else { throw ClientError("Kerberos sign-in to the domain controller didn't finish.") }
        var minor: OM_uint32 = 0
        var encrypted: Int32 = 0
        var output = gss_buffer_desc(length: 0, value: nil)
        var input = data
        let major = input.withUnsafeMutableBytes { bytes in
            var buffer = gss_buffer_desc(length: bytes.count, value: bytes.baseAddress)
            return gss_wrap(&minor, context, 1, 0, &buffer, &encrypted, &output)
        }
        defer { gss_release_buffer(&minor, &output) }
        try Self.check(major, "Couldn't seal the request")
        guard encrypted == 1, output.length > data.count, let value = output.value else {
            throw ClientError("Kerberos didn't encrypt the request, so LAPSLens didn't send it.")
        }
        let token = [UInt8](UnsafeRawBufferPointer(start: value, count: output.length))
        return (Array(token.prefix(token.count - data.count)), Array(token.suffix(data.count)))
    }

    /// Verifies and decrypts a reply; refuses one that wasn't encrypted.
    func unseal(signature: [UInt8], data: [UInt8]) throws -> [UInt8] {
        guard let context else { throw ClientError("Kerberos sign-in to the domain controller didn't finish.") }
        var minor: OM_uint32 = 0
        var encrypted: Int32 = 0
        var qop: gss_qop_t = 0
        var output = gss_buffer_desc(length: 0, value: nil)
        var token = signature + data
        let major = token.withUnsafeMutableBytes { bytes in
            var buffer = gss_buffer_desc(length: bytes.count, value: bytes.baseAddress)
            return gss_unwrap(&minor, context, &buffer, &output, &encrypted, &qop)
        }
        defer { gss_release_buffer(&minor, &output) }
        try Self.check(major, "The domain controller's reply failed its integrity check")
        guard encrypted == 1, output.length == data.count, let value = output.value else {
            throw ClientError("The domain controller's reply wasn't encrypted, so LAPSLens rejected it.")
        }
        return [UInt8](UnsafeRawBufferPointer(start: value, count: output.length))
    }

    /// Throws `message` with the GSS status when the call failed.
    private static func check(_ major: OM_uint32, _ message: String) throws {
        guard major & 0xFFFF_0000 != 0 else { return } // calling or routine error bits
        throw ClientError("\(message) (GSS 0x\(String(major, radix: 16))).")
    }

    /// A GSS OID built from DER content bytes.
    private static func oid(_ der: [UInt8]) -> gss_OID {
        let elements = UnsafeMutableRawPointer.allocate(byteCount: der.count, alignment: 1)
        elements.copyMemory(from: der, byteCount: der.count)
        let oid = gss_OID.allocate(capacity: 1)
        oid.initialize(to: gss_OID_desc(length: OM_uint32(der.count), elements: elements))
        return oid // lives for the app's lifetime
    }
}
