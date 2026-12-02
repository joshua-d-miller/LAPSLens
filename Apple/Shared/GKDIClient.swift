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
 3.0.0     2026-12-02   joshua    New file.
                        claude
===============================================================================
*/

import Darwin
import Foundation
import GSS
import LAPSCore
import Network

enum GKDIClient {
    /// The group key envelope for `blob`, from `domainController` (its FQDN, for Kerberos).
    static func groupKey(for blob: EncryptedLAPSBlob, domainController: String) async throws -> GroupKeyEnvelope {
        let port = try await keyServicePort(domainController)
        let connection = try await RPCConnection.open(host: domainController, port: port)
        defer { connection.close() }

        let gss = try GSSContext(service: "host@\(domainController)")
        var input: [UInt8]?
        var sentFirst = false
        var signHeader = false
        while true {
            let (complete, token) = try gss.step(input)
            if !token.isEmpty {
                let reply = try await connection.exchange(DCERPC.bind(DCERPC.isdKey, authToken: token, alter: sentFirst))
                let result = try DCERPC.bindResult(reply)
                guard result.accepted else { throw ClientError("The domain controller didn't accept the key-service binding.") }
                if !sentFirst { signHeader = result.signHeader }
                sentFirst = true
                input = result.authToken
            }
            if complete { break }
            guard !token.isEmpty else { throw ClientError("Kerberos sign-in to the domain controller didn't finish.") }
        }

        let stub = [UInt8](try blob.getKeyRequest)
        let draft = DCERPC.request(opnum: 0, stub: stub, interface: DCERPC.isdKey, signatureLength: 0)
        let signatureLength = try gss.signatureLength(stubLength: draft.stubRange.count)
        var request = DCERPC.request(opnum: 0, stub: stub, interface: DCERPC.isdKey, signatureLength: signatureLength)
        try gss.seal(&request.bytes, stub: request.stubRange, trailer: request.trailerRange, signHeader: signHeader)

        var reply = try await connection.exchange(request.bytes)
        let sections = try DCERPC.responseSections(reply)
        try gss.unseal(&reply, stub: sections.stub, trailer: sections.trailer, signature: sections.signature, signHeader: signHeader)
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

struct ClientError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

// MARK: - TCP

/// One TCP (or TLS, for LDAPS) connection: whole RPC PDUs, or raw bytes for LDAP.
final class RPCConnection: LDAPTransport, @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "LAPSLens.rpc")

    private init(_ connection: NWConnection) { self.connection = connection }

    static func open(host: String, port: UInt16, tls: Bool = false) async throws -> RPCConnection {
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = 10
        // TLS uses the system trust store, so the org's AD certificate authority must be trusted (usually by profile).
        let parameters = NWParameters(tls: tls ? NWProtocolTLS.Options() : nil, tcp: tcp)
        let rpc = RPCConnection(NWConnection(host: .init(host), port: .init(rawValue: port)!, using: parameters))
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
                default:
                    break
                }
            }
            rpc.connection.start(queue: rpc.queue)
        }
        return rpc
    }

    func close() { connection.cancel() }

    func send(_ bytes: [UInt8]) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: Data(bytes), completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            })
        }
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

    func receive(_ count: Int) async throws -> [UInt8] {
        guard count > 0 else { return [] }
        return try await withCheckedThrowingContinuation { continuation in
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
    }
}

// MARK: - Kerberos (GSS-API, SPNEGO, DCE style)

/// A GSS security context to the DC, using the user's Kerberos ticket.
final class GSSContext: @unchecked Sendable {
    private var context: gss_ctx_id_t?
    private var target: gss_name_t?

    // OIDs as DER content, so no C globals are touched.
    nonisolated(unsafe) private static let hostBasedService = oid([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x01, 0x04]) // 1.2.840.113554.1.2.1.4
    nonisolated(unsafe) private static let spnego = oid([0x2B, 0x06, 0x01, 0x05, 0x05, 0x02])                                    // 1.3.6.1.5.5.2

    private static let flags: OM_uint32 = 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x1000 // mutual, replay, sequence, conf, integ, DCE style
    private static let iovData: OM_uint32 = 1, iovHeader: OM_uint32 = 2, iovSignOnly: OM_uint32 = 11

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
        guard let target else { throw ClientError("Bad domain controller name.") }
        let major = inputBytes.withUnsafeMutableBytes { bytes in
            var inputBuffer = gss_buffer_desc(length: bytes.count, value: bytes.baseAddress)
            return withUnsafeMutablePointer(to: &inputBuffer) { pointer in
                gss_init_sec_context(&minor, nil, &context, target, Self.spnego, Self.flags, 0, nil,
                                     input == nil ? nil : pointer, nil, &output, nil, nil)
            }
        }
        defer { gss_release_buffer(&minor, &output) }
        try Self.check(major, "Kerberos sign-in to the domain controller failed. Make sure you have a Kerberos ticket (Platform SSO, the Kerberos SSO extension, or kinit)")
        let token = output.value.map { [UInt8](UnsafeRawBufferPointer(start: $0, count: output.length)) } ?? []
        return (major & 0x1 == 0, token) // GSS_S_CONTINUE_NEEDED is bit 0
    }

    /// Size of the signature (GSS header token) for a sealed stub of this length.
    func signatureLength(stubLength: Int) throws -> Int {
        var minor: OM_uint32 = 0
        var iov = [gss_iov_buffer_desc(type: Self.iovData, buffer: gss_buffer_desc(length: stubLength, value: nil)),
                   gss_iov_buffer_desc(type: Self.iovHeader, buffer: gss_buffer_desc(length: 0, value: nil))]
        let major = try Self.iov(Self.wrapIOVLength, "gss_wrap_iov_length")(&minor, context, 1, 0, nil, &iov, Int32(iov.count))
        try Self.check(major, "Couldn't size the sealed request")
        return iov[1].buffer.length
    }

    /// Encrypts the stub in place and writes the signature after the sec trailer.
    func seal(_ pdu: inout [UInt8], stub: Range<Int>, trailer: Range<Int>, signHeader: Bool) throws {
        let wrap = try Self.iov(Self.wrapIOV, "gss_wrap_iov")
        var minor: OM_uint32 = 0
        var state: Int32 = 0
        let major = pdu.withUnsafeMutableBytes { bytes in
            var iov = Self.buffers(bytes, stub: stub, trailer: trailer, signature: trailer.upperBound..<bytes.count, signHeader: signHeader)
            return wrap(&minor, context, 1, 0, &state, &iov, Int32(iov.count))
        }
        try Self.check(major, "Couldn't seal the request")
    }

    /// Verifies and decrypts a response's stub in place.
    func unseal(_ pdu: inout [UInt8], stub: Range<Int>, trailer: Range<Int>, signature: Range<Int>, signHeader: Bool) throws {
        let unwrap = try Self.iov(Self.unwrapIOV, "gss_unwrap_iov")
        var minor: OM_uint32 = 0
        var state: Int32 = 0
        var qop: gss_qop_t = 0
        let major = pdu.withUnsafeMutableBytes { bytes in
            var iov = Self.buffers(bytes, stub: stub, trailer: trailer, signature: signature, signHeader: signHeader)
            return unwrap(&minor, context, &state, &qop, &iov, Int32(iov.count))
        }
        try Self.check(major, "The domain controller's reply failed its integrity check")
    }

    /// [MS-RPCE] 3.3.1.5.2: header and sec trailer are signed (when negotiated), the stub sealed.
    private static func buffers(_ bytes: UnsafeMutableRawBufferPointer, stub: Range<Int>, trailer: Range<Int>,
                                signature: Range<Int>, signHeader: Bool) -> [gss_iov_buffer_desc] {
        func buffer(_ type: OM_uint32, _ range: Range<Int>) -> gss_iov_buffer_desc {
            gss_iov_buffer_desc(type: type, buffer: gss_buffer_desc(length: range.count, value: bytes.baseAddress! + range.lowerBound))
        }
        var iov = [buffer(iovData, stub), buffer(iovHeader, signature)]
        if signHeader {
            iov.insert(buffer(iovSignOnly, 0..<stub.lowerBound), at: 0)
            iov.insert(buffer(iovSignOnly, trailer), at: 2)
        }
        return iov
    }

    // GSS.framework (Heimdal) implements the IOV calls DCE RPC sealing needs, but the
    // SDK doesn't declare them; macOS 15-27 export them only as __ApplePrivate_* (seen
    // with dyld_info in CI). shortcut: private symbols are fine for the Developer ID
    // build; an App Store build needs our own RFC 4121 sealing instead.
    private typealias WrapIOV = @convention(c) (UnsafeMutablePointer<OM_uint32>?, gss_ctx_id_t?, Int32, gss_qop_t,
                                                UnsafeMutablePointer<Int32>?, UnsafeMutablePointer<gss_iov_buffer_desc>?, Int32) -> OM_uint32
    private typealias UnwrapIOV = @convention(c) (UnsafeMutablePointer<OM_uint32>?, gss_ctx_id_t?, UnsafeMutablePointer<Int32>?,
                                                  UnsafeMutablePointer<gss_qop_t>?, UnsafeMutablePointer<gss_iov_buffer_desc>?, Int32) -> OM_uint32
    private static let wrapIOV: WrapIOV? = symbol("gss_wrap_iov")
    private static let wrapIOVLength: WrapIOV? = symbol("gss_wrap_iov_length")
    private static let unwrapIOV: UnwrapIOV? = symbol("gss_unwrap_iov")

    private static func symbol<T>(_ name: String) -> T? {
        let any = UnsafeMutableRawPointer(bitPattern: -2) // RTLD_DEFAULT
        guard let address = dlsym(any, name) ?? dlsym(any, "__ApplePrivate_" + name) else { return nil }
        return unsafeBitCast(address, to: T.self)
    }

    private static func iov<T>(_ function: T?, _ name: String) throws -> T {
        guard let function else {
            throw ClientError("This version of macOS doesn't provide \(name), which decrypting needs. Please report it with your macOS version.")
        }
        return function
    }

    private static func check(_ major: OM_uint32, _ message: String) throws {
        guard major & 0xFFFF_0000 != 0 else { return } // calling or routine error bits
        throw ClientError("\(message) (GSS 0x\(String(major, radix: 16))).")
    }

    private static func oid(_ der: [UInt8]) -> gss_OID {
        let elements = UnsafeMutableRawPointer.allocate(byteCount: der.count, alignment: 1)
        elements.copyMemory(from: der, byteCount: der.count)
        let oid = gss_OID.allocate(capacity: 1)
        oid.initialize(to: gss_OID_desc(length: OM_uint32(der.count), elements: elements))
        return oid // lives for the app's lifetime
    }
}
