/*
===============================================================================
 LAPSLens | Core | GKDIRPC.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     The connection-oriented DCERPC bytes needed to ask a domain controller
     for a group key ([MS-RPCE], C706): bind / alter-context with a
     security trailer, request / response with packet-privacy placeholders
     and the verification trailer, faults, and the endpoint mapper's
     ept_map that finds the GKDI port. Bytes only: the app sends them and
     seals / unseals the stub with Kerberos (GSS). Cross-checked against
     dpapi-ng's RPC client (MIT); see docs/credits.md.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    No header signing; HEADER2 in the sealed
                        claude    verification trailer protects the header.
 3.0.0     2026-12-02   joshua    New file.
                        claude
===============================================================================
*/

import Foundation

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ---------------------------- //
// | Interfaces and constants | //
// ---------------------------- //
// The RPC interfaces LAPSLens talks to (endpoint mapper, GKDI's ISDKey),    //
// the transfer syntaxes Windows uses, and the packet types and auth values  //
// from [MS-RPCE].                                                           //
/// Builds and parses the DCERPC packets for ept_map and GetKey.
public enum DCERPC {
    /// An interface or transfer syntax: GUID (wire order) + version.
    public struct Syntax: Sendable {
        let uuid: [UInt8]
        let version: UInt16
        let minor: UInt16
        var bytes: [UInt8] { uuid + littleEndian16(version) + littleEndian16(minor) }
    }

    static let ndr = Syntax(uuid: guid("8a885d04-1ceb-11c9-9fe8-08002b104860"), version: 2, minor: 0)
    static let ndr64 = Syntax(uuid: guid("71710533-beba-4937-8319-b5dbef9ccc36"), version: 1, minor: 0)
    public static let endpointMapper = Syntax(uuid: guid("e1af8308-5d1f-11c9-91a4-08002b14a0fa"), version: 3, minor: 0)
    public static let isdKey = Syntax(uuid: guid("b9785960-524f-11df-8b6d-83dcded72085"), version: 1, minor: 0)
    static let bindTimeFeatures = Syntax(uuid: guid("6cb71c2c-9812-4540-0000-000000000000"), version: 1, minor: 0)

    /// Presentation contexts as Windows clients send them (NDR64; feature negotiation for GKDI).
    public static func contexts(for interface: Syntax) -> [(id: UInt16, abstract: Syntax, transfer: Syntax)] {
        var list: [(id: UInt16, abstract: Syntax, transfer: Syntax)] = [(0, interface, ndr64)]
        if interface.uuid == isdKey.uuid { list.append((1, interface, bindTimeFeatures)) }
        return list
    }

    /// PDU types ([MS-RPCE] / C706 12.6).
    enum PacketType: UInt8 {
        case request = 0, response = 2, fault = 3, bind = 11, bindAck = 12, bindNak = 13
        case alterContext = 14, alterContextResponse = 15
    }

    /// RPC_C_AUTHN_GSS_NEGOTIATE at RPC_C_AUTHN_LEVEL_PKT_PRIVACY, as [MS-GKDI] 2.1 requires.
    static let authNegotiate: UInt8 = 0x09, levelPrivacy: UInt8 = 0x06
    static let firstAndLastFragment: UInt8 = 0x03

    // ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
    // -------------------- //
    // | Building packets | //
    // -------------------- //
    // Bind and alter-context (with the SPNEGO token), requests with room    //
    // for the Kerberos signature and the verification trailer, and the      //
    // ept_map stub.                                                         //
    /// Bind (or alter-context) offering `interface`, with an optional GSS token.
    public static func bind(_ interface: Syntax, authToken: [UInt8]?, alter: Bool = false) -> [UInt8] {
        let list = contexts(for: interface)
        var body = littleEndian16(5840) + littleEndian16(5840)
        body += littleEndian32(UInt32(0)) + littleEndian32(UInt32(list.count))
        for context in list {
            body += littleEndian16(context.id) + littleEndian16(1)
            body += context.abstract.bytes + context.transfer.bytes
        }
        let trailer = authToken.map { secTrailer(padLength: 0) + $0 }
        // No header signing: public gss_wrap can't sign the header, so HEADER2 in the
        // (encrypted) verification trailer protects those fields instead ([MS-RPCE] 2.2.2.13.4).
        return pdu(alter ? .alterContext : .bind, flags: 0, body: body, trailer: trailer, authLength: authToken?.count ?? 0)
    }

    /// A request ready to seal: the stub (padded) and the 8-byte sec trailer are
    /// at `stubRange` / `trailerRange`; `signatureLength` zero bytes follow for GSS.
    public struct SealableRequest: Sendable {
        public var bytes: [UInt8]
        public let stubRange: Range<Int>
        public let trailerRange: Range<Int>
    }

    /// Request PDU for `opnum` on context 0. With `signatureLength` it carries a
    /// packet-privacy trailer and the verification trailer for `interface`.
    public static func request(opnum: UInt16, stub: [UInt8], interface: Syntax, signatureLength: Int?) -> SealableRequest {
        var stub = stub
        var trailer: [UInt8]?
        if let signatureLength {
            stub += [UInt8](repeating: 0, count: (4 - stub.count % 4) % 4) + verificationTrailer(interface, opnum: opnum)
            let pad = (16 - stub.count % 16) % 16
            stub += [UInt8](repeating: 0, count: pad)
            trailer = secTrailer(padLength: UInt8(pad)) + [UInt8](repeating: 0, count: signatureLength)
        }
        var body = littleEndian32(UInt32(stub.count)) + littleEndian16(0)
        body += littleEndian16(opnum) + stub
        let bytes = pdu(.request, flags: 0, body: body, trailer: trailer, authLength: signatureLength ?? 0)
        let trailerRange = signatureLength == nil ? bytes.count..<bytes.count : 24 + stub.count..<32 + stub.count
        return SealableRequest(bytes: bytes, stubRange: 24..<24 + stub.count, trailerRange: trailerRange)
    }

    /// [MS-RPCE] 2.2.2.13 verification trailer, sealed with the stub: PCONTEXT (interface and
    /// transfer syntax) and HEADER2 (packet type, data rep, call id, context, opnum) | END.
    static func verificationTrailer(_ interface: Syntax, opnum: UInt16) -> [UInt8] {
        var trailer: [UInt8] = [0x8A, 0xE3, 0x13, 0x71, 0x02, 0xF4, 0x36, 0x71]
        trailer += littleEndian16(0x0002) + littleEndian16(40) + interface.bytes + ndr64.bytes
        trailer += littleEndian16(0x4003) + littleEndian16(16)
        trailer += [PacketType.request.rawValue, 0, 0, 0, 0x10, 0, 0, 0] + littleEndian32(UInt32(1))
        return trailer + littleEndian16(0) + littleEndian16(opnum)
    }

    /// ept_map (opnum 3) asking for `service` over TCP/IP (NDR64 stub, as Windows sends it).
    public static func eptMapRequest(for service: Syntax) -> [UInt8] {
        /// One tower floor: protocol id and left side, then right side.
        func floor(_ protocolAndLHS: [UInt8], _ rhs: [UInt8]) -> [UInt8] {
            let left: [UInt8] = littleEndian16(UInt16(protocolAndLHS.count)) + protocolAndLHS
            return left + littleEndian16(UInt16(rhs.count)) + rhs
        }
        var tower = littleEndian16(5)
        tower += floor([0x0D] + service.uuid + littleEndian16(service.version), littleEndian16(service.minor))
        tower += floor([0x0D] + ndr.uuid + littleEndian16(ndr.version), littleEndian16(ndr.minor))
        tower += floor([0x0B], littleEndian16(0))         // connection-oriented RPC
        tower += floor([0x07], [0x00, 0x87])              // TCP port 135 (big-endian)
        tower += floor([0x09], [0, 0, 0, 0])              // IP 0.0.0.0
        let pad = (8 - (tower.count + 4) % 8) % 8
        var stub: [UInt8] = [1, 0, 0, 0, 0, 0, 0, 0] + [UInt8](repeating: 0, count: 16)
        stub += [2, 0, 0, 0, 0, 0, 0, 0] + littleEndian64(UInt64(tower.count))
        stub += littleEndian32(UInt32(tower.count)) + tower
        return stub + [UInt8](repeating: 0, count: pad + 20) + littleEndian32(UInt32(4))
    }

    // ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
    // ------------------- //
    // | Parsing replies | //
    // ------------------- //
    // Headers, bind-acks, sealed and plain responses, faults, and the TCP   //
    // port in an ept_map reply. Every length is checked against the         //
    // received bytes.                                                       //
    /// Packet type, fragment length and auth length from the 16-byte header.
    public static func header(_ bytes: [UInt8]) throws -> (type: UInt8, fragmentLength: Int, authLength: Int) {
        guard bytes.count >= 16, bytes[0] == 5, bytes[4] & 0xF0 == 0x10 else { throw rpcError("Not a DCERPC v5 little-endian PDU.") }
        return (bytes[2], Int(bytes[8]) | Int(bytes[9]) << 8, Int(bytes[10]) | Int(bytes[11]) << 8)
    }

    /// Bind-ack / alter-context-response: whether context 0 was accepted and the server's GSS token.
    public static func bindResult(_ pdu: [UInt8]) throws -> (accepted: Bool, authToken: [UInt8]?) {
        let (type, length, authLength) = try checked(pdu)
        guard type == PacketType.bindAck.rawValue || type == PacketType.alterContextResponse.rawValue else {
            throw rpcError(type == PacketType.bindNak.rawValue ? "The domain controller rejected the RPC bind." : "Unexpected RPC reply to bind.")
        }
        let bodyEnd = length - (authLength > 0 ? authLength + 8 : 0)
        var r = LittleEndianReader(Array(pdu[16..<bodyEnd]))
        _ = try r.bytes(8)                          // max frags, assoc group
        let addressLength = Int(try r.u16())
        _ = try r.bytes(addressLength + (4 - (2 + addressLength) % 4) % 4)
        let results = Int(try r.bytes(4)[0])
        guard results >= 1 else { throw rpcError("No RPC context results.") }
        let accepted = try r.u16() == 0
        let token = authLength > 0 ? Array(pdu[(length - authLength)..<length]) : nil
        return (accepted, token)
    }

    /// Where a received response's stub, sec trailer and signature are, for unsealing.
    public static func responseSections(_ pdu: [UInt8]) throws -> (stub: Range<Int>, trailer: Range<Int>, signature: Range<Int>) {
        let (type, length, authLength) = try checked(pdu)
        guard type == PacketType.response.rawValue else { throw try fault(pdu, type: type) }
        guard authLength > 0, length >= 24 + 8 + authLength else { throw rpcError("The RPC response wasn't sealed.") }
        let trailerStart = length - authLength - 8
        return (24..<trailerStart, trailerStart..<trailerStart + 8, trailerStart + 8..<length)
    }

    /// The (unsealed) response stub, without the sec-trailer padding.
    public static func responseStub(_ pdu: [UInt8]) throws -> [UInt8] {
        let sections = try responseSections(pdu)
        let pad = Int(pdu[sections.trailer.lowerBound + 2])
        guard pad <= sections.stub.count else { throw rpcError("Bad RPC padding.") }
        return Array(pdu[sections.stub.lowerBound..<sections.stub.upperBound - pad])
    }

    /// Unauthenticated response stub (endpoint mapper).
    public static func plainResponseStub(_ pdu: [UInt8]) throws -> [UInt8] {
        let (type, length, authLength) = try checked(pdu)
        guard type == PacketType.response.rawValue else { throw try fault(pdu, type: type) }
        guard authLength == 0, length >= 24 else { throw rpcError("Unexpected RPC response.") }
        return Array(pdu[24..<length])
    }

    /// First TCP port in an ept_map response.
    public static func tcpPort(fromEptMapResponse stub: [UInt8]) throws -> UInt16 {
        var tail = LittleEndianReader(Array(stub.suffix(4)))
        guard stub.count >= 52, try tail.u32() == 0 else { throw rpcError("The endpoint mapper doesn't know the key service.") }
        var r = LittleEndianReader(stub)
        _ = try r.bytes(40)
        let towers = Int(try r.u32())
        _ = try r.bytes(4 + 8 * min(towers, 64))
        for _ in 0..<min(towers, 64) {
            let towerLength = Int(try r.u32())
            _ = try r.bytes(8)                      // upper half of the length, conformance
            // Floors are read only inside this tower's bytes.
            var tower = LittleEndianReader(try r.bytes(towerLength))
            let floors = Int(try tower.u16())
            for _ in 0..<floors {
                let lhsLength = Int(try tower.u16())
                let lhs = try tower.bytes(lhsLength)
                let rhsLength = Int(try tower.u16())
                let rhs = try tower.bytes(rhsLength)
                if lhs.first == 0x07, rhs.count == 2 { return UInt16(rhs[0]) << 8 | UInt16(rhs[1]) }
            }
            _ = try r.bytes((8 - (towerLength + 4) % 8) % 8)
        }
        throw rpcError("The endpoint mapper returned no TCP port for the key service.")
    }

    // ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
    // ----------- //
    // | Helpers | //
    // ----------- //
    // The common 16-byte header, the security trailer, length checks,       //
    // faults as errors, and GUID byte order.                                //
    /// A whole PDU: header (lengths filled in), body, then the security trailer if any.
    static func pdu(_ type: PacketType, flags: UInt8, body: [UInt8], trailer: [UInt8]?, authLength: Int) -> [UInt8] {
        let length = 16 + body.count + (trailer?.count ?? 0)
        var bytes: [UInt8] = [5, 0, type.rawValue, flags | firstAndLastFragment, 0x10, 0, 0, 0]
        bytes += littleEndian16(UInt16(length)) + littleEndian16(UInt16(authLength))
        bytes += littleEndian32(UInt32(1)) + body
        return bytes + (trailer ?? [])
    }

    /// The 8-byte security trailer: SPNEGO, packet privacy, stub padding, context 0.
    static func secTrailer(padLength: UInt8) -> [UInt8] {
        [authNegotiate, levelPrivacy, padLength, 0] + littleEndian32(UInt32(0))
    }

    /// The header's fields, after checking the lengths fit the received bytes.
    static func checked(_ pdu: [UInt8]) throws -> (UInt8, Int, Int) {
        let (type, length, authLength) = try header(pdu)
        guard length <= pdu.count, length >= 16 + authLength + (authLength > 0 ? 8 : 0) else { throw rpcError("Truncated RPC PDU.") }
        return (type, length, authLength)
    }

    /// A fault (or any unexpected packet) as an error; access denied gets its own wording.
    static func fault(_ pdu: [UInt8], type: UInt8) throws -> LAPSDecodeError {
        guard type == PacketType.fault.rawValue, pdu.count >= 28 else { return rpcError("Unexpected RPC packet type \(type).") }
        var r = LittleEndianReader(Array(pdu[24..<28]))
        let status = try r.u32()
        return status == 0x0000_0005
            ? .unsupported(.windowsLAPSEncrypted, reason: "The domain controller refused the key request (access denied).")
            : rpcError(String(format: "The domain controller returned RPC fault 0x%08X.", status))
    }

    /// GUID string → wire (little-endian first three fields) bytes.
    static func guid(_ string: String) -> [UInt8] {
        let hex = Array(string.replacingOccurrences(of: "-", with: "").utf8)
        let bytes = stride(from: 0, to: hex.count, by: 2).map { UInt8(String(decoding: hex[$0..<$0 + 2], as: UTF8.self), radix: 16)! }
        var wire: [UInt8] = bytes[0..<4].reversed()
        wire += bytes[4..<6].reversed()
        wire += bytes[6..<8].reversed()
        return wire + bytes[8...]
    }
}

/// An error for a bad or unexpected RPC packet.
private func rpcError(_ reason: String) -> LAPSDecodeError { .malformed(.windowsLAPSEncrypted, reason: reason) }

/// 16-bit fields, which only RPC needs.
extension LittleEndianReader {
    /// The next unsigned 16-bit value.
    mutating func u16() throws -> UInt16 {
        let b = try bytes(2)
        return UInt16(b[0]) | UInt16(b[1]) << 8
    }
}

/// `value` as 8 little-endian bytes.
func littleEndian64(_ value: UInt64) -> [UInt8] { withUnsafeBytes(of: value.littleEndian, Array.init) }
