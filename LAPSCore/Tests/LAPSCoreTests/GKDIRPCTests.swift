/*
===============================================================================
 LAPSLens | Tests | GKDIRPCTests.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     DCERPC bytes for GetKey: ept_map request and response (expected bytes
     from dpapi-ng tests/test_epm.py, MIT), bind / request layout with the
     packet-privacy trailer, bind-ack parsing and faults.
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
// ---------------- //
// | DCERPC bytes | //
// ---------------- //
// ept_map against dpapi-ng's bytes, bind and request layout (packet         //
// privacy, HEADER2), reply parsing and faults.                              //
final class GKDIRPCTests: XCTestCase {

    func testEptMapRequestMatchesWindows() {
        let expected = hex("01000000000000000000000000000000000000000000000002000000000000004b000000000000004b000000050013000d605978b94f52df118b6d83dcded7208501000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000b020000000100070200008701000904000000000000000000000000000000000000000000000000000004000000")
        XCTAssertEqual(DCERPC.eptMapRequest(for: DCERPC.isdKey), expected)
    }

    func testEptMapResponseGivesFirstTCPPort() throws {
        let response = hex("0000000000000000000000000000000000000000030000000400000000000000000000000000000003000000000000000300000000000000040000000000000005000000000000004b000000000000004b000000050013000d605978b94f52df118b6d83dcded7208501000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000b020000000100070200c208010009040000000000004b000000000000004b000000050013000d605978b94f52df118b6d83dcded7208501000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000b020000000100070200c206010009040000000000004b000000000000004b000000050013000d605978b94f52df118b6d83dcded7208501000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000b020000000100070200c2030100090400000000000000000000")
        XCTAssertEqual(try DCERPC.tcpPort(fromEptMapResponse: response), 0xC208)
        var failed = response
        failed[failed.count - 4] = 0xD6 // EPT_S_NOT_REGISTERED-style status
        XCTAssertThrowsError(try DCERPC.tcpPort(fromEptMapResponse: failed))
    }

    func testBindLayout() throws {
        let token: [UInt8] = [0xAA, 0xBB, 0xCC]
        let bind = DCERPC.bind(DCERPC.isdKey, authToken: token)
        let (type, length, authLength) = try DCERPC.header(bind)
        XCTAssertEqual(type, 11)
        XCTAssertEqual(length, bind.count)
        XCTAssertEqual(authLength, 3)
        XCTAssertEqual(bind[3], 0x03) // first + last fragment; no header signing (HEADER2 instead)
        XCTAssertEqual(bind[24], 2)   // two presentation contexts (NDR64 + feature negotiation)
        XCTAssertEqual(Array(bind.suffix(11)), [0x09, 0x06, 0, 0, 0, 0, 0, 0] + token)
        XCTAssertEqual(try DCERPC.header(DCERPC.bind(DCERPC.endpointMapper, authToken: nil, alter: true)).type, 14)
    }

    func testSealableRequestLayout() throws {
        let stub = [UInt8](repeating: 0x11, count: 44)
        let request = DCERPC.request(opnum: 0, stub: stub, interface: DCERPC.isdKey, signatureLength: 76)
        let (type, length, authLength) = try DCERPC.header(request.bytes)
        XCTAssertEqual(type, 0)
        XCTAssertEqual(length, request.bytes.count)
        XCTAssertEqual(authLength, 76)
        XCTAssertEqual(request.stubRange.lowerBound, 24)
        XCTAssertEqual(request.stubRange.count % 16, 0) // padded for sealing
        XCTAssertEqual(request.trailerRange.upperBound + 76, request.bytes.count)
        let trailer = Array(request.bytes[request.trailerRange])
        XCTAssertEqual(trailer[0], 0x09) // negotiate
        XCTAssertEqual(trailer[1], 0x06) // packet privacy
        // Stub, then pad to 4, then the verification trailer: PCONTEXT, then HEADER2 | END.
        let trailerStart = 24 + 44
        XCTAssertEqual(Array(request.bytes[trailerStart..<trailerStart + 8]), [0x8A, 0xE3, 0x13, 0x71, 0x02, 0xF4, 0x36, 0x71])
        XCTAssertEqual(Array(request.bytes[trailerStart + 8..<trailerStart + 10]), [0x02, 0x00])
        let header2 = trailerStart + 8 + 44
        XCTAssertEqual(Array(request.bytes[header2..<header2 + 4]), [0x03, 0x40, 16, 0])
        XCTAssertEqual(Array(request.bytes[header2 + 4..<header2 + 20]), [0, 0, 0, 0, 0x10, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])

        let plain = DCERPC.request(opnum: 3, stub: stub, interface: DCERPC.endpointMapper, signatureLength: nil)
        XCTAssertEqual(plain.bytes.count, 24 + 44)
    }

    func testBindAckAndResponseParsing() throws {
        // bind_ack: frags, assoc group, sec addr "135\0", pad, 1 result (accepted), token.
        var body: [UInt8] = [0xB8, 0x10, 0xB8, 0x10, 1, 0, 0, 0, 4, 0] + Array("135".utf8) + [0]
        body += [0, 0] + [1, 0, 0, 0] + [0, 0, 0, 0] + DCERPC.ndr64.bytes + [0, 0, 0, 0]
        let token: [UInt8] = [1, 2, 3, 4]
        let ack = DCERPC.pdu(.bindAck, flags: 0, body: body, trailer: DCERPC.secTrailer(padLength: 0) + token, authLength: 4)
        let result = try DCERPC.bindResult(ack)
        XCTAssertTrue(result.accepted)
        XCTAssertEqual(result.authToken, token)

        // Sealed response: alloc hint, context, cancel, reserved, stub (+2 pad), trailer, signature.
        let stub: [UInt8] = [9, 9, 9, 9, 9, 9]
        let responseBody: [UInt8] = [8, 0, 0, 0, 0, 0, 0, 0] + stub + [0, 0]
        let response = DCERPC.pdu(.response, flags: 0, body: responseBody,
                                  trailer: DCERPC.secTrailer(padLength: 2) + [7, 7, 7, 7], authLength: 4)
        let sections = try DCERPC.responseSections(response)
        XCTAssertEqual(sections.stub, 24..<32)
        XCTAssertEqual(Array(response[sections.signature]), [7, 7, 7, 7])
        XCTAssertEqual(try DCERPC.responseStub(response), stub)
    }

    func testFaultsBecomeClearErrors() {
        let accessDenied = DCERPC.pdu(.fault, flags: 0, body: [0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0],
                                      trailer: nil, authLength: 0)
        XCTAssertThrowsError(try DCERPC.plainResponseStub(accessDenied)) { error in
            guard case .unsupported(.windowsLAPSEncrypted, _)? = error as? LAPSDecodeError else { return XCTFail("\(error)") }
        }
        let other = DCERPC.pdu(.fault, flags: 0, body: [0, 0, 0, 0, 0, 0, 0, 0, 0x1C, 0, 0, 0x1C, 0, 0, 0, 0],
                               trailer: nil, authLength: 0)
        XCTAssertThrowsError(try DCERPC.plainResponseStub(other)) { error in
            XCTAssertTrue("\(error)".contains("0x1C00001C"), "\(error)")
        }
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
