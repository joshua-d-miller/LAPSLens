/*
===============================================================================
 LAPSLens | Core | FormatDecoder.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     Detects and decodes a raw LAPS value: plaintext, Windows LAPS JSON, Entra
     / Graph responses. Recognises macOSLAPS CMS escrow and Windows LAPS
     encrypted blobs and explains that they can't be read yet.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    Section headers and descriptions in the
                        claude    macOSLAPS style.
 3.0.0     2026-12-02   joshua    Detects msLAPS-EncryptedPassword (binary or
                        claude    base64) by its header + CMS, before escrow.
 3.0.0     2026-11-24   joshua    Encrypted Windows LAPS: "not supported yet"
                        claude    (decryption is planned), not "Windows only".
 3.0.0     2026-11-23   joshua    New file.
                        claude
===============================================================================
*/

import Foundation

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// --------------------- //
// | Detect and decode | //
// --------------------- //
// The one entry point every source uses: guess the format of a raw value    //
// (unless the source pins it) and hand it to that format's decoder.         //
/// Turns a raw value read from a source (AD attribute, Jamf EA, Graph response,
/// pasted text) into a credential. Detection is automatic; a source can pin a
/// format when the org knows what it stores.
public enum FormatDecoder {

    /// Decodes `raw`, auto-detecting the format unless `format` is given.
    public static func decode(_ raw: Data, as format: LAPSFormat? = nil) throws -> LAPSCredential {
        guard !raw.isEmpty else { throw LAPSDecodeError.empty }
        let resolved = format ?? detect(raw)
        switch resolved {
        case .plaintext:
            return try PlaintextDecoder.decode(raw)
        case .windowsLAPSJSON:
            return try WindowsLAPSJSONDecoder.decode(raw)
        case .entraDeviceLocalCredential:
            return try EntraCredentialDecoder.decode(raw)
        case .windowsLAPSEncrypted:
            throw LAPSDecodeError.unsupported(.windowsLAPSEncrypted, reason:
                "This Windows LAPS password is encrypted. Decrypting it needs the key from a domain controller, requested as you.")
        case .macOSLAPSEscrow:
            throw LAPSDecodeError.unsupported(.macOSLAPSEscrow, reason:
                "macOSLAPS escrow decryption arrives with the macOSLAPS 4.0 escrow format. Use Decrypt escrow in macOSLAPS.app for now.")
        }
    }

    /// Convenience for strings (paste, LDAP string attributes, JSON fields).
    public static func decode(_ raw: String, as format: LAPSFormat? = nil) throws -> LAPSCredential {
        try decode(Data(raw.utf8), as: format)
    }

    /// Best-guess format. Anything unrecognised is treated as plaintext, because a
    /// plaintext password can legitimately look like anything.
    public static func detect(_ raw: Data) -> LAPSFormat {
        guard let text = String(data: raw, encoding: .utf8) else {
            // Binary attribute values: an AD encrypted blob or raw DER CMS.
            if CMSDetector.isEncryptedWindowsLAPS(raw) { return .windowsLAPSEncrypted }
            return CMSDetector.isEnvelopedData(raw) ? .macOSLAPSEscrow : .windowsLAPSEncrypted
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)

        if trimmed.hasPrefix("{"), let object = jsonObject(trimmed) {
            if object["p"] is String, object["n"] != nil || object["t"] != nil {
                return .windowsLAPSJSON
            }
            if object["credentials"] is [Any] || object["passwordBase64"] is String {
                return .entraDeviceLocalCredential
            }
        }
        // msLAPS-EncryptedPassword pasted as base64 (16-byte header, then CMS).
        if trimmed.count >= 64, let bytes = Data(base64Encoded: trimmed, options: .ignoreUnknownCharacters),
           CMSDetector.isEncryptedWindowsLAPS(bytes) {
            return .windowsLAPSEncrypted
        }
        if CMSDetector.looksLikeCMS(trimmed) {
            return .macOSLAPSEscrow
        }
        return .plaintext
    }

    /// `text` as a JSON object, or nil when it isn't one.
    static func jsonObject(_ text: String) -> [String: Any]? {
        guard let data = text.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return object
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------- //
// | Plaintext | //
// ------------- //
// The value is the password: macOSLAPS extension attributes, legacy ms-Mcs- //
// AdmPwd, and every MDM API LAPSLens has seen.                              //
/// Plaintext values.
enum PlaintextDecoder {
    /// The value as the password, without the line endings consoles append.
    static func decode(_ raw: Data) throws -> LAPSCredential {
        guard let text = String(data: raw, encoding: .utf8) else {
            throw LAPSDecodeError.malformed(.plaintext, reason: "Value is not UTF-8 text.")
        }
        // Strip only line endings that scripts and consoles append; leading/trailing
        // spaces could be part of the password.
        var password = Substring(text)
        while let last = password.last, last == "\n" || last == "\r" || last == "\r\n" {
            password = password.dropLast()
        }
        guard !password.isEmpty else { throw LAPSDecodeError.empty }
        return LAPSCredential(password: String(password), format: .plaintext)
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// --------------------- //
// | Windows LAPS JSON | //
// --------------------- //
// msLAPS-Password in AD (unencrypted Windows LAPS), and the plaintext       //
// inside an encrypted blob: {"n": account, "t": hex FILETIME, "p":          //
// password}.                                                                //
/// Windows LAPS JSON values.
enum WindowsLAPSJSONDecoder {
    /// The JSON's three fields.
    private struct Payload: Decodable {
        let n: String?   // account name
        let t: String?   // update time, hex FILETIME
        let p: String    // password
    }

    /// Password, account and set time from the JSON.
    static func decode(_ raw: Data) throws -> LAPSCredential {
        let payload: Payload
        do {
            payload = try JSONDecoder().decode(Payload.self, from: raw)
        } catch {
            throw LAPSDecodeError.malformed(.windowsLAPSJSON, reason: "Expected {\"n\",\"t\",\"p\"} JSON.")
        }
        guard !payload.p.isEmpty else { throw LAPSDecodeError.empty }
        return LAPSCredential(password: payload.p,
                              account: payload.n,
                              setDate: payload.t.flatMap(WindowsFileTime.date(fromHex:)),
                              format: .windowsLAPSJSON)
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------------------------ //
// | Entra ID / Microsoft Graph | //
// ------------------------------ //
// Windows LAPS backed up to Entra: Graph's deviceLocalCredentialInfo, with  //
// the password base64-encoded.                                              //
/// Graph deviceLocalCredentialInfo values.
enum EntraCredentialDecoder {
    /// One backed-up credential.
    private struct Credential: Decodable {
        let accountName: String?
        let backupDateTime: String?
        let passwordBase64: String
    }
    /// The whole response: every backup Graph keeps.
    private struct Info: Decodable {
        let credentials: [Credential]
    }

    /// Accepts the full `deviceLocalCredentialInfo` (picks the newest backup) or a single credential object.
    static func decode(_ raw: Data) throws -> LAPSCredential {
        let decoder = JSONDecoder()
        let candidates: [Credential]
        if let info = try? decoder.decode(Info.self, from: raw) {
            candidates = info.credentials
        } else if let single = try? decoder.decode(Credential.self, from: raw) {
            candidates = [single]
        } else {
            throw LAPSDecodeError.malformed(.entraDeviceLocalCredential,
                                            reason: "Expected a Graph deviceLocalCredentialInfo response.")
        }

        let dated = candidates.map { ($0, $0.backupDateTime.flatMap(parseISO8601)) }
        guard let best = dated.max(by: { ($0.1 ?? .distantPast) < ($1.1 ?? .distantPast) }) else {
            throw LAPSDecodeError.empty
        }
        let (newest, date) = best
        // Graph names no character encoding: Windows LAPS backs up UTF-16LE, other
        // Intune paths UTF-8. A password never holds NUL, so UTF-8 that fails or
        // has NULs (UTF-16LE's high bytes) is read as UTF-16LE.
        guard let bytes = Data(base64Encoded: newest.passwordBase64) else {
            throw LAPSDecodeError.malformed(.entraDeviceLocalCredential, reason: "passwordBase64 is not valid base64.")
        }
        let utf8 = String(data: bytes, encoding: .utf8)
        guard let password = utf8.flatMap({ $0.contains("\0") ? nil : $0 })
                ?? (bytes.count.isMultiple(of: 2) ? String(data: bytes, encoding: .utf16LittleEndian) : nil),
              !password.contains("\0") else {
            throw LAPSDecodeError.malformed(.entraDeviceLocalCredential, reason: "passwordBase64 is neither UTF-8 nor UTF-16LE text.")
        }
        guard !password.isEmpty else { throw LAPSDecodeError.empty }
        return LAPSCredential(password: password,
                              account: newest.accountName,
                              setDate: date,
                              format: .entraDeviceLocalCredential)
    }

    /// Graph returns up to 7 fractional digits ("2026-02-01T10:00:00.1234567Z");
    /// ISO8601DateFormatter reliably handles 3, so trim the fraction first.
    static func parseISO8601(_ input: String) -> Date? {
        var string = input
        if let dot = string.firstIndex(of: "."),
           let end = string[dot...].firstIndex(where: { !$0.isNumber && $0 != "." }) {
            let fraction = String(string[string.index(after: dot)..<end].prefix(3))
            let replacement = "." + fraction.padding(toLength: 3, withPad: "0", startingAt: 0)
            string.replaceSubrange(dot..<end, with: replacement)
        }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = formatter.date(from: string) { return date }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: string)
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ----------------- //
// | CMS detection | //
// ----------------- //
// macOSLAPS escrow is a CMS EnvelopedData; so is the inside of an encrypted //
// Windows LAPS value (after its 16-byte header). Detection only: decrypting //
// is elsewhere.                                                             //
/// Spots CMS EnvelopedData in text or bytes.
enum CMSDetector {
    /// DER encoding of OID 1.2.840.113549.1.7.3 (pkcs7-envelopedData).
    static let envelopedDataOID: [UInt8] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03]

    /// PEM, or long base64 that decodes to EnvelopedData.
    static func looksLikeCMS(_ text: String) -> Bool {
        if text.hasPrefix("-----BEGIN PKCS7-----") || text.hasPrefix("-----BEGIN CMS-----") {
            return true
        }
        // Bare base64 DER. Short values are far more likely to be plaintext passwords.
        guard text.count >= 64, text.hasPrefix("MI"),
              let der = Data(base64Encoded: text, options: .ignoreUnknownCharacters) else { return false }
        return isEnvelopedData(der)
    }

    /// msLAPS-EncryptedPassword: a 16-byte header, then CMS EnvelopedData.
    static func isEncryptedWindowsLAPS(_ bytes: Data) -> Bool {
        bytes.count > 16 && isEnvelopedData(bytes.dropFirst(16))
    }

    /// A DER SEQUENCE carrying the pkcs7-envelopedData OID near its start.
    static func isEnvelopedData(_ der: Data) -> Bool {
        let head = [UInt8](der.prefix(32))
        guard head.first == 0x30, head.count >= envelopedDataOID.count else { return false }
        for start in 0...(head.count - envelopedDataOID.count)
        where Array(head[start..<start + envelopedDataOID.count]) == envelopedDataOID {
            return true
        }
        return false
    }
}
