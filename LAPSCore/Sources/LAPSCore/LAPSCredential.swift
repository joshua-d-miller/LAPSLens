/*
===============================================================================
 LAPSLens | Core | LAPSCredential.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     The decoded credential, the formats LAPSLens recognises, and the errors a
     decoder can report.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    Section headers and descriptions in the
                        claude    macOSLAPS style.
 3.0.0     2026-11-23   joshua    New file.
                        claude
===============================================================================
*/

import Foundation

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ----------- //
// | Formats | //
// ----------- //
// Every way a LAPS value can be stored that LAPSLens knows about. Sources   //
// hand raw values to FormatDecoder, which picks one of these.               //
/// The storage format a LAPS value was written in.
public enum LAPSFormat: String, Sendable, CaseIterable, Codable {
    /// The value is the password itself (macOSLAPS plaintext EA, legacy `ms-Mcs-AdmPwd`, most script-based LAPS).
    case plaintext
    /// Windows LAPS unencrypted JSON as stored in AD `msLAPS-Password`: `{"n":account,"t":hexFileTime,"p":password}`.
    case windowsLAPSJSON
    /// Microsoft Graph `deviceLocalCredentialInfo` (Windows LAPS backed up to Entra), password in `passwordBase64`.
    case entraDeviceLocalCredential
    /// Windows LAPS encrypted blob (`msLAPS-EncryptedPassword`): decrypted with a key from a domain controller (EncryptedWindowsLAPS, GKDIClient).
    case windowsLAPSEncrypted
    /// macOSLAPS CMS (PKCS#7 enveloped-data) escrow. Recognised; decryption arrives with the macOSLAPS 4.0 format.
    case macOSLAPSEscrow
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// -------------- //
// | Credential | //
// -------------- //
// What every source and decoder produces and the password view shows. Lives //
// in memory only.                                                           //
/// A decoded local admin credential. Never persisted.
public struct LAPSCredential: Sendable, Equatable {
    /// The local admin password.
    public var password: String
    /// The local admin account's name, when the format records it.
    public var account: String?
    /// When the password was set / backed up, if the format records it.
    public var setDate: Date?
    /// When the password expires, if known (usually from a separate attribute).
    public var expiration: Date?
    /// Where the value came from, shown beside the password.
    public var format: LAPSFormat

    /// A credential; only the password and its format are required.
    public init(password: String,
                account: String? = nil,
                setDate: Date? = nil,
                expiration: Date? = nil,
                format: LAPSFormat) {
        self.password = password
        self.account = account
        self.setDate = setDate
        self.expiration = expiration
        self.format = format
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ---------- //
// | Errors | //
// ---------- //
// Why a value couldn't become a credential. `message`                       //
// (PasswordDisplay.swift) turns each into words for the UI.                 //
/// A decoder's refusal, with the format it was trying.
public enum LAPSDecodeError: Error, Equatable, Sendable {
    /// The source returned nothing.
    case empty
    /// The format was recognised but this app can't decode it (shown as a note in the UI).
    case unsupported(LAPSFormat, reason: String)
    /// The value claims to be a format but doesn't parse as it.
    case malformed(LAPSFormat, reason: String)
}
