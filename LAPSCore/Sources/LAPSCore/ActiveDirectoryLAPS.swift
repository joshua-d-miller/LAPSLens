/*
===============================================================================
 LAPSLens | Core | ActiveDirectoryLAPS.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-10

 Purpose:
     Which LAPS attributes to read from an AD computer object, and how to
     turn them into a credential, in the order Windows uses: Windows LAPS
     encrypted, Windows LAPS JSON, then legacy Microsoft LAPS. Expiration
     comes from the matching *ExpirationTime attribute. Rotate now writes
     that same attribute, and the computer changes its password itself.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file.
                        claude
 3.0.0     2026-12-10   joshua    expirationAttribute(for:) for Rotate now.
                        claude
===============================================================================
*/

import Foundation

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------------------- //
// | LAPS attributes in AD | //
// ------------------------- //
// Which attributes to ask for, and which one wins: Windows LAPS encrypted,  //
// then Windows LAPS JSON, then legacy Microsoft LAPS, each with its         //
// expiration.                                                               //
/// Reads LAPS values from an AD computer entry.
public enum ActiveDirectoryLAPS {
    /// Every LAPS attribute LAPSLens reads.
    public static let attributes = [
        "msLAPS-EncryptedPassword", "msLAPS-Password", "msLAPS-PasswordExpirationTime",
        "ms-Mcs-AdmPwd", "ms-Mcs-AdmPwdExpirationTime"
    ]

    /// What a computer entry holds.
    public enum Value: Sendable {
        /// Readable now.
        case credential(LAPSCredential)
        /// Needs the key from a domain controller (GKDIClient), then `blob.credential(with:)`.
        case encrypted(EncryptedLAPSBlob, expiration: Date?)
    }

    /// The best LAPS value on `entry`, or an error that says why there's none.
    public static func value(from entry: LDAPEntry) throws -> Value {
        let windowsExpiration = entry.string("msLAPS-PasswordExpirationTime").flatMap(WindowsFileTime.date(fromDecimal:))
        if let blob = entry.bytes("msLAPS-EncryptedPassword") {
            return .encrypted(try EncryptedLAPSBlob(Data(blob)), expiration: windowsExpiration)
        }
        if let json = entry.bytes("msLAPS-Password") {
            var credential = try FormatDecoder.decode(Data(json), as: .windowsLAPSJSON)
            credential.expiration = windowsExpiration
            return .credential(credential)
        }
        if let legacy = entry.bytes("ms-Mcs-AdmPwd") {
            var credential = try FormatDecoder.decode(Data(legacy), as: .plaintext)
            credential.expiration = entry.string("ms-Mcs-AdmPwdExpirationTime").flatMap(WindowsFileTime.date(fromDecimal:))
            return .credential(credential)
        }
        throw LAPSDecodeError.unsupported(.plaintext, reason:
            "Found the computer, but no LAPS password you can read. It may not use LAPS, or your account isn't allowed to read it.")
    }

    /// The expiration attribute to set to now so the computer rotates at its next check: the one
    /// that goes with the password `value(from:)` shows (same order), else, when no password is
    /// readable (a tech who may reset but not read), whichever expiration is there. Nil: no LAPS.
    public static func expirationAttribute(for entry: LDAPEntry) -> String? {
        let windows = "msLAPS-PasswordExpirationTime", legacy = "ms-Mcs-AdmPwdExpirationTime"
        if entry.bytes("msLAPS-EncryptedPassword") != nil || entry.bytes("msLAPS-Password") != nil { return windows }
        if entry.bytes("ms-Mcs-AdmPwd") != nil { return legacy }
        if entry.bytes(windows) != nil { return windows }
        return entry.bytes(legacy) != nil ? legacy : nil
    }
}
