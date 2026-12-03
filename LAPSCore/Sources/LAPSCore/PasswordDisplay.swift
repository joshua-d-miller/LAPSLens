/*
===============================================================================
 LAPSLens | Core | PasswordDisplay.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     Splits a password into groups of four and tags each character (letter,
     digit, symbol, space) for colour coding; user-facing names for formats and
     errors.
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
// | Display | //
// ----------- //
// How the password view lays a password out: groups of four, each character //
// tagged so digits and symbols get their own colour.                        //
/// What kind of character this is, so the UI can colour digits and symbols
/// differently from letters (helps with l/I/1, O/0 confusion).
public enum CharacterKind: Sendable, Hashable {
    /// Kinds that are coloured differently.
    case uppercase, lowercase, digit, symbol, space
}

/// One character of a password, ready to draw.
public struct PasswordCharacter: Sendable, Hashable, Identifiable {
    /// Position in the password; stable identity for SwiftUI lists.
    public let id: Int
    /// The character itself.
    public let character: Character
    /// Its kind, for colour.
    public let kind: CharacterKind

    /// What to draw. Spaces become a visible "␣".
    public var glyph: String { kind == .space ? "␣" : String(character) }
}

/// Splits and tags passwords for the password view.
public enum PasswordDisplay {
    /// Every character of `password`, tagged with its kind and position.
    public static func characters(_ password: String) -> [PasswordCharacter] {
        password.enumerated().map { index, character in
            PasswordCharacter(id: index, character: character, kind: kind(of: character))
        }
    }

    /// Splits the password into groups of `size` (default 4) for easier reading.
    public static func groups(_ password: String, size: Int = 4) -> [[PasswordCharacter]] {
        let all = characters(password)
        guard size > 0, !all.isEmpty else { return all.isEmpty ? [] : [all] }
        return stride(from: 0, to: all.count, by: size).map {
            Array(all[$0..<min($0 + size, all.count)])
        }
    }

    /// Space, digit, upper / lower case letter, or anything else (a symbol).
    static func kind(of character: Character) -> CharacterKind {
        if character == " " { return .space }
        if character.isNumber { return .digit }
        if character.isLetter { return character.isUppercase ? .uppercase : .lowercase }
        return .symbol
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// -------------------- //
// | User-facing text | //
// -------------------- //
// Names and messages shown in the app, kept beside the types they describe. //
/// A format's name as the UI shows it.
extension LAPSFormat {
    /// For example "Windows LAPS (JSON)".
    public var displayName: String {
        switch self {
        case .plaintext: "Plaintext"
        case .windowsLAPSJSON: "Windows LAPS (JSON)"
        case .entraDeviceLocalCredential: "Entra ID / Microsoft Graph"
        case .windowsLAPSEncrypted: "Windows LAPS (encrypted)"
        case .macOSLAPSEscrow: "macOSLAPS escrow"
        }
    }
}

/// A decode error in words for the UI.
extension LAPSDecodeError {
    /// The sentence shown under the paste box or search field.
    public var message: String {
        switch self {
        case .empty:
            "The value is empty."
        case .unsupported(_, let reason):
            reason
        case .malformed(let format, let reason):
            "This doesn't look like valid \(format.displayName). \(reason)"
        }
    }
}
