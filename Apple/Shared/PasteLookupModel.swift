/*
===============================================================================
 LAPSLens | App | PasteLookupModel.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     The Paste source: decodes a value copied from any console and clears the
     editor once it is read.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    Section headers and descriptions in the
                        claude    macOSLAPS style.
 3.0.0     2026-12-02   joshua    Encrypted Windows LAPS: decrypt with the key
                        claude    from a domain controller (GKDIClient).
 3.0.0     2026-11-23   joshua    New file.
                        claude
===============================================================================
*/

import Foundation
import Observation
import LAPSCore

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// --------------- //
// | Paste model | //
// --------------- //
// State behind the Decode Pasted Value window: the text, an optional pinned //
// format, the result, and the encrypted Windows LAPS path.                  //
/// The Paste source: decode a value copied from any console.
@MainActor
@Observable
final class PasteLookupModel {
    /// The pasted text. Cleared once it's been read.
    var input = ""
    /// nil = auto-detect.
    var pinnedFormat: LAPSFormat?
    private(set) var credential: LAPSCredential?
    private(set) var errorMessage: String?
    /// Set when the value is an encrypted Windows LAPS password waiting for a DC's key.
    private(set) var encryptedBlob: EncryptedLAPSBlob?
    private(set) var isDecrypting = false
    /// Domain controller for encrypted values (the DomainController setting).
    var domainController = UserDefaults.standard.string(forKey: PreferenceKey.domainController) ?? ""

    /// Bumped by Read and Clear, so a decryption that finishes afterwards is dropped.
    private var generation = 0

    /// True when a profile sets the DC (the field is then locked).
    var domainControllerIsManaged: Bool { UserDefaults.standard.managedDomainController != nil }

    /// Whether there's anything to read.
    var canRead: Bool {
        !input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Decodes the pasted text, or explains why it can't; an encrypted Windows LAPS value waits for `decrypt()`.
    func read() {
        generation += 1
        do {
            credential = try FormatDecoder.decode(input, as: pinnedFormat)
            errorMessage = nil
            encryptedBlob = nil
            // Don't leave the raw value (which may contain the password) sitting in the editor.
            input = ""
        } catch let error as LAPSDecodeError {
            credential = nil
            errorMessage = error.message
            encryptedBlob = nil
            if case .unsupported(.windowsLAPSEncrypted, _) = error,
               let blob = try? EncryptedLAPSBlob(Data(input.utf8)) {
                encryptedBlob = blob
                errorMessage = "This Windows LAPS password is encrypted. LAPSLens asks a domain controller for its key, as you."
            }
        } catch {
            credential = nil
            errorMessage = error.localizedDescription
        }
    }

    /// Example FQDN for the domain the password belongs to.
    var domainControllerHint: String {
        "dc01.\(encryptedBlob?.keyIdentifier.domainName ?? "example.com")"
    }

    /// Gets the key from the domain controller (Kerberos, as the signed-in user) and decrypts.
    func decrypt() async {
        let host = UserDefaults.standard.managedDomainController
            ?? domainController.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let blob = encryptedBlob, !host.isEmpty, !isDecrypting else { return }
        isDecrypting = true
        defer { isDecrypting = false }
        let started = generation
        do {
            let key = try await GKDIClient.groupKey(for: blob, domainController: host)
            guard started == generation else { return } // cleared or replaced while waiting
            var decrypted = try blob.credential(with: key)
            decrypted.setDate = decrypted.setDate ?? blob.updateTime
            credential = decrypted
            errorMessage = nil
            encryptedBlob = nil
            input = ""
        } catch let error as LAPSDecodeError {
            if started == generation { errorMessage = error.message }
        } catch {
            if started == generation { errorMessage = error.localizedDescription }
        }
    }

    /// Empties the window.
    func clear() {
        generation += 1
        input = ""
        credential = nil
        errorMessage = nil
        encryptedBlob = nil
    }
}
