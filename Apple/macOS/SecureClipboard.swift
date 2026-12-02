/*
===============================================================================
 LAPSLens | App | SecureClipboard.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     Copies a secret with the nspasteboard.org concealed type so clipboard
     managers skip it, and clears it after a delay unless something else was
     copied.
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

import AppKit

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------- //
// | Clipboard | //
// ------------- //
// Copy marks the password as concealed so clipboard managers skip it, and   //
// clears it after ClipboardClearSeconds unless something else was copied    //
// since.                                                                    //
/// Copies a secret so clipboard managers skip it (nspasteboard.org concealed
/// type) and clears it after a delay unless something else was copied since.
@MainActor
enum SecureClipboard {
    /// The nspasteboard.org marker clipboard managers respect.
    static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")

    /// Puts `secret` on the clipboard, marked concealed; clears it after `seconds` (0 = never) if it's still ours.
    static func copy(_ secret: String, clearAfter seconds: Int) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(secret, forType: .string)
        pasteboard.setData(Data(), forType: concealedType)
        let changeCount = pasteboard.changeCount

        guard seconds > 0 else { return }
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(seconds))
            // Only clear if the user hasn't copied anything else in the meantime.
            if NSPasteboard.general.changeCount == changeCount {
                NSPasteboard.general.clearContents()
            }
        }
    }
}
