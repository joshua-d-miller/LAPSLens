/*
===============================================================================
 LAPSLens | App | ScreenCaptureShield.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     Asks macOS to keep the window out of screenshots, recordings and screen
     sharing (NSWindow.sharingType = .none). Best effort; auto-hide is the
     backstop.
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
import SwiftUI

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------------ //
// | Screen capture | //
// ------------------ //
// Keeps a window out of screenshots, recordings and screen sharing. The UI  //
// test checks every LAPSLens window reports sharing state none.             //
/// Asks macOS to keep the hosting window out of screenshots, screen
/// recordings and screen sharing (`NSWindow.sharingType = .none`).
/// Best effort: some capture paths on newer macOS versions may not honour it,
/// so this complements, not replaces, auto-hide.
struct ScreenCaptureShield: NSViewRepresentable {
    /// An invisible view that sets its window's sharing type when added.
    func makeNSView(context: Context) -> NSView { ShieldView() }
    /// Nothing to update.
    func updateNSView(_ nsView: NSView, context: Context) {}

    /// Marks its window as not shareable once it's in one.
    private final class ShieldView: NSView {
        /// Applies to the window this view was just added to.
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            #if !DOCS_SCREENSHOTS // only docs.yml's unsigned screenshot build sets it
            window?.sharingType = .none
            #endif
        }
    }
}
