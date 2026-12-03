/*
===============================================================================
 LAPSLens | App | LAPSLensApp.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     App entry point for macOS: the main window (look up a computer),
     the Decode Pasted Value window, and Settings. Every window is kept
     out of screen capture.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    Section headers and descriptions in the
                        claude    macOSLAPS style.
 3.0.0     2026-12-02   joshua    Main window is SearchView; Paste is its own
                        claude    window, Edit → Decode Pasted Value… (⇧⌘V).
 3.0.0     2026-11-23   joshua    New file.
                        claude
===============================================================================
*/

import SwiftUI

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------- //
// | App | //
// ------- //
// Three windows, each kept out of screen capture: the computer search,      //
// Decode Pasted Value (Edit menu, shift-command-V) and Settings.            //
/// LAPSLens for macOS.
@main
struct LAPSLensApp: App {
    /// The main window, the paste window and Settings.
    var body: some Scene {
        Window("LAPSLens", id: "main") {
            SearchView()
                .frame(minWidth: 560, minHeight: 440)
                .background(ScreenCaptureShield())
        }
        .defaultSize(width: 640, height: 600)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(after: .pasteboard) { DecodePastedValueCommand() }
        }

        Window("Decode Pasted Value", id: "paste") {
            PasteView()
                .frame(minWidth: 520, minHeight: 420)
                .background(ScreenCaptureShield())
        }
        .defaultSize(width: 600, height: 560)
        .windowResizability(.contentMinSize)

        Settings {
            SettingsView()
        }
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ----------------- //
// | Menu commands | //
// ----------------- //
// Items LAPSLens adds to the standard menus.                                //
/// Edit → Decode Pasted Value… (⇧⌘V)
struct DecodePastedValueCommand: View {
    /// Opens the paste window by its id.
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Decode Pasted Value…") { openWindow(id: "paste") }
            .keyboardShortcut("v", modifiers: [.command, .shift])
    }
}
