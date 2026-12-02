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
 3.0.0     2026-12-02   joshua    Main window is SearchView; Paste is its own
                        claude    window, Edit → Decode Pasted Value… (⇧⌘V).
 3.0.0     2026-11-23   joshua    New file.
                        claude
===============================================================================
*/

import SwiftUI

@main
struct LAPSLensApp: App {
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

/// Edit → Decode Pasted Value… (⇧⌘V)
struct DecodePastedValueCommand: View {
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Decode Pasted Value…") { openWindow(id: "paste") }
            .keyboardShortcut("v", modifiers: [.command, .shift])
    }
}
