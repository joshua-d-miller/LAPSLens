/*
===============================================================================
 LAPSLens | App | PasteView.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     Edit → Decode Pasted Value…: decode a value copied from any console
     (an MDM without an API, an encrypted Windows LAPS blob from
     PowerShell, a value someone sent). The main window is SearchView.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    Section headers and descriptions in the
                        claude    macOSLAPS style.
 3.0.0     2026-12-02   joshua    Moved from the main window to its own
                        claude    window (Edit → Decode Pasted Value…).
 3.0.0     2026-12-02   joshua    Domain controller field and Decrypt for
                        claude    encrypted Windows LAPS.
 3.0.0     2026-11-23   joshua    New file.
                        claude
===============================================================================
*/

import SwiftUI
import LAPSCore

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------------------------ //
// | Decode Pasted Value window | //
// ------------------------------ //
// Paste a value from any console, LAPSLens works out its format and shows   //
// the password. Encrypted Windows LAPS asks for a domain controller.        //
/// Decode a pasted value.
struct PasteView: View {
    /// The pasted value and what decoding it gave.
    @State private var model = PasteLookupModel()

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Paste a LAPS value")
                        .font(.title2.bold())
                    Text("Copied from any console or attribute: plaintext, Windows LAPS JSON, or an Entra ID / Microsoft Graph response.")
                        .foregroundStyle(.secondary)
                }

                TextEditor(text: $model.input)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .frame(minHeight: 90, maxHeight: 160)
                    .scrollContentBackground(.hidden)
                    .padding(6)
                    .background(.background, in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator))
                    .accessibilityLabel("Value to read")

                HStack {
                    Picker("Format", selection: $model.pinnedFormat) {
                        Text("Detect automatically").tag(LAPSFormat?.none)
                        Divider()
                        ForEach(LAPSFormat.allCases, id: \.self) { format in
                            Text(format.displayName).tag(LAPSFormat?.some(format))
                        }
                    }
                    .fixedSize()
                    Spacer()
                    Button("Clear", role: .destructive) { model.clear() }
                    Button("Read") { model.read() }
                        .keyboardShortcut(.return, modifiers: .command)
                        .buttonStyle(.borderedProminent)
                        .disabled(!model.canRead)
                }

                if let credential = model.credential {
                    Divider()
                    CredentialView(credential: credential)
                        // New credential → fresh view state (revealed, timers restarted).
                        .id(credential.password + credential.format.rawValue)
                } else if let message = model.errorMessage {
                    Label(message, systemImage: model.encryptedBlob == nil ? "exclamationmark.triangle.fill" : "lock.fill")
                        .foregroundStyle(model.encryptedBlob == nil ? Color.orange : Color.secondary)
                        .textSelection(.enabled)
                }
                if let blob = model.encryptedBlob {
                    HStack {
                        TextField("Domain controller", text: $model.domainController, prompt: Text(model.domainControllerHint))
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                            .disabled(model.domainControllerIsManaged)
                            .onSubmit { Task { await model.decrypt() } }
                        Button("Decrypt") { Task { await model.decrypt() } }
                            .disabled(model.isDecrypting || model.domainController.trimmingCharacters(in: .whitespaces).isEmpty)
                        if model.isDecrypting { ProgressView().controlSize(.small) }
                    }
                    Text("Uses your Kerberos ticket. Only members of \(blob.protectionSID) can decrypt it; the domain controller checks.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .padding(20)
        }
    }
}
