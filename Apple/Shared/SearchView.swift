/*
===============================================================================
 LAPSLens | App | SearchView.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     The main window: look up a computer by name and show its LAPS
     password. Starts with Active Directory; MDM sources join it here.
     The AD password is kept in memory only; the user name and domain
     controller are remembered (the DC can be set by profile).
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file.
                        claude
===============================================================================
*/

import LAPSCore
import Observation
import SwiftUI

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ---------------- //
// | Search model | //
// ---------------- //
// State behind the main window: what to look up, how to reach AD (the       //
// password in memory only), and the result.                                 //
/// Per-user values LAPSLens remembers; not organization settings.
enum UserStateKey {
    static let adUserName = "ADUserName"
}

/// The main window's state.
@MainActor
@Observable
final class SearchModel {
    var computerName = ""
    var domainController = UserDefaults.standard.string(forKey: PreferenceKey.domainController) ?? ""
    var userName = UserDefaults.standard.string(forKey: UserStateKey.adUserName) ?? ""
    var password = ""
    private(set) var credential: LAPSCredential?
    private(set) var errorMessage: String?
    private(set) var isSearching = false

    /// True when a profile sets the DC (the field is then locked).
    var domainControllerIsManaged: Bool { UserDefaults.standard.objectIsForced(forKey: PreferenceKey.domainController) }

    /// Whether every field is filled in and no lookup is running.
    var canSearch: Bool {
        !isSearching && ![computerName, domainController, userName, password]
            .contains { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    /// Remembers the user name and DC, then looks the computer up; the result or error replaces the last one.
    func lookUp() async {
        guard canSearch else { return }
        isSearching = true
        defer { isSearching = false }
        credential = nil
        errorMessage = nil
        let host = domainController.trimmingCharacters(in: .whitespacesAndNewlines)
        UserDefaults.standard.set(userName, forKey: UserStateKey.adUserName)
        if !domainControllerIsManaged { UserDefaults.standard.set(host, forKey: PreferenceKey.domainController) }
        do {
            credential = try await ActiveDirectorySource.lookUp(
                computer: computerName.trimmingCharacters(in: .whitespacesAndNewlines),
                domainController: host, user: userName.trimmingCharacters(in: .whitespacesAndNewlines), password: password)
        } catch let error as LAPSDecodeError {
            errorMessage = error.message
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// --------------- //
// | Main window | //
// --------------- //
// Computer name and Look Up, the Active Directory sign-in fields, then the  //
// password view (or why there's none).                                      //
/// The main window.
struct SearchView: View {
    @State private var model = SearchModel()

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Look up a computer")
                        .font(.title2.bold())
                    Text("Reads the LAPS password from Active Directory as you: legacy Microsoft LAPS, Windows LAPS, and encrypted Windows LAPS.")
                        .foregroundStyle(.secondary)
                }

                HStack {
                    TextField("Computer name", text: $model.computerName, prompt: Text("Computer name, e.g. LT-04821"))
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                    Button("Look Up") { Task { await model.lookUp() } }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!model.canSearch)
                    if model.isSearching { ProgressView().controlSize(.small) }
                }

                GroupBox("Active Directory") {
                    Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                        GridRow {
                            Text("Domain controller").foregroundStyle(.secondary)
                            TextField("Domain controller", text: $model.domainController, prompt: Text("dc01.corp.example.com"))
                                .disabled(model.domainControllerIsManaged)
                        }
                        GridRow {
                            Text("User").foregroundStyle(.secondary)
                            TextField("User", text: $model.userName, prompt: Text("you@corp.example.com"))
                                .textContentType(.username)
                        }
                        GridRow {
                            Text("Password").foregroundStyle(.secondary)
                            SecureField("Password", text: $model.password)
                                .textContentType(.password)
                        }
                    }
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                    .padding(4)
                }

                if let credential = model.credential {
                    Divider()
                    Label("Active Directory", systemImage: "building.columns")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    CredentialView(credential: credential)
                        .id(credential.password + credential.format.rawValue)
                } else if let message = model.errorMessage {
                    Label(message, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .textSelection(.enabled)
                }

                Text("Have a value from another console? Edit → Decode Pasted Value… (⇧⌘V)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(20)
        }
    }
}
