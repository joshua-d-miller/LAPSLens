/*
===============================================================================
 LAPSLens | App | SearchView.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-12

 Purpose:
     The main window: look up a computer by name and show its LAPS
     password. Starts with Active Directory; MDM sources join it here.
     The AD password is kept in memory only; the user name and domain
     controller are remembered (the DC can be set by profile). Rotate now
     asks AD to have the computer change its password.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file.
                        claude
 3.0.0     2026-12-10   joshua    Rotate Now.
                        claude
 3.0.0     2026-12-12   joshua    Rotate as the account that did the
                        claude    lookup.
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
    /// The computer `credential` belongs to (the field may have changed since).
    private(set) var resultComputer = ""
    /// The DC it was read from, so Rotate Now writes there even if the field has changed.
    private(set) var resultDomainController = ""
    /// The account that read it: rotating as another account could pick another schema's expiration attribute.
    private(set) var resultUser = ""
    private(set) var errorMessage: String?
    private(set) var isSearching = false
    private(set) var isRotating = false
    /// What the last Rotate Now did, and whether it failed.
    private(set) var rotationMessage: String?
    private(set) var rotationFailed = false

    /// True when a profile sets the DC (the field is then locked).
    var domainControllerIsManaged: Bool { UserDefaults.standard.managedDomainController != nil }

    /// Whether every field is filled in and no lookup is running.
    var canSearch: Bool {
        !isSearching && !isRotating && ![computerName, domainController, userName, password]
            .contains { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    /// Remembers the user name and DC, then looks the computer up; the result or error replaces the last one.
    func lookUp() async {
        guard canSearch else { return }
        isSearching = true
        defer { isSearching = false }
        credential = nil
        errorMessage = nil
        rotationMessage = nil
        let managed = UserDefaults.standard.managedDomainController
        let host = self.host
        let computer = computerName.trimmingCharacters(in: .whitespacesAndNewlines)
        let user = userName.trimmingCharacters(in: .whitespacesAndNewlines)
        UserDefaults.standard.set(userName, forKey: UserStateKey.adUserName)
        if managed == nil { UserDefaults.standard.set(host, forKey: PreferenceKey.domainController) }
        do {
            credential = try await ActiveDirectorySource.lookUp(
                computer: computer,
                domainController: host, user: user, password: password)
            resultComputer = computer
            resultDomainController = host
            resultUser = user
        } catch let error as LAPSDecodeError {
            errorMessage = error.message
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Sets the shown computer's password expiration to now in AD, so it rotates at its next check.
    func rotate() async {
        guard credential != nil, !isRotating, !isSearching else { return }
        isRotating = true
        defer { isRotating = false }
        rotationMessage = nil
        do {
            let expiration = try await ActiveDirectorySource.rotate(
                computer: resultComputer,
                domainController: resultDomainController, user: resultUser, password: password)
            credential?.expiration = expiration
            rotationFailed = false
            rotationMessage = "Rotation requested. \(resultComputer) will change its password at its next LAPS policy check; until then this password still works."
        } catch {
            rotationFailed = true
            rotationMessage = "Couldn't rotate: \(error.localizedDescription)"
        }
    }

    /// The DC to use: the profile's, else the field's.
    private var host: String {
        UserDefaults.standard.managedDomainController ?? domainController.trimmingCharacters(in: .whitespacesAndNewlines)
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
    @State private var confirmRotate = false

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
                        .accessibilityIdentifier("lookUp") // for UI tests; not read aloud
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
                    Label("\(model.resultComputer) · Active Directory", systemImage: "building.columns")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    CredentialView(credential: credential)
                        .id(credential.password + credential.format.rawValue)
                    HStack {
                        Button("Rotate Now…") { confirmRotate = true }
                            .accessibilityIdentifier("rotateNow")
                            .disabled(model.isRotating || model.isSearching)
                        if model.isRotating { ProgressView().controlSize(.small) }
                    }
                    .confirmationDialog("Rotate the password for \(model.resultComputer)?", isPresented: $confirmRotate) {
                        Button("Rotate Now") { Task { await model.rotate() } }
                            .accessibilityIdentifier("confirmRotate")
                    } message: {
                        Text("LAPSLens sets the password's expiration to now in Active Directory. The computer then makes a new password at its next LAPS policy check, and this one stops working. Your account needs permission to reset LAPS passwords.")
                    }
                    if let message = model.rotationMessage {
                        Label(message, systemImage: model.rotationFailed ? "exclamationmark.triangle.fill" : "arrow.triangle.2.circlepath")
                            .foregroundStyle(model.rotationFailed ? .orange : .secondary)
                            .textSelection(.enabled)
                    }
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
