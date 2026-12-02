/*
===============================================================================
 LAPSLens | App | Preferences.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     Settings keys and defaults. A configuration profile can force any of them;
     keep Profile Manifests/ and PLIST Example/ in step (CI checks).
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    Section headers and descriptions in the
                        claude    macOSLAPS style.
 3.0.0     2026-12-02   joshua    DomainController for encrypted Windows LAPS.
                        claude
 3.0.0     2026-11-23   joshua    New file.
                        claude
===============================================================================
*/

import Foundation

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// ------------ //
// | Settings | //
// ------------ //
// Every setting a configuration profile can force. CI fails if one is       //
// missing from the Jamf schema, the ProfileManifests file or the example    //
// plist.                                                                    //
/// UserDefaults keys. Organisations can force these with a configuration
/// profile (managed preferences override the user's choice automatically).
enum PreferenceKey {
    /// Seconds before a copied password is cleared from the clipboard. 0 = never.
    static let clipboardClearSeconds = "ClipboardClearSeconds"
    /// Seconds before a revealed password is hidden again. 0 = never.
    static let autoHideSeconds = "AutoHideSeconds"
    /// Domain controller (FQDN) asked for encrypted Windows LAPS keys. Empty = ask.
    static let domainController = "DomainController"
}

extension UserDefaults {
    /// The domain controller a profile forces, or nil when none is forced
    /// or the forced value is empty (empty = ask, so the field stays editable).
    var managedDomainController: String? {
        guard objectIsForced(forKey: PreferenceKey.domainController) else { return nil }
        let host = string(forKey: PreferenceKey.domainController)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return host.isEmpty ? nil : host
    }
}

/// Values used when neither the user nor a profile has set one.
enum PreferenceDefault {
    static let clipboardClearSeconds = 30
    static let autoHideSeconds = 60
}
