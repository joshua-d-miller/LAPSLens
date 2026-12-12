/*
===============================================================================
 LAPSLens | App | ActiveDirectorySource.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-10

 Purpose:
     Looks a computer up in Active Directory by name and returns its LAPS
     password, signed in as the tech over LDAPS (636). Encrypted Windows
     LAPS passwords are decrypted with the key from the same domain
     controller (GKDIClient, the tech's Kerberos ticket). Rotate now sets
     the password's expiration to now; the computer then changes it.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file.
                        claude
 3.0.0     2026-12-10   joshua    Rotate now.
                        claude
===============================================================================
*/

import Foundation
import LAPSCore

// ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: //
// -------------------- //
// | Active Directory | //
// -------------------- //
// LDAPS bind as the tech, find the computer by name, read the best LAPS     //
// value, and decrypt it with the DC's key if it's encrypted.                //
/// The Active Directory source.
enum ActiveDirectorySource {
    /// The LAPS credential for `computer`, read from `domainController` signed in as `user`.
    static func lookUp(computer: String, domainController: String, user: String, password: String) async throws -> LAPSCredential {
        let entry = try await withComputer(computer, domainController: domainController, user: user, password: password) { _, entry in entry }
        switch try ActiveDirectoryLAPS.value(from: entry) {
        case .credential(let credential):
            return credential
        case .encrypted(let blob, let expiration):
            let key = try await GKDIClient.groupKey(for: blob, domainController: domainController)
            var credential = try blob.credential(with: key)
            credential.expiration = expiration
            credential.setDate = credential.setDate ?? blob.updateTime
            return credential
        }
    }

    /// Sets `computer`'s LAPS password expiration to now, so it changes its password at its next
    /// policy check. Returns the expiration written. Needs reset rights on that attribute.
    static func rotate(computer: String, domainController: String, user: String, password: String) async throws -> Date {
        try await withComputer(computer, domainController: domainController, user: user, password: password) { ldap, entry in
            guard let attribute = ActiveDirectoryLAPS.expirationAttribute(for: entry) else {
                throw ClientError("\(computer) has no LAPS password expiration to reset.")
            }
            let now = Date()
            try await ldap.replace(dn: entry.dn, attribute: attribute, with: String(WindowsFileTime.fileTime(from: now) ?? 0))
            return now
        }
    }

    /// Binds to `domainController` over LDAPS as `user`, finds `computer` with the LAPS
    /// attributes, runs `body`, then unbinds.
    private static func withComputer<T>(_ computer: String, domainController: String, user: String, password: String,
                                        _ body: (LDAPClient, LDAPEntry) async throws -> T) async throws -> T {
        // shortcut: one configured DC; add DNS SRV discovery (_ldap._tcp.dc._msdcs.<domain>) when there's a domain setting.
        let connection = try await RPCConnection.open(host: domainController, port: 636, tls: true)
        defer { connection.close() }
        let ldap = LDAPClient(transport: connection)
        try await ldap.bind(user: user, password: password)
        let base = try await ldap.defaultNamingContext()
        let entry = try await ldap.findComputer(named: computer, base: base, attributes: ActiveDirectoryLAPS.attributes)
        guard let entry else {
            await ldap.unbind()
            throw ClientError("No computer named \(computer) in \(base).")
        }
        let result = try await body(ldap, entry)
        await ldap.unbind()
        return result
    }
}
