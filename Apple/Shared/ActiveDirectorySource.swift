/*
===============================================================================
 LAPSLens | App | ActiveDirectorySource.swift
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     Looks a computer up in Active Directory by name and returns its LAPS
     password, signed in as the tech over LDAPS (636). Encrypted Windows
     LAPS passwords are decrypted with the key from the same domain
     controller (GKDIClient, the tech's Kerberos ticket).
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file.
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
        // shortcut: one configured DC; add DNS SRV discovery (_ldap._tcp.dc._msdcs.<domain>) when there's a domain setting.
        let connection = try await RPCConnection.open(host: domainController, port: 636, tls: true)
        defer { connection.close() }
        let ldap = LDAPClient(transport: connection)
        try await ldap.bind(user: user, password: password)
        let base = try await ldap.defaultNamingContext()
        let entry = try await ldap.findComputer(named: computer, base: base, attributes: ActiveDirectoryLAPS.attributes)
        await ldap.unbind()
        guard let entry else { throw ClientError("No computer named \(computer) in \(base).") }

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
}
