# Security

LAPSLens shows a password that unlocks an admin account, so it's built to keep that password on screen as briefly as possible and nowhere else.

## On screen

- **Hidden from screenshots, recordings and screen sharing.** Every LAPSLens window asks macOS to leave it out of captures, so a password doesn't end up in a recorded support session. Some capture tools on newer macOS versions may not honour this, which is why the password also hides itself.
- **Hides itself** after 60 seconds (`AutoHideSeconds`).
- **Easy to read correctly:** characters are coloured by type, and the phonetic spelling is for reading it out.

## On the clipboard

- **Marked as concealed** (`org.nspasteboard.ConcealedType`), so clipboard managers that honour the marker skip it.
- **Cleared after 30 seconds** (`ClipboardClearSeconds`), unless you've copied something else since.

## Stored

- **Nothing secret.** Your AD password stays in memory while the app is open, and the LAPS password is never written anywhere. LAPSLens keeps your user name and the domain controller, so you don't retype them.
- **No logs** with passwords or credentials.

## On the network

- **LDAPS only,** with the DC's certificate checked against the Mac's trusted certificates and its name. There's no way to skip the check.
- **Your own account.** LAPSLens signs in as you, so AD's auditing shows who read which password.
- **Encrypted Windows LAPS keys** are requested with Kerberos and RPC encryption, never NTLM. See [Encrypted Windows LAPS](encrypted-windows-laps.md#what-happens).

## The app

- **Sandboxed,** allowed only outgoing network connections. It uses only Apple's public APIs.
- **Signed and notarized** with Joshua Miller's Developer ID (team `9UYK4F9BSM`).

Found a security problem? Please report it privately through [GitHub's security advisories](https://github.com/joshua-d-miller/LAPSLens/security/advisories/new), not in a public issue.
