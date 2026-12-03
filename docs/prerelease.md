# Testing 3.0

LAPSLens 3.0 is a prerelease. Every build is tested automatically, but some things need a real domain, which CI doesn't have. Please try them on test accounts and test computers, and report what happens.

## How to report

Post in **#laps** on [MacAdmins Slack](https://macadmins.org) or open a [GitHub issue](https://github.com/joshua-d-miller/LAPSLens/issues/new). Include your macOS version, Intel or Apple silicon, your Windows Server version, which LAPS your domain uses, and the exact message LAPSLens showed. **Never include a password or a pasted LAPS value.**

## Please test

1. **Encrypted Windows LAPS on a real domain.** The top priority: LAPSLens has never asked a real Windows Server DC for a key. Try a lookup with an account in the authorized decryptors group, then one outside it (it should be refused). See [Encrypted Windows LAPS](encrypted-windows-laps.md).
2. **Windows LAPS and legacy LAPS lookups** over LDAPS against your DCs, with your certificate authority.
3. **Permissions:** an account without read access should get *"no LAPS password you can read"*, never an error that reveals more.
4. **Pasted values** from the Entra admin center, Graph Explorer or your MDM console.
5. **Settings from a configuration profile** (Jamf Pro schema or iMazing Profile Editor manifest), including a locked domain controller.
6. **VoiceOver,** the phonetic spelling over the phone, and screen sharing during a support session (the window should stay hidden; tell us which tools still show it).

## Tested on every build

- Over 40 unit tests on macOS and Linux, including shared test vectors every LAPSLens version must pass, and 16 encrypted values made on Windows.
- The LDAP client against a real Samba Active Directory domain: reading both LAPS schemas by name, a wrong password refused, an ordinary user given no password.
- The signed and notarized app and installer, on macOS 15, 26 and 27, Apple silicon and Intel.
- The app driven like a tech would use it on macOS 26 and 27: pasting and decoding, copying to a concealed clipboard that clears on the managed timer, auto-hide, and every window hidden from screen capture.
- CodeQL security scanning.

## Known limitations

- One domain controller at a time, typed or set by profile; no automatic discovery yet.
- Sign-in to LDAP is by password; Kerberos sign-in to LDAP is planned.
- Jamf Pro, Entra ID / Intune and other MDM lookups are planned. Until then, use [Decode Pasted Value](paste.md).
- The window is in English only.
