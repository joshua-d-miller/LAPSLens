# LAPSLens

![LAPSLens icon](images/icon.png){ align=right width=120 }

**LAPSLens looks up a computer's LAPS password by name, wherever your organization keeps it.** It's a Mac app for help desk techs and admins: type a computer name, sign in as yourself, and see the local admin password with its account name and expiration.

!!! warning "3.0 is a prerelease"
    These pages describe **LAPSLens 3.0**, a ground-up rewrite of *LAPS for macOS*. Try it on test accounts and test computers first. Feedback is welcome in **#laps** on [MacAdmins Slack](https://macadmins.org) or as a [GitHub issue](https://github.com/joshua-d-miller/LAPSLens/issues). [Testing 3.0](prerelease.md) lists what most needs testing.

## What it reads

| Where the password is | Format | In 3.0 |
|---|---|---|
| Active Directory | Windows LAPS (`msLAPS-Password`) | Look up by computer name |
| Active Directory | Encrypted Windows LAPS (`msLAPS-EncryptedPassword`) | Look up by computer name; **experimental** ([details](encrypted-windows-laps.md)) |
| Active Directory | Legacy Microsoft LAPS (`ms-Mcs-AdmPwd`) | Look up by computer name |
| Entra ID / Intune, an MDM console, anywhere else | Graph `passwordBase64`, Windows LAPS JSON, plain text | [Decode Pasted Value](paste.md) |
| Jamf Pro, Entra ID / Intune, other MDMs | Their APIs | Planned |
| [macOSLAPS](https://joshua-d-miller.com/macOSLAPS/) encrypted escrow | CMS | Recognised; decrypting is planned |

macOSLAPS sets and rotates the password on your Macs; LAPSLens reads it, and Windows LAPS passwords too.

## At a glance

<div class="grid" markdown>

![The main window: computer name, domain controller and your AD account](images/screens/search.png)

![A decoded Windows LAPS password with its account, set time and length](images/screens/paste-result.png)

</div>

*These screenshots are taken automatically by CI on a GitHub macOS runner each time the site is built, with example values.*

## Keeping the password safe

The password hides itself again after a minute and is never saved. A copied password is marked so clipboard managers skip it, and clears from the clipboard after 30 seconds. The window asks macOS to leave it out of screenshots and screen sharing (best effort: some capture tools ignore this, so the password also hides itself). More in [Security](security.md).

## Where to start

| If you are… | Read |
|---|---|
| Trying LAPSLens for the first time | [Get started](getting-started.md) |
| Setting up Active Directory access | [Active Directory](active-directory.md) |
| Using encrypted Windows LAPS | [Encrypted Windows LAPS](encrypted-windows-laps.md) |
| Copying passwords out of Entra ID or an MDM | [Decode Pasted Value](paste.md) |
| Deploying LAPSLens to a team | [Settings reference](settings.md) |
| Fixing an error | [Troubleshooting](troubleshooting.md) |

## Requirements

- **macOS 14 or later**, Apple silicon or Intel.
- For Active Directory: a domain controller reachable over **LDAPS (TCP 636)** with a certificate your Mac trusts, and an AD account that's allowed to read the LAPS password.
- For encrypted Windows LAPS, also: a **Kerberos ticket** for an account that's allowed to decrypt, and access to the DC's RPC ports.

## Download

Packages are on the [Releases page](https://github.com/joshua-d-miller/LAPSLens/releases). Each is signed and notarized with Joshua Miller's Developer ID (team `9UYK4F9BSM`) and installs `LAPSLens.app` in `/Applications`. A package named `…-UNSIGNED-TEST.pkg` is a CI test build, not for production.
