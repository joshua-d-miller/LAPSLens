[![Latest release](https://img.shields.io/github/v/release/joshua-d-miller/LAPSLens?include_prereleases&label=release)](https://github.com/joshua-d-miller/LAPSLens/releases)&nbsp;![Total downloads](https://img.shields.io/github/downloads/joshua-d-miller/LAPSLens/total)&nbsp;![Requires macOS 14 or later](https://img.shields.io/badge/macOS-14%2B-success)&nbsp;![License](https://img.shields.io/github/license/joshua-d-miller/LAPSLens)&nbsp;[![Documentation](https://img.shields.io/badge/docs-joshua--d--miller.com%2FLAPSLens-blue)](https://joshua-d-miller.com/LAPSLens/)

<img src="docs/images/icon.png" alt="LAPSLens icon" width="96" align="right">

# LAPSLens

**Read any LAPS password, wherever your organization stores it.**

LAPSLens (formerly *LAPS for macOS*) is an open-source app for admins and helpdesk techs to look up a local administrator password for a Mac or Windows computer. It reads whatever format the org already uses (Windows LAPS, encrypted Windows LAPS, legacy Microsoft LAPS, or a value pasted from Entra ID, Intune or an MDM console) and needs no infrastructure of its own. **Available now:** Active Directory lookup by computer name, Rotate Now for Active Directory, and Decode Pasted Value. **Planned:** Jamf Pro, Entra ID / Intune, other MDMs through a Custom REST source, and decrypting macOSLAPS escrow.

**Guide:** [joshua-d-miller.com/LAPSLens](https://joshua-d-miller.com/LAPSLens/)

> **Status:** 3.0 is a ground-up rewrite and is in early development. The last release of the original app is tagged [`2.0.0(515)`](https://github.com/joshua-d-miller/LAPSLens/releases/tag/2.0.0(515)).

## Roadmap
| Phase | Platform | Scope |
|---|---|---|
| **A (now)** | macOS (SwiftUI, sandboxed, App Store-ready) | Paste → Active Directory → Jamf Pro → Entra/Intune, then Custom REST for any MDM |
| B | iOS / iPadOS | Shares the Swift core and most SwiftUI views |
| C | Windows / Linux | Separate app (C#/.NET + Avalonia planned), kept consistent through shared test vectors |

See [docs/DESIGN.md](docs/DESIGN.md), [docs/PERMISSIONS.md](docs/PERMISSIONS.md) and [docs/TESTING.md](docs/TESTING.md).

## Repository layout
| Path | What |
|---|---|
| `LAPSCore/` | Platform-neutral Swift package: format detection/decoding, Windows time helpers, phonetic readout, display helpers. Builds and tests on macOS and Linux. |
| `Apple/` | The app. `project.yml` (XcodeGen), `Shared/` (SwiftUI shared with the future iOS app), `macOS/` (Mac-specific code). |
| `Spec/vectors/` | Language-neutral test cases every LAPSLens implementation must pass. |
| `docs/` | Design, permissions, testing plan. |

## Building
```bash
brew install xcodegen
xcodegen generate --spec Apple/project.yml
open Apple/LAPSLens.xcodeproj
```
Core tests: `cd LAPSCore && swift test`.

## Credits
Created and maintained by Joshua D. Miller. LAPSLens started as *LAPS for macOS* at The Pennsylvania State University. Thank you to Penn State for the start, and to everyone who has helped since. Encrypted Windows LAPS support stands on work by Jordan Borean (dpapi-ng), the impacket team, Adam Chester (xpn), Grzegorz Tworek and Michał Grzegorzewski; see [docs/credits.md](docs/credits.md).

MIT License.
