# Testing plan

| Layer | What | Where | Status |
|---|---|---|---|
| `LAPSCore` unit tests + `Spec/vectors` | Format detection/decoding, FILETIME, phonetic readout, (later) config parsing, URL templating, JSONPath extraction for the Custom source | GitHub-hosted `macos-15` + `swift:6.1` Linux container | **In place** (`.github/workflows/build.yml`) |
| App build | XcodeGen + unsigned `xcodebuild build` of the SwiftUI app; later UI tests for search → reveal → copy | `macos-15` | **Build in place**; UI tests planned |
| LDAP client and AD in the app | Stage 1: LDAP wire codec in `LAPSCore` against a **Samba AD DC** (bind, search, read both LAPS schemas, write the expiration; helpdesk may reset, an ordinary user may not). Stage 2: the installed app on a Mac reaches the same DC over **Tailscale**, looks MACTEST01 up over LDAPS with the DC's certificate checked, presses **Rotate Now…**, confirms, and the test checks AD's expiration is now | Stage 1: `ad-tests.yml` (Linux). Stage 2: `build.yml` jobs `ad-dc` (Linux DC) and `ad-ui` (macOS 26), needing secrets `TS_OAUTH_CLIENT_ID` and `TS_OAUTH_SECRET` (a Tailscale OAuth client that may create `tag:ci` devices; the tailnet policy must let `tag:ci` reach `tag:ci` on TCP 636 and 8000). Without them both jobs skip | **In place** |
| Jamf / Graph / Custom REST clients | Token exchange, lookup, 401/403/404 handling, pagination, token invalidation | Unit tests with `URLProtocol` stubs replaying **recorded, scrubbed fixtures** | Planned |
| Live smoke tests | One real lookup per source | Manual `workflow_dispatch` job, secrets in a protected GitHub Environment: Jamf Pro sandbox/trial instance (API client), Microsoft 365 developer tenant (Entra Windows LAPS device), test DC | Planned, optional |
| Release | Sign, notarize, staple, `spctl`; pkg smoke tests on macOS 15/26/27 (Apple silicon) and 15/26 (Intel); UI test driving the app on macOS 15/26/27; prerelease on tag or manual run | `.github/workflows/build.yml` | **In place** (signs once the secrets in docs/SIGNING.md are added) |

## Fixture rules
- Never commit real passwords, tenant IDs, client secrets or hostnames. Fixtures use `example.com`, zero GUIDs and generated passwords.
- Every decoder gets at least one "looks like X but is actually a plaintext password" test so detection never eats a valid password.
