# Get started

## 1. Install

Download the latest package from the [Releases page](https://github.com/joshua-d-miller/LAPSLens/releases) and open it, or deploy it with your MDM. It installs `LAPSLens.app` in `/Applications`.

## 2. Look up a computer

Open LAPSLens. The window asks for:

![The main window, filled in](images/screens/search.png)


| Field | What to enter |
|---|---|
| **Computer name** | The computer's name, like `LT-04821`. A full DNS name (`LT-04821.corp.example.com`) works too. |
| **Domain controller** | The DC's full DNS name, like `dc01.corp.example.com`. Your organization may fill this in for you. |
| **User** | Your AD account, as `you@corp.example.com`. |
| **Password** | Your AD password. It's kept only while the app is open and is never saved. |

Click **Look Up**. LAPSLens remembers the user name and domain controller for next time.

## 3. Read or copy the password

The result shows the password, the account it belongs to, when it was set and when it expires. Each character is coloured by type, so `l`, `1` and `I` can't be mixed up.

![A password with its phonetic spelling](images/screens/paste-phonetic.png)

- **Phonetic** spells it out for reading over the phone. Capitals are in capitals (`KILO`), lower case in lower case (`papa`).
- **Hide** / **Show** hides the password, or shows it again. It hides itself after 60 seconds.
- **Copy** (⇧⌘C) puts it on the clipboard, which clears after 30 seconds if nothing else was copied.

Your organization can change both timers; see [Settings](settings.md).

## If the lookup fails

[Troubleshooting](troubleshooting.md) lists every error message and what to do about it. The most common are an untrusted LDAPS certificate, the DC typed as an IP address or short name, and an account that isn't allowed to read the password.

## Next

- [Active Directory](active-directory.md): the permissions your account needs and how the lookup works.
- [Encrypted Windows LAPS](encrypted-windows-laps.md): Kerberos, and who can decrypt.
- [Decode Pasted Value](paste.md): for passwords you copied from Entra ID, Intune or an MDM console.
