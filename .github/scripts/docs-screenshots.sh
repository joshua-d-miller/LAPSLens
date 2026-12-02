#!/bin/bash
: <<'HEADER'
===============================================================================
 LAPSLens | CI | docs-screenshots.sh
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-02

 Purpose:
     The screenshots on the docs site, taken on a runner with a signed-in
     screen. It needs an app built with DOCS_SCREENSHOTS (docs.yml builds
     one), whose windows can be captured: the released app keeps them out
     of screenshots, which ui-test.sh checks. Example values only: a
     filled-in search, a decoded Windows LAPS value, its phonetic
     spelling, an encrypted value waiting for a DC, and Settings.

 Usage:
     sudo bash .github/scripts/docs-screenshots.sh <LAPSLens.app> <folder>
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file.
                        claude
===============================================================================
HEADER
# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### --------- ###
### | Setup | ###
### --------- ###
set -uo pipefail
SOURCE_APP="$1"; OUT="$2"
mkdir -p "$OUT"; chmod 777 "$OUT"   # screencapture runs as the signed-in user
APP=/Applications/LAPSLens.app
rm -rf "$APP"; ditto "$SOURCE_APP" "$APP"
BIN="$APP/Contents/MacOS/LAPSLens"
BUNDLE_ID=com.joshua-d-miller.lapslens
# shellcheck source=lib-ui.sh
source "$(dirname "$0")/lib-ui.sh"

# type_into <n> <text>: focuses the nth text field (1-based) and types.
type_into() {
    ui "tell application \"System Events\" to tell (first process whose unix id is $(app_pid))
        set n to 0
        repeat with e in (get entire contents of window 1)
            if role of e is \"AXTextField\" then
                set n to n + 1
                if n is $1 then
                    set value of attribute \"AXFocused\" of e to true
                    exit repeat
                end if
            end if
        end repeat
    end tell"
    ui "tell application \"System Events\" to keystroke \"$2\""
}
# press <label>: presses the control with that label, whatever role SwiftUI
# gave it (a button-styled toggle isn't always AXCheckBox). AXPress, not click.
press() {
    local found
    found=$(as_gui osascript -e "tell application \"System Events\" to tell (first process whose unix id is $(app_pid))
        repeat with e in (get entire contents of window 1)
            try
                if role of e is not \"AXStaticText\" then
                    set t to \"\"
                    try
                        set t to (title of e as text)
                    end try
                    set d to \"\"
                    try
                        set d to (description of e as text)
                    end try
                    if t is \"$1\" or d is \"$1\" then
                        perform action \"AXPress\" of e
                        return \"yes\"
                    end if
                end if
            end try
        end repeat
        return \"no\"
    end tell" 2>&1)
    if [ "$found" != "yes" ]; then
        echo "::warning::no control labelled '$1' ($found); controls in the window:"
        ax_dump | grep -v '^AXStaticText' | sed 's/^/    /' | head -40
    fi
}
close_window() { ui 'tell application "System Events" to keystroke "w" using command down'; sleep 1; }

# The remembered user name and DC, as after a first lookup.
as_gui defaults write "$BUNDLE_ID" ADUserName "you@corp.example.com"
as_gui defaults write "$BUNDLE_ID" DomainController "dc01.corp.example.com"

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ---------- ###
### | Search | ###
### ---------- ###
as_gui open -a "$APP"
wait_for 20 has_window || { fail "no window"; exit 1; }
ui "tell application id \"$BUNDLE_ID\" to activate"
wait_for 10 ax_has "Look up a computer" || echo "::warning::search window missing"
type_into 1 "LT-04821"
type_into 4 "example-password"
type_into 1 ""   # focus back on the computer name, as before Look Up
sleep 1
shot_window search

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### --------------------- ###
### | Decode Pasted Value | ###
### --------------------- ###
ui 'tell application "System Events" to keystroke "v" using {command down, shift down}'
wait_for 10 ax_has "Paste a LAPS value" || echo "::warning::paste window didn't open"
paste_and_read '{"n":"Administrator","t":"1dc7a3e5c4b2f00","p":"Kp7#vQ2m-Xw9$Ld4"}'
wait_for 10 ax_has "Windows LAPS (JSON)" || echo "::warning::value not decoded"
sleep 1
shot_window paste-result
press "Phonetic"
wait_for 10 ax_has "KILO · papa" || echo "::warning::phonetic spelling not shown"
sleep 1
shot_window paste-phonetic

# An encrypted Windows LAPS value: a test vector with the LAPS header.
ENCRYPTED=$(python3 - "$(dirname "$0")/../../Spec/vectors/windows-laps-encrypted.json" <<'PY'
import base64, json, struct, sys
blob = bytes.fromhex(json.load(open(sys.argv[1]))["vectors"][0]["dpapiNGBlob"])
filetime = 134116992000000000  # 2026-01-01
header = struct.pack("<IIII", filetime & 0xFFFFFFFF, filetime >> 32, len(blob), 0)
print(base64.b64encode(header + blob).decode())
PY
)
paste_and_read "$ENCRYPTED"
wait_for 10 ax_has "Uses your Kerberos ticket" || echo "::warning::encrypted value not recognised"
sleep 1
shot_window paste-encrypted
close_window

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ------------ ###
### | Settings | ###
### ------------ ###
ui "tell application id \"$BUNDLE_ID\" to activate"
ui 'tell application "System Events" to keystroke "," using command down'
wait_for 10 ax_has "Clear clipboard after:" || echo "::warning::Settings didn't open"
sleep 1
shot_window settings

ui "tell application id \"$BUNDLE_ID\" to quit"
as_gui defaults delete "$BUNDLE_ID" 2>/dev/null || true
ls -l "$OUT"
[ "$FAILURES" -eq 0 ] || { echo "::error::$FAILURES screenshot step(s) failed"; exit 1; }
