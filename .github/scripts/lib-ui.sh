#!/bin/bash
: <<'HEADER'
===============================================================================
 LAPSLens | CI | lib-ui.sh
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-02
 Updated:   2026-12-26

 Purpose:
     Helpers shared by ui-test.sh and docs-screenshots.sh, sourced after
     they set APP, BIN, BUNDLE_ID and OUT: run as the signed-in user,
     drive the app through Accessibility, wait for a state, list windows,
     capture the screen or one window, paste a value as a tech would, type
     into a field and press a button by name.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    New file, moved out of ui-test.sh.
                        claude
 3.0.0     2026-12-11   joshua    type_into (from docs-screenshots.sh) and
                        claude    press_named, for the AD UI test.
 3.0.0     2026-12-22   joshua    type_into waits for the focus.
                        claude
 3.0.0     2026-12-26   joshua    type_into looks in every window, afresh on
                        claude    each try, and says what it saw.
===============================================================================
HEADER
GUI_USER=$(stat -f %Su /dev/console)
GUI_UID=$(id -u "$GUI_USER")
echo "Signed-in user: $GUI_USER ($GUI_UID); macOS $(sw_vers -productVersion)"
FAILURES=0
pass() { echo "PASS: $*"; }
fail() { echo "::error::FAIL: $*"; FAILURES=$((FAILURES + 1)); }
as_gui() { launchctl asuser "$GUI_UID" sudo -u "$GUI_USER" "$@"; }

# Helper tools in a fresh directory nobody else can write to (the signed-in
# user only needs to run them).
TOOLS=$(mktemp -d /tmp/lapslens-ui.XXXXXX) || { echo "::error::could not create the helper directory"; exit 1; } # not $TMPDIR: root's is closed to the user
trap 'rm -rf "$TOOLS"' EXIT
chmod 755 "$TOOLS"

# Window ids, owners and sharing state (no Screen Recording permission needed).
cat > $TOOLS/wininfo.swift <<'SWIFT'
import CoreGraphics
import Foundation
let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
for w in list {
    let pid = w[kCGWindowOwnerPID as String] as? Int ?? 0
    let id = w[kCGWindowNumber as String] as? Int ?? 0
    let layer = w[kCGWindowLayer as String] as? Int ?? 0
    let sharing = w[kCGWindowSharingState as String] as? Int ?? -1
    let owner = w[kCGWindowOwnerName as String] as? String ?? ""
    let b = w[kCGWindowBounds as String] as? [String: Double] ?? [:]
    print("\(id)\t\(layer)\t\(pid)\t\(Int(b["Width"] ?? 0))\t\(Int(b["Height"] ?? 0))\t\(sharing)\t\(owner)")
}
SWIFT
# Pasteboard types (to check the concealed marker).
cat > $TOOLS/pbtypes.swift <<'SWIFT'
import AppKit
print((NSPasteboard.general.types ?? []).map(\.rawValue).joined(separator: "\n"))
SWIFT
swiftc -O $TOOLS/wininfo.swift -o $TOOLS/wininfo 2>&1 | tail -3
swiftc -O $TOOLS/pbtypes.swift -o $TOOLS/pbtypes 2>&1 | tail -3
chmod 755 $TOOLS/wininfo $TOOLS/pbtypes

shot() { as_gui screencapture -x "$OUT/$1.png"; [ -s "$OUT/$1.png" ] && echo "captured $1" || echo "::warning::no image for $1"; }
ui() { as_gui osascript -e "$1" 2>&1 | sed 's/^/  osascript: /'; }
# wait_for <seconds> <command…>: true once the command succeeds within that
# many seconds of wall time (not attempts: a slow probe mustn't stretch it).
wait_for() {
    local deadline=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -ge "$deadline" ] && return 1
        sleep 0.5
    done
    [ "$SECONDS" -le "$deadline" ]
}
app_pid() { pgrep -u "$GUI_UID" -f "^$BIN" | head -1; }
window_line() { as_gui $TOOLS/wininfo | awk -F'\t' -v p="$(app_pid)" '$3==p && $2==0 && $4>100 {print; exit}'; }
has_window() { [ -n "$(window_line)" ]; }
# Every element in the window as role|description|value, one per line.
ax_dump() {
    as_gui osascript -e "tell application \"System Events\" to tell (first process whose unix id is $(app_pid))
        set out to \"\"
        repeat with e in (get entire contents of window 1)
            try
                set out to out & (role of e) & \"|\" & (description of e) & \"|\" & (value of e as text) & linefeed
            on error
                try
                    set out to out & (role of e) & \"|\" & (description of e) & \"|\" & linefeed
                end try
            end try
        end repeat
        return out
    end tell" 2>/dev/null
}
ax_has() { ax_dump | grep -qF -- "$1"; }
text_area_value() { ax_dump | awk -F'|' '$1=="AXTextArea" {print $3; exit}'; }
# paste_and_read <value>: puts the value on the clipboard, pastes it into the
# editor and presses Command-Return, as a tech would.
paste_and_read() {
    printf '%s' "$1" | as_gui pbcopy
    ui "tell application id \"$BUNDLE_ID\" to activate"
    ui "tell application \"System Events\" to tell (first process whose unix id is $(app_pid))
        repeat with e in (get entire contents of window 1)
            if role of e is \"AXTextArea\" then
                set value of attribute \"AXFocused\" of e to true
                exit repeat
            end if
        end repeat
    end tell"
    ui 'tell application "System Events" to keystroke "v" using command down'
    sleep 1
    # If the paste didn't land (focus), set the editor's value through
    # Accessibility instead, as VoiceOver users would.
    if [ -z "$(text_area_value)" ]; then
        echo "  paste didn't reach the editor; setting its value through Accessibility"
        ui "tell application \"System Events\" to tell (first process whose unix id is $(app_pid))
            repeat with e in (get entire contents of window 1)
                if role of e is \"AXTextArea\" then
                    set value of e to \"$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')\"
                    exit repeat
                end if
            end repeat
        end tell"
    fi
    [ -n "$(text_area_value)" ] && echo "  editor holds the value" || echo "::warning::editor is still empty"
    ui 'tell application "System Events" to keystroke return using command down'
}

# shot_window <name>: the frontmost LAPSLens window only, without its shadow.
shot_window() {
    local id; id=$(window_line | cut -f1)
    [ -n "$id" ] && as_gui screencapture -x -o -l"$id" "$OUT/$1.png"
    [ -s "$OUT/$1.png" ] && echo "captured $1" || fail "no image for $1"
}

# type_into <n> <text>: focuses the nth text field (1-based) and types, once
# the field has the focus (on a slow Mac the keys can beat it to the old field).
# Looks in every window, afresh on each try: another one, such as a password
# suggestion, can be window 1 for a moment.
type_into() {
    ui "tell application \"System Events\" to tell (first process whose unix id is $(app_pid))
        set seen to \"\"
        repeat 10 times
            set seen to \"\"
            repeat with w in (get windows)
                set n to 0
                try
                    repeat with e in (get entire contents of w)
                        if role of e is \"AXTextField\" then
                            set n to n + 1
                            if n is $1 then
                                set frontmost to true
                                set value of attribute \"AXFocused\" of e to true
                                repeat 10 times
                                    delay 0.2
                                    if value of attribute \"AXFocused\" of e is true then return
                                end repeat
                                exit repeat
                            end if
                        end if
                    end repeat
                    set seen to seen & \" [\" & (subrole of w) & \", text fields: \" & n & \"]\"
                on error why
                    set seen to seen & \" [\" & why & \"]\"
                end try
                if n is $1 then exit repeat -- found: retry it, not another window's
            end repeat
            delay 0.5
        end repeat
        error \"text field $1 never got the focus; windows:\" & seen
    end tell" || { fail "couldn't type into text field $1"; return 1; }
    ui "tell application \"System Events\" to keystroke \"$2\""
}
# press_named <name>: presses the app's button, in any window or sheet, whose
# AXIdentifier, AXTitle or AXDescription is exactly <name>. If there's none,
# lists every button's attributes. (System Events' own "description" is the
# role description, "button", for SwiftUI buttons: read the attributes.)
press_named() {
    local found
    found=$(as_gui osascript -e "tell application \"System Events\" to tell (first process whose unix id is $(app_pid))
        set seen to \"\"
        repeat with w in windows
            repeat with e in (get entire contents of w)
                try
                    if role of e is \"AXButton\" then
                        set t to \"\"
                        set d to \"\"
                        set i to \"\"
                        try
                            set t to (value of attribute \"AXTitle\" of e as text)
                        end try
                        try
                            set d to (value of attribute \"AXDescription\" of e as text)
                        end try
                        try
                            set i to (value of attribute \"AXIdentifier\" of e as text)
                        end try
                        if i is \"$1\" or t is \"$1\" or d is \"$1\" then
                            perform action \"AXPress\" of e
                            return \"yes\"
                        end if
                        set seen to seen & \"    button title=\" & t & \" description=\" & d & \" identifier=\" & i & \" enabled=\" & ((enabled of e) as text) & linefeed
                    end if
                end try
            end repeat
        end repeat
        return seen
    end tell" 2>&1)
    [ "$found" = "yes" ] || { fail "no button named '$1'"; echo "$found"; }
}
