#!/bin/bash
: <<'HEADER'
===============================================================================
 LAPSLens | CI | ui-test.sh
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-11-23
 Updated:   2026-12-02

 Purpose:
     Drives LAPSLens the way a tech uses it, on a runner with a signed-in
     screen (macOS 15, 26 and 27), with the same helpers as macOSLAPS's
     screenshots.sh. A managed preference (as an MDM profile would set)
     shortens the clipboard timer to 5 s. It pastes a Windows LAPS value
     and checks the decoded account, format and password (through the
     password's Accessibility label, the phonetic spelling), that the
     editor was cleared, that Copy puts the password on the clipboard
     with the concealed type and the managed timer clears it, that the
     password hides itself on the managed auto-hide timer, that an
     escrow blob shows the "not supported" note, and that the window is
     excluded from screen capture. Screenshots are kept as an artifact
     (the window itself should be missing from them).

 Usage:
     sudo bash .github/scripts/ui-test.sh <pkg> <output folder>
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-02   joshua    Main window is the computer search; Paste
                        claude    opens with ⇧⌘V; every window checked for
                                  capture exclusion.
 3.0.0     2026-11-23   joshua    New file.
                        claude
===============================================================================
HEADER
# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### --------- ###
### | Setup | ###
### --------- ###
set -uo pipefail
PKG="$1"; OUT="$2"
mkdir -p "$OUT"; chmod 777 "$OUT"   # screencapture runs as the signed-in user
installer -pkg "$PKG" -target / >/dev/null || { echo "::error::install failed"; exit 1; }
APP=/Applications/LAPSLens.app
BIN="$APP/Contents/MacOS/LAPSLens"
BUNDLE_ID=com.joshua-d-miller.lapslens
# shellcheck source=lib-ui.sh
source "$(dirname "$0")/lib-ui.sh"

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ----------------------------- ###
### | Managed preference (MDM) | ###
### ----------------------------- ###
# Written where an MDM profile puts it: computer-level and for the signed-in
# user, owned by root and readable by everyone.
for dir in "/Library/Managed Preferences" "/Library/Managed Preferences/$GUI_USER"; do
    mkdir -p "$dir"
    plutil -create xml1 "$dir/$BUNDLE_ID.plist"
    plutil -insert ClipboardClearSeconds -integer 5 "$dir/$BUNDLE_ID.plist"
    plutil -insert AutoHideSeconds -integer 30 "$dir/$BUNDLE_ID.plist"
    chown root:wheel "$dir/$BUNDLE_ID.plist"; chmod 644 "$dir/$BUNDLE_ID.plist"
done
killall cfprefsd 2>/dev/null || true
as_gui killall cfprefsd 2>/dev/null || true
sleep 1
echo "  managed value as the user sees it: $(as_gui defaults read "$BUNDLE_ID" ClipboardClearSeconds 2>&1)"

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ---------- ###
### | Launch | ###
### ---------- ###
as_gui open -a "$APP"
wait_for 20 has_window && pass "window on screen" || { fail "no window"; as_gui $TOOLS/wininfo | sed 's/^/    /'; }
shot 01-launched

wait_for 10 ax_has "Look up a computer" && pass "main window is the computer search" || fail "search window missing"

# Paste lives in its own window: Edit → Decode Pasted Value… (⇧⌘V).
ui "tell application id \"$BUNDLE_ID\" to activate"
ui 'tell application "System Events" to keystroke "v" using {command down, shift down}'
wait_for 10 ax_has "Paste a LAPS value" && pass "Edit → Decode Pasted Value… opens the paste window" || fail "paste window didn't open"

# Every window of the app is kept out of screen capture.
sharing=$(as_gui $TOOLS/wininfo | awk -F'\t' -v p="$(app_pid)" '$3==p && $2==0 && $4>100 {print $6}' | sort -u | tr '\n' ' ')
[ "$sharing" = "0 " ] && pass "all windows excluded from screen capture (sharing state none)" \
    || fail "window sharing states are '$sharing', expected only 0 (none)"

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ----------------------------- ###
### | Paste a Windows LAPS value | ###
### ----------------------------- ###
VALUE='{"n":"Administrator","t":"1d8161b41c41cde","p":"A1b2-C3d4"}'
PASSWORD='A1b2-C3d4'
PHONETIC='ALFA, one, bravo, two, hyphen, CHARLIE, three, delta, four'
paste_and_read "$VALUE"
if wait_for 10 ax_has "$PHONETIC"; then
    pass "password shown (Accessibility: $PHONETIC)"
else
    fail "decoded password not found"
    echo "  elements:"; ax_dump | sed 's/^/    /' | head -60
fi
ax_has "Windows LAPS (JSON)" && pass "format detected: Windows LAPS (JSON)" || fail "format label missing"
ax_has "Administrator" && pass "account shown" || fail "account missing"
if ax_has "$PHONETIC"; then
    [ -z "$(text_area_value)" ] && pass "editor cleared after reading" || fail "editor still holds the value"
fi
shot 02-decoded

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### --------------------- ###
### | Copy and auto-clear | ###
### --------------------- ###
ui "tell application id \"$BUNDLE_ID\" to activate"
ui 'tell application "System Events" to keystroke "c" using {command down, shift down}'
sleep 1
[ "$(as_gui pbpaste)" = "$PASSWORD" ] && pass "Copy put the password on the clipboard" || fail "clipboard holds '$(as_gui pbpaste)'"
as_gui $TOOLS/pbtypes | grep -qx org.nspasteboard.ConcealedType \
    && pass "clipboard marked org.nspasteboard.ConcealedType" || fail "concealed type missing: $(as_gui $TOOLS/pbtypes | tr '\n' ' ')"
clipboard_empty() { [ -z "$(as_gui pbpaste)" ]; }
# The managed 5 s (not the 30 s default) proves the profile setting is honoured.
copied_at=$(date +%s)
if wait_for 12 clipboard_empty; then
    pass "clipboard cleared by the managed 5 s timer ($(( $(date +%s) - copied_at )) s)"
elif wait_for 30 clipboard_empty; then
    fail "clipboard cleared after $(( $(date +%s) - copied_at )) s: auto-clear works but the managed 5 s setting was ignored"
else
    fail "clipboard not cleared after 42 s"
fi

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ------------- ###
### | Auto-hide | ###
### ------------- ###
### The managed 30 s (not the 60 s default) hides the password.            ###
if wait_for 45 ax_has "Password hidden"; then
    pass "password hidden by the managed auto-hide timer"
    ax_has "$PHONETIC" && fail "password still exposed to Accessibility after hiding" \
        || pass "hidden password no longer readable through Accessibility"
else
    fail "password not hidden within 45 s"
fi
shot 03-hidden

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ---------------------------- ###
### | Unsupported format note | ###
### ---------------------------- ###
paste_and_read $'-----BEGIN PKCS7-----\nMIIB\n-----END PKCS7-----'
wait_for 10 ax_has "Decrypt escrow" && pass "escrow blob explained (not supported yet)" || fail "no note for escrow blob"
shot 04-escrow-note

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ------------ ###
### | Clean up | ###
### ------------ ###
ui "tell application id \"$BUNDLE_ID\" to quit"
app_gone() { [ -z "$(app_pid)" ]; }
wait_for 10 app_gone && pass "quit cleanly" || { fail "did not quit"; kill "$(app_pid)" 2>/dev/null; }
rm -f "/Library/Managed Preferences/$BUNDLE_ID.plist" "/Library/Managed Preferences/$GUI_USER/$BUNDLE_ID.plist"
killall cfprefsd 2>/dev/null || true

echo "----"; [ "$FAILURES" -eq 0 ] && echo "All UI checks passed" || { echo "::error::$FAILURES UI check(s) failed"; exit 1; }
