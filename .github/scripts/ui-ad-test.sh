#!/bin/bash
: <<'HEADER'
===============================================================================
 LAPSLens | CI | ui-ad-test.sh
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-11
 Updated:   2026-12-22

 Purpose:
     Drives the installed app against the stage-2 Samba DC over Tailscale,
     as a helpdesk tech would: look MACTEST01 up over LDAPS (the DC's
     certificate checked against a CA trusted for this run only), then
     Rotate Now… and confirm, and check in AD that the legacy LAPS
     expiration is now.

 Usage:
     sudo -E bash ui-ad-test.sh <pkg> <screenshot dir>
     Environment: DC_IP (the DC's Tailscale address), REALM (default
     LAPS.TEST), DC_HOSTNAME (default dc1).
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-11   joshua    New file.
                        claude
 3.0.0     2026-12-22   joshua    Longer waits for slow Intel runners;
                        claude    wake the icon service first.
===============================================================================
HEADER

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### --------- ###
### | Setup | ###
### --------- ###
set -uo pipefail
PKG="$1"; OUT="$2"
: "${DC_IP:?DC_IP must be set}"
LOWER=$(echo "${REALM:-LAPS.TEST}" | tr 'A-Z' 'a-z')
FQDN="${DC_HOSTNAME:-dc1}.$LOWER"
BASEDN=$(echo "$LOWER" | sed 's/^/DC=/; s/\./,DC=/g')
HELPDESK="helpdesk@$LOWER"; HELPDESK_PASS='Help-Desk-7781!'   # verify-readers.sh's fixtures
mkdir -p "$OUT"; chmod 777 "$OUT"
installer -pkg "$PKG" -target / >/dev/null || { echo "::error::install failed"; exit 1; }
APP=/Applications/LAPSLens.app
BIN="$APP/Contents/MacOS/LAPSLens"
BUNDLE_ID=com.joshua-d-miller.lapslens
# shellcheck source=lib-ui.sh
source "$(dirname "$0")/lib-ui.sh"

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ---------------------------- ###
### | Reach and trust the DC | ###
### ---------------------------- ###
### The DC's name on its Tailscale address, and the run's CA in the System ###
### keychain, as an organization deploys its own CA in a profile.          ###
echo "$DC_IP $FQDN" >> /etc/hosts
dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true
curl -fsS "http://$DC_IP:8000/ca.pem" -o "$TOOLS/ca.pem" || { echo "::error::couldn't fetch the CI CA from the DC"; exit 1; }
security add-trusted-cert -d -r trustRoot -p ssl -k /Library/Keychains/System.keychain "$TOOLS/ca.pem" \
    && pass "CI CA trusted for SSL" || fail "couldn't trust the CI CA"

# expiration: the legacy LAPS expiration of MACTEST01, read over LDAPS as the helpdesk tech.
expiration() {
    LDAPTLS_CACERT="$TOOLS/ca.pem" ldapsearch -LLL -o ldif-wrap=no -x -H "ldaps://$FQDN" -D "$HELPDESK" -w "$HELPDESK_PASS" \
        -b "$BASEDN" "(sAMAccountName=MACTEST01\$)" ms-Mcs-AdmPwdExpirationTime 2>/dev/null \
        | sed -n 's/^ms-Mcs-AdmPwdExpirationTime: //p'
}
before=$(expiration)
[ -n "$before" ] && pass "ldapsearch reads MACTEST01's expiration over LDAPS ($before)" || fail "ldapsearch couldn't read MACTEST01"

# The DC as an organization sets it, so the field is locked.
for dir in "/Library/Managed Preferences" "/Library/Managed Preferences/$GUI_USER"; do
    mkdir -p "$dir"
    plutil -create xml1 "$dir/$BUNDLE_ID.plist"
    plutil -insert DomainController -string "$FQDN" "$dir/$BUNDLE_ID.plist"
    chown root:wheel "$dir/$BUNDLE_ID.plist"; chmod 644 "$dir/$BUNDLE_ID.plist"
done
killall cfprefsd 2>/dev/null || true
as_gui killall cfprefsd 2>/dev/null || true

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ----------- ###
### | Look up | ###
### ----------- ###
### Fields in order: computer name, domain controller, user, password.     ###
# macOS's icon service can take up to 2 minutes to answer its first request on
# a fresh Intel runner, and the confirmation's NSAlert blocks the app on it.
warming=$SECONDS
as_gui osascript -l JavaScript -e "ObjC.import('AppKit'); \$.NSWorkspace.sharedWorkspace.iconForFile('$APP').TIFFRepresentation.length" >/dev/null \
    || echo "::warning::couldn't load an icon ahead of the test"
echo "  icon service answered in $((SECONDS - warming)) s"
as_gui open -a "$APP"
wait_for 20 has_window && pass "window on screen" || fail "no window"
wait_for 10 ax_has "Look up a computer" || fail "search window missing"
ui "tell application id \"$BUNDLE_ID\" to activate"
type_into 1 "MACTEST01"
type_into 3 "$HELPDESK"
type_into 4 "$HELPDESK_PASS"
press_named lookUp
# Buttons expose no text (hence the identifiers), so wait for the result's label.
if wait_for 60 ax_has "MACTEST01 · Active Directory"; then
    pass "MACTEST01 looked up over LDAPS with the DC's certificate checked"
else
    fail "lookup didn't show a result"
    echo "  elements:"; ax_dump | sed 's/^/    /' | head -60
fi
# Mac-Legacy-4410!, as Accessibility reads it.
ax_has "MIKE, alfa, charlie, hyphen, LIMA, echo, golf, alfa, charlie, yankee, hyphen, four, four, one, zero, exclamation mark" \
    && pass "MACTEST01's password shown" || fail "MACTEST01's password missing"
shot 01-looked-up

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### -------------- ###
### | Rotate Now | ###
### -------------- ###
### The confirmation first; only its Rotate Now writes to AD.              ###
started=$(date +%s)
press_named rotateNow
# The title or the message, whichever macOS shows in the sheet.
confirm_shown() { ax_dump | grep -qE "Rotate the password for MACTEST01\?|sets the password's expiration to now"; }
asked=$SECONDS
if wait_for 120 confirm_shown; then
    pass "Rotate Now… asks first"
    [ "$(expiration)" = "$before" ] && pass "nothing written before confirming" || fail "AD changed before confirming"
else
    fail "no confirmation"; ax_dump | sed 's/^/    /' | head -60
fi
echo "  confirmation step took $((SECONDS - asked)) s"
shot 02-confirm
press_named confirmRotate
if wait_for 60 ax_has "Rotation requested."; then
    pass "app reports the rotation"
else
    fail "no rotation message"; ax_dump | grep -iE "rotat|couldn" | sed 's/^/    /'
fi
shot 03-rotated
after=$(expiration)
secs=$(( ${after:-0} / 10000000 - 11644473600 ))
if [ -n "$after" ] && [ "$after" != "$before" ] && [ "$secs" -ge $((started - 120)) ] && [ "$secs" -le $(( $(date +%s) + 120 )) ]; then
    pass "AD expiration set to now ($after = $(date -u -r "$secs" +%FT%TZ))"
else
    fail "AD expiration is '$after' (was '$before'), expected about $(date -u -r "$started" +%FT%TZ)"
fi

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ------------ ###
### | Clean up | ###
### ------------ ###
ui "tell application id \"$BUNDLE_ID\" to quit"
rm -f "/Library/Managed Preferences/$BUNDLE_ID.plist" "/Library/Managed Preferences/$GUI_USER/$BUNDLE_ID.plist"
killall cfprefsd 2>/dev/null || true
echo "----"; [ "$FAILURES" -eq 0 ] && echo "All AD UI checks passed" || { echo "::error::$FAILURES AD UI check(s) failed"; exit 1; }
