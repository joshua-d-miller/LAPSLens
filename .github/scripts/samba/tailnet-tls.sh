#!/bin/bash
: <<'HEADER'
===============================================================================
 LAPSLens | CI | AD | tailnet-tls.sh
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-11
 Updated:   2026-12-11

 Purpose:
     Gives the stage-2 DC a certificate macOS accepts, so LAPSLens checks
     LDAPS for real: Samba's own has no subjectAltName. Makes a CA and a
     server certificate for dc1.<realm> (2 days, serverAuth), restarts
     Samba with them, and serves only ca.pem over HTTP on the Tailscale
     address (port 8000) for the Mac to trust. The CA's key never leaves
     this runner.

 Usage:
     Environment: REALM (default LAPS.TEST), DC_HOSTNAME (default dc1),
     DC_HOST_IP (the Tailscale address, required). Run as root after
     provision-dc.sh.
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-11   joshua    New file.
                        claude
===============================================================================
HEADER

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ---------------- ###
### | Certificates | ###
### ---------------- ###
set -euo pipefail
: "${DC_HOST_IP:?DC_HOST_IP must be set}"
FQDN="${DC_HOSTNAME:-dc1}.$(echo "${REALM:-LAPS.TEST}" | tr 'A-Z' 'a-z')"
DIR=/var/lib/samba/private/tls-ci
mkdir -p "$DIR"; chmod 700 "$DIR"; cd "$DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=LAPSLens CI CA ${GITHUB_RUN_ID:-local}" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$FQDN" -keyout dc.key -out dc.csr 2>/dev/null
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=CA:FALSE\n' "$FQDN" > ext.cnf
openssl x509 -req -in dc.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out dc.pem 2>/dev/null
chmod 600 ca.key dc.key   # Samba refuses a key others can read

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ------------------ ###
### | Restart Samba | ###
### ------------------ ###
sed -i "s|^\[global\]$|[global]\n\ttls enabled = yes\n\ttls keyfile = $DIR/dc.key\n\ttls certfile = $DIR/dc.pem\n\ttls cafile = $DIR/ca.pem|" /etc/samba/smb.conf
pkill -x samba || true
for _ in $(seq 1 20); do pgrep -x samba >/dev/null || break; sleep 1; done
samba -D
for _ in $(seq 1 30); do (exec 3<>"/dev/tcp/$DC_HOST_IP/636") 2>/dev/null && break; sleep 1; done
openssl s_client -connect "$DC_HOST_IP:636" -servername "$FQDN" -verify_hostname "$FQDN" -CAfile ca.pem </dev/null 2>/dev/null \
    | grep -q "Verify return code: 0 (ok)" && echo "PASS: LDAPS on $FQDN presents the CI certificate" \
    || { echo "::error::LDAPS on $DC_HOST_IP:636 doesn't present a certificate for $FQDN"; exit 1; }

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### ---------------- ###
### | Serve ca.pem | ###
### ---------------- ###
PUB=$(mktemp -d); cp ca.pem "$PUB/"; chmod 755 "$PUB"; chmod 644 "$PUB/ca.pem"
nohup python3 -m http.server 8000 --bind "$DC_HOST_IP" --directory "$PUB" >/dev/null 2>&1 &
echo "Serving ca.pem on http://$DC_HOST_IP:8000/ca.pem"
