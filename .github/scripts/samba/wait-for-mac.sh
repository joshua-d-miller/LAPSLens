#!/bin/bash
: <<'HEADER'
===============================================================================
 LAPSLens | CI | AD | wait-for-mac.sh
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-11
 Updated:   2026-12-11

 Purpose:
     Keeps the stage-2 domain controller up until the Mac job (ad-ui) in
     this run attempt has ended, whether it passed, failed, or never got
     a runner, or until WAIT_MINUTES pass. The Mac job carries the result;
     this always exits 0.

 Usage:
     Environment: GH_TOKEN (actions: read), GITHUB_REPOSITORY,
     GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT, MAC_JOB (default ad-ui),
     WAIT_MINUTES (default 50).
===============================================================================
 CHANGELOG
===============================================================================
 Version   Date         Author    Description
 -------   ----------   -------   --------------------------------------------
 3.0.0     2026-12-11   joshua    New file (after macOSLAPS's).
                        claude
===============================================================================
HEADER

# ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::: #
### -------- ###
### | Wait | ###
### -------- ###
set -uo pipefail
JOB=${MAC_JOB:-ad-ui}
DEADLINE=$(( $(date +%s) + ${WAIT_MINUTES:-50} * 60 ))
URL="repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT/jobs?per_page=100"
last=""
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    state=$(gh api "$URL" --jq ".jobs[] | select(.name == \"$JOB\") | \"\(.status) \(.conclusion)\"" 2>/dev/null | head -1)
    [ "$state" != "$last" ] && echo "$(date -u +%T) $JOB: ${state:-not listed yet}" && last=$state
    case "$state" in completed*) exit 0;; esac
    sleep 20
done
echo "::warning::$JOB didn't end within ${WAIT_MINUTES:-50} minutes; stopping the DC"
