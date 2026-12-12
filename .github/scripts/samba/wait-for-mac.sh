#!/bin/bash
: <<'HEADER'
===============================================================================
 LAPSLens | CI | AD | wait-for-mac.sh
===============================================================================
 Version:   3.0.0
 Author:    Joshua D. Miller, Claude
 Created:   2026-12-11
 Updated:   2026-12-12

 Purpose:
     Keeps the stage-2 domain controller up until the Mac job (ad-ui) in
     this run attempt has ended, whether it passed, failed, or never got
     a runner, or until WAIT_MINUTES pass. Exits with ad-ui's result (0
     only if it passed), so re-running failed jobs restarts this DC with
     it: a re-run ad-ui looks for the DC named for the new attempt.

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
 3.0.0     2026-12-12   joshua    Fail when ad-ui does, so a retry restarts
                        claude    both.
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
    case "$state" in
        "completed success") exit 0;;
        completed*) echo "::error::$JOB ended '$state'; failing too, so a re-run of failed jobs restarts this DC"; exit 1;;
    esac
    sleep 20
done
echo "::error::$JOB didn't end within ${WAIT_MINUTES:-50} minutes; stopping the DC"
exit 1
