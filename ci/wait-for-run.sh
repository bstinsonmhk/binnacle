#!/usr/bin/env bash
# Waits until a workflow has succeeded on a commit. Never takes "skipped",
# "cancelled" or no run at all for success.
#
# Usage: wait-for-run.sh WORKFLOW_FILE MINUTES EVENT|any COMMIT...
#
# With several commits, success on one is enough. EVENT leaves out runs that were
# started by something else, such as the pull request run that is waiting here.
# Needs GH_TOKEN with actions: read, and GITHUB_REPOSITORY.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

workflow=$1 minutes=$2 event=$3
shift 3
pause=${WAIT_PAUSE:-20}
deadline=$((SECONDS + minutes * 60))
# A run can take a while to be registered after the push.
patience=$((SECONDS + ${WAIT_PATIENCE:-300}))

while true; do
    states=
    for commit in "$@"; do
        [[ $commit =~ ^[0-9a-f]{40}$ ]] || continue
        # A failed call is tried again until the deadline.
        states+=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs?head_sha=$commit&per_page=100" |
            jq -r --arg event "$event" '.workflow_runs[]
                | select($event == "any" or .event == $event)
                | "\(if .status == "completed" then .conclusion else "running" end) \(.html_url)"' || echo "running (GitHub did not answer)")
        states+=$'\n'
    done
    if grep -q '^success ' <<<"$states"; then
        echo "$workflow: $(grep -m 1 '^success ' <<<"$states")"
        exit 0
    fi
    if ! grep -q '^running ' <<<"$states"; then
        if grep -q '[^[:space:]]' <<<"$states"; then
            annotate error "$workflow did not succeed" "$(grep '[^[:space:]]' <<<"$states" | paste -sd ' ')"
            exit 1
        elif [ "$SECONDS" -ge "$patience" ]; then
            annotate error "$workflow did not run" "No run found for $*"
            exit 1
        fi
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        annotate error "$workflow did not finish" "Not done after $minutes minutes"
        exit 1
    fi
    sleep "$pause"
done
