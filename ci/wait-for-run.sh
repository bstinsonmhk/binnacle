#!/usr/bin/env bash
# Waits until a workflow has succeeded on a commit. Never takes "skipped",
# "cancelled" or no run at all for success.
#
# Usage: wait-for-run.sh [--accept-job NAME] WORKFLOW_FILE MINUTES EVENT|any COMMIT...
#
# With several commits, success on one is enough. EVENT leaves out runs that were
# started by something else, such as the pull request run that is waiting here.
#
# --accept-job: if no run succeeded, a failed run in which the job NAME succeeded
# will do, with a warning on the page of this run. But only once nothing is running
# any more, and only if NAME succeeded in every run that failed: another failed run
# may have found something.
#
# Needs GH_TOKEN with actions: read, and GITHUB_REPOSITORY.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

accept=
if [ "$1" = --accept-job ]; then
    accept=$2
    shift 2
fi
workflow=$1 minutes=$2 event=$3
shift 3
pause=${WAIT_PAUSE:-20}
deadline=$((SECONDS + minutes * 60))
# A run can take a while to be registered after the push.
patience=$((SECONDS + ${WAIT_PATIENCE:-300}))

# accepted RUN_ID...: whether the job named by --accept-job succeeded in all of them.
accepted() {
    local run found
    [ -n "$accept" ] && [ $# -gt 0 ] || return 1
    for run in "$@"; do
        found=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run/jobs?filter=latest&per_page=100" |
            jq -r --arg name "$accept" '[.jobs[] | select(.name == $name) | .conclusion] | join(" ")') || return 1
        [ "$found" = success ] || return 1
    done
}

while true; do
    states=
    for commit in "$@"; do
        [[ $commit =~ ^[0-9a-f]{40}$ ]] || continue
        # A failed call is tried again until the deadline.
        states+=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs?head_sha=$commit&per_page=100" |
            jq -r --arg event "$event" '.workflow_runs[]
                | select($event == "any" or .event == $event)
                | "\(if .status == "completed" then .conclusion else "running" end) \(.html_url) \(.id)"' || echo "running (GitHub did not answer)")
        states+=$'\n'
    done
    if grep -q '^success ' <<<"$states"; then
        echo "$workflow: $(grep -m 1 '^success ' <<<"$states")"
        exit 0
    fi
    if ! grep -q '^running ' <<<"$states"; then
        mapfile -t failed < <(sed -n 's/^failure .* \([0-9]*\)$/\1/p' <<<"$states")
        # A cancelled run says nothing. Any other ending, such as a timeout, counts.
        if ! grep -qvE '^(failure|cancelled|skipped) |^[[:space:]]*$' <<<"$states" && accepted "${failed[@]}"; then
            message="$workflow is not green, but its job \"$accept\" succeeded: $(sed -n 's/^failure \(.*\) [0-9]*$/\1/p' <<<"$states" | paste -sd ' ')"
            annotate warning "Released without a green $workflow" "$message"
            [ -z "${GITHUB_STEP_SUMMARY:-}" ] || printf '**Warning.** %s\n\n' "$message" >>"$GITHUB_STEP_SUMMARY"
            [ -z "${GITHUB_OUTPUT:-}" ] || echo "warning=$message" >>"$GITHUB_OUTPUT"
            exit 0
        fi
        if grep -q '[^[:space:]]' <<<"$states"; then
            annotate error "$workflow did not succeed" "$(sed -n '/[^[:space:]]/s/ [0-9]*$//p' <<<"$states" | paste -sd ' ')"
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
