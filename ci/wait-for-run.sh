#!/usr/bin/env bash
# Waits until a workflow has succeeded on a commit. Never takes "skipped",
# "cancelled" or no run at all for success.
#
# Usage: wait-for-run.sh [--judge GOOD_JOB NO_RED_JOB] WORKFLOW_FILE MINUTES EVENT|any COMMIT...
#
# With several commits, success on one is enough. EVENT leaves out runs that were
# started by something else, such as the pull request run that is waiting here.
#
# --judge: waits until no run is going on any more, and then looks at two jobs in
# them. If NO_RED_JOB found something in any run, this fails, even if another run
# succeeded. If no run succeeded, a run in which GOOD_JOB did will do, with a warning
# on the page of this run.
#
# Needs GH_TOKEN with actions: read, and GITHUB_REPOSITORY.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

good_job='' no_red_job=''
if [ "$1" = --judge ]; then
    good_job=$2 no_red_job=$3
    shift 3
fi
workflow=$1 minutes=$2 event=$3
shift 3
pause=${WAIT_PAUSE:-20}
deadline=$((SECONDS + minutes * 60))
# A run can take a while to be registered after the push.
patience=$((SECONDS + ${WAIT_PATIENCE:-300}))

# job_result RUN_ID NAME: how that job ended, or nothing if there is no such job.
job_result() {
    gh api "repos/$GITHUB_REPOSITORY/actions/runs/$1/jobs?filter=latest&per_page=100" |
        jq -r --arg name "$2" '[.jobs[] | select(.name == $name) | .conclusion] | join(" ")'
}

# Prints the first run that is red, or might be: only a cancelled run may lack an answer.
find_red() {
    local ending url id result
    while read -r ending url id; do
        case "$ending" in "" | success) continue ;; esac
        result=$(job_result "$id" "$no_red_job") || result=unknown
        case "$ending/$result" in
            */success | cancelled/ | cancelled/cancelled | cancelled/skipped | skipped/ | skipped/skipped) ;;
            *) echo "$url" && return ;;
        esac
    done <<<"$1"
}

# Prints the first run in which GOOD_JOB succeeded, although the run failed.
find_good() {
    local ending url id
    while read -r ending url id; do
        [ "$ending" = failure ] || continue
        [ "$(job_result "$id" "$good_job")" != success ] || { echo "$url" && return; }
    done <<<"$1"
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
    running=$(grep '^running ' <<<"$states" || true)
    if [ -n "$no_red_job" ] && [ -z "$running" ]; then
        red=$(find_red "$states")
        if [ -n "$red" ]; then
            annotate error "$workflow found something" "The job \"$no_red_job\" did not succeed: $red"
            exit 1
        fi
    fi
    if { [ -z "$no_red_job" ] || [ -z "$running" ]; } && grep -q '^success ' <<<"$states"; then
        echo "$workflow: $(grep -m 1 '^success ' <<<"$states")"
        exit 0
    fi
    if [ -z "$running" ]; then
        good=''
        [ -z "$good_job" ] || good=$(find_good "$states")
        if [ -n "$good" ]; then
            message="$workflow is not green, but its job \"$good_job\" succeeded: $good"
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
