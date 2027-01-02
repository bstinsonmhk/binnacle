#!/usr/bin/env bash
# Changes the code in small ways, only on the lines that a diff touches, and reports
# the changes that no test notices. A report, not a gate: some changes make no
# difference that a test could see.
#
# Usage: mutants.sh DIFF_FILE SHARD/SHARDS
#
# Stops after MUTANTS_MINUTES (default 50) and reports what it has by then.
# Fails only if it could not test anything.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

diff=$1 shard=$2
rm -rf mutants.out

# One at a time, because the hermetic suite has fixed addresses. A change that makes
# a test hang costs twice the time of the whole suite.
code=0
timeout --signal=INT --kill-after=60 "${MUTANTS_MINUTES:-50}m" \
    cargo mutants --in-diff "$diff" --shard "$shard" --timeout-multiplier 2 \
    --colors never --annotations none || code=$?

count() { if [ -f "mutants.out/$1.txt" ]; then wc -l <"mutants.out/$1.txt"; else echo 0; fi; }
planned=0
[ ! -f mutants.out/mutants.json ] || planned=$(jq length mutants.out/mutants.json)
missed=$(count missed) caught=$(count caught) hung=$(count timeout) unviable=$(count unviable)
tested=$((missed + caught + hung + unviable))
{
    echo "## Mutants, part $shard"
    echo
    echo "$tested of $planned tried: $caught noticed by a test, $hung made one hang, $unviable did not compile, **$missed not noticed**."
    if [ "$missed" != 0 ]; then
        printf '\n```\n'
        cat mutants.out/missed.txt
        printf '```\n'
    fi
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

case "$code" in
    # 2: some were not noticed. 3: some made a test hang.
    0 | 2 | 3) ;;
    124 | 130 | 137) [ "$tested" -gt 0 ] || {
        annotate error "Mutants" "The time was up before the first one"
        exit 1
    } ;;
    *)
        annotate error "Mutants" "cargo mutants ended with exit code $code; 4 means that the tests fail without any change"
        exit 1
        ;;
esac
