#!/usr/bin/env bash
# The last word of live.yml: turns the results of its jobs into one sentence.
#
# Reads READY, COMPARATOR, BUILD and COMPARE (job results), SELF_CHECK (exit code
# of the comparison of two Unbounds) and CODES (exit codes of the three groups,
# "none" where a job did not get that far).
#
# Exit codes: 0 green, 1 anything else. Inconclusive is never green.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"

echo "comparator=$COMPARATOR build=$BUILD compare=$COMPARE resolver-ready=$READY self-check=${SELF_CHECK:-none} groups=$CODES"

say() {
    annotate "$1" "$2" "$3"
    [ -z "${GITHUB_STEP_SUMMARY:-}" ] || printf '# %s\n\n%s\n' "$2" "$3" >>"$GITHUB_STEP_SUMMARY"
    [ "$1" = notice ] || exit 1
}

if [ "$READY" = false ]; then
    say error "NOT JUDGED" "ci/resolver-ready is false, so Binnacle was not compared. The comparator check: $COMPARATOR."
fi
# Binnacle first: a wrong answer outranks everything else.
if [[ " $CODES " == *" 1 "* ]]; then
    say error "RED" "Binnacle differs from Unbound. See the failed Compare jobs."
fi
if [ "$COMPARE" != success ]; then
    if [[ " $CODES " == *" $INCONCLUSIVE "* ]]; then
        say error "INCONCLUSIVE" "Too little could be judged to accept Binnacle, and nothing judged was wrong. See the failed Compare jobs, then run this again."
    fi
    if [ "$CODES" = "0 0 0" ]; then
        say error "INCONCLUSIVE" "Binnacle agrees with Unbound in all three groups, but a Compare job failed around the comparison, most likely because the network went away. See that job."
    fi
    say error "NOT JUDGED" "The comparison did not finish. Build: $BUILD, comparison: $COMPARE."
fi
if [ "$COMPARATOR" != success ]; then
    if [ "${SELF_CHECK:-}" = "$INCONCLUSIVE" ]; then
        say error "INCONCLUSIVE" "Binnacle agrees with Unbound in all three groups. But two Unbounds did not get the same answers in time, so the network was too unreliable to accept that. The comparator job names the domains. Run this again."
    fi
    say error "NOT ACCEPTED" "Binnacle agrees with Unbound in all three groups, but the check of the comparison itself failed, so that proves nothing yet. See the comparator job."
fi
if [ "$BUILD" != success ]; then
    say error "NOT JUDGED" "Build: $BUILD."
fi
say notice "GREEN" "Binnacle agrees with Unbound in all three groups, and the comparator was shown to go red."
