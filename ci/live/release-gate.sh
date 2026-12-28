#!/usr/bin/env bash
# Whether this run is good enough for a release. Less strict than verdict.sh in one
# point: two Unbounds may have been too slow to agree. That says something about the
# network and nothing about Binnacle. release.yml looks for the job that runs this.
#
# Reads READY, BUILD, COMPARE, COMPARATOR (job results), CODES (exit codes of the
# three groups), SELF_CHECK (exit code of the comparison of two Unbounds) and
# CAN_GO_RED (result of prove-red.sh, which compares a deliberately wrong resolver).
#
# Exit codes: 0 good enough, 1 anything else, also if something is missing.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"

refuse() {
    annotate error "Not good enough for a release" "$1"
    exit 1
}

[ "${READY:-}" = true ] || refuse "Binnacle was not compared."
[ "${BUILD:-}" = success ] || refuse "Build: ${BUILD:-none}."
[ "${COMPARE:-none}/${CODES:-}" = "success/0 0 0" ] ||
    refuse "Not every Compare job succeeded: ${COMPARE:-none}, exit codes ${CODES:-none}."
[ "${CAN_GO_RED:-}" = success ] ||
    refuse "The comparison was not shown to notice a wrong resolver: ${CAN_GO_RED:-none}."
case "${COMPARATOR:-none}/${SELF_CHECK:-none}" in
    success/0) echo "Good enough for a release: everything succeeded." ;;
    "failure/$INCONCLUSIVE")
        annotate warning "Good enough for a release, but not green" \
            "Binnacle agrees with Unbound in all three groups, and a wrong resolver was noticed. Two Unbounds were too slow to agree with each other."
        ;;
    *) refuse "The check of the comparison itself failed: ${COMPARATOR:-none}, exit code ${SELF_CHECK:-none}." ;;
esac
