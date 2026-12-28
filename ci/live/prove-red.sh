#!/usr/bin/env bash
# Proves that compare.py notices a resolver that serves bogus data. A green
# comparison means nothing without this.
#
# Usage: prove-red.sh SUBJECT REFERENCE OUTPUT_DIR
# where SUBJECT is an Unbound with validation turned off.
#
# Exit codes: 0 it was noticed, 1 it was not, 75 the network got in the way.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"

mkdir -p "$3"
echo "The subject below is an Unbound that does not validate, not Binnacle."
echo "It must be called WRONG and RED, also for the control name."
code=0
# Without GITHUB_ACTIONS, because the errors it reports here are the wanted ones.
env --unset=GITHUB_ACTIONS /usr/bin/python3 "$here/compare.py" \
    --subject "$1" --reference "$2" --group bogus --no-retries \
    --names "${NAMES:-$here/names.yaml}" \
    --label "Unbound without validation" --json "$3/prove-red.json" | sed 's/^/  | /' || code=$?

noticed=$(/usr/bin/python3 - "$3/prove-red.json" <<'PYTHON'
import json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8"))["rows"]
print(len({r["name"] for r in rows if r["gate"] and r["verdict"] == "WRONG" and r["served_bogus"]}))
PYTHON
)
summary() {
    echo "$1"
    [ -z "${GITHUB_STEP_SUMMARY:-}" ] || printf '## Can the comparison go red?\n\n%s\n\n' "$1" >>"$GITHUB_STEP_SUMMARY"
}
if [ "$code" = 1 ] && [ "$noticed" -ge 8 ]; then
    summary "Yes. compare.py caught the non-validating resolver serving $noticed bogus names."
elif [ "$code" = 75 ]; then
    summary "INCONCLUSIVE: the network got in the way."
    annotate error "INCONCLUSIVE: comparator proof" "Too few names could be judged. See the job log."
    exit "$INCONCLUSIVE"
else
    summary "NO. Exit code $code, and only $noticed bogus names were noticed; expected 1 and at least 8."
    annotate error "The comparator is blind" "compare.py exited $code and noticed $noticed bogus names from a resolver that does not validate."
    exit 1
fi
