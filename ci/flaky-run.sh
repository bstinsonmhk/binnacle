#!/usr/bin/env bash
# Runs the tests several times and writes down which ones failed.
#
# Usage: flaky-run.sh ROUNDS OUTPUT_DIR
#
# Writes OUTPUT_DIR/ID-N.failed for each round, with a line for each test that
# failed; an empty file for a good round. ID comes from FLAKY_ID, and tells the parts
# of one run apart. Succeeds unless the tests do not compile.
set -euo pipefail

rounds=$1 out=$2 id=${FLAKY_ID:-round}
mkdir -p "$out"
cargo test --locked --no-run
for n in $(seq "$rounds"); do
    log=$out/$id-$n.log
    code=0
    cargo test --locked --no-fail-fast >"$log" 2>&1 || code=$?
    # "- should panic" follows the name of some tests.
    sed -nE 's/^test ([^ ]+)( - .*)? \.\.\. FAILED$/\1/p' "$log" | sort -u >"$out/$id-$n.failed"
    if [ "$code" != 0 ] && [ ! -s "$out/$id-$n.failed" ]; then
        # Such as a crash, which ends a whole suite without a verdict.
        echo "(no test named; exit code $code)" >"$out/$id-$n.failed"
    fi
    echo "round $id-$n: $(wc -l <"$out/$id-$n.failed") failed"
    [ -s "$out/$id-$n.failed" ] || rm "$log"
done
