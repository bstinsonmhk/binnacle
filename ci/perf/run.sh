#!/usr/bin/env bash
# Builds the server as it is shipped, and measures it.
# Usage: run.sh [build|measure] [RESULT.json]    both steps if neither is named
#
# The measurement needs Linux, taskset, at least two processors and nothing else
# going on. tests/perf/main.rs says what it does and which variables it takes.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
. ci/lib.sh

step=all
case "${1:-}" in build | measure) step=$1 && shift ;; esac
result=${1:-target/perf/result.json}
binary=$PWD/target/perf/binnacle-dns
suite=$PWD/target/perf/suite
mkdir -p target/perf "$(dirname "$result")"

if [ "$step" != measure ]; then
    # On its own, because building tests turns on features of the dependencies that
    # the shipped binary does not have.
    cargo build --release --locked --bin binnacle-dns
    cp target/release/binnacle-dns "$binary"
    # The generator can do without the slowest optimisations. Elsewhere, or it would
    # overwrite the binary.
    CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        cargo test --release --locked --test perf --target-dir target/perf-build \
        --no-run --message-format json >target/perf/build.json
    cp "$(jq -r 'select(.target.name == "perf" and .executable) | .executable' \
        target/perf/build.json)" "$suite"
fi

if [ "$step" != build ]; then
    rm -f "$result"
    BINNACLE_TEST_BINARY=$binary PERF_OUT=$result \
        "$suite" --ignored --exact measure --nocapture
    [ -s "$result" ] || { annotate error "No result" "$result is empty" && exit 1; }
fi
