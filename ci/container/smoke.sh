#!/usr/bin/env bash
# Asserts on real answers from a running container, using dig.
#
# Usage: smoke.sh NAME DNS_ADDRESS DNS_PORT HTTP_ADDRESS:PORT
#
# ci/resolver-ready decides what is asserted:
#   false  every query must fail with SERVFAIL. A resolver that answers is an
#          error too: it means that the switch is out of date.
#   true   public names must resolve, and a bogus one must not.
#
# Exit codes: 0 pass, 1 failure, 75 the runner cannot reach the DNS.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"

name=$1 address=$2 port=$3 http=$4
ready=$(resolver_ready)
retried=0
failed=0

ask() { dig "@$address" -p "$port" +time=10 +tries=1 "$@"; }

# Runs a query and checks the output: expect ATTEMPTS "what" GREP_ARGS... -- DIG_ARGS...
# Keeps going after a failure, so that one run shows everything that is wrong.
# Binnacle remembers a failure for 5 seconds. A retry must come later than that,
# or it only sees the same failure again.
retry_delay=6
expect() {
    local attempts=$1 what=$2 attempt output
    shift 2
    local pattern=()
    while [ "$1" != -- ]; do
        pattern+=("$1")
        shift
    done
    shift
    for attempt in $(seq "$attempts"); do
        output=$(ask "$@" 2>&1) || true
        if grep -q "${pattern[@]}" <<<"$output"; then
            if [ "$attempt" -gt 1 ]; then
                [ "${slow_zone:-}" = yes ] || retried=$((retried + 1))
                annotate warning "Slow to answer" "$what: passed on attempt $attempt"
            fi
            echo "ok    $what"
            return
        fi
        echo "FAIL  $what (attempt $attempt of $attempts): dig $*"
        echo "      wanted a line matching: ${pattern[*]}"
        sed 's/^/      | /' <<<"$output"
        # +short hides why there is no answer, and +noshort does not undo all of it.
        # This asks again, which does not count as an attempt. If the failure is
        # remembered, it shows that same failure.
        if [[ " $* " == *" +short "* ]]; then
            echo "      in full:"
            ask "${@/#+short/+cmd}" 2>&1 | grep -v '^$' | sed 's/^/      | /' || true
        fi
        [ "$attempt" = "$attempts" ] || sleep "$retry_delay"
    done
    failed=$((failed + 1))
    annotate error "Container answer" "$what"
}

# Reads one counter from /metrics; 0 if it does not exist yet.
# queries_total RCODE OUTCOME
queries_total() {
    curl --silent --show-error --fail --max-time 5 "http://$http/metrics" |
        awk -v rcode="rcode=\"$1\"" -v outcome="outcome=\"$2\"" '
            /^binnacle_queries_total\{/ && index($0, rcode) && index($0, outcome) { sum += $NF }
            END { print sum + 0 }'
}

if [ "$ready" = true ]; then
    "$here/../live/preflight.sh"

    before=$(queries_total NOERROR answered)
    expect 3 "a public name over UDP" -Fx 8.8.8.8 -- +short dns.google A
    expect 3 "a public name over TCP" -Fx 8.8.8.8 -- +short +tcp dns.google A
    # From a hosted runner, Unbound too needed over 10 seconds for its first answer
    # below in-addr.arpa and ip6.arpa. So a retry here is reported, not counted.
    slow_zone=yes
    expect 3 "an IPv4 reverse name" -Fx one.one.one.one. -- +short -x 1.1.1.1
    expect 3 "an IPv6 reverse name, 34 labels" -Fx dns.google. -- +short -x 2001:4860:4860::8888
    slow_zone=no
    expect 3 "a signed name has the AD flag" -E '^;; flags:[^;]* ad[ ;]' -- \
        +dnssec valid.extended-dns-errors.com A
    # No retries: bogus data must be refused every time.
    expect 1 "a bogus name is SERVFAIL" 'status: SERVFAIL' -- dnssec-failed.org A
    expect 3 "the same name resolves with CD=1, so it was refused for being bogus" \
        'status: NOERROR' -- +cd dnssec-failed.org A
    expect 1 "the bogus name is still SERVFAIL after that" 'status: SERVFAIL' -- dnssec-failed.org A
    expect 3 "a missing name is NXDOMAIN" 'status: NXDOMAIN' -- nx-7f3a.isc.org A
    after=$(queries_total NOERROR answered)
    if [ "$after" -gt "$before" ]; then
        echo "ok    /metrics counted the answers ($before -> $after)"
    else
        failed=$((failed + 1))
        annotate error "Metrics" "binnacle_queries_total for answered NOERROR did not grow ($before -> $after)"
    fi
    for path in livez readyz; do
        if curl --silent --show-error --fail --max-time 5 --output /dev/null "http://$http/$path"; then
            echo "ok    /$path"
        else
            failed=$((failed + 1))
            annotate error "Health endpoint" "/$path did not return success"
        fi
    done
else
    annotate notice "Recursion is not tested yet" \
        "ci/resolver-ready is false: this step only checks that every query fails with SERVFAIL"
    before=$(queries_total SERVFAIL failed)
    hint="SERVFAIL while there is no resolver (if recursion was merged, set ci/resolver-ready to true)"
    expect 1 "UDP: $hint" 'status: SERVFAIL' -- example.com A
    expect 1 "TCP: $hint" 'status: SERVFAIL' -- +tcp example.com A
    after=$(queries_total SERVFAIL failed)
    if [ "$((after - before))" = 2 ]; then
        echo "ok    /metrics counted both failures"
    else
        failed=$((failed + 1))
        annotate error "Metrics" "expected 2 more failed SERVFAIL queries, got $before -> $after"
    fi
fi

# 137 would mean that SIGTERM was ignored and Docker killed the process.
docker stop -t 10 "$name" >/dev/null
code=$(docker inspect --format '{{.State.ExitCode}}' "$name")
if [ "$code" = 0 ]; then
    echo "ok    stopped cleanly on SIGTERM"
else
    failed=$((failed + 1))
    annotate error "Shutdown" "exit code $code after SIGTERM, expected 0"
fi

if [ "$retried" -gt 1 ]; then
    failed=$((failed + 1))
    annotate error "Flaky answers" "$retried checks needed a retry; at most one may"
fi
echo "smoke test: ready=$ready, $failed failed, $retried needed a retry"
[ "$failed" = 0 ]
