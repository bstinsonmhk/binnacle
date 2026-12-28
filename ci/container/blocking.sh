#!/usr/bin/env bash
# Proves milestone 2 against the image: "a listed domain is blocked, an
# allowlisted one is not, and both appear in the log".
#
# Usage: blocking.sh IMAGE DNS_ADDRESS DNS_PORT HTTP_ADDRESS:PORT
#
# The list comes from a web server on this machine. The container has a read-only
# root, an unprivileged user and one volume. Three runs:
#   1. blocks, allows and logs
#   2. a volume without space: DNS works, and the lost log rows are counted
#   3. the first volume with the list server gone: the saved copy blocks at once
#
# Exit codes: 0 pass, 1 failure, 75 the runner cannot reach the DNS.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"

image=$1 address=$2 port=$3 http=$4
name=blocking
network=binnacle-blocking
volume=binnacle-blocking
work=$(mktemp -d)
failed=0

# The flags and metrics this relies on. tests/hermetic/interface.rs has the same.
allow_test_server=(--blocklist-allow-http --blocklist-allow-private)
dropped_metric=binnacle_query_log_dropped_total

cleanup() {
    status=$?
    if [ "$status" != 0 ]; then
        docker logs "$name" 2>&1 | tail -n 100 >&2 || true
    fi
    docker rm --force "$name" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null 2>&1 || true
    [ -z "${web:-}" ] || kill "$web" 2>/dev/null || true
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

bad() {
    failed=$((failed + 1))
    annotate error "Blocking in the container" "$1"
}

ask() { dig "@$address" -p "$port" +time=10 +tries=1 "$@" 2>&1; }

# check "what" GREP_PATTERN DIG_ARGS...
check() {
    local what=$1 pattern=$2 output
    shift 2
    output=$(ask "$@") || true
    if grep -Eq -- "$pattern" <<<"$output"; then
        echo "ok    $what"
    else
        echo "FAIL  $what: dig $*"
        echo "      wanted a line matching: $pattern"
        sed 's/^/      | /' <<<"$output"
        bad "$what"
    fi
}

# Until the list is in use. canary.invalid is on it and nowhere else.
wait_for_list() {
    for _ in $(seq 50); do
        if grep -qx '0\.0\.0\.0' <<<"$(ask +short canary.invalid A)"; then
            return
        fi
        sleep 0.2
    done
    bad "the list is not in use after 10 seconds"
    exit 1
}

metric() {
    curl --silent --show-error --fail --max-time 5 "http://$http/metrics" |
        awk -v name="$1" '$1 == name { print int($2) }'
}

stop() {
    docker stop -t 10 "$name" >/dev/null
    local code
    code=$(docker inspect --format '{{.State.ExitCode}}' "$name")
    [ "$code" = 0 ] || bad "exit code $code after SIGTERM, expected 0"
}

# The image has to say where its state goes, so that people can mount a volume.
state=$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$image" |
    sed -n 's/^BINNACLE_STATE_DIR=//p')
if [ -z "$state" ]; then
    bad "the image does not set BINNACLE_STATE_DIR, so there is no volume to mount"
    exit 1
fi
echo "state directory of the image: $state"

"$here/../live/preflight.sh"

# dns.google resolves to the same two addresses everywhere, so it shows that an
# allowed name gets its real answer.
cat >"$work/ads.txt" <<'LIST'
# In the hosts format
0.0.0.0 canary.invalid
0.0.0.0 ads.example.com
0.0.0.0 dns.google
LIST
docker network create "$network" >/dev/null
gateway=$(docker network inspect --format '{{(index .IPAM.Config 0).Gateway}}' "$network")
/usr/bin/python3 -u -m http.server --bind "$gateway" --directory "$work" 0 >"$work/web.log" 2>&1 &
web=$!
for _ in $(seq 50); do
    web_port=$(sed -nE 's/^Serving HTTP on .* port ([0-9]+) .*/\1/p' "$work/web.log")
    [ -z "$web_port" ] || break
    sleep 0.1
done
if [ -z "$web_port" ]; then
    cat "$work/web.log" >&2
    annotate error "Blocking in the container" "the list server did not start"
    exit 1
fi
flags=("${allow_test_server[@]}" "--blocklist=http://$gateway:$web_port/ads.txt" --allow=dns.google)

echo "== a listed name is blocked, an allowed one is not"
# A named volume starts as a copy of the image's directory, with its owner.
docker volume create "$volume" >/dev/null
"$here/run.sh" "$name" "$image" "$address:$port" "$http" \
    --network "$network" --volume "$volume:$state" -- "${flags[@]}"
wait_for_list
check "a listed name has the null address" '^ads\.example\.com\.[[:space:]]+2[[:space:]]+IN[[:space:]]+A[[:space:]]+0\.0\.0\.0$' ads.example.com A
check "also for IPv6" '^ads\.example\.com\.[[:space:]]+2[[:space:]]+IN[[:space:]]+AAAA[[:space:]]+::$' ads.example.com AAAA
check "also over TCP" '^0\.0\.0\.0$' +short +tcp ads.example.com A
check "the reason is given: Extended DNS Error 15" 'EDE: 15\b' ads.example.com A
check "another type has no data" 'status: NOERROR' ads.example.com TXT
# Public name servers may need a second try. Failures are remembered for 5 s.
for _ in 1 2; do
    ! grep -qx '8\.8\.8\.8' <<<"$(ask +short dns.google A)" || break
    sleep 6
done
check "an allowed name on the same list resolves" '^8\.8\.8\.8$' +short dns.google A
stop
docker cp "$name:$state/." "$work/state" >/dev/null
/usr/bin/python3 "$here/query_log.py" "$work/state" ads.example.com=blocked dns.google=allowed ||
    bad "the query log does not hold both queries"

echo "== without space for the log"
docker rm "$name" >/dev/null
uid=$(docker image inspect --format '{{.Config.User}}' "$image" | cut -d: -f1)
"$here/run.sh" "$name" "$image" "$address:$port" "$http" \
    --network "$network" --tmpfs "$state:size=512k,mode=700,uid=$uid" -- "${flags[@]}"
wait_for_list
/usr/bin/python3 "$here/flood.py" "$address" "$port" 20000 ads.example.com || bad "queries went unanswered with a full disk"
dropped=$(metric "$dropped_metric")
if [ "${dropped:-0}" -gt 0 ]; then
    echo "ok    $dropped log rows were dropped and counted"
else
    bad "$dropped_metric is '${dropped:-missing}' although the disk is full"
fi
check "names still resolve" '^8\.8\.8\.8$' +short dns.google A
stop

echo "== after a restart without the list server"
kill "$web"
wait "$web" 2>/dev/null || true
web=
docker rm "$name" >/dev/null
"$here/run.sh" "$name" "$image" "$address:$port" "$http" \
    --network "$network" --volume "$volume:$state" -- "${flags[@]}"
check "the saved copy blocks from the first query on" '^0\.0\.0\.0$' +short ads.example.com A
stop

echo "blocking test: $failed failed"
[ "$failed" = 0 ]
