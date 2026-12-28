#!/usr/bin/env bash
# Proves milestone 2 against the image: "a listed domain is blocked, an
# allowlisted one is not, and both appear in the log".
#
# Usage: blocking.sh IMAGE DNS_ADDRESS DNS_PORT HTTP_ADDRESS:PORT
#
# The list comes from a web server on this machine. The container has a read-only
# root, an unprivileged user and one volume, whose files belong to that user. Runs:
#   1. blocks, allows and logs, and a list server on a public address cannot
#      redirect it to a private one
#   2. a volume without space: DNS works, and the lost log rows are counted
#   3. the first volume with the list server gone: the saved copy blocks at once
#   4. the same volume mounted read-only: that still works, and there is no log
#
# Exit codes: 0 pass, 1 failure, 75 the runner cannot reach the DNS.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"

image=$1 address=$2 port=$3 http=$4
name=blocking
network=binnacle-blocking
# Gives this machine an address that Binnacle takes for a public one. The network
# hides whoever has these addresses on the internet while this runs.
public_network=binnacle-blocking-public
public=11.66.0.1
volume=binnacle-blocking
work=$(mktemp -d)
failed=0

# The directory that the image prepares for its state. tests/hermetic/interface.rs
# has the same flags and metrics.
state=/state
# What turns the query log on, besides a state directory. Nothing at present.
log_flags=()
dropped_metric=binnacle_query_log_dropped_total

cleanup() {
    status=$?
    if [ "$status" != 0 ]; then
        docker logs "$name" 2>&1 | tail -n 100 >&2 || true
    fi
    docker rm --force "$name" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null 2>&1 || true
    [ -z "${web:-}" ] || kill "$web" 2>/dev/null || true
    docker network rm "$network" "$public_network" >/dev/null 2>&1 || true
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

# Storing who looks up what is for whoever runs the image to decide.
if docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$image" |
    grep '^BINNACLE_STATE_DIR='; then
    bad "the image turns the query log on by itself"
fi

"$here/../live/preflight.sh"

# dns.google resolves to the same two addresses everywhere, so it shows that an
# allowed name gets its real answer.
cat >"$work/ads.txt" <<'LIST'
# In the hosts format
0.0.0.0 canary.invalid
0.0.0.0 ads.example.com
0.0.0.0 dns.google
LIST
echo '0.0.0.0 public.invalid' >"$work/public.txt"
echo '0.0.0.0 secret.invalid' >"$work/secret.txt"
docker network create "$network" >/dev/null
docker network create --subnet 11.66.0.0/24 --gateway "$public" "$public_network" >/dev/null
gateway=$(docker network inspect --format '{{(index .IPAM.Config 0).Gateway}}' "$network")
/usr/bin/python3 "$here/list_server.py" "$work" "$gateway" "$public" >"$work/web.log" 2>&1 &
web=$!
web_port='' public_port=''
for _ in $(seq 50); do
    read -r web_port public_port <"$work/web.log" || true
    [ -z "$public_port" ] || break
    sleep 0.1
done
if ! [[ "$web_port $public_port" =~ ^[0-9]+\ [0-9]+$ ]]; then
    cat "$work/web.log" >&2
    annotate error "Blocking in the container" "the list server did not start"
    exit 1
fi
# The private server is allowed, and must still be out of reach for a redirect.
flags=(--allow-http-blocklists "--allow-blocklist-net=$gateway/32"
    "--blocklist=http://$gateway:$web_port/ads.txt"
    "--blocklist=http://$public:$public_port/public.txt"
    "--blocklist=http://$public:$public_port/to-private"
    --allow=dns.google "--state-dir=$state" "${log_flags[@]}")

echo "== a listed name is blocked, an allowed one is not"
# A named volume starts as a copy of the image's directory, with its ownership.
docker volume create "$volume" >/dev/null
"$here/run.sh" "$name" "$image" "$address:$port" "$http" \
    --network "$network" --volume "$volume:$state" -- "${flags[@]}"
wait_for_list
check "a listed name has the null address" '^ads\.example\.com\.[[:space:]]+2[[:space:]]+IN[[:space:]]+A[[:space:]]+0\.0\.0\.0$' ads.example.com A
check "also for IPv6" '^ads\.example\.com\.[[:space:]]+2[[:space:]]+IN[[:space:]]+AAAA[[:space:]]+::$' ads.example.com AAAA
check "also over TCP" '^0\.0\.0\.0$' +short +tcp ads.example.com A
check "the reason is given: Extended DNS Error 15" 'EDE: 15\b' ads.example.com A
check "another type has no data" 'status: NOERROR' ads.example.com TXT
check "which clients may remember for 2 s" '^ads\.example\.com\.[[:space:]]+2[[:space:]]+IN[[:space:]]+SOA[[:space:]].* 2$' ads.example.com TXT
# The control: the public address can be reached.
check "a list from a public address works" '^0\.0\.0\.0$' +short public.invalid A
check "a redirect to a private address brings nothing" 'status: NXDOMAIN' secret.invalid A
if grep -q 'GET /to-private' "$work/web.log" && ! grep -q 'secret' "$work/web.log"; then
    echo "ok    the redirect was offered and not followed"
else
    bad "a public list server could send Binnacle to a private address, or was never asked"
    cat "$work/web.log"
fi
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
[ "$(metric binnacle_query_log_up)" = 0 ] || bad "binnacle_query_log_up is not 0 with a full disk"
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

echo "== with a read-only volume"
docker rm "$name" >/dev/null
"$here/run.sh" "$name" "$image" "$address:$port" "$http" \
    --network "$network" --volume "$volume:$state:ro" -- "${flags[@]}"
check "the saved copy blocks" '^0\.0\.0\.0$' +short ads.example.com A
check "names resolve" '^8\.8\.8\.8$' +short dns.google A
if [ "$(metric binnacle_query_log_up)" = 0 ]; then
    echo "ok    the metrics say that there is no log"
else
    bad "binnacle_query_log_up is not 0 although the volume is read-only"
fi
stop

echo "blocking test: $failed failed"
[ "$failed" = 0 ]
