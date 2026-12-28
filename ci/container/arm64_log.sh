#!/usr/bin/env bash
# Shows that the arm64 image can write a query log. Its SQLite is C code that was
# compiled for another architecture than that of the machine that built it.
#
# Usage: arm64_log.sh IMAGE DNS_ADDRESS DNS_PORT HTTP_ADDRESS:PORT
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

image=$1 address=$2 port=$3 http=$4
name=arm64-log
volume=binnacle-arm64-log
work=$(mktemp -d)

cleanup() {
    status=$?
    if [ "$status" != 0 ]; then
        docker logs "$name" 2>&1 | tail -n 50 >&2 || true
    fi
    docker rm --force "$name" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

docker volume create "$volume" >/dev/null
"$here/run.sh" "$name" "$image" "$address:$port" "$http" \
    --platform linux/arm64 --volume "$volume:/state" -- --state-dir=/state --query-log
# How the lookup ends does not matter, only that it is written down.
dig "@$address" -p "$port" +time=15 +tries=1 arm64.invalid A || true
docker stop -t 20 "$name" >/dev/null
docker cp "$name:/state/." "$work/state" >/dev/null
/usr/bin/python3 "$here/query_log.py" "$work/state" arm64.invalid=answered ||
    /usr/bin/python3 "$here/query_log.py" "$work/state" arm64.invalid=failed
