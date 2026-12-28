#!/usr/bin/env bash
# Fetches one small real blocklist with the image as people will: over HTTPS,
# with the built-in roots, the address from its own resolver, and no test flags.
#
# Usage: real_list.sh IMAGE DNS_ADDRESS DNS_PORT HTTP_ADDRESS:PORT
#
# curl fetches the same list first. If it cannot, that says nothing about
# Binnacle, and the exit code is 75. Otherwise 0 is a pass and 1 a failure.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"

image=$1 address=$2 port=$3 http=$4
name=real-list
# About 3,000 names, one on each line, in the format that covers subdomains.
url=https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt
work=$(mktemp -d)

cleanup() {
    status=$?
    if [ "$status" != 0 ]; then
        docker logs "$name" 2>&1 | tail -n 50 >&2 || true
    fi
    docker rm --force "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

if ! curl --silent --show-error --fail --location --retry 3 --retry-all-errors \
    --max-time 30 --output "$work/list" "$url"; then
    annotate warning "Real blocklist" "curl cannot fetch the list either: $url"
    exit 75
fi
grep -Ev '^[[:space:]]*(#|$)' "$work/list" | tr -d '\r' >"$work/names" || true
expected=$(wc -l <"$work/names")
listed=$(head -n 1 "$work/names")
echo "curl found $expected names, the first is $listed"
if [ "$expected" -lt 100 ]; then
    annotate warning "Real blocklist" "the list has only $expected names; choose another one"
    exit 75
fi

metrics() { curl --silent --show-error --fail --max-time 5 "http://$http/metrics"; }

"$here/run.sh" "$name" "$image" "$address:$port" "$http" -- "--blocklist=$url"
names=0
for _ in $(seq 90); do
    names=$(metrics | awk '/^binnacle_blocklist_names[{]/ { print int($2) }')
    [ "${names:-0}" = 0 ] || break
    sleep 1
done
metrics | grep '^binnacle_blocklist_'

# The list may change between the two downloads, and it may name a name twice.
if [ "${names:-0}" -lt $((expected * 9 / 10)) ]; then
    annotate error "Real blocklist" "Binnacle has ${names:-no} names after 90 seconds, curl found $expected"
    exit 1
fi
for blocked in "$listed" "sub.$listed"; do
    answer=$(dig "@$address" -p "$port" +short +time=10 +tries=1 "$blocked" A)
    if [ "$answer" != 0.0.0.0 ]; then
        annotate error "Real blocklist" "$blocked should be blocked, but the answer is '$answer'"
        exit 1
    fi
done
echo "ok    a real list was fetched over HTTPS and blocks $listed"
