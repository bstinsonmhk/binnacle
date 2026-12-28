#!/usr/bin/env bash
# Starts the image the way it will be deployed and proves that the restrictions
# took effect. Every CI job that runs the container uses this script.
#
# Usage: run.sh NAME IMAGE DNS_ADDRESS:PORT HTTP_ADDRESS:PORT \
#            [docker run option...] [-- argument of binnacle-dns...]
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

name=$1 image=$2 dns=$3 http=$4
shift 4
options=()
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do
    options+=("$1")
    shift
done
[ "$#" = 0 ] || shift

fail() {
    annotate error "Container baseline" "$1"
    docker logs "$name" >&2 || true
    exit 1
}

# Docker normally lets containers bind low ports without privileges. Kubernetes
# may not, so put the kernel's usual limit back.
docker run --detach --name "$name" \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
    --publish "$dns:1053/udp" --publish "$dns:1053/tcp" \
    --publish "$http:8080/tcp" \
    "${options[@]}" "$image" "$@"

for _ in $(seq 50); do
    [ "$(docker inspect --format '{{.State.Running}}' "$name")" = true ] ||
        fail "the container exited during startup"
    if curl --silent --fail --max-time 2 --output /dev/null "http://$http/metrics"; then
        up=yes
        break
    fi
    sleep 0.2
done
[ "${up:-}" = yes ] || fail "no answer from http://$http/metrics after 10 seconds"

user=$(docker inspect --format '{{.Config.User}}' "$name")
[[ $user =~ ^[1-9][0-9]*(:[0-9]+)?$ ]] ||
    fail "the image's user is '$user'; it must be numeric and not root"

# What the kernel says about the running process, not what we asked Docker for.
pid=$(docker inspect --format '{{.State.Pid}}' "$name")
status=$(cat "/proc/$pid/status")
field() { awk -v key="$1:" '$1 == key { print $2 }' <<<"$status"; }
[ "$(field Uid)" != 0 ] || fail "the process runs as root"
for set in CapInh CapPrm CapEff CapBnd CapAmb; do
    [[ $(field "$set") =~ ^0+$ ]] || fail "the process has capabilities: $set=$(field "$set")"
done
[ "$(field NoNewPrivs)" = 1 ] || fail "no-new-privileges is off"
[ "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$name")" = true ] ||
    fail "the root filesystem is writable"
echo "container $name: uid $(field Uid), no capabilities, read-only root, DNS on $dns"
