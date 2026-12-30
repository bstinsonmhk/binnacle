#!/usr/bin/env bash
# The one install path in docs/install.md that changes a cluster already serving traffic:
# a stock k3s with its built-in ServiceLB and Traefik, switched to MetalLB. It shows that
# Traefik moves from a ServiceLB address (a node's own IP) to a MetalLB address, the way
# the guide tells it: add "disable: servicelb" to the server's config and restart k3s.
#
# This is a scenario of its own, not acceptance.sh, because that one starts a clean
# cluster with ServiceLB already off, which is the opposite of what this needs.
#
# Usage: handover.sh DIRECTORY   (an empty directory)
# KEEP_SERVICELB=yes skips the change to k3s, which has to make it fail (see fault.sh).
# Exit codes: 0 the hand-over works, 1 it does not, 75 the cluster did not start.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# For the pinned images, the MetalLB manifest, and load/within/broken/down. Sourcing
# does not start anything: cluster.sh dispatches only when it is run directly.
# shellcheck source=ci/k8s/cluster.sh
. "$here/cluster.sh"

# cluster.sh's "within" wraps the command in "timeout", which cannot run a shell
# function. This one can, and the checks below are functions. It drops the per-try
# timeout, which the kubectl and curl calls set for themselves anyway.
within() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 1
    done
}

directory=${1:?usage: handover.sh DIRECTORY}
mkdir -p "$directory"
directory=$(cd "$directory" && pwd)
[ -z "$(ls -A "$directory")" ] || { echo "$directory is not empty" >&2; exit 2; }
export KUBECONFIG=$directory/kubeconfig
work=$(mktemp -d)
trap 'rm -rf "$work"; down' EXIT

# A small pool, so Traefik and anything else each get one.
POOL=172.30.53.200-172.30.53.210

fail=0
ok() { echo "ok    $1"; }
note() { echo "FAIL  $1"; annotate error "ServiceLB to MetalLB" "$1"; fail=1; }
is() { local what=$1; shift; if "$@"; then ok "$what"; else note "$what"; fi; }

# The external address of a LoadBalancer Service, or empty.
lb_ip() { kubectl --namespace "$1" get service "$2" \
    --output 'jsonpath={.status.loadBalancer.ingress[0].ip}' 2>/dev/null; }
has_lb_ip() { [ -n "$(lb_ip "$1" "$2")" ]; }
# Whether an address is one of the nodes' own (what ServiceLB gives), or in MetalLB's pool.
in_set() { python3 -I -c 'import ipaddress,sys
ip=ipaddress.ip_address(sys.argv[1])
for s in sys.argv[2:]:
    if "-" in s:
        lo,hi=(ipaddress.ip_address(x) for x in s.split("-"))
        if lo<=ip<=hi: sys.exit(0)
    elif ip==ipaddress.ip_address(s): sys.exit(0)
sys.exit(1)' "$@"; }
node_ips() { kubectl get nodes --output 'jsonpath={.items[*].status.addresses[?(@.type=="InternalIP")].address}'; }
# ServiceLB (klipper) runs a DaemonSet named after the Service; it goes once ServiceLB is off.
# Both need an answer from the API, so that a failing kubectl is neither.
svclb() { kubectl --namespace kube-system get daemonset \
    --selector svccontroller.k3s.cattle.io/svcname=traefik --output name; }
svclb_runs() { local found; found=$(svclb) && [ -n "$found" ]; }
svclb_gone() { local found; found=$(svclb) && [ -z "$found" ]; }
# Traefik has an address that is not the ServiceLB one it started on.
traefik_moved() { local now; now=$(lb_ip kube-system traefik); [ -n "$now" ] && [ "$now" != "$servicelb_ip" ]; }
# Any HTTP status will do: Traefik has no routes, so it says 404.
reachable() { curl --silent --max-time 3 --output /dev/null "http://$1:80"; }

# --- a cluster that already uses ServiceLB and Traefik -------------------------------
[ "${UNPINNED:-}" != yes ] || SYSTEM_IMAGES=("${SYSTEM_IMAGES[@]%@*}")
for image in "$K3S" "${SYSTEM_IMAGES[@]}"; do
    docker image inspect "$image" >/dev/null 2>&1 || docker pull --quiet "$image" ||
        broken "Cannot fetch $image"
    docker tag "$image" "${image%@*}"
done
curl --silent --show-error --fail --location --retry 5 --retry-all-errors \
    --output "$work/metallb.yaml" "$METALLB_URL" || broken "Cannot fetch MetalLB"
echo "$METALLB_SHA256  $work/metallb.yaml" | sha256sum --check --quiet ||
    broken "MetalLB's manifest has changed"

docker network create --subnet "$SUBNET" --gateway "$GATEWAY" "$NETWORK" >/dev/null ||
    broken "Cannot create the network"
token=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
options=(--detach --privileged --network "$NETWORK" --tmpfs /run --tmpfs /var/run
    --env "K3S_TOKEN=$token")
# Like a stock k3s: ServiceLB, Traefik and the Helm controller are ON. Only the pieces
# the test does not need are off, as in cluster.sh minus the three left in.
docker run "${options[@]}" --name "$SERVER" --hostname "$SERVER" "$K3S" server \
    --disable-agent --egress-selector-mode=cluster --tls-san="$SERVER" \
    --disable=metrics-server --disable=local-storage --disable=gateway-api-crd \
    >/dev/null || broken "Cannot start the server"
for node in "${NODES[@]}"; do
    # shellcheck disable=SC2086 # Several arguments, for trying this on odd machines.
    docker run "${options[@]}" --name "$node" --hostname "$node" \
        --env "K3S_URL=https://$SERVER:6443" "$K3S" agent ${K3S_AGENT_ARGS:-} >/dev/null ||
        broken "Cannot start $node"
done
address=$(address_of "$SERVER")
within 90 docker exec "$SERVER" test -s /etc/rancher/k3s/k3s.yaml || broken "k3s wrote no kubeconfig"
(umask 077 && docker exec "$SERVER" cat /etc/rancher/k3s/k3s.yaml |
    sed "s/127\.0\.0\.1/$address/" >"$KUBECONFIG")
within 120 kubectl get node "${NODES[@]}" || broken "The nodes did not register"
load "${SYSTEM_IMAGES[@]%@*}" || broken "Cannot load the images into the nodes"
kubectl wait --for=condition=Ready node --all --timeout=120s || broken "The nodes are not ready"

echo "== Traefik comes up on a ServiceLB address"
# k3s installs Traefik through its Helm controller; give it time.
within 240 kubectl --namespace kube-system get deployment traefik >/dev/null 2>&1 ||
    broken "Traefik's deployment never appeared"
kubectl --namespace kube-system rollout status deployment/traefik --timeout=180s ||
    broken "Traefik did not come up"
within 120 has_lb_ip kube-system traefik || note "Traefik got no ServiceLB address"
servicelb_ip=$(lb_ip kube-system traefik)
echo "      Traefik is on $servicelb_ip"
# shellcheck disable=SC2046 # node_ips is a list of words on purpose.
is "the ServiceLB address is a node's own IP" in_set "$servicelb_ip" $(node_ips)
is "ServiceLB's svclb DaemonSet runs" svclb_runs
is "Traefik answers on the ServiceLB address" within 60 reachable "$servicelb_ip"

echo "== turn ServiceLB off and install MetalLB, as the guide says"
# The guide: add "disable: servicelb" to /etc/rancher/k3s/config.yaml and restart k3s.
# KEEP_SERVICELB=yes leaves that out, for fault.sh.
[ "${KEEP_SERVICELB:-}" = yes ] || docker exec "$SERVER" sh -c \
    'mkdir -p /etc/rancher/k3s && printf "disable:\n  - servicelb\n" >/etc/rancher/k3s/config.yaml'
docker restart "$SERVER" >/dev/null
within 150 kubectl get nodes || broken "the API did not come back after the restart"
kubectl apply --filename "$work/metallb.yaml" >/dev/null || broken "Cannot install MetalLB"
for workload in metallb-system/deployment/controller metallb-system/daemonset/speaker; do
    kubectl --namespace "${workload%%/*}" rollout status --timeout=180s "${workload#*/}" ||
        broken "$workload is not ready"
done
cat >"$work/pool.yaml" <<POOL
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: lan, namespace: metallb-system}
spec: {addresses: [$POOL]}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata: {name: lan, namespace: metallb-system}
POOL
within 60 kubectl apply --filename "$work/pool.yaml" || broken "MetalLB takes no address pool"

echo "== Traefik moves to a MetalLB address"
# svclb is cleaned up once ServiceLB is off.
is "ServiceLB's svclb DaemonSet is gone" within 120 svclb_gone
within 150 traefik_moved || note "Traefik did not move off the ServiceLB address"
metallb_ip=$(lb_ip kube-system traefik)
echo "      Traefik is now on $metallb_ip"
is "the new address is from MetalLB's pool" in_set "$metallb_ip" "$POOL"
is "Traefik answers on the MetalLB address" within 30 reachable "$metallb_ip"

echo "ServiceLB to MetalLB: $fail failed"
[ "$fail" = 0 ]
