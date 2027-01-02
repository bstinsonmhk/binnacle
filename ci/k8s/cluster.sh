#!/usr/bin/env bash
# Starts k3s in Docker, with MetalLB: a server without a kubelet, and two nodes that
# run pods. Stopping the server therefore stops the Kubernetes API and nothing else.
#
# Usage: cluster.sh up DIRECTORY IMAGE...    loads these images into the nodes
#        cluster.sh load IMAGE...            loads more
#        cluster.sh down
#
# "up" writes DIRECTORY/kubeconfig, and DIRECTORY/NODE is /var/lib/binnacle-dns of that
# node, so that this machine can read the query logs. This machine can reach the nodes and MetalLB's
# addresses directly, because it is on the same Docker network.
#
# k3s from its own image instead of k3d: one tool less to pin, and the same k3s. As
# close to a new installation as possible: --disable=servicelb is what docs/install.md
# asks for, and the kubelet has its usual settings.
#
# For machines that are not like the runner: K3S_IMAGE and K3S_AGENT_ARGS replace the
# image and add arguments for the nodes. With UNPINNED=yes, images that are here already
# are used by their tag, whatever their digest.
#
# Exit codes: 0 pass, 75 the cluster did not start, which says nothing about Binnacle.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"
. "$here/names.sh"

# Dependabot does not see any of these. The pause and CoreDNS images are those of this
# version of k3s: scripts/airgap/image-list.txt in its repository.
K3S=${K3S_IMAGE:-docker.io/rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a}
SYSTEM_IMAGES=(
    docker.io/rancher/mirrored-pause:3.10.2@sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4
    docker.io/rancher/mirrored-coredns-coredns:1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26
    quay.io/metallb/controller:v0.16.2@sha256:34a6f107f29c4fc6e9d084a7f3bdb781aae7b5ee2b534195a2775ab68c09c503
    quay.io/metallb/speaker:v0.16.2@sha256:01666518b091a6651d68891c802db84b2219495d7e0e41c2e61c46f9976be231
)
METALLB_URL=https://raw.githubusercontent.com/metallb/metallb/v0.16.2/config/manifests/metallb-native.yaml
METALLB_SHA256=e5f7c268f114c446dc60aaad71b7cabf861f637743e033e354d7d48592807c6d

broken() {
    annotate error "The test cluster did not start" "$1. This says nothing about Binnacle."
    for node in "$SERVER" "${NODES[@]}"; do
        echo "== $node" >&2
        docker logs --tail 30 "$node" >&2 2>&1 || true
    done
    exit "$INCONCLUSIVE"
}

# within SECONDS COMMAND...: repeats a command until it succeeds. The last try shows why
# it fails.
within() {
    local deadline=$((SECONDS + $1))
    shift
    until timeout 10 "$@" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            timeout 10 "$@"
            return
        fi
        sleep 1
    done
}

# "return", because set -e is off in a function whose result is looked at.
load() {
    docker save --output "$work/images.tar" "$@" || return
    for node in "${NODES[@]}"; do
        docker exec --interactive "$node" ctr --namespace k8s.io images import - \
            <"$work/images.tar" >/dev/null || return
    done
}

up() {
    local directory=$1 image
    shift
    [ "${UNPINNED:-}" != yes ] || SYSTEM_IMAGES=("${SYSTEM_IMAGES[@]%@*}")
    mkdir -p "$directory"
    directory=$(cd "$directory" && pwd)
    # Query logs of an earlier cluster would answer for this one.
    [ -z "$(ls -A "$directory")" ] || { echo "$directory is not empty" >&2 && exit 2; }
    # acceptance.sh starts a throwaway pod from this image (busybox wget is in it) to ask
    # the metrics port from inside the cluster, where a NetworkPolicy can be felt. By its
    # tag, which "load" imports into the nodes below, so the pod needs no registry.
    printf '%s\n' "${K3S%@*}" >"$directory/k3s-image"
    for image in "$K3S" "${SYSTEM_IMAGES[@]}"; do
        # Fetched here and not by the nodes, so that a slow registry shows now.
        docker image inspect "$image" >/dev/null 2>&1 ||
            docker pull --quiet "$image" || docker pull --quiet "$image" ||
            broken "Cannot fetch $image"
        docker image inspect --format '{{index .RepoDigests 0}}' "$image" || true
        # The nodes look for the name with the tag.
        docker tag "$image" "${image%@*}"
    done
    curl --silent --show-error --fail --location --retry 5 --retry-all-errors \
        --output "$work/metallb.yaml" "$METALLB_URL" || broken "Cannot fetch MetalLB"
    echo "$METALLB_SHA256  $work/metallb.yaml" | sha256sum --check --quiet ||
        broken "MetalLB's manifest has changed"

    docker network create --subnet "$SUBNET" --gateway "$GATEWAY" "$NETWORK" >/dev/null ||
        broken "Cannot create the network"
    local token
    token=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    # /run and /var/run as in k3s's own example for Docker Compose. The server reaches
    # MetalLB's webhook through the nodes ("cluster"), as it has no pod network.
    local options=(--detach --privileged --network "$NETWORK" --tmpfs /run --tmpfs /var/run
        --env "K3S_TOKEN=$token")
    docker run "${options[@]}" --name "$SERVER" --hostname "$SERVER" "$K3S" server \
        --disable-agent --egress-selector-mode=cluster --tls-san="$SERVER" \
        --disable=servicelb --disable=traefik --disable=metrics-server --disable=local-storage \
        --disable=gateway-api-crd --disable-helm-controller \
        >/dev/null || broken "Cannot start the server"
    for node in "${NODES[@]}"; do
        # shellcheck disable=SC2086 # Several arguments, for trying this on odd machines.
        docker run "${options[@]}" --name "$node" --hostname "$node" \
            --volume "$directory/$node:/var/lib/binnacle-dns" --env "K3S_URL=https://$SERVER:6443" "$K3S" agent ${K3S_AGENT_ARGS:-} >/dev/null ||
            broken "Cannot start $node"
    done

    export KUBECONFIG=$directory/kubeconfig
    local address
    address=$(address_of "$SERVER")
    within 90 docker exec "$SERVER" test -s /etc/rancher/k3s/k3s.yaml ||
        broken "k3s wrote no kubeconfig"
    (umask 077 && docker exec "$SERVER" cat /etc/rancher/k3s/k3s.yaml |
        sed "s/127\.0\.0\.1/$address/" >"$KUBECONFIG")
    within 120 kubectl get node "${NODES[@]}" || broken "The nodes did not register"
    load "${SYSTEM_IMAGES[@]%@*}" "${K3S%@*}" "$@" || broken "Cannot load the images into the nodes"
    kubectl wait --for=condition=Ready node --all --timeout=120s || broken "The nodes are not ready"

    kubectl apply --filename "$work/metallb.yaml" >/dev/null || broken "Cannot install MetalLB"
    for workload in metallb-system/deployment/controller metallb-system/daemonset/speaker \
        kube-system/deployment/coredns; do
        kubectl --namespace "${workload%%/*}" rollout status --timeout=180s "${workload#*/}" ||
            broken "$workload is not ready"
    done
    cat >"$work/pool.yaml" <<POOL
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: lan, namespace: metallb-system}
spec: {addresses: [$DNS_ADDRESS/32]}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata: {name: lan, namespace: metallb-system}
POOL
    # Its webhook can need a moment more.
    within 60 kubectl apply --filename "$work/pool.yaml" || broken "MetalLB takes no address pool"
    kubectl get nodes --output wide
}

down() {
    docker rm --force --volumes "$SERVER" "${NODES[@]}" >/dev/null 2>&1 || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
}

# Sourced by handover.sh for the pinned images and the helpers above; run directly it
# dispatches. "work" holds the saved images and the manifests.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    command=${1:-}
    shift || true
    case "$command" in
        up | load) "$command" "$@" ;;
        down) down ;;
        *) echo "usage: $0 up DIRECTORY IMAGE... | load IMAGE... | down" >&2 && exit 2 ;;
    esac
fi
