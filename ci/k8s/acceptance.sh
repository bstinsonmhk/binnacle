#!/usr/bin/env bash
# Proves on a real k3s what milestone 4 promises: installs the chart in the cluster of
# cluster.sh, and asks it questions from this machine, which is a client outside the
# cluster.
#
# Usage: acceptance.sh DIRECTORY IMAGE, with the directory that cluster.sh made
#
# No answer depends on the internet: the names are on a blocklist that this machine
# serves, or in the seed file.
#
# Leaves the Kubernetes API stopped, as that comes last. Exit codes: 0 pass, 1 failure.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"
. "$here/names.sh"

directory=$1 image=$2
export KUBECONFIG=$directory/kubeconfig
# Another chart only for fault.sh.
chart=${CHART:-$here/../../charts/binnacle-dns}
namespace=binnacle
release=binnacle-dns
# The promise is two minutes from a change to the last pod.
reload_limit=120
# What an upgrade may cost: one query per protocol, which is a silence of about 1.1 seconds,
# because the probe waits 1 second for an answer. In 33 runs of CI, one upgrade of 66 did
# that, and the others lost nothing. A second lost query is a gap.
gap_limit=1500
lost_limit=1
# Longest silence when the node that holds the address fails and another takes over.
# MetalLB's layer-2 failover is a memberlist timeout plus a gratuitous ARP; by hand it
# was 6 to 7 seconds. The build fails above this. docs/install.md quotes what CI saw.
failover_limit=15000
failed=0
work=$(mktemp -d)
as_root=(sudo)
[ "$EUID" != 0 ] || as_root=()

cleanup() {
    local status=$?
    if [ "$status" != 0 ]; then
        timeout 20 kubectl get pods --all-namespaces --output wide >&2 || true
        timeout 20 kubectl --namespace "$namespace" describe pods >&2 || true
        timeout 20 kubectl --namespace "$namespace" logs --selector app.kubernetes.io/name=binnacle-dns \
            --all-containers --prefix --tail 40 >&2 || true
        timeout 20 kubectl --namespace metallb-system logs --selector component=speaker --tail 30 >&2 || true
    fi
    [ -z "${web:-}" ] || kill "$web" 2>/dev/null || true
    [ -z "${probe:-}" ] || kill "$probe" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

ok() { echo "ok    $1"; }
bad() {
    failed=$((failed + 1))
    echo "FAIL  $1"
    annotate error "Kubernetes acceptance" "$1"
}
# is "what" COMMAND...
is() {
    local what=$1
    shift
    if "$@"; then ok "$what"; else bad "$what"; fi
}
# within SECONDS COMMAND...: repeats a command until it succeeds.
within() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
}
kube() { kubectl --namespace "$namespace" "$@"; }

# The command in docs/install.md, with the settings of this test. "install" is the
# first use, and "upgrade" repeats it. Arguments go to Helm.
deploy() {
    local command=$1
    shift
    helm "$command" "$release" "$chart" --namespace "$namespace" --create-namespace \
        --set "service.address=$DNS_ADDRESS" --values "$work/values.yaml" "$@" >"$work/helm.log" ||
        { cat "$work/helm.log" && return 1; }
}

# Fills "pods" with one line per running pod: NODE POD ADDRESS UID
find_pods() {
    kube get pods --selector app.kubernetes.io/name=binnacle-dns --output \
        jsonpath='{range .items[?(@.status.phase=="Running")]}{.spec.nodeName} {.metadata.name} {.status.podIP} {.metadata.uid}{"\n"}{end}' \
        >"$work/pods"
    mapfile -t pods <"$work/pods"
}
one_pod_on() {
    find_pods
    [ "${#pods[@]}" = "$#" ] || return 1
    local node
    for node in "$@"; do grep -q "^$node " "$work/pods" || return 1; done
}

node_pid() { docker inspect --format '{{.State.Pid}}' "$1"; }
# In the network of a node, without the help of Kubernetes.
on_node() {
    local pid
    pid=$(node_pid "$1")
    shift
    "${as_root[@]}" nsenter --target "$pid" --net "$@"
}

# The one address, asked from outside the cluster.
ask() { dig "@$DNS_ADDRESS" +short +time=2 +tries=1 "$@" 2>/dev/null; }
# One pod, asked from its node: ask_pod "NODE POD ADDRESS UID" DIG_ARGS...
ask_pod() {
    local node address
    read -r node _ address _ <<<"$1"
    shift
    on_node "$node" dig "@$address" -p 1053 +short +time=2 +tries=1 "$@" 2>/dev/null
}
blocked() { [ "$("$@")" = 0.0.0.0 ]; }
# every_pod WANTED DIG_ARGS...
every_pod() {
    local wanted=$1 pod
    shift
    [ "${#pods[@]}" -gt 0 ] || return 1
    for pod in "${pods[@]}"; do [ "$(ask_pod "$pod" "$@")" = "$wanted" ] || return 1; done
}
metric_of() {
    local node address
    read -r node _ address _ <<<"$1"
    on_node "$node" curl --silent --max-time 2 "http://$address:8080/metrics" |
        awk -v name="$2" '$1 == name { print $2 }'
}

logged() {
    "${as_root[@]}" /usr/bin/python3 "$here/query_log.py" \
        "$directory/$1/$namespace/$release/query-log.sqlite3" "$2"
}
# Lines about a name in the logs of all nodes: client, instance, outcome.
logged_anywhere() {
    for node in "${NODES[@]}"; do logged "$node" "$1" || true; done
}
in_log() { logged_anywhere "$1" | grep -q .; }

start_probe() {
    /usr/bin/python3 "$here/probe.py" "$DNS_ADDRESS" probe.canary.invalid 0.0.0.0 >"$work/probe" &
    probe=$!
}
# stop_probe "when" [LIMIT_MS]: no gap since start_probe. With a limit, queries may be
# lost, but no silence may be longer than that.
stop_probe() {
    local limit=${2:-$gap_limit} lost=$lost_limit
    local what="at most $lost query per protocol was lost, and no silence above $limit ms, $1"
    [ $# = 1 ] || { lost=-1 && what="no silence above $limit ms, $1"; }
    kill "$probe"
    wait "$probe" || true
    probe=
    sed 's/^/      /' "$work/probe"
    # shellcheck disable=SC2016 # For awk.
    is "$what" awk -F'[= ]' -v limit="$limit" -v lost="$lost" \
        '$7 > limit || (lost >= 0 && $5 > lost) { bad = 1 } END { exit bad || NR != 2 }' "$work/probe"
}

# The node that MetalLB announces the address from: the one whose MAC answers ARP for it.
# Left in "holder". The old entry goes first, because a node that no longer has the
# address may still answer whoever remembers its MAC.
holder=
find_holder() {
    "${as_root[@]}" ip neigh flush to "$DNS_ADDRESS"
    ask holder.canary.invalid >/dev/null || true
    local mac node
    mac=$(ip neigh show "$DNS_ADDRESS" | grep -oE '([0-9a-f]{2}:){5}[0-9a-f]{2}') || return 1
    for node in "${NODES[@]}"; do
        holder=$node
        [ "$(docker inspect --format \
            "{{(index .NetworkSettings.Networks \"$NETWORK\").MacAddress}}" "$node")" != "$mac" ] || return 0
    done
    holder=
    return 1
}
holder_is() { find_holder && [ "$holder" = "$1" ]; }
holder_is_not() { find_holder && [ "$holder" != "$1" ]; }
# Stops the node that has the address, and leaves its name in "stopped". A short silence
# proves nothing if the wrong node was stopped, so there must be one, and a new holder.
measure_failover() { # "with the API ..."
    find_holder || { bad "one of the nodes has the address, $1"; return; }
    stopped=$holder
    echo "      the address is on $stopped"
    start_probe
    docker stop --time 1 "$stopped" >/dev/null
    within 30 blocked ask "failover-$SECONDS.canary.invalid" || true
    stop_probe "until another node answers, $1" "$failover_limit"
    # shellcheck disable=SC2016 # For awk.
    is "the address was silent in between, $1" awk -F'[= ]' \
        '$5 == 0 { bad = 1 } END { exit bad || NR != 2 }' "$work/probe"
    is "another node has the address, $1" holder_is_not "$stopped"
}
# Whether a node routes to its own Binnacle pod again. After an abrupt stop and a start,
# flannel can take a minute or two to rebuild the route from the node to its pods, even
# once the node is Ready. Waited for, so a later section does not ask a pod too early.
node_serves_locally() { # NODE
    find_pods
    local pod n ip
    for pod in "${pods[@]}"; do
        read -r n _ ip _ <<<"$pod"
        [ "$n" = "$1" ] || continue
        [ "$(on_node "$1" dig "@$ip" -p 1053 +short +time=1 +tries=1 heal.canary.invalid \
            2>/dev/null)" = 0.0.0.0 ] && return 0
    done
    return 1
}

# Everything under it is blocked, so that each check can use a name of its own.
mkdir "$work/web"
echo 'canary.invalid' >"$work/web/list.txt"
/usr/bin/python3 -m http.server --bind "$GATEWAY" --directory "$work/web" 8953 >"$work/web.log" 2>&1 &
web=$!
cat >"$work/values.yaml" <<VALUES
image: {repository: ${image%:*}, tag: ${image##*:}, pullPolicy: IfNotPresent}
queryLog: {enabled: true}
extraArgs:
  - --allow-http-blocklists
  - --allow-blocklist-net=$GATEWAY/32
  - --blocklist=domains=http://$GATEWAY:8953/list.txt
VALUES

echo "== installation with one command"
is "helm install succeeds" deploy install --wait --timeout 3m
is "one pod runs on each node" one_pod_on "${NODES[@]}"
# Nothing below makes sense without.
[ "$failed" = 0 ] || exit 1
is "MetalLB gave the Service its address" [ \
    "$(kube get service "$release" --output 'jsonpath={.status.loadBalancer.ingress[*].ip}')" = "$DNS_ADDRESS" ]
is "the address answers over UDP" within 30 blocked ask udp.canary.invalid
is "the address answers over TCP" within 5 blocked ask +tcp tcp.canary.invalid
is "every pod answers over UDP" within 20 every_pod 0.0.0.0 each.canary.invalid
is "every pod answers over TCP" within 5 every_pod 0.0.0.0 +tcp each.canary.invalid

echo "== rights"
# What the kernel says about the processes, not what the chart asked for.
found=0
for pid in $(pgrep -x binnacle-dns); do
    grep -q kubepods "/proc/$pid/cgroup" || continue
    found=$((found + 1))
    status=$(cat "/proc/$pid/status")
    grep -q '^Uid:[[:space:]]*65532[[:space:]]' <<<"$status" || bad "process $pid is not user 65532"
    ! grep -E '^Cap(Prm|Eff|Bnd|Amb):' <<<"$status" | grep -qv '[[:space:]]0*$' ||
        bad "process $pid has capabilities"
    grep -q '^NoNewPrivs:[[:space:]]*1$' <<<"$status" || bad "process $pid may gain privileges"
    ! "${as_root[@]}" test -e "/proc/$pid/root/var/run/secrets/kubernetes.io" ||
        bad "process $pid has a token for the Kubernetes API"
    # shellcheck disable=SC2016 # For awk.
    "${as_root[@]}" awk '$5 == "/" && $6 !~ /^ro(,|$)/ { exit 1 }' "/proc/$pid/mountinfo" ||
        bad "process $pid can write to its root file system"
done
is "${#NODES[@]} processes were looked at" [ "$found" = "${#NODES[@]}" ]
for node in "${NODES[@]}"; do
    owner=$("${as_root[@]}" stat --format '%u %a' "$directory/$node/$namespace/$release")
    is "the directory on $node belongs to Binnacle alone" [ "$owner" = "65532 700" ]
done
read -r _ _ address _ <<<"${pods[1]}"
# Otherwise the next check would pass without any network between the nodes.
is "a pod answers DNS from another node" blocked on_node "${pods[0]%% *}" \
    dig "@$address" -p 1053 +short +time=2 +tries=1 across.canary.invalid
is "the metrics are out of reach from another node" [ \
    "$(on_node "${pods[0]%% *}" curl --silent --max-time 3 --output /dev/null --write-out '%{http_code}' \
        "http://$address:8080/metrics" || true)" = 000 ]

echo "== the query log"
blocked ask client-udp.canary.invalid || bad "no answer over UDP"
blocked ask +tcp client-tcp.canary.invalid || bad "no answer over TCP"
for name in client-udp client-tcp; do
    is "$name is in a log" within 20 in_log "$name.canary.invalid"
    client=$(logged_anywhere "$name.canary.invalid" | cut -d' ' -f1)
    is "with the real address of this client, $GATEWAY (found: $client)" [ "$client" = "$GATEWAY" ]
done

echo "== emptyDir state in a namespace that enforces 'restricted'"
# A second release, so the main one is untouched. It gets no address: the pool holds
# only the one the main release has, so its Service stays pending. The pods still run
# and answer, which is the point. 'restricted' admits them because emptyDir needs no
# directory of the node, and so no init container that runs as root.
restricted_ns=binnacle-restricted
restricted_release=binnacle-edir
kubectl create namespace "$restricted_ns" >/dev/null
kubectl label namespace "$restricted_ns" \
    pod-security.kubernetes.io/enforce=restricted \
    pod-security.kubernetes.io/enforce-version=latest >/dev/null
restricted_install() {
    helm install "$restricted_release" "$chart" --namespace "$restricted_ns" \
        --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
        --set image.pullPolicy=IfNotPresent --set state.type=emptyDir \
        --set-json 'extraArgs=["--allow-http-blocklists","--allow-blocklist-net='"$GATEWAY"'/32","--blocklist=domains=http://'"$GATEWAY":8953'/list.txt"]' \
        --wait --timeout 2m >"$work/edir.log" 2>&1 || { cat "$work/edir.log" >&2; return 1; }
}
is "the pods start under 'restricted' with emptyDir" restricted_install
mapfile -t edir_pods < <(kubectl --namespace "$restricted_ns" get pods \
    --selector app.kubernetes.io/name=binnacle-dns --output \
    'jsonpath={range .items[?(@.status.phase=="Running")]}{.spec.nodeName} {.status.podIP}{"\n"}{end}')
is "one emptyDir pod runs on each node" [ "${#edir_pods[@]}" = "${#NODES[@]}" ]
for line in "${edir_pods[@]}"; do
    read -r enode eip <<<"$line"
    is "the emptyDir pod on $enode answers" [ \
        "$(on_node "$enode" dig "@$eip" -p 1053 +short +time=2 +tries=1 edir.canary.invalid)" = 0.0.0.0 ]
done
helm uninstall "$restricted_release" --namespace "$restricted_ns" --wait >/dev/null 2>&1 || true
kubectl delete namespace "$restricted_ns" --wait=false >/dev/null 2>&1 || true

echo "== metrics behind a NetworkPolicy (networkPolicy.metricsFrom)"
# Allow one label, then ask the metrics port from a pod that has it and one that does
# not. The policy is Ingress on the Binnacle pods, so a source pod needs no rights.
deploy upgrade --wait --timeout 3m \
    --set 'networkPolicy.metricsFrom[0].podSelector.matchLabels.role=metrics-reader' ||
    bad "cannot set metricsFrom"
find_pods
read -r _ _ metrics_target _ <<<"${pods[0]}"
k3s_image=$(cat "$directory/k3s-image")
metrics_pod() { # NAME LABELS: a throwaway pod with busybox wget
    kube run "$1" --image="$k3s_image" --image-pull-policy=IfNotPresent --restart=Never \
        --labels="$2" --command -- sleep 600 >/dev/null
    kube wait --for=condition=Ready "pod/$1" --timeout=90s >/dev/null
}
reaches_metrics() { kube exec "$1" -- wget --timeout=4 --quiet --output-document=/dev/null \
    "http://$metrics_target:8080/metrics"; }
# wget itself has to say that it got no connection: kubectl can fail as well.
cannot_reach_metrics() {
    local said
    said=$(kube exec "$1" -- sh -c "wget --timeout=4 --output-document=/dev/null \
        http://$metrics_target:8080/metrics 2>&1; echo exit=\$?") || return 1
    echo "$said" | sed 's/^/      /'
    [[ $said == *exit=1 && $said =~ refused|timed\ out ]]
}
metrics_pod metrics-reader role=metrics-reader || bad "the allowed pod did not start"
metrics_pod metrics-stranger role=none || bad "the stranger pod did not start"
is "a pod that metricsFrom allows reads the metrics" within 20 reaches_metrics metrics-reader
is "a pod that metricsFrom does not allow cannot" cannot_reach_metrics metrics-stranger
kube delete pod metrics-reader metrics-stranger --wait=false >/dev/null 2>&1 || true

echo "== a pod is replaced"
victim=${pods[0]}
read -r node pod _ _ <<<"$victim"
# A query waits up to 5 seconds for its batch, and the pod goes on answering for 5 seconds
# after the delete. Asked in the middle of those, only the stop itself can store it. Asked
# before the delete, it would be stored even by a pod that is killed.
kube delete pod "$pod" --wait=false >/dev/null
sleep 2
blocked ask_pod "$victim" last.canary.invalid || bad "no answer from $pod while it stops"
kube wait --for=delete "pod/$pod" --timeout=60s >/dev/null
is "a new pod runs" within 60 one_pod_on "${NODES[@]}"
kube rollout status "daemonset/$release" --timeout=60s >/dev/null
is "the last query before the stop is in the log" [ "$(logged "$node" last.canary.invalid | wc -l)" = 1 ]
find_pods
blocked ask_pod "$(grep "^$node " "$work/pods")" new.canary.invalid || bad "no answer from the new pod"
is "a query to the new pod is in the same log" within 20 in_log new.canary.invalid
is "both have the name of the node as instance" [ \
    "$({ logged "$node" last.canary.invalid; logged "$node" new.canary.invalid; } | cut -d' ' -f2 | sort -u)" = "$node" ]

echo "== the ConfigMap changes"
# From here on the ConfigMap is not Helm's, as with Flux.
write_seed() {
    kube create configmap my-seed --from-file="seed.yaml=$1" --dry-run=client --output yaml |
        kube apply --server-side --filename - >/dev/null
}
# has_file FILE: every running Binnacle sees this content at the path it reads. Looked up
# through the process, because the volume on the node can be newer than what is mounted.
has_file() {
    local pod uid pid seen=0
    for pod in "${pods[@]}"; do
        read -r _ _ _ uid <<<"$pod"
        for pid in $(pgrep -x binnacle-dns); do
            grep -q "$uid" "/proc/$pid/cgroup" || continue
            "${as_root[@]}" cmp --silent "$1" "/proc/$pid/root/etc/binnacle/seed.yaml" || return 1
            seen=$((seen + 1))
        done
    done
    [ "$seen" = "${#pods[@]}" ]
}
seed_with() {
    printf 'version: 1\nzones:\n  - name: home.arpa\n    records:\n      - {name: nas.home.arpa, type: A, value: %s}\n' "$1"
}
echo 'version: 1' >"$work/start.yaml"
seed_with 192.0.2.1 >"$work/first.yaml"
seed_with 192.0.2.2 >"$work/second.yaml"
echo 'version: 1, zones: [' >"$work/broken.yaml"
write_seed "$work/start.yaml"
echo 'seed: {existingConfigMap: my-seed}' >>"$work/values.yaml"
is "Helm switches to a ConfigMap of ours" deploy upgrade --wait --timeout 3m
within 60 one_pod_on "${NODES[@]}" || bad "there is not one pod on each node"
for file in first second; do
    before=$SECONDS
    write_seed "$work/$file.yaml"
    is "the $file file is in every pod within $reload_limit s" within "$reload_limit" has_file "$work/$file.yaml"
    echo "      after $((SECONDS - before)) s"
    wanted=$(sed -n 's/.*value: \([0-9.]*\)}/\1/p' "$work/$file.yaml")
    is "its record resolves on every pod within $reload_limit s of the change" \
        within "$((reload_limit - SECONDS + before))" every_pod "$wanted" nas.home.arpa
    echo "      after $((SECONDS - before)) s"
done
check_seed() {
    docker run --rm --volume "$1:/seed.yaml:ro" "$image" --check-seed /seed.yaml >/dev/null 2>&1
}
chmod -R a+rX "$work"
is "--check-seed accepts the good file" check_seed "$work/second.yaml"
is "--check-seed refuses the broken file" [ "$(check_seed "$work/broken.yaml" && echo 0 || echo $?)" = 2 ]
seed_refused() {
    for pod in "${pods[@]}"; do
        [ "$(metric_of "$pod" binnacle_seed_last_load_success)" = 0 ] || return 1
    done
}
write_seed "$work/broken.yaml"
is "every pod reports the broken file" within "$reload_limit" seed_refused
is "and still answers from the last good one" every_pod 192.0.2.2 nas.home.arpa
kube delete pods --selector app.kubernetes.io/name=binnacle-dns --wait=true >/dev/null
within 60 one_pod_on "${NODES[@]}" || bad "no new pods with a broken file"
is "also after a restart" within 30 every_pod 192.0.2.2 nas.home.arpa
write_seed "$work/second.yaml"

echo "== an upgrade on one node, to an image that cannot be fetched at first"
# Two nodes would hide a gap on one of them.
only=(--set "nodeSelector.kubernetes\.io/hostname=${NODES[0]}")
deploy upgrade --wait --timeout 3m "${only[@]}" || bad "cannot move to one node"
within 60 one_pod_on "${NODES[0]}" || bad "there is not one pod on one node"
within 30 blocked ask moved.canary.invalid || bad "the address does not answer from one node"
new_image=registry.invalid/binnacle-dns:next
new=(--set image.repository="${new_image%:*}" --set image.tag="${new_image##*:}")
start_probe
deploy upgrade "${only[@]}" "${new[@]}" || bad "helm upgrade failed"
cannot_fetch() {
    kube get pods --output 'jsonpath={.items[*].status.initContainerStatuses[*].state.waiting.reason}' |
        grep -qE 'ErrImagePull|ImagePullBackOff'
}
is "the new image cannot be fetched" within 60 cannot_fetch
sleep 5
is "the old pod still answers" blocked ask waiting.canary.invalid
docker tag "$image" "$new_image"
"$here/cluster.sh" load "$new_image"
is "the upgrade ends once the image is there" kube rollout status "daemonset/$release" --timeout=180s
sleep 2
stop_probe "during the upgrade"
is "the new pod has the new image" [ \
    "$(kube get pods --output 'jsonpath={.items[*].spec.containers[*].image}')" = "$new_image" ]

echo "== an upgrade on all nodes"
deploy upgrade --wait --timeout 3m || bad "cannot go back to all nodes"
within 60 one_pod_on "${NODES[@]}" || bad "there is not one pod on each node"
start_probe
deploy upgrade --wait --timeout 3m --set podAnnotations.restart=yes --set queryLog.days=7 || bad "helm upgrade failed"
kube rollout status "daemonset/$release" --timeout=180s >/dev/null
stop_probe "during the upgrade"
within 60 one_pod_on "${NODES[@]}" || bad "there is not one pod on each node"
start_probe
is "helm rollback goes back" helm rollback "$release" --namespace "$namespace" --wait --timeout 3m
kube rollout status "daemonset/$release" --timeout=180s >/dev/null
within 60 one_pod_on "${NODES[@]}" || bad "there is not one pod on each node after going back"
# A query was once lost at this point, when both pods were already new.
sleep 2
stop_probe "while going back"
# The probe has measured the gap. These only show that both protocols are there.
is "UDP answers after the upgrades" within 10 blocked ask after-udp.canary.invalid
is "TCP answers after the upgrades" within 10 blocked ask +tcp after-tcp.canary.invalid

echo "== another node takes over the address, with the API running"
# The second node is the only spare the guide recommends, so this is what people rely on.
measure_failover "with the API running"
docker start "$stopped" >/dev/null
within 120 kubectl wait --for=condition=Ready "node/$stopped" --timeout=5s ||
    bad "the node did not come back"
kube rollout status "daemonset/$release" --timeout=120s >/dev/null || bad "the pod did not return"
within 60 one_pod_on "${NODES[@]}" || bad "not one pod on each node after the node came back"
# The rest of the test asks each pod from its node, so wait until the node that came
# back can reach its own pod again, and until MetalLB settles on the address.
within 180 node_serves_locally "$stopped" || bad "the node's pod networking did not recover"
# MetalLB picks the same one of two nodes each time, so the address goes back. That also
# shows that MetalLB on this node has loaded the state of the cluster. Without this wait,
# the API can stop before it has, and then this node cannot take over from the other.
is "the address goes back to the node that returned" within 180 holder_is "$stopped"

echo "== the Kubernetes API is stopped"
start_probe
docker stop --time 10 "$SERVER" >/dev/null
is "the API does not answer" [ "$(kubectl --request-timeout=3s get nodes >/dev/null 2>&1 && echo up || echo down)" = down ]
# Longer than the 40 seconds after which Kubernetes gives up on a silent node.
sleep 45
is "every pod answers over UDP" every_pod 0.0.0.0 stopped-udp.canary.invalid
is "every pod answers over TCP" every_pod 0.0.0.0 +tcp stopped-tcp.canary.invalid
is "with the local records" every_pod 192.0.2.2 nas.home.arpa
stop_probe "while the API is stopped"
read -r node _ _ _ <<<"${pods[0]}"
container=$(docker exec "$node" crictl ps --quiet --name '^binnacle-dns$')
docker exec "$node" crictl stop --timeout 20 "$container" >/dev/null
is "a container that ends is started again without the API" within 60 every_pod 0.0.0.0 restarted.canary.invalid

echo "== another node takes over the address, with the API stopped"
# MetalLB's speakers notice a dead node by themselves, and know the rest from before.
measure_failover "with the API stopped"

echo "Kubernetes acceptance: $failed failed"
[ "$failed" = 0 ]
