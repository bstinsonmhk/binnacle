#!/usr/bin/env bash
# Shows that the test on Kubernetes can fail: puts one fault into a copy of the chart, or
# into the cluster, and passes only if the check that is meant for it fails.
#
# Usage: fault.sh DIRECTORY IMAGE FAULT, with an empty directory and one of the names below
#
# Exit codes: 0 the fault was noticed, 1 it was not, 75 the cluster did not start.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"

directory=$1 image=$2 fault=$3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$here/../../charts/binnacle-dns" "$work/chart"

# change FILE FROM TO: replaces a text that has to be there exactly once.
change() {
    /usr/bin/python3 - "$work/chart/templates/$1" "$2" "$3" <<'PYTHON'
import pathlib
import sys

path, old, new = sys.argv[1:]
text = pathlib.Path(path).read_text()
if text.count(old) != 1:
    sys.exit(f"{old!r} is {text.count(old)} times in {path}, so the fault needs an update")
pathlib.Path(path).write_text(text.replace(old, new))
PYTHON
}

case "$fault" in
    no-nodes)
        # Unknown to k3s, so that no node ever registers.
        code=0
        K3S_AGENT_ARGS=--no-such-option "$here/cluster.sh" up "$directory" "$image" 2>&1 |
            tee "$work/log" || code=$?
        if [ "$code" = "$INCONCLUSIVE" ] && grep -q 'This says nothing about Binnacle' "$work/log"; then
            echo "noticed: $fault"
            exit 0
        fi
        annotate error "Fault not noticed" "$fault: exit code $code instead of $INCONCLUSIVE"
        exit 1
        ;;
    keep-servicelb)
        # The switch to MetalLB without the step that turns ServiceLB off.
        code=0
        GITHUB_ACTIONS='' KEEP_SERVICELB=yes "$here/handover.sh" "$directory" 2>&1 |
            tee "$work/log" || code=$?
        if [ "$code" = 1 ] && grep -q "^FAIL  ServiceLB's svclb DaemonSet is gone" "$work/log"; then
            echo "noticed: $fault"
            exit 0
        fi
        annotate error "Fault not noticed" "$fault: exit code $code, or another check failed"
        exit 1
        ;;
    cluster-policy)
        change service.yaml 'externalTrafficPolicy: Local' 'externalTrafficPolicy: Cluster'
        wanted="with the real address of this client"
        ;;
    sub-path)
        change daemonset.yaml $'mountPath: /etc/binnacle\n' \
            $'mountPath: /etc/binnacle/seed.yaml\n              subPath: seed.yaml\n'
        wanted="the first file is in every pod within"
        ;;
    no-surge)
        change daemonset.yaml $'maxSurge: 1\n      maxUnavailable: 0' $'maxSurge: 0\n      maxUnavailable: 1'
        wanted="the old pod still answers"
        ;;
    pod-name)
        change daemonset.yaml 'fieldPath: spec.nodeName' 'fieldPath: metadata.name'
        wanted="both have the name of the node as instance"
        ;;
    killed)
        # The program gets no time to store its last queries.
        # shellcheck disable=SC2016 # For the shell in the container.
        change daemonset.yaml $'          args:\n' \
            $'          command: [/bin/sh, -c, \'/binnacle-dns "$@" & p=$!; trap "kill -9 $p" TERM; wait $p\', sh]\n          args:\n'
        wanted="the last query before the stop is in the log"
        ;;
    no-policy)
        change networkpolicy.yaml '{{- if .Values.networkPolicy.enabled }}' '{{- if false }}'
        wanted="the metrics are out of reach from another node"
        ;;
    api-token)
        change daemonset.yaml 'automountServiceAccountToken: false' 'automountServiceAccountToken: true'
        wanted="has a token for the Kubernetes API"
        ;;
    metrics-open)
        # No "from": the metrics port is then open to every pod, allowed or not.
        change networkpolicy.yaml $'      from:\n        {{- toYaml . | nindent 8 }}\n' ''
        wanted="a pod that metricsFrom does not allow cannot"
        ;;
    edir-init)
        # The init container runs as root, which 'restricted' forbids, even for emptyDir.
        change daemonset.yaml $'{{- if eq .Values.state.type "hostPath" }}\n      initContainers:' \
            $'{{- if true }}\n      initContainers:'
        wanted="the pods start under 'restricted' with emptyDir"
        ;;
    *) echo "unknown fault: $fault" >&2 && exit 2 ;;
esac

"$here/cluster.sh" up "$directory" "$image"
code=0
# Its failures are wanted here, so they are not shown at the top of the run.
GITHUB_ACTIONS='' CHART=$work/chart "$here/acceptance.sh" "$directory" "$image" 2>&1 |
    tee "$work/log" || code=$?
echo "== $fault: exit code $code"
failures=$(grep '^FAIL ' "$work/log" || true)
echo "$failures"
if [ "$code" = 1 ] && [[ $failures == *"$wanted"* ]]; then
    echo "noticed: $fault"
else
    annotate error "Fault not noticed" "$fault: \"$wanted\" did not fail"
    exit 1
fi
