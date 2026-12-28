#!/usr/bin/env bash
# Can this machine reach the DNS root directly? Run before (and after) anything
# that judges Binnacle, so that a network fault is not reported as a wrong answer.
#
# Exit codes: 0 yes, 75 no. It never says anything about Binnacle.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

# a, f and k: three different operators. One must work.
roots=(198.41.0.4 192.5.5.241 193.0.14.129)

give_up() {
    echo "PREFLIGHT RESULT: $1"
    annotate error "INCONCLUSIVE: runner network" "$2 This is not a Binnacle failure."
    exit "$INCONCLUSIVE"
}

# A referral from a root server has no answer, some authority records, and no RA
# flag. Anything else means something other than a root server replied.
# referral SERVER DIG_ARGS...
referral() {
    local server=$1 output
    shift
    if ! output=$(dig "@$server" +norecurse +time=3 +tries=2 "$@" 2>&1); then
        echo "  no reply from $server to: $*"
        return 1
    fi
    if grep -q 'status: NOERROR' <<<"$output" &&
        grep -Eq '^;; flags: [^;]*; QUERY: 1, ANSWER: 0, AUTHORITY: [1-9]' <<<"$output" &&
        ! grep -Eq '^;; flags:[^;]* ra[ ;]' <<<"$output"; then
        echo "  referral from $server to: $* ($(grep -o 'Query time: .*' <<<"$output"))"
        return 0
    fi
    echo "  $server replied to '$*' with something that is not a referral:"
    sed 's/^/    | /' <<<"$output"
    impostor=yes
    return 1
}

any_root() {
    local server
    for server in "${roots[@]}"; do
        referral "$server" "$@" && return 0
    done
    return 1
}

echo "preflight: root servers over UDP"
if ! any_root com. NS || ! any_root example.com. A; then
    [ -z "${impostor:-}" ] ||
        give_up intercepted "Something other than a root server answers DNS queries sent to root servers."
    give_up udp-unreachable "No root server replies over UDP port 53."
fi

echo "preflight: root servers over TCP"
any_root +tcp com. NS || give_up tcp-unreachable "No root server replies over TCP port 53."

# 192.0.2.1 is reserved for documentation, so nothing can be there.
echo "preflight: interception"
if output=$(dig @192.0.2.1 +time=3 +tries=1 example.com. A 2>&1); then
    sed 's/^/    | /' <<<"$output"
    give_up intercepted "192.0.2.1 answered a DNS query, so something rewrites DNS traffic."
fi
echo "  192.0.2.1 is silent, as it should be"
echo "PREFLIGHT RESULT: ok"
