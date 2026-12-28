#!/usr/bin/env bash
# Counts the DNS queries that leave this machine over UDP, by sender. Hosted
# runners stop passing them at some point; see runner_dns_spike.py.
#
# Usage: dns-traffic.sh start    add the counters
#        dns-traffic.sh count    print unbound=N containers=N other=N total=N
#        dns-traffic.sh report   the same, and warn if it is near the limit
#
# The kernel's own statistics (nstat) will not do: they include loopback traffic
# and leave out containers.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

# About half of what one runner sent before it was cut off (roughly 4,300).
comfortable=2200

count() {
    # Columns: packets, bytes, target, ... comment.
    sudo iptables --list --numeric --verbose --exact | awk '
        match($0, /binnacle-ci:[a-z]+/) { n[substr($0, RSTART + 12, RLENGTH - 12)] += $1 }
        END {
            printf "unbound=%d containers=%d other=%d total=%d\n",
                n["unbound"], n["containers"], n["other"], n["unbound"] + n["containers"] + n["other"]
        }'
}

case "${1:-}" in
    start)
        # Rules without a target only count. Each packet must match one of them.
        out=(OUTPUT ! --out-interface lo --protocol udp --dport 53 --match owner)
        unbound=$(id -u unbound)
        sudo iptables --insert "${out[@]}" --uid-owner "$unbound" --match comment --comment binnacle-ci:unbound
        sudo iptables --insert "${out[@]}" ! --uid-owner "$unbound" --match comment --comment binnacle-ci:other
        sudo iptables --insert FORWARD --in-interface docker0 --protocol udp --dport 53 \
            --match comment --comment binnacle-ci:containers
        ;;
    count) count ;;
    report)
        counts=$(count)
        echo "DNS queries sent over UDP: $counts"
        if [ "${counts##*total=}" -gt "$comfortable" ]; then
            annotate warning "Much DNS traffic" "$counts. Runners have been cut off after about 4,300; split the job."
        fi
        ;;
    *)
        echo "usage: $0 start|count|report" >&2
        exit 2
        ;;
esac
