#!/usr/bin/env bash
# Lists the questions that got no reply over UDP, from a capture of port 53. Shows
# whether a slow name was slow because its servers, or the way to them, dropped
# packets. Information only.
#
# Usage: unanswered.sh CAPTURE
set -euo pipefail

echo "Questions sent over UDP without a reply (name server, type, name; the 20 most frequent):"
# tcpdump prints "... CLIENT.PORT > SERVER.53: ID[flags] ... TYPE? NAME. (size)",
# and with "-i any" once per interface. Client, port and ID identify a question.
# Docker's own network is left out, or a container's questions would count twice.
# The capture may still be open, so its last packet may be cut off.
{ sudo tcpdump -nn -r "$1" 'udp port 53 and not net 172.17.0.0/16' 2>/dev/null || true; } | awk '
    {
        for (i = 2; i < NF && $i != ">"; i++) ;
        if (i >= NF) next
        from = $(i - 1); to = $(i + 1); sub(/:$/, "", to)
        id = $(i + 2); sub(/[^0-9].*/, "", id)
        if (to ~ /\.53$/) {
            for (j = i + 3; j < NF && $j !~ /\?$/; j++) ;
            if (j < NF) asked[from " " to " " id] = to " " $j " " $(j + 1)
        } else if (from ~ /\.53$/) {
            answered[to " " from " " id] = 1
        }
    }
    END {
        for (key in asked) {
            total++
            if (!(key in answered)) { lost++; count[asked[key]]++ }
        }
        for (what in count) print count[what], what | "sort -k1,1nr -k2 | head -20"
        close("sort -k1,1nr -k2 | head -20")
        printf "without a reply: %d of %d\n", lost, total
    }'
