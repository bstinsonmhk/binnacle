#!/usr/bin/env bash
# Asks again for every row that ended WRONG, and prints everything that happened
# into the job log: what Binnacle asked which name server, what came back, and its
# debug log. Then the same questions as a fresh Unbound asked them.
#
# Usage: explain-wrong.sh IMAGE RESULTS_JSON OUTPUT_DIR
#
# Each row gets a new container with an empty cache, asked twice: the first time it
# has to learn everything, the second time, after it has forgotten the failure, only
# what matters for this name. Stop other resolvers in containers first, or their
# questions show up here too. Information only: the comparison has already judged.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

image=$1 results=$2 out=$3
max_rows=8
bridge=${BRIDGE:-docker0}
uplink=${UPLINK:-$(ip -4 route show default | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')}
mkdir -p "$out"

# capture_start FILE INTERFACE, and capture_stop for the last one started.
capture_start() {
    capture=$1
    # Through sh, because sudo does not pass on every signal: this is tcpdump's own PID.
    # shellcheck disable=SC2016,SC2024 # the inner shell expands it; the log is ours
    sudo sh -c 'echo $$ >"$1.pid"; exec tcpdump -Z root -i "$2" -s 0 -U -w "$1" "ip and port 53"' \
        sh "$capture" "$2" >"$capture.log" 2>&1 </dev/null &
    for _ in $(seq 50); do
        grep -q 'listening on' "$capture.log" && return
        sleep 0.1
    done
    echo "tcpdump did not start:"
    show 5 <"$capture.log"
}
capture_stop() {
    # Late replies, and what is still in the kernel's buffer.
    sleep 1
    sudo kill -INT "$(cat "$capture.pid")" 2>/dev/null || true
    for _ in $(seq 30); do
        sudo kill -0 "$(cat "$capture.pid")" 2>/dev/null || return 0
        sleep 0.1
    done
}

# Prints text from outside: the last LINES lines and a few of the first, shortened,
# and never at the start of a line, where it could be a workflow command.
show() {
    tr '\t' ' ' | tr -c '[:print:]\n' '?' | awk -v max="$1" '
        { line[NR] = substr($0, 1, 500) }
        END {
            first = int(max / 5)
            for (i = 1; i <= NR; i++) {
                if (NR > max && i > first && i <= first + NR - max) {
                    if (i == first + 1) print "  | ... " NR - max " lines left out ..."
                    continue
                }
                print "  | " line[i]
            }
        }'
}

# Leaves out what the exchange shows better: whole messages, which follow their
# log line without a time of their own, and the steps of sending and receiving.
without_plumbing() {
    awk '
        /^[0-9]+-[0-9]+-[0-9]+T/ {
            debug = $2 == "DEBUG"
            if (debug && /enqueueing message|final message|created socket|received message id|error: response: |new shared lookup|setting retry_interval|: connecting config/) next
            print
            next
        }
        !debug'
}

# ask PORT FILE DIG_ARGS...: prints only the rcode, and keeps the rest in FILE.
ask() {
    local port=$1 file=$2 rcode
    shift 2
    dig @127.0.0.1 -p "$port" +time=25 +tries=1 "$@" >"$file" 2>&1 || true
    rcode=$(sed -n 's/^;; ->>HEADER<<-.*status: \([A-Z0-9]*\),.*/\1/p' "$file" | head -n 1)
    echo "${rcode:-no answer}"
}

# ID, name, type and the other arguments for dig. Gating rows first.
rows=$(/usr/bin/python3 - "$results" <<'PYTHON'
import json, sys
rows = [r for r in json.load(open(sys.argv[1], encoding="utf-8"))["rows"] if r["verdict"] == "WRONG"]
for r in sorted(rows, key=lambda r: not r["gate"]):
    flags = ["+dnssec" if r["do"] else "+nodnssec", "+adflag" if r["ask_ad"] else "+noadflag"]
    if any(reason.startswith("with CD=1") for reason in r["reasons"]):
        flags.append("+cd")
    print(r["id"], r["name"], r["type"], *flags)
PYTHON
)
if [ -z "$rows" ]; then
    echo "No row ended WRONG."
    exit 0
fi

number=0
while read -r id name type flags <&3; do
    number=$((number + 1))
    if [ "$number" -gt "$max_rows" ]; then
        echo "$id $name $type: not explained, only $max_rows rows are"
        continue
    fi
    read -ra options <<<"$flags"
    question=("${options[@]}" "$name" "$type")
    file=$out/${id//[^A-Za-z0-9.-]/_}
    container=explain-$number
    port=$((5320 + number))

    "$here/../container/run.sh" "$container" "$image" "127.0.0.1:$port" "127.0.0.1:$((8090 + number))" \
        --env RUST_LOG=info,binnacle_dns=debug,hickory_net=debug,hickory_resolver=debug >"$file.start" 2>&1 || {
        echo "$id: the container did not start"
        show 40 <"$file.start"
        docker rm --force "$container" >/dev/null 2>&1 || true
        continue
    }
    capture_start "$file.cold.pcap" "$bridge"
    cold=$(ask "$port" "$file.cold.dig" "${question[@]}")
    capture_stop
    docker logs "$container" >"$file.cold.log" 2>&1 || true
    # Binnacle remembers a failure for 5 seconds.
    sleep 6
    capture_start "$file.warm.pcap" "$bridge"
    warm=$(ask "$port" "$file.warm.dig" "${question[@]}")
    capture_stop
    docker logs "$container" 2>&1 | tail -n "+$(($(wc -l <"$file.cold.log") + 1))" >"$file.warm.log" || true
    docker rm --force "$container" >/dev/null

    capture_start "$file.unbound.pcap" "$uplink"
    "$here/unbound-up.sh" validating "$((5340 + number))" "$file.unbound.log" >"$file.unbound.start" 2>&1 ||
        show 20 <"$file.unbound.start"
    unbound=$(ask "$((5340 + number))" "$file.unbound.dig" "${question[@]}")
    capture_stop

    echo
    echo "WRONG $id $name $type $flags"
    echo "  Binnacle, empty cache: $cold. Again, later: $warm. Unbound, empty cache: $unbound."
    case "$cold/$warm" in
        "$unbound/$unbound") echo "  NOT REPRODUCED: a fresh Binnacle gives Unbound's rcode." ;;
    esac
    for pass in cold warm; do
        echo "::group::$id $pass cache: Binnacle and the name servers"
        show 40 <"$file.$pass.dig"
        /usr/bin/python3 "$here/decode.py" "$file.$pass.pcap" --limit 60
        echo "::endgroup::"
        echo "::group::$id $pass cache: Binnacle's log, without the messages themselves"
        without_plumbing <"$file.$pass.log" | show 200
        echo "::endgroup::"
    done
    echo "::group::$id Unbound and the name servers"
    show 40 <"$file.unbound.dig"
    /usr/bin/python3 "$here/decode.py" "$file.unbound.pcap" --limit 60 --skip-rd
    echo "::endgroup::"
done 3<<<"$rows"
