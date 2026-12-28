#!/usr/bin/env bash
# Checks that an image carries the licence texts, and copies them out of it.
#
# Usage: licenses.sh IMAGE OUTPUT_DIR
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"

mkdir -p "$2"
container=$(docker create "$1")
trap 'docker rm "$container" >/dev/null' EXIT
docker cp "$container:/licenses/." "$2/"

fail() {
    annotate error "Licence texts" "$1"
    exit 1
}
# want FILE DIRECTORY MINIMUM_BYTES TEXT
want() {
    [ "$(stat -c %s "$2/$1" 2>/dev/null || echo 0)" -ge "$3" ] || fail "$1 is missing or too short"
    grep -qF "$4" "$2/$1" || fail "$1 does not contain: $4"
}
want LICENSE "$2" 500 "MIT License"
want COPYRIGHT-library.html "$2" 100000 "Copyright"
want THIRD-PARTY.txt "$2" 100000 "hickory-resolver"
# The first is a notice, and in no licence file. The second is C code inside ring.
want THIRD-PARTY.txt "$2" 100000 "/NOTICE"
want THIRD-PARTY.txt "$2" 100000 "third_party/fiat/LICENSE"
want BASE-IMAGE.txt "$2" 500 "Red Hat Universal Base Image End User License Agreement"
echo "ok    licence texts: $(du -sh "$2" | cut -f1)"
