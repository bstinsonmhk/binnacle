#!/usr/bin/env bash
# Starts an Unbound with ci/live/unbound.conf. Run install-packages.sh first.
#
# Usage: unbound-up.sh validating|not-validating PORT LOGFILE
#
# "not-validating" ignores DNSSEC. It stands in for a broken Binnacle, to prove
# that the comparison notices one.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"

mode=$1 port=$2 log=$3
case "$mode" in
    validating) modules="validator iterator" ;;
    not-validating) modules="iterator" ;;
    *)
        echo "unknown mode: $mode" >&2
        exit 2
        ;;
esac
etc=/etc/unbound/binnacle-ci

if grep -Eq '^[[:space:]]*(forward|stub)-zone:' "$here/unbound.conf"; then
    annotate error "Reference resolver" "unbound.conf forwards queries; the reference must recurse"
    exit 1
fi

sudo install -d "$etc"
sudo install -m 0644 /usr/share/dns/root.hints /usr/share/dns/root.key "$etc/"
# Key 38696 has signed the root since 2026-10-11. With an older package Unbound
# would call every signed name bogus, which looks like a disagreement with us.
current=0
/usr/bin/python3 "$here/root_anchor.py" "$etc/root.key" || current=$?
if [ "$current" = 0 ]; then
    echo "trust anchor: the dns-root-data package has the current root key"
elif [ "$current" != 3 ]; then
    annotate error "Reference resolver" "cannot read the trust anchor"
    exit 1
else
    annotate warning "Stale root key" \
        "dns-root-data $(dpkg-query -W -f '${Version}' dns-root-data) lacks root key 38696; using ci/live/root-anchors.ds"
    sudo install -m 0644 "$here/root-anchors.ds" "$etc/root.key"
fi

sed -e "s/^    port: .*/    port: $port/" \
    -e "s/^    module-config: .*/    module-config: \"$modules\"/" \
    "$here/unbound.conf" | sudo install -m 0644 /dev/stdin "$etc/$port.conf"
sudo unbound-checkconf "$etc/$port.conf"

mkdir -p "$(dirname "$log")"
# Through a pipe, because the AppArmor profile would block a direct redirect.
# Nothing may hold on to this script's own output, or the CI step would not end.
(sudo unbound -d -c "$etc/$port.conf" 2>&1 | cat >"$log") </dev/null >/dev/null 2>&1 &
for _ in $(seq 50); do
    # A port check only: a real query would warm the cache.
    if (: <"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        echo "unbound $(unbound -V | sed -n 's/^Version //p'): $mode, on 127.0.0.1:$port"
        exit 0
    fi
    sleep 0.2
done
annotate error "Reference resolver" "Unbound did not start on port $port"
cat "$log" >&2
exit 1
