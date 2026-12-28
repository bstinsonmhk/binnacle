#!/usr/bin/env bash
# Installs what the live scripts need from Ubuntu's archive, whose packages are
# signed. Extra package names can be given as arguments.
set -euo pipefail

# Stops the unbound package from starting a service of its own.
printf '#!/bin/sh\nexit 101\n' | sudo install -m 0755 /dev/stdin /usr/sbin/policy-rc.d
trap 'sudo rm -f /usr/sbin/policy-rc.d' EXIT
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    bind9-dnsutils dns-root-data python3-dnspython python3-yaml unbound "$@"
dpkg-query -W -f '${Package} ${Version}\n' dns-root-data python3-dnspython unbound
