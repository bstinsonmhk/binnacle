# Sourced by the scripts beside it: what the test cluster is called and where it is.
# shellcheck shell=bash

export NETWORK=binnacle-k8s
export SUBNET=172.30.53.0/24
# This machine in that network: the client whose address has to be in the query log.
export GATEWAY=172.30.53.1
# The one address that MetalLB has to give away.
export DNS_ADDRESS=172.30.53.200
export SERVER=binnacle-k8s-server
export NODES=(binnacle-k8s-node-1 binnacle-k8s-node-2)

# address_of CONTAINER
address_of() {
    docker inspect --format "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "$1"
}
