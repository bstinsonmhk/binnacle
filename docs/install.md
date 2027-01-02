# Install Binnacle on k3s

From a k3s cluster to the first answer. The guide is written for a cluster of ordinary x86 mini PCs. The seed file and local names need version 0.4.0 or later. The chart starts the version that is in its `appVersion`, unless you set `image.tag`. An older version blocks and resolves, and ignores the seed file.

**What was tried.** The test in [ci/k8s](../ci/k8s) runs in CI and installs the chart on k3s 1.37 with MetalLB 0.16.2 in layer 2 mode, with two nodes and with one. It covers installing, changing settings, the seed file, upgrading and going back. It uses other addresses, and a blocklist of its own, so that it does not depend on the internet. Two marks show what it does not cover:

- *(by hand)*: tried on the same test cluster, but not in CI. A later change can break it without anybody noticing.
- *(not tried)*: comes from the documentation of the program concerned.

## Before you start

**1. Give the nodes another DNS server.** A node must be able to look up names without Binnacle. Otherwise, after a power cut, it cannot find the registry with Binnacle's image, and nothing starts. The same goes for your router. Set a fixed DNS server in the network settings of each node, for example your provider's or a public one, and check that it is in use *(not tried)*:

```sh
cat /etc/resolv.conf        # on each node; with systemd-resolved: resolvectl status
```

Nodes that get their DNS server by DHCP will get Binnacle as soon as your router hands it out. So do this first.

**2. Turn off ServiceLB,** the load balancer that comes with k3s, and use [MetalLB](https://metallb.io) in its place. On every k3s *server*, add this to `/etc/rancher/k3s/config.yaml` and restart k3s (`sudo systemctl restart k3s`):

```yaml
disable:
  - servicelb
```

- **Traefik loses its address** until MetalLB gives it a new one, which will be a different one: up to now it was reached at the addresses of the nodes. Plan a second address for it, and change what points to it.
- **This switch is the one that changes a cluster already serving traffic,** so it is tested on its own. `ci/k8s/handover.sh` starts a stock k3s with ServiceLB and Traefik, confirms Traefik answers on a node's address, makes the change above with a server restart, installs MetalLB, and confirms Traefik moves to a MetalLB address and still answers. It is a single-server cluster in Docker, so the restart of the one server stands for the whole control plane; a restart of each server in turn, and the few seconds the API is away on a real multi-server cluster, are *(not tried)*.
- **If ServiceLB stays on,** both try to serve the same address. ServiceLB puts Binnacle on port 53 of every node, needs a node port that this chart does not ask for, and replaces the address in the Service with those of the nodes.

**3. Install MetalLB** and give it some addresses. They must be in your home network, unused, and outside the range that your router hands out by DHCP:

```sh
kubectl apply -f https://raw.githubusercontent.com/metallb/metallb/v0.16.2/config/manifests/metallb-native.yaml
kubectl -n metallb-system rollout status deployment/controller
kubectl -n metallb-system rollout status daemonset/speaker
kubectl apply -f - <<'EOF'
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: lan, namespace: metallb-system}
spec: {addresses: [192.168.1.53-192.168.1.59]}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata: {name: lan, namespace: metallb-system}
EOF
```

**If you have MetalLB already,** it must be 0.14.9 or later. Older versions do not know the annotation `metallb.io/loadBalancerIPs`, which the chart uses for `service.address`. They ignore it without an error and pick an address themselves *(read in the source of 0.14.8 and 0.14.9, not tried)*.

You also need [Helm](https://helm.sh) 3 or 4, and Kubernetes 1.30 or later. Leave CoreDNS as it is: it goes on serving the names inside the cluster.

## Install

The chart is not published yet, so get the repository first. The test runs this `helm install` with a few more settings:

```sh
git clone https://github.com/bstinsonmhk/binnacle
cd binnacle
helm install binnacle-dns charts/binnacle-dns \
  --namespace binnacle --create-namespace \
  --set service.address=192.168.1.53
```

Then ask it, from a computer that is not part of the cluster:

```sh
kubectl -n binnacle rollout status daemonset/binnacle-dns
kubectl -n binnacle get service binnacle-dns      # EXTERNAL-IP: 192.168.1.53
dig @192.168.1.53 example.com
dig @192.168.1.53 +tcp example.com
```

The test asks over UDP and TCP for names on its own list. That Binnacle finds real names is tested [without Kubernetes](testing.md).

A pod runs on every node. With MetalLB's layer 2 mode, one node gets all queries and the others stand by. If that node fails, another takes over the address. The test stops the node that has the address, once with the Kubernetes API running and once with it stopped: in CI, another node answered after 5 to 7 seconds in both cases, and the build fails above 15. One limit: [a node that restarted while the API was down, or shortly before](#when-kubernetes-is-down), may not be able to take over.

## Settings

Keep yours in a file, and use it for every upgrade:

```yaml
# my-values.yaml
service:
  address: 192.168.1.53
queryLog:
  enabled: true
  days: 14
extraArgs:
  - --blocklist=https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
  - --allow=www.googleadservices.com
```

| Value | Default | What it does |
| --- | --- | --- |
| `service.address` | none | The address for all your devices. Set it: without it, MetalLB picks one. |
| `queryLog.enabled` | `false` | Records who looks up what. Read [Logs and privacy](../README.md#logs-and-privacy) first. |
| `queryLog.days`, `queryLog.maxMiB` | 30, 1024 | How much to keep, on each node |
| `state.type` | `hostPath` | `emptyDir` writes nothing outside the pod. A new pod, as after an upgrade, starts without the log, the copies of blocklists and the last good seed file. The test runs it under a `restricted` namespace. |
| `state.hostPath` | `/var/lib/binnacle-dns/...` | Directory on each node for the log and for copies of blocklists and the seed file |
| `seed.content`, `seed.existingConfigMap` | empty seed | The [seed file](#the-seed-file) |
| `extraArgs` | none | Any other flag from the [reference](reference.md#flags) |
| `resources.limits.memory` | `512Mi` | Allow more above about two million blocked names |
| `networkPolicy.metricsFrom` | nobody | Who may read the metrics. DNS is open to all. |
| `serviceMonitor.enabled` | `false` | For the Prometheus Operator *(not tried)* |

[values.yaml](../charts/binnacle-dns/values.yaml) lists all of them. A misspelled value is an error.

**The directory on the node** is created where it is missing. Each time a pod starts, a short step that runs as root then gives the directory to user 65532 and closes it to everybody else (`chown 65532:65532` and `chmod 0700`). It does not touch what is inside. **So never set `state.hostPath` to a directory that something else uses.** The chart refuses directories that belong to the system, such as `/etc/...`, `/usr/...` and `/var/lib` itself, but it cannot know all of them. If the directory cannot be used, DNS works all the same, but there is no query log and `binnacle_query_log_up` is 0. Two things to know:

- A cluster that enforces the Pod Security Standards has to allow `privileged` in this namespace, because `baseline` forbids directories of the node. With `state.type: emptyDir`, `restricted` is enough: the test installs it in a namespace that enforces `restricted` and the pods start and answer. k3s enforces nothing by default.
- With SELinux, containers may not write there until you label it *(not tried)*: `sudo semanage fcontext -a -t container_file_t '/var/lib/binnacle-dns(/.*)?'`, then `sudo restorecon -R /var/lib/binnacle-dns`.
- **To serve both IPv4 and IPv6,** set `service.ipFamilyPolicy: RequireDualStack`, `service.ipFamilies: [IPv4, IPv6]`, `listenAddress: "[::]"`, and give `service.address` a MetalLB address of each family. The chart refuses values that do not agree. **Every node needs IPv6 in its kernel for `[::]`.** Where IPv6 is turned off, Binnacle stops at once with `cannot listen on [::]:1053 for dns: Address family not supported by protocol`, and the pod starts again and again. A test checks only that the chart puts these values into the Service and the pod. Whether Binnacle then answers over both is *(not tried)*, because the test cluster has IPv4 only.

To read the log *(the test reads it with a script, not with the `sqlite3` tool)*, see [Logs and privacy](../README.md#logs-and-privacy). On a node, it is in `/var/lib/binnacle-dns/binnacle/binnacle-dns/query-log.sqlite3`. Each node has the queries that it answered.

## Use it at home

This part was *(not tried)*, because it depends on your router and devices.

1. Try it on one device first: set its DNS server to `192.168.1.53` by hand, for a day.
2. In your router's DHCP settings, set the DNS server to `192.168.1.53`. The field is often called "DNS server" or "Name server" and is under "LAN" or "DHCP", not under "WAN" or "Internet". Leave the router's own DNS server, on the "Internet" page, as it is.
3. Do not enter a second, public DNS server beside it. Devices use both as they like, so ads come through and local names fail at random. The spare is the second node.
4. If your router announces a DNS server over IPv6 too, turn that off, or devices go around Binnacle.
5. Devices pick up the change when they renew their address, at the latest after the lease time. Reconnecting is faster.

**Never forward port 53 from the internet to it.**

To go back, put the old address into the DHCP settings.

## The seed file

*(Needs version 0.4.0 or later.)* The [seed file](seed.md) holds local names, exceptions and blocklists. Keep it in Git. There are two ways to deliver it:

- **With Helm:** `--set-file seed.content=seed.yaml` at every install and upgrade. *(Not tried on a cluster. That it renders the right ConfigMap was checked by hand.)*
- **With Flux or Kustomize:** a ConfigMap of your own in the namespace `binnacle`, with the key `seed.yaml`. Name it in `seed.existingConfigMap`. The chart then creates none. The test does this with `kubectl apply`. Flux and Kustomize themselves were *(not tried)*.

**Do not put a secret into the seed file,** such as a blocklist address with a token. Both ways use a ConfigMap, which more people can usually read than a Secret, and the chart cannot take the file from a Secret yet. Give Binnacle that one list from a Secret of your own, which adds to the lists in the file *(not tried on a cluster)*:

```yaml
# my-values.yaml
extraEnv:
  - name: BINNACLE_BLOCKLISTS
    valueFrom:
      secretKeyRef: {name: private-blocklists, key: urls}
```

Choose one of the two ways. If you change the chart's own ConfigMap by hand, the next `helm upgrade` stops with a conflict, or undoes your change.

**A change takes one to two minutes.** The kubelet brings it to each node, and in our tests that took 53 to 86 seconds. Pods are not restarted.

**With Kustomize, turn off the name suffix.** `configMapGenerator` adds a hash to the name, so every change makes a new ConfigMap, and the pods restart in place of reloading *(not tried)*. A restart also gives up an old blocklist before its replacement has arrived:

```yaml
configMapGenerator:
  - name: binnacle-seed
    files: [seed.yaml]
generatorOptions:
  disableNameSuffixHash: true
```

**Which version does each pod have?** The metric `binnacle_seed_info` has the hash of the file in use, and `binnacle_seed_last_load_success` is 0 if the newest file was refused. All pods should have the same hash two minutes after a change.

**A broken file** changes nothing: pods go on with the last good one, and the log says what is wrong and in which line. Correct the file and deliver it again. With the default `state.type: hostPath`, this is also true for a pod that starts while the file is broken, because a copy of the last good file is on the node. **With `emptyDir` it is not:** a new pod has no copy. It starts without your local names and the blocklists in the file, still counts as ready, and can get the address. So correct the file before you upgrade. A few settings, under `resolver`, take effect only after a restart; `binnacle_seed_restart_needed` is then 1 *(command not tried)*:

```sh
kubectl -n binnacle rollout restart daemonset/binnacle-dns
```

To check a file before you commit it (0 is good, 2 is not):

```sh
binnacle-dns --check-seed seed.yaml
```

## CoreDNS and Binnacle

Pods in the cluster ask CoreDNS. CoreDNS answers for the cluster and sends everything else to the DNS server of its node. Binnacle's pods ask neither: Binnacle looks names up itself, from the root servers.

So there is no circle, whether or not CoreDNS sends its questions to Binnacle. If you want pods to have ad blocking or your local names, tell CoreDNS to ask Binnacle for a domain, in the ConfigMap that k3s reserves for that *(by hand, with another domain)*:

```yaml
apiVersion: v1
kind: ConfigMap
metadata: {name: coredns-custom, namespace: kube-system}
data:
  home.server: |
    home.arpa:53 {
        errors
        cache 30
        forward . 192.168.1.53
    }
```

- **Never let the two send the same names to each other.** Later versions of Binnacle can forward a domain to another server. If CoreDNS then sends, say, `10.in-addr.arpa` to Binnacle and Binnacle sends it to CoreDNS, each such question goes round until it times out. Reverse zones are where this happens most easily.
- CoreDNS counts as one client, with a client's [share of lookups](reference.md#limits).

## Upgrade, go back, remove

```sh
git pull
helm upgrade binnacle-dns charts/binnacle-dns --namespace binnacle --values my-values.yaml
```

On each node in turn, the new pod starts and has to work before the old one stops. The test asks ten times a second during that, also on a cluster with one node, and allows one lost query per protocol. In 66 upgrades in CI, one lost a query, with 1.1 seconds of silence, and the others lost none. If the new image cannot be fetched, the old pod goes on answering. For some seconds, two pods run on the node and use up to twice the memory.

A pod that is deleted, or a node that restarts, does leave a gap. On a cluster with one node, DNS is off for that time.

`helm rollback` runs in CI, `helm history` does not *(not tried)*:

```sh
helm history binnacle-dns --namespace binnacle
helm rollback binnacle-dns --namespace binnacle        # to the version before
```

Going back has the same limit as an upgrade: one lost query per protocol. Before the test measured that, a single UDP query right after going back once got no answer within 2 seconds. The cause is not known. Devices ask again by themselves.

If a newer version has changed the format of the query log, an older one leaves the file alone and keeps no log until you move the file away.

To remove Binnacle, first put another DNS server into your router's DHCP settings and wait for the lease time. Then *(by hand)*:

```sh
helm uninstall binnacle-dns --namespace binnacle
kubectl delete namespace binnacle
sudo rm -r /var/lib/binnacle-dns       # on each node: the query logs and the copies of lists
```

## When Kubernetes is down

Running pods do not need the Kubernetes API: they keep answering, and a container that crashes is started again on its node. Changes to the seed file do not arrive meanwhile. **A node that restarts while the API is down does not start Binnacle** until the API is back, because k3s learns from the API what to run *(not tried)*. A node that restarted shortly before may run Binnacle and still not be able to take over the address, because MetalLB on it has not learned enough from the API. When we stopped the API a few seconds after a node was back, that happened in some runs and not in others *(by hand)*.

## If something is wrong

| What you see | Look at |
| --- | --- |
| `EXTERNAL-IP` is `<pending>` | MetalLB is missing, or no pool has the address: `kubectl -n binnacle describe service binnacle-dns` |
| `EXTERNAL-IP` shows the nodes' addresses | ServiceLB is still on |
| `EXTERNAL-IP` is another address from the pool | MetalLB is [older than 0.14.9](#before-you-start) |
| The address does not answer, but the pods are ready | From a node, the address can work although it does not from outside. Ask from another computer. Wi-Fi access points and switches that filter ARP can hide it *(not tried)*. |
| `REFUSED` | The device's address is not in an allowed network, as with public IPv6 addresses: [Exposing it safely](../README.md#exposing-it-safely) |
| All clients in the log have the same address | Something between them and Binnacle rewrites addresses. The Service must have `externalTrafficPolicy: Local`. |
| Every name gives `SERVFAIL` | [Quick start](../README.md#quick-start) in the README has the usual causes |
