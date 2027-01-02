# Binnacle: a DNS server for homelab k3s clusters

Binnacle (`binnacle-dns`) is a DNS server written in Rust. Today it is a caching resolver that checks DNSSEC signatures and asks the internet's name servers directly, with no third-party resolver in between. It can also block ads, using lists that you choose, and answer for the names of your own devices, such as `nas.home.arpa`. It is meant to become the one DNS server a home network points at.

**Why another one?** Most homelab DNS servers are built around one primary. To run two, you copy the primary's settings to a replica, with a built-in feature or a separate tool. Binnacle is meant to run as several equal instances that use one shared store of records, with no primary.

**That shared part is not built yet.** Milestones 1 to 3 of 11 are built: the resolver, blocking with the query log, and settings for the cache with a speed target. Parts of milestone 4 work too: local names and a Helm chart for k3s. An instance today knows nothing about any other instance. Several instances give the same local answers only if each gets the same seed file.

## Should you use it?

Probably not yet, unless you want to try it or help test it. Use one of these instead:

- **[Pi-hole](https://pi-hole.net) or [AdGuard Home](https://adguard.com/adguard-home/overview.html)** if you want ad blocking with a web interface now. One instance, or one that is copied to a second, is enough for most homes.
- **[Technitium DNS Server](https://technitium.com/dns/)** if you want a full DNS server with zones, blocking and a web interface. It can also run as a cluster, in which secondary nodes copy the primary's configuration.
- **[Unbound](https://nlnetlabs.nl/projects/unbound/)** if you want a proven validating resolver. It can load a blocklist too.

Even once Binnacle is finished, these remain the better choice if one server is enough for you or you do not run k3s.

## What works today

- Recursive resolving over UDP and TCP, starting from the root servers.
- DNSSEC validation, always on.
- Blocking names from lists that you name, with exceptions. Nothing is blocked by default.
- [Local names](#local-names), blocklists and exceptions from one YAML file that you can keep in Git. Changes to it take effect without a restart.
- Names of home networks, such as `nas.lan`, are never looked up on the internet. Public names that lead to private addresses are refused unless you permit them.
- A log of all queries in an SQLite file, and as JSON on stdout. Both are off by default.
- A cache in memory. It also remembers for up to 15 minutes that a name [does not exist](#a-name-you-have-just-created).
- A list of networks whose clients are answered. Everybody else is refused.
- Limits on the work that one client or one query can cause.
- Prometheus metrics and health endpoints.
- A [Helm chart](docs/install.md) for k3s with MetalLB. CI installs it on a small k3s cluster and tests it there. It is not published yet, so it is installed from this repository.
- A container image for amd64 and arm64. The first target is a k3s cluster of ordinary x86 mini PCs; the arm64 image only gets a short test. It is published as `ghcr.io/bstinsonmhk/binnacle-dns`, starting with version 0.2.0.

## Quick start

You need Rust 1.89 or later and a C compiler. Binnacle must be able to reach the internet on port 53, over UDP and TCP.

```sh
cargo build --release
BINNACLE_DNS_LISTEN=127.0.0.1:5300 ./target/release/binnacle-dns
```

It stays in the foreground. In another terminal:

```sh
dig @127.0.0.1 -p 5300 example.com
dig @127.0.0.1 -p 5300 +dnssec isc.org       # a signed name: look for "ad" in the flags
dig @127.0.0.1 -p 5300 dnssec-failed.org     # broken on purpose: SERVFAIL
curl http://127.0.0.1:8080/metrics
```

**Does every name give SERVFAIL?** Some routers and internet providers intercept DNS and answer in place of the real servers. Those answers fail validation, and `dig` shows `EDE: 6 (DNSSEC Bogus)`. A wrong system clock breaks validation too.

### Block ads

Name a list, and a directory to keep a copy of it:

```sh
mkdir -p state
BINNACLE_DNS_LISTEN=127.0.0.1:5300 ./target/release/binnacle-dns \
  --state-dir ./state \
  --blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts \
  --allow www.googleadservices.com
```

Wait for the log to say `a blocklist was updated`, then ask:

```sh
dig @127.0.0.1 -p 5300 ad.doubleclick.net          # listed: 0.0.0.0, with "EDE: 15 (Blocked)"
dig @127.0.0.1 -p 5300 www.googleadservices.com    # listed but allowed: a real address
```

[Blocking](#blocking) explains the rules.

### Name your devices

Write a file `seed.yaml`:

```yaml
version: 1
zones:
  - name: home.arpa
    records:
      - {name: nas.home.arpa, type: A, value: 192.168.1.10}
```

Check it, then use it:

```sh
./target/release/binnacle-dns --check-seed seed.yaml
BINNACLE_DNS_LISTEN=127.0.0.1:5300 ./target/release/binnacle-dns --state-dir ./state --seed seed.yaml
```

Then ask it:

```sh
dig @127.0.0.1 -p 5300 nas.home.arpa      # 192.168.1.10
dig @127.0.0.1 -p 5300 -x 192.168.1.10    # nas.home.arpa
```

[Local names](#local-names) says more.

### In a container

Start the published image with a blocklist, a query log and a volume to keep both:

```sh
docker run -d --name binnacle \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 192.168.1.10:53:1053/udp -p 192.168.1.10:53:1053/tcp \
  -p 127.0.0.1:8080:8080 \
  -v binnacle-state:/state \
  ghcr.io/bstinsonmhk/binnacle-dns:0.4.0 \
  --state-dir /state \
  --blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts \
  --query-log
```

Replace `192.168.1.10` with the address of your machine. Flags for Binnacle go after the image name. Leave out `--query-log` if you do not want a [record of who looks up what](#logs-and-privacy). Without any of the last three flags, the container only resolves names and stores nothing.

- To build the image yourself, run `docker build -f Containerfile -t binnacle-dns .` or `podman build -t binnacle-dns .`, and use `binnacle-dns` as the image name.
- Inside the container, Binnacle listens on port 1053, runs as user 65532 and needs no capabilities.
- **Local names need version 0.4.0 or later,** and so does the refusal of private addresses. Version 0.2.0 does not know `--seed` and does not start with it.
- To use a [seed file](#local-names), put it into a directory of its own, add `-v /path/to/directory:/etc/binnacle:ro` before the image name and `--seed /etc/binnacle/seed.yaml` after it. Mount the directory and not the file, or changes may not arrive. User 65532 must be able to read both.
- If you mount a directory of your own for `/state` instead of a named volume, that user must be able to write to it: `sudo chown 65532 DIRECTORY`.
- The image is based on Red Hat's Universal Base Image 9. On amd64 it needs a processor with the x86-64-v2 instructions, which some very old or small ones lack.

To read the query log, copy it out while the container is stopped:

```sh
docker stop binnacle
docker cp binnacle:/state/query-log.sqlite3 .
docker start binnacle
```

To run it on k3s, use the Helm chart: [docs/install.md](docs/install.md).

## Settings

| Variable | Meaning | Default |
| --- | --- | --- |
| `BINNACLE_DNS_LISTEN` | Comma-separated `ip:port` list for DNS, on UDP and TCP | `0.0.0.0:53`; the image sets `0.0.0.0:1053` |
| `BINNACLE_DOT_CERT`, `BINNACLE_DOT_KEY` | Files with a certificate and its private key. Together they turn on [encrypted DNS](#encrypted-dns). | none: off |
| `BINNACLE_DOT_LISTEN` | Comma-separated `ip:port` list for DNS over TLS | `0.0.0.0:853`, if there is a certificate |
| `BINNACLE_DOH_LISTEN` | Comma-separated `ip:port` list for DNS over HTTPS, in plain HTTP for a [proxy in front](#dns-over-https) | none: off |
| `BINNACLE_DOH_TRUSTED_PROXIES` | Comma-separated addresses or networks of that proxy. Nobody else can connect. | none |
| `BINNACLE_HTTP_LISTEN` | `ip:port` for metrics and health | `127.0.0.1:8080`; the image sets `0.0.0.0:8080` |
| `BINNACLE_SEED` | The [seed file](#local-names); `--seed` wins | none |
| `BINNACLE_BLOCKLISTS` | Blocklists, separated by spaces or commas; added to those from `--blocklist` | none |
| `BINNACLE_ALLOW` | Names never to block, likewise; added to those from `--allow` | none |
| `BINNACLE_STATE_DIR` | Directory for copies of blocklists and of the seed file, and for the query log if it is on; `--state-dir` wins | none: nothing is stored |
| `BINNACLE_QUERY_LOG` | `true` keeps a log of all queries, like `--query-log`. Needs a state directory. | `false` |
| `BINNACLE_INSTANCE_NAME` | Name of this instance in the query log; `--instance-name` wins | the host name |
| `BINNACLE_SERVE_STALE` | For how many seconds after it expires an answer may still be used if name servers fail; `0` never does. `--serve-stale` wins. | `86400`, one day |
| `BINNACLE_PREFETCH` | `true` looks up a name again when it is asked for shortly before its answer expires, like `--prefetch` | `false` |
| `RUST_LOG` | What to log, to stderr | `info` |

Blocklists, allowed names, `BINNACLE_SERVE_STALE` and `BINNACLE_PREFETCH` can also be in the seed file. Lists and allowed names add up. For a single setting, a flag wins, then a variable, then the file, then the default.

The flags for normal use are `--allow-client` (see [Exposing it safely](#exposing-it-safely)), `--serve-stale`, `--prefetch` and limits on size and TTLs (see [the cache](docs/reference.md#cache), also for their variables), `--seed` for [local names](#local-names), and those for [blocking](#blocking) and the [query log](#logs-and-privacy). `binnacle-dns --help` lists them all. The ones it calls "for testing" are not for home use. Every flag, limit and metric is in [docs/reference.md](docs/reference.md).

### A name you have just created

**A name that was found missing is remembered as missing for up to 15 minutes.** Say you open `wiki.example.com`, notice that it has no public DNS record, and create one a minute later. Binnacle can go on saying that the name does not exist until 15 minutes after you first asked. If the zone sets a shorter time, that applies.

To wait less, start Binnacle with `--cache-max-negative-ttl 60` or set `BINNACLE_CACHE_MAX_NEGATIVE_TTL=60`, in seconds. Missing names are then looked up more often. To stop waiting right now, restart Binnacle, which empties the cache.

### Listen addresses

The default DNS address is IPv4 only. For IPv6, list an IPv6 address as well, such as `192.168.1.10:53,[fd00::10]:53`.

**If the machine has several addresses, list each one** instead of using `0.0.0.0`. With `0.0.0.0`, a UDP answer can leave from a different address than the one that was asked, and clients ignore such answers. This affects routers in particular. A pod or container usually has one address, so `0.0.0.0` is fine there.

## Encrypted DNS

Plain DNS can be read by anybody on the same network. With DNS over TLS, your devices can ask Binnacle over an encrypted connection, on port 853. Android calls this "Private DNS".

Give Binnacle a certificate and its private key:

```sh
BINNACLE_DOT_CERT=tls.crt BINNACLE_DOT_KEY=tls.key binnacle-dns
dig @192.168.1.10 +tls example.com
```

- **The certificate has to be for the name that your devices use,** such as `dns.example.com`, and from an authority that they trust.
- **Answers are the same as on port 53.** Local names, blocking, limits and the query log do not change.
- **Plain DNS stays on.** A device uses encryption only if you set it up to do so.
- **A renewed certificate needs a restart** for now.
- **If the certificate cannot be used, only plain DNS works.** The log has an error, and the metric `binnacle_dot_up` is 0. Some devices then use plain DNS without telling you.
- **Only the way from your devices to Binnacle is encrypted.** Binnacle still asks name servers on the internet without encryption.

[docs/reference.md](docs/reference.md#dns-over-tls) has the details. The Helm chart cannot do this yet.

### DNS over HTTPS

Browsers prefer DNS over HTTPS. For that, Binnacle needs a proxy such as Traefik in front. The proxy has the certificate and does the encryption. It passes the queries on to Binnacle in plain HTTP.

```sh
BINNACLE_DOH_LISTEN=0.0.0.0:8053 BINNACLE_DOH_TRUSTED_PROXIES=10.42.0.7 binnacle-dns
```

Let the proxy send `https://dns.example.com/dns-query` to that port. That is also the address to enter in the browser.

- **Name only the proxy as trusted.** It tells Binnacle who the client is, and Binnacle believes it. Whoever else is in that network can pretend to be any of your devices.
- **The way from the proxy to Binnacle is not encrypted.** Keep it inside your cluster or machine.
- **The query log shows your devices, not the proxy,** if the proxy sees their real addresses. [More](docs/reference.md#dns-over-https)

## Local names

Your own names come from the seed file: one YAML file, meant to be kept in Git. It can also hold blocklists, allowed names and a few settings. Name it with `--seed FILE`. [docs/seed.md](docs/seed.md) describes the whole format.

```yaml
version: 1

zones:
  - name: home.arpa
    records:
      - {name: nas.home.arpa, type: A, value: 192.168.1.10, note: Synology}
      - {name: "*.apps.home.arpa", type: A, value: 192.168.1.20}

private_answers:
  - {name: "*.home.example.com", note: Public names of Traefik}
```

- **Use `home.arpa` if you can choose.** It is reserved for homes. `lan`, `internal` and some others work too.
- **Addresses get their names by themselves.** `dig -x 192.168.1.10` finds `nas.home.arpa`.
- **Changes take effect without a restart,** a few seconds after the file is saved. In Kubernetes it takes [one to two minutes](docs/install.md#the-seed-file). Only the settings under `resolver` need a restart.
- **A broken file changes nothing.** The log says what is wrong and in which line, and the last good version stays in use. After a restart that version comes from the state directory. Without one, Binnacle starts without local names.
- **Several instances do not share the file.** Each needs a copy.

### Names that exist only at home

Names under `home.arpa`, `internal`, `lan`, `home`, `corp`, `intranet`, `private`, `localdomain`, `local`, `localhost` and `onion` are never looked up on the internet, and neither are the names of private addresses. This holds without a seed file too. A name that is not in your file does not exist, such as a mistyped `nsa.lan`. `localhost` always leads to the device itself. [More](docs/reference.md#names-that-are-never-looked-up)

**A domain that also exists publicly works differently.** If you list `cloud.example.com` with an A record, only that is local. Its other types and all other names in `example.com` are still looked up publicly. So a device that prefers IPv6 can get a public address instead of yours. `whole_names: true` for the zone makes listed names local for every type. `lockdown: true` also makes all names that are not listed disappear. In the domains above, both always apply.

### Private addresses in public answers

**If a public name leads to a private address such as `192.168.1.20`, Binnacle refuses the answer.** Otherwise a web page could use its own name to reach devices in your home ("DNS rebinding"). No switch turns this off for all names.

**You need an exception if your public DNS has such names.** A common case is a record `*.home.example.com` with the address of Traefik or another ingress controller at home. The `private_answers` entry in the example above permits it, for `home.example.com` and everything under it.

- A mail server that asks lists of spam senders needs an exception too, such as `*.zen.spamhaus.org`, because they answer with addresses from `127.0.0.0/8`.
- Refused names get "no such record". The query log shows them as `blocked`, without a list.
- **Devices with public addresses are not protected,** which includes most devices with IPv6. Binnacle cannot tell that such an address belongs to your home.

[docs/reference.md](docs/reference.md#private-addresses-in-public-answers) lists the addresses.

## Blocking

There is no built-in list. Each `--blocklist URL`, or entry under `blocklists` in the [seed file](#local-names), adds one, and every list is downloaded again once a day.

- **What a listed name covers depends on the kind of list.** A hosts file (`0.0.0.0 ads.example.com`) blocks exactly the names in it. A plain list of domains (`ads.example.com`) blocks each name and everything under it. Binnacle tells them apart by their content. To choose yourself, write `hosts=URL` or `domains=URL`.
- **An allowed name is never blocked.** `--allow example.com` covers only that name. `--allow '*.example.com'` covers it and everything under it.
- **A blocked name gets the answer `0.0.0.0` or `::`,** and no records for other types. With `--block-response nxdomain` it does not exist at all. Only questions about DNSSEC keys (DS and DNSKEY) get the real answer. Devices may keep the answer for 2 seconds, so an exception works almost at once.
- **The state directory** (`--state-dir`) keeps the last good copy of each list. With it, Binnacle blocks from the first query after a restart, even without a network. Without it, nothing is blocked after a start until the lists are downloaded. The log says so.
- **If a download fails,** the last good copy stays in use and Binnacle tries again.
- **Logs and metrics show a short label, not the URL of a list,** because a URL can contain a secret. The label is the server and a hash, such as `https://raw.githubusercontent.com#cd5109f9`.
- **Lists from your own network** need `--allow-blocklist-net 192.168.1.0/24`, and `--allow-http-blocklists` if the server has no HTTPS.

Known limits:

- **You trust the authors of your lists.** They decide what is blocked. A list of domains that contains `co.uk` blocks every name under it. Only single words, such as `com` or `*.com`, are skipped. The same goes for `github.io` and other names below which many people have sites.
- **A list that shrinks by more than half is refused,** because that usually means a broken download. If the server sends the smaller list on three refreshes in a row, it is accepted. To accept it at once, restart with `--blocklist-min-percent 0`.
- **Aliases are not followed.** If a name that is not listed points to one that is, it is not blocked.
- **Changes to flags and variables need a restart.** Lists and allowed names in the seed file do not.

[docs/reference.md](docs/reference.md#blocking) has the details.

## Exposing it safely

**Do not make Binnacle reachable from the internet.** DNS servers that answer everybody are used to attack others. Do not forward port 53 to it on your router.

By default it answers only loopback, private, shared (`100.64.0.0/10`) and link-local addresses. Other clients get REFUSED on UDP, and their TCP connections are closed.

- **`--allow-client NET` replaces that list.** It does not add to it. Repeat the flag for every network you need, including the private ones and loopback.
- **Devices with public IPv6 addresses are refused by default.** Almost every IPv6 device at home has one, and may use it to ask. Either give Binnacle a private IPv6 address (starting with `fd`) and announce that one, or allow your own prefix:

  ```sh
  binnacle-dns --allow-client 127.0.0.0/8 --allow-client 192.168.0.0/16 \
    --allow-client fc00::/7 --allow-client fe80::/10 \
    --allow-client 2001:db8:1234::/56    # your prefix; your provider may change it
  ```

- **The list sees the address that a packet arrives with.** If NAT or a proxy in front rewrites it, every client looks like that one, which is usually private and so allowed. Some container networks and Kubernetes Services do this. Block outsiders in a firewall as well.
- **A forwarder counts as one client.** If CoreDNS or your router asks on behalf of everybody, they all share one client's limits: 64 lookups in progress, out of 256 in total. Answers from the cache do not count. Beyond that, queries fail with SERVFAIL.

### Metrics and health

| Path | Answer |
| --- | --- |
| `/metrics` | Prometheus metrics. They never contain client addresses or query names. |
| `/livez` | 200 while the process runs |
| `/readyz` | 200, or 503 while shutting down. It does not depend on the internet. |

This listener has no authentication, and the client list does not apply to it. It answers only the machine itself unless you set `BINNACLE_HTTP_LISTEN`. The image listens on all of the container's addresses, so publish port 8080 only where you want it read.

### Logs and privacy

By default, Binnacle does not record who asks or what they ask for. These options do:

| Option | Where it goes |
| --- | --- |
| `--query-log` | `query-log.sqlite3` in the state directory. It needs `--state-dir`. |
| `--query-events` | One line of JSON per query on stdout, which container platforms usually store |
| `RUST_LOG=debug`, or `binnacle_dns=debug` in it | Names and some client addresses in the messages on stderr. For finding faults only. |

**The query log shows which device looked up what, and when.** Think about who in your home should know that it is on. It is an SQLite file that is not encrypted, and only the user that runs Binnacle and administrators can read it.

- **It holds full client addresses.** `--anonymise-clients` shortens them to their network, in the log and in the JSON events. It does not change what is already stored.
- **It keeps 30 days,** and at most 1 GiB. `--query-log-days` and `--query-log-max-mib` change that.
- **To turn it off,** restart without `--query-log`. The file stays, and nothing deletes old queries from it any more. Delete it yourself.

To see the latest queries, with the `sqlite3` tool:

```sh
sqlite3 -readonly state/query-log.sqlite3 \
  "SELECT time, client, name, outcome FROM query_log ORDER BY id DESC LIMIT 20"
```

DNS never waits for the log. If the disk is full or too slow, queries go missing from the log, not from the network. [docs/reference.md](docs/reference.md#query-log) has the columns and the details.

Hickory's own messages contain names too. They stay silent under a general level such as `debug`, unless you name a library, as in `hickory_resolver=warn`.

Resolving names shows them to others. Name servers on the internet see the names you ask them for, unencrypted. Binnacle sends servers near the root only the part of the name they need.

Names that [exist only at home](#names-that-exist-only-at-home) are not among them. A mistyped name in a domain that also exists publicly is, unless its zone has `lockdown: true`.

### Memory

Answers in the cache take at most 32 MiB by estimate. Allow twice that, because freed memory is not always returned. `--cache-max-mib` changes the budget. The resolver has caches of its own, for which another 100 MiB is enough in normal use, and 200 MiB if you do not trust everybody who can ask. Blocklists take about 28 MB for a million names, and more while a list is being refreshed. The rest of the process comes on top.

## DNSSEC

DNSSEC lets the owner of a domain sign its records, so that a resolver can tell if somebody changed them. Binnacle always validates and there is no switch for it. It fails closed: a signed name that does not check out gets SERVFAIL, not a doubtful answer. The exception is a client that sets the CD bit (`dig +cd`), which means "I check for myself".

Resolving and validation come from [Hickory DNS](https://github.com/hickory-dns/hickory-dns), whose recursive resolver is labelled experimental. In our tests, version 0.26.4 rejected some valid answers and accepted some forged ones. So Binnacle asks about each step of an alias chain separately, applies stricter checks to each, and trusts the result only as much as its weakest step. The Hickory version is pinned, and a test tells us when a new one no longer needs part of this.

Known limits:

- DNAME records, which redirect a whole subtree, are not supported. Names that depend on one can fail.
- A name nested under more than 10 signed zones fails. Real names have at most about seven.
- Signatures made only with Ed448 are not checked. Such a zone counts as unsigned.
- When name servers fail or are slow, answers that expired up to a day ago are used in their place ("serve stale"). They are marked as stale and not as validated. So somebody who can block a domain's name servers can keep an old answer in use for that day. `--serve-stale 0` turns this off. An answer that fails validation is never replaced by an old one. [More](docs/reference.md#expired-answers)
- Name servers on private addresses are never asked, so an internal zone served by another machine at home does not resolve.

## Speed

**Target:** on a standard GitHub-hosted runner (`ubuntu-24.04`, 4 virtual processors, 16 GB), with a million blocked names loaded, Binnacle answers at least **60,000 cached queries per second** with at most 0.1% lost, and at 10,000 per second 99% of the answers take **less than 0.25 ms**.

The first 25 measurements all met it: each reached at least 90,000 per second, and the slowest had 99% of the answers within 0.18 ms. Missing the target does not fail a build yet. That is planned for January 2027.

**What a home needs is far less.** We estimate that 50 devices ask about 5 questions a second on average, and a few hundred in the busiest second. Somebody who waits for a page notices tens of milliseconds, so a few for an answer from the cache are enough. The first question for a name takes longer, because name servers on the internet have to be asked.

**How it is measured.** `ci/perf/run.sh` starts the release build and sends it queries from 50 addresses at fixed times, whether or not earlier ones are answered, so that a pause counts against every query that falls into it. The runner's 4 virtual processors are two physical cores with two threads each. Binnacle gets one of the cores. The load and the fake name servers get the other.

**What it does not cover:**

- Your network. Everything runs on one machine, without a cable or Wi-Fi in between.
- The internet. The fake name servers answer after a fixed time.
- The speed of looking up names that are not in the cache, and of checking DNSSEC signatures. Both are measured, but the results vary too much to notice that this code became slower.
- The container and k3s, which are not part of the measurement.
- **The hardware it is meant for:** a k3s cluster of ordinary x86 mini PCs. We have not measured on one, and the runner is only a stand-in that everybody can use. We promise no speed for small ARM boards such as the Raspberry Pi.

[docs/testing.md](docs/testing.md#performance) has the details.

## Roadmap

Milestones 1 to 3 exist, and 4 is in progress. Everything below them is a plan and may change.

| | Milestone | State |
| --- | --- | --- |
| 1 | **Resolver core:** recursion, DNSSEC, cache, metrics | done |
| 2 | **Blocking and query log:** blocklists, allowlist, a log of queries | done |
| 3 | **Caching and performance:** tuned defaults and an enforced speed target | built, but missing the target does not fail a build yet |
| 4 | **Local zone and deployment:** a configuration file kept in Git ("seed file"), local names, Helm chart for k3s | works, being reviewed |
| 5 | **Encrypted transport:** DNS over TLS and DNS over HTTPS for clients, and forwarding to other resolvers | in progress: clients can use both, but the Helm chart cannot set them up yet |
| 6 | **Runtime layer and JSON API:** allow a blocked name for a time or add a local record on every instance, and export the changes for Git | not built |
| 7 | **Web interface:** the same in a browser, with the query log | not built |
| 8 | **MCP server:** lets AI agents read statistics and make limited, attributed changes | not built |
| 9 | **Log export:** events to Graylog and other collectors | not built |
| 10 | **Release:** install guide, published chart | not built |
| 11 | **1.0 readiness:** no new features, but a long run on a real cluster and other checks before version 1.0 | not built |

Milestone 11 has no features and is therefore not in the table. It checks the rest before version 1.0: a long run on a real cluster, a security review by outsiders, a fixed seed file format, and upgrades from every published version.

[docs/decisions.md](docs/decisions.md) has the choices made so far.

## How it is tested

- **Without the internet.** `cargo test` runs the real binary against fake root, top-level and other name servers on this machine. They serve signed zones, broken DNSSEC, forged replies and servers that misbehave.
- **On Kubernetes.** In GitHub Actions, the Helm chart is installed on k3s with MetalLB, in containers. The test covers changes to the seed file, upgrades, and a stopped Kubernetes API.
- **Against the internet.** In GitHub Actions, the container and [Unbound](https://nlnetlabs.nl/projects/unbound/) are asked for the same list of real names, and the answers are compared. Some rows of that list are "advisory": we have not yet seen the name behave as expected often enough, so a difference is reported but does not fail the run.

[docs/testing.md](docs/testing.md) says how to run them.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Binnacle is a personal homelab project with one maintainer. It is built with AI coding agents, under the maintainer's review. Issues and pull requests are both welcome, and are reviewed as time allows. [CONTRIBUTING.md](CONTRIBUTING.md) says how.

To report a security problem, see [SECURITY.md](SECURITY.md). Please do not open a public issue for it.

## Name and licence

This project is not related to the [`binnacle` CLI on crates.io](https://github.com/hbeberman/binnacle), to [dynatrace-research/binnacle](https://github.com/dynatrace-research/binnacle) or to the Traackr/binnacle Helm wrapper.

[MIT](LICENSE)
