# Binnacle: a DNS server for homelab k3s clusters

Binnacle (`binnacle-dns`) is a DNS server written in Rust. Today it is a caching resolver that checks DNSSEC signatures and asks the internet's name servers directly, with no third-party resolver in between. It is meant to become the one DNS server a home network points at, with ad blocking and local names.

**Why another one?** Most homelab DNS servers are built around one primary. To run two, you copy the primary's settings to a replica, with a built-in feature or a separate tool. Binnacle is meant to run as several equal instances that use one shared store of records, with no primary.

**That shared part is not built yet.** Milestone 1 of 9, the resolver, is done. An instance today knows nothing about any other instance, blocks nothing and serves no local names. There is no release.

## Should you use it?

Probably not yet, unless you want to try it or help test it. Use one of these instead:

- **[Pi-hole](https://pi-hole.net) or [AdGuard Home](https://adguard.com/adguard-home/overview.html)** if you want ad blocking and a web interface now. One instance, or one that is copied to a second, is enough for most homes.
- **[Technitium DNS Server](https://technitium.com/dns/)** if you want a full DNS server with zones, blocking and a web interface. It can also run as a cluster, in which secondary nodes copy the primary's configuration.
- **[Unbound](https://nlnetlabs.nl/projects/unbound/)** if you want a proven validating resolver. It can load a blocklist too.

Even once Binnacle is finished, these remain the better choice if one server is enough for you or you do not run k3s.

## What works today

- Recursive resolving over UDP and TCP, starting from the root servers.
- DNSSEC validation, always on.
- A cache in memory.
- A list of networks whose clients are answered. Everybody else is refused.
- Limits on the work that one client or one query can cause.
- Prometheus metrics and health endpoints.
- A container image that you build yourself. It is not published yet.

## Quick start

You need a current stable Rust and a C compiler. Binnacle must be able to reach the internet on port 53, over UDP and TCP.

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

### In a container

```sh
docker build -t binnacle-dns .
docker run -d --name binnacle \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 192.168.1.10:53:1053/udp -p 192.168.1.10:53:1053/tcp \
  -p 127.0.0.1:8080:8080 \
  binnacle-dns
```

Replace `192.168.1.10` with the address of your machine. Inside the container Binnacle listens on port 1053, runs as a normal user and needs no capabilities. Flags go after the image name. There is no Helm chart yet.

## Settings

| Variable | Meaning | Default |
| --- | --- | --- |
| `BINNACLE_DNS_LISTEN` | Comma-separated `ip:port` list for DNS, on UDP and TCP | `0.0.0.0:53`; the image sets `0.0.0.0:1053` |
| `BINNACLE_HTTP_LISTEN` | `ip:port` for metrics and health | `127.0.0.1:8080`; the image sets `0.0.0.0:8080` |
| `BINNACLE_STATE_DIR` | Directory for what outlives a restart: the query log and copies of the blocklists. The same as `--state-dir`. | none: nothing is stored |
| `BINNACLE_INSTANCE_NAME` | Name of this instance in the query log. The same as `--instance-name`. | the host name |
| `RUST_LOG` | What to log, to stderr | `info` |

The flags for normal use are `--allow-client NET` and those of the query log. `binnacle-dns --help` lists all, including some for testing against private name servers. Every flag, limit and metric is in [docs/reference.md](docs/reference.md).

The default DNS address is IPv4 only. For IPv6, list an IPv6 address as well, such as `192.168.1.10:53,[fd00::10]:53`.

**If the machine has several addresses, list each one** instead of using `0.0.0.0`. With `0.0.0.0`, a UDP answer can leave from a different address than the one that was asked, and clients ignore such answers. This affects routers in particular. A pod or container usually has one address, so `0.0.0.0` is fine there.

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

By default, Binnacle does not record who asks or what they ask for. Two options do:

- **`--state-dir DIR` turns on the query log**, an SQLite file with every query and the address of the client. It keeps 30 days and at most 1 GiB; `--query-log-days` and `--query-log-max-mib` change that. Only the user that runs Binnacle can read the file. `--no-query-log` keeps it off.
- **`--query-events` prints every query as JSON** on stdout, where container platforms collect it.

`--anonymise-clients` shortens the addresses in both to their network. If the log cannot be written, DNS goes on without it. [docs/reference.md](docs/reference.md#query-log) has the columns and what happens when the disk is full.

In a container, give it a volume. The image declares one at `/state`, which its user may write to, but stores nothing until you set the variable:

```sh
docker run ... -v binnacle-state:/state -e BINNACLE_STATE_DIR=/state binnacle-dns
```

A directory of the host in its place has to belong to user 65532.

Debug logging does both: `RUST_LOG=debug` and `RUST_LOG=info,binnacle_dns=debug` write names that are looked up and some client addresses. So can naming a Hickory library, as in `hickory_resolver=warn`, but a general level such as `debug` leaves those libraries silent.

Resolving names shows them to others. Name servers on the internet see the names you ask them for, unencrypted. Binnacle sends servers near the root only the part of the name they need.

There is no handling of local names yet. Names such as `nas.lan` are looked up on the internet and usually do not exist there.

### Memory

The cache has a budget of 32 MiB. The budget rests on an estimate, so allow about 55 MB for the cache if somebody fills it with hostile data. The rest of the process comes on top.

## DNSSEC

DNSSEC lets the owner of a domain sign its records, so that a resolver can tell if somebody changed them. Binnacle always validates and there is no switch for it. It fails closed: a signed name that does not check out gets SERVFAIL, not a doubtful answer. The exception is a client that sets the CD bit (`dig +cd`), which means "I check for myself".

Resolving and validation come from [Hickory DNS](https://github.com/hickory-dns/hickory-dns), whose recursive resolver is labelled experimental. In our tests, version 0.26.4 rejected some valid answers and accepted some forged ones. So Binnacle asks about each step of an alias chain separately, applies stricter checks to each, and trusts the result only as much as its weakest step. The Hickory version is pinned, and a test tells us when a new one no longer needs part of this.

Known limits:

- DNAME records, which redirect a whole subtree, are not supported. Names that depend on one can fail.
- A name nested under more than 10 signed zones fails. Real names have at most about seven.
- Signatures made only with Ed448 are not checked. Such a zone counts as unsigned.
- When name servers cannot be reached, expired answers are not used in their place ("serve stale"). The code exists but is off.
- Name servers on private addresses are never asked, so an internal zone served by another machine at home does not resolve.

## Roadmap

Only milestone 1 exists. Everything below it is a plan and may change.

| | Milestone | State |
| --- | --- | --- |
| 1 | **Resolver core:** recursion, DNSSEC, cache, metrics | done |
| 2 | **Blocking and query log:** blocklists, allowlist, a log of queries | not built |
| 3 | **Caching and performance:** tuned defaults and an enforced speed target | not built |
| 4 | **Local zone and deployment:** a configuration file kept in Git ("seed file"), local names, Helm chart for k3s | not built |
| 5 | **Encrypted transport:** DNS over HTTPS for clients, and forwarding to other resolvers over it | not built |
| 6 | **Web interface:** query log, allowing a blocked name, local records | not built |
| 7 | **MCP server:** lets AI agents read statistics and make limited, attributed changes | not built |
| 8 | **Log export:** events to Graylog and other collectors | not built |
| 9 | **Release:** install guide, published images and chart | not built |

Milestone 4 is planned to be the first with blocking, local names and a k3s install together.

[docs/decisions.md](docs/decisions.md) has the choices made so far.

## How it is tested

- **Without the internet.** `cargo test` runs the real binary against fake root, top-level and other name servers on this machine. They serve signed zones, broken DNSSEC, forged replies and servers that misbehave.
- **Against the internet.** In GitHub Actions, the container and [Unbound](https://nlnetlabs.nl/projects/unbound/) are asked for the same list of real names, and the answers are compared. Some rows of that list are "advisory": we have not yet seen the name behave as expected often enough, so a difference is reported but does not fail the run.

[docs/testing.md](docs/testing.md) says how to run both.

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
