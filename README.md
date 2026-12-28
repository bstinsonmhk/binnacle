# Binnacle: a DNS server for homelab k3s clusters

Binnacle (`binnacle-dns`) is written in Rust. It is meant to resolve names recursively, block ads and serve a small local zone, as the one DNS server a home network points at.

It is not related to the [`binnacle` CLI on crates.io](https://github.com/hbeberman/binnacle), to [dynatrace-research/binnacle](https://github.com/dynatrace-research/binnacle) or to the Traackr/binnacle Helm wrapper.

## Status

Milestone 1, the resolver core, is in progress. **It does not resolve anything yet.** The server starts, listens on UDP and TCP, answers every query with SERVFAIL, and reports metrics. Blocking, the local zone, DNS over HTTPS, the web interface, the MCP server, SIEM export and the Helm chart come in later milestones.

## Running it

```sh
BINNACLE_DNS_LISTEN=127.0.0.1:5300 BINNACLE_HTTP_LISTEN=127.0.0.1:8080 cargo run
dig @127.0.0.1 -p 5300 example.com
curl http://127.0.0.1:8080/metrics
```

| Variable | Meaning | Default |
| --- | --- | --- |
| `BINNACLE_DNS_LISTEN` | Comma-separated `ip:port` list for DNS over UDP and TCP | `0.0.0.0:53` |
| `BINNACLE_HTTP_LISTEN` | `ip:port` for `/metrics`, which has no authentication | `127.0.0.1:8080`; `0.0.0.0:8080` in the container image |
| `RUST_LOG` | Log filter, such as `info,binnacle_dns=debug`; logs go to stderr | `info`, quieter for libraries |

On a machine with several addresses, such as a router, list each one in `BINNACLE_DNS_LISTEN` instead of using `0.0.0.0`: with `0.0.0.0`, UDP answers can leave from a different address than the one that was asked, and clients ignore those. A pod has one address, so there `0.0.0.0` is fine.

Only clients on loopback, private, shared (`100.64.0.0/10`) and link-local addresses are answered; the rest get REFUSED. `--allow-client NET`, repeated as needed, replaces that list. Devices that use global IPv6 addresses need it. `/livez` and `/readyz` are on the HTTP listener, next to `/metrics`; the client list does not cover that listener.

Environment variables cover listener addresses and logging only. Everything else will be configured in a seed file, from milestone 4. `binnacle-dns --help` lists a few flags that point recursion at private name servers for testing.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

`cargo test` needs no network. Everything that needs the real internet or a container runtime runs in GitHub Actions:

| Workflow | What it does | When |
| --- | --- | --- |
| `ci.yml` | Lints, tests, builds the image for amd64 and arm64, and checks the answers of the running container with `dig` | every push |
| `supply-chain.yml` | `cargo deny`: advisories, licences, banned crates, sources | every push and daily |
| `live.yml` | Compares Binnacle with a validating Unbound on real names | changes to the code, and daily |
| `runner-dns.yml` | Measures whether a hosted runner can resolve names iteratively | by hand |

The live comparison ends green, RED (a wrong answer) or INCONCLUSIVE (the network stopped it from judging, which also fails the job). `ci/resolver-ready` says whether recursion has been merged; while it is `false`, `ci.yml` only checks that every query fails cleanly and `live.yml` reports NOT JUDGED.

The comparison also runs at home, against any two resolvers. It needs Python with `dnspython` and `PyYAML`:

```sh
ci/live/compare.py --subject 127.0.0.1:5300 --reference 127.0.0.1:5301 --group bogus
python3 -m unittest discover -s ci/live/tests   # its own tests, no network
```

## Decisions

- **Tests:** a hermetic suite with fake root, TLD and authoritative servers, broken DNSSEC included, runs anywhere without internet. Suites that need the internet or a k3s cluster run in GitHub Actions.
- **Names:** the repository is `bstinsonmhk/binnacle`. The crate, binary, image and Helm chart are `binnacle-dns`, and the image is `ghcr.io/bstinsonmhk/binnacle-dns`.
- **Recursion:** uses Hickory DNS, whose recursor is labelled experimental, behind a trait of our own so that it can be replaced.
- **DNSSEC cryptography:** `ring` rather than `aws-lc-rs`, because it cross-compiles to arm64 with only a C compiler and is smaller: a minimal validating resolver was 2.8 MB with `ring` and 5.0 MB with `aws-lc-rs` (amd64, December 2026).
- **Outside a cluster:** an instance reads the seed file only and has a read-only web interface. Changes made at runtime in the cluster reach it once they are exported to the seed.
- **Authentication:** generic OIDC discovery, tested against Dex, or a local secret. The MCP server never accepts the local secret from outside the LAN.
- **Client addresses behind a proxy:** `X-Forwarded-For` is believed only from a configured proxy range. A request whose source cannot be established counts as coming from outside the LAN and needs OIDC.
- **DNS over HTTPS in a cluster:** Traefik terminates TLS and speaks cleartext HTTP/2 to the pod. The binary can also serve TLS itself.
- **No DNS over TLS or QUIC** in v1.
- **Seed format:** versioned YAML. Every entry has an optional `note` that survives an export. Exports are canonical and drop comments.
- **Blocking:** blocklists and allowlists match exact names, so listing `ads.example.com` does not block `x.ads.example.com`. CNAME targets are not checked in v1.
- **Blocked answers:** the null address for A and AAAA and NODATA for other types, or NXDOMAIN if configured, with a TTL of 2 seconds.
- **Query log:** how long it is kept and whether client addresses are anonymised are configurable.
- **SIEM:** Graylog is the tested target.
- **Performance target:** enforced on the standard GitHub Actions runner. A Raspberry Pi 4 figure will be given too, marked as unverified.

## Licence

[MIT](LICENSE)
