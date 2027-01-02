# Decisions

Choices that shape the project. The first list describes the code today. **Everything in the second list is a plan: none of it is built.** The [roadmap](../README.md#roadmap) says in which milestone it is due.

## In the code today

- **Names:** the repository is `bstinsonmhk/binnacle`. The crate, binary and image are `binnacle-dns`. Published images are `ghcr.io/bstinsonmhk/binnacle-dns`, starting with version 0.2.0.
- **First target:** a k3s cluster of ordinary x86 mini PCs. The arm64 image is built as well, and gets a short test in an emulator. No speed is promised for small boards such as the Raspberry Pi.
- **Recursion:** Hickory DNS, behind an interface of our own so that it can be replaced. Its recursive resolver is labelled experimental.
- **DNSSEC cryptography:** `ring` rather than `aws-lc-rs`. It cross-compiles to arm64 with only a C compiler. It is also smaller: a minimal validating resolver was 2.8 MB with `ring` and 5.0 MB with `aws-lc-rs` (amd64, December 2026).
- **Settings:** environment variables hold listen addresses, the instance name and the log filter. Flags hold the client list, everything about blocking, what the query log keeps, and test options. Blocklists, allowed names, the state directory, the switch of the query log and the settings of the cache can be given either way. Lists, allowed names and a few more settings can also be in the seed file: lists and allowed names add up, and for a single setting a flag wins over a variable, and a variable over the file.
- **Blocking:** hosts files match exact names. Plain lists of domains match the name and everything under it, because their authors leave subdomains out. Each list can override this. Allows are exact, or cover everything under a name if written `*.example.com`, and always win. Alias targets are not checked.
- **Blocked answers:** the null address for A and AAAA and an empty answer for other types, or NXDOMAIN if configured, with a TTL of 2 seconds. DS and DNSKEY queries are answered normally, so that clients which validate can check names that are not blocked in the same zone. Negative ones carry an SOA record, or clients would not keep them at all.
- **How long answers are kept:** as long as their TTL says, but at most a day, so that a mistake which its owner has corrected does not stay longer. There is no minimum unless you set one, and it cannot be more than 5 minutes: names that move on purpose, for failover or with a dynamic address, have short TTLs, and a longer minimum would keep a home on a dead address. It never applies to names that do not exist.
- **Size of the cache:** 32 MiB, by estimate. In a simulation of a home with 100,000 queries a day, more gained nothing. Each of these limits has a flag and a variable.
- **Names that do not exist** are remembered as missing for up to 15 minutes, or less if the zone says so. Other resolvers allow an hour or more. But somebody who looks up a name just before creating its record should not have to wait that long. `--cache-max-negative-ttl` changes it.
- **Expired answers:** up to one day after it expired, an answer is still used if a fresh lookup fails or takes too long ("serve stale"). It never replaces data that failed DNSSEC validation. Looking names up again shortly before they expire ("prefetch") is off. `--serve-stale` and `--prefetch` change either.
- **HTTPS client:** `hyper` with `rustls` on `ring`, so that there is one cryptography library. `ring` has no post-quantum key exchange, which does not matter for downloading public lists.
- **Query log:** off unless asked for, because it shows who looks up what. A state directory alone does not turn it on. SQLite, one file per instance, full client addresses, 30 days and 1 GiB by default, with an option to shorten addresses. It may lose the last moments in a power failure, which saves many writes to the disk. If it cannot keep up or the disk is full, queries go missing from the log, and DNS never waits.
- **Query events:** JSON on stdout, off by default, with field names of the Elastic Common Schema.
- **The image stores nothing by default.** It declares a volume at `/state`, but whoever runs it has to name that directory, and to turn on the query log.
- **Container images are Red Hat's.** Binnacle is compiled in Universal Base Image 9 (UBI) and runs on its smallest variant, `ubi9-micro`. Both have the same C library, so the binary fits. `ubi9-micro` has a shell but no package manager. Any base image has to be UBI or a Red Hat Hardened Image. On amd64, UBI 9 needs a processor with x86-64-v2.
- **`Containerfile` and `.containerignore`,** the names that do not belong to one tool. Docker does not read the second, so `.dockerignore` is a link to it.
- **Rust comes from rustup,** not from Red Hat's packages, so that the image is built with the version that CI tests. Dependabot does not see that version, so it is raised by hand, in the Containerfile and in `ci.yml` together.
- **Seed file:** versioned YAML, kept in Git. Every entry can have a `note`. The canonical form, which later exports will use, has a fixed order and drops comments. A change under `resolver` needs a restart for now. [seed.md](seed.md) has the format and its promise.
- **Local zones that also exist in public DNS:** a name that is missing from the file is looked up publicly, and so is a listed name for the types that it does not have there. Otherwise public names in the same zone, such as `www` or the records for a certificate, would stop working at home. The price is that a mistyped local name can get a public answer, and that public name servers see it. `whole_names` makes listed names local for every type. "Lockdown" makes every other name in the zone not exist.
- **Zones that exist only at home,** such as `home.arpa` or `lan`, have `whole_names` on by default. Nobody has these names in public DNS, so asking there cannot help, tells strangers what is at home, and fails without the internet. The list of these domains is in [seed.md](seed.md#zones-that-exist-only-at-home) and belongs to version 1 of the format.
- **Names of homes are not looked up publicly,** with or without a seed file. That includes the informal ones, such as `lan`, `home` and `corp`, which are not reserved. If one of them ever became a public domain, Binnacle could not reach it. The [reference](reference.md#names-that-are-never-looked-up) has the list and the exceptions.
- **Private addresses in public answers are refused** ("DNS rebinding" protection), and no switch turns this off for all names. Exceptions are for one name, or for everything under it, in `private_answers` of the seed file. Whoever has such public names needs an exception when updating to 0.4.0.
- **Helm chart:** `binnacle-dns`. MetalLB serves every Service of type LoadBalancer, and k3s's own ServiceLB is turned off for the whole cluster, because both would try to serve the same address. The price is that Traefik moves to a new address once. [install.md](install.md) describes this way.
- **Tests:** whatever needs the internet or a container runtime runs in GitHub Actions. Everything else runs anywhere.
- **Performance target (decision 64):** measured on the standard GitHub Actions runner (ubuntu-24.04, 4 vCPU). At least 60,000 cached queries a second with no more than 0.1% lost, and p99 latency under 0.25 ms at 10,000 queries a second. The regression gate compares against a baseline for the same CPU model. It becomes a required check ("Performance result") once the gate is calibrated, and not before 2027-01-04; until then a miss is advisory.
- **Licence:** MIT.

## Planned

- **Changes made while running:** they will win over the seed file, even if Git changes the same record later. The difference is called drift. Binnacle will report it for the seed file and show it in the web interface.
- **Equal instances:** one shared store of records, and no primary. How that will work is not designed yet.
- **Outside a cluster:** an instance reads only the seed file, and its web interface is read-only.
- **Sign-in:** any provider with OIDC discovery, tested with Dex, or a local secret. The MCP server will never accept the local secret from outside the home network.
- **Client addresses behind a proxy:** `X-Forwarded-For` will be believed only from a configured range of proxies. A request whose source is unknown will count as coming from outside, and need OIDC.
- **DNS over HTTPS in a cluster:** Traefik will handle TLS and speak plain HTTP/2 to the pod. The binary will also be able to serve TLS itself.
- **DNS over TLS and DNS over QUIC:** not in the first version.
- **Log export:** Graylog will be the tested target.
