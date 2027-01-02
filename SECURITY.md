# Security

## Reporting a vulnerability

Please report it privately. Do not open a public issue.

- Write to **security@bstinson.com**.
- Or use GitHub, if the **Report a vulnerability** button is available on the repository's [Security tab](https://github.com/bstinsonmhk/binnacle/security).

Useful to include: the commit, how Binnacle was started, the query or packets that show the problem, and what an attacker gains. This is a small project. There is no promised response time and no reward.

## Supported versions

Binnacle is at an early stage. Only the latest commit on the default branch is supported, and fixes go there.

## In scope

- Bogus or forged data that is served as an answer, or marked as validated.
- Ways to put wrong data into the cache.
- Clients that are answered although they are not in the list of allowed networks.
- Packets, from clients or name servers, that crash the server, stop it from answering, or make it use far more memory, processor time or upstream queries than the [documented limits](docs/reference.md#limits) suggest.
- Use of the server to amplify attacks on others.
- A blocklist server that can do more than choose which names are blocked, such as making Binnacle connect to your private network.
- Listed names that are not blocked, or allowed names that are, against the [documented rules](docs/reference.md#blocking).
- Public answers with a private address that reach a client although no exception covers the name, and names or addresses that [exist only at home](docs/reference.md#names-that-are-never-looked-up) that are sent to the internet, against the documented rules.
- Client addresses or query names in the default log or in the metrics, and secrets from blocklist URLs in logs, metrics or events.
- A query log that other users of the machine can read, or that is kept although nobody asked for it.
- The container image, the build, and the GitHub Actions workflows.

A vulnerability in a dependency is in scope if it affects Binnacle. If it is in [Hickory DNS](https://github.com/hickory-dns/hickory-dns) itself, please report it there too.

Not in scope: features on the roadmap that do not exist yet, attacks that need control of the machine, what the author of a blocklist chooses to put in it, and set-ups that switch protections off, such as `--allow-client 0.0.0.0/0`, `--allow-http-blocklists` or your own `--root-hints` and `--trust-anchor`.

## What Binnacle claims today

- DNSSEC validation is always on. The server refuses to start without it. Data that fails validation gets SERVFAIL, unless the client sets the CD bit to say that it checks for itself.
- By default only loopback, private, shared and link-local addresses are answered.
- Work is limited per query, per client and in total.
- Public names that lead to private addresses are refused ("DNS rebinding" protection), except for those that the seed file names. The [reference](docs/reference.md#private-addresses-in-public-answers) lists the addresses.
- Blocklists are fetched only over HTTPS and only from public addresses, unless you permit more.
- By default, neither the log nor the metrics say who asked for what. The query log, query events and debug logging do, if you turn them on. Only the user that runs Binnacle can read the file of the query log, which is not encrypted.
- The Rust code of this project contains no `unsafe`. Its dependencies do.

## What it does not claim

- **It has not been audited by an outside party.** The recursive resolver it builds on is labelled experimental by its authors, and we found and worked around validation errors in it. There may be more.
- **It does not protect unsigned domains.** Most domains are not signed. For those, random ports, random query IDs and random letter case make forging answers harder, not impossible. Somebody on the network path can still do it.
- **It encrypts only what you set up.** Devices that use DNS over TLS have an encrypted connection to Binnacle, and those that use DNS over HTTPS have one to the proxy in front. Everything else can be read on the network: plain DNS on port 53, what that proxy passes on, and all of Binnacle's questions to name servers.
- **It does not tell clients apart securely.** The list of allowed networks looks at the source address, which can be forged over UDP and changes behind NAT or a proxy. For DNS over HTTPS, it is whatever the trusted proxy says.
- **It does not protect the HTTP listener.** `/metrics` has no authentication. Keep it off untrusted networks.
- **It does not withstand a large flood.** The limits protect the process, not your network connection, and queries are dropped when it is overloaded.
- **It does not check blocklists.** Their authors decide what is blocked, and could block names you need.
- **Blocking is not a security boundary.** A device can use another DNS server, or connect to an address without asking for a name.
- **It does not protect devices with public addresses from DNS rebinding.** Binnacle cannot tell that a public IPv6 address belongs to a device in your home.
- **It is not safe as a public resolver.** Do not expose it to the internet.
