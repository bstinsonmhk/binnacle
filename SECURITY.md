# Security

## Reporting a vulnerability

Please report it privately through GitHub: open the [new advisory form](https://github.com/bstinsonmhk/binnacle/security/advisories/new), or choose **Report a vulnerability** on the repository's Security tab. Do not open a public issue.

GitHub offers this form only on public repositories where the maintainer has turned it on. If you do not see it, open an issue that says only that you want to report a security problem, without any details, and wait for a reply.

Useful to include: the commit, how Binnacle was started, the query or packets that show the problem, and what an attacker gains. This is a small project. There is no promised response time and no reward.

## Supported versions

There is no release yet. Only the latest commit on the default branch is supported, and fixes go there.

## In scope

- Bogus or forged data that is served as an answer, or marked as validated.
- Ways to put wrong data into the cache.
- Clients that are answered although they are not in the list of allowed networks.
- Packets, from clients or name servers, that crash the server, stop it from answering, or make it use far more memory, processor time or upstream queries than the [documented limits](docs/reference.md#limits) suggest.
- Use of the server to amplify attacks on others.
- Client addresses or query names in the default log or in the metrics.
- The container image, the build, and the GitHub Actions workflows.

A vulnerability in a dependency is in scope if it affects Binnacle. If it is in [Hickory DNS](https://github.com/hickory-dns/hickory-dns) itself, please report it there too.

Not in scope: features on the roadmap that do not exist yet, attacks that need control of the machine, and set-ups that switch protections off, such as `--allow-client 0.0.0.0/0` or your own `--root-hints` and `--trust-anchor`.

## What Binnacle claims today

- DNSSEC validation is always on. The server refuses to start without it. Data that fails validation gets SERVFAIL, unless the client sets the CD bit to say that it checks for itself.
- By default only loopback, private, shared and link-local addresses are answered.
- Work is limited per query, per client and in total.
- By default, neither the log nor the metrics say who asked for what.
- The Rust code of this project contains no `unsafe`. Its dependencies do.

## What it does not claim

- **It has not been audited by an outside party.** The recursive resolver it builds on is labelled experimental by its authors, and we found and worked around validation errors in it. There may be more.
- **It does not protect unsigned domains.** Most domains are not signed. For those, random ports, random query IDs and random letter case make forging answers harder, not impossible. Somebody on the network path can still do it.
- **It does not encrypt anything.** Queries to and from Binnacle can be read on the network.
- **It does not tell clients apart securely.** The list of allowed networks looks at the source address, which can be forged over UDP and changes behind NAT or a proxy.
- **It does not protect the HTTP listener.** `/metrics` has no authentication. Keep it off untrusted networks.
- **It does not withstand a large flood.** The limits protect the process, not your network connection, and queries are dropped when it is overloaded.
- **It does not filter private addresses out of public answers** ("DNS rebinding" protection).
- **It is not safe as a public resolver.** Do not expose it to the internet.
