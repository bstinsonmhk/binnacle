# Reference

What the binary accepts, limits and reports today. For how to use it, start with the [README](../README.md).

## Flags

`--flag value` and `--flag=value` both work.

| Flag | Meaning |
| --- | --- |
| `--allow-client NET` | Answer clients in this network, or at this one address. Repeatable. Replaces the default list. |
| `--state-dir DIR` | Keep the last good copy of each blocklist and of the [seed file](seed.md) here, and the [query log](#query-log) if it is on. Created if missing. Default: none, so lists are in memory only. |
| `--seed FILE` | Read local names, blocklists, allows and a few settings from this YAML file, and again whenever it changes. See [Seed file](seed.md). |
| `--check-seed FILE` | Report everything that is wrong with such a file, and exit: 0 if it is good, 2 if not |
| `--blocklist [FORMAT=]URL` | Block the names in this list. Repeatable. See [Blocking](#blocking). |
| `--allow NAME` | Never block this name. Repeatable. `*.example.com` stands for `example.com` and everything under it. |
| `--block-response FORM` | `null` (default) or `nxdomain` |
| `--block-ttl SECONDS` | How long clients may keep the answer for a blocked name. Default: 2 |
| `--blocklist-refresh TIME` | Time between downloads, such as `90s`, `30m`, `24h` or `7d`. Default: `24h` |
| `--blocklist-timeout TIME` | Longest time for one download, without waiting for other lists. Default: `5m` |
| `--blocklist-max-bytes N` | Largest list to accept. Default: 67,108,864 (64 MiB) |
| `--blocklist-max-names N` | Most names to accept in one list. Default: 2,000,000 |
| `--blocklist-min-percent N` | Refuse a new version with less than this share of the names in use, until it has come three times in a row. 0 accepts any. Default: 50 |
| `--allow-http-blocklists` | Permit lists from `http://`. Whoever can change the traffic on the way then decides what is blocked. |
| `--allow-blocklist-net NET` | Permit list servers in this network although it is not public. Repeatable. |
| `--instance-name NAME` | What to call this instance in the query log and in events. Default: the host name. |
| `--query-log` | Keep a log of all queries in the state directory. Off by default. Without a state directory, the server does not start. |
| `--query-log-days N` | Delete queries from the log after N days. Default 30, at most 65,535. |
| `--query-log-max-mib N` | Largest size of the log on disk. Default 1024, at least 16. |
| `--query-events` | Print one JSON object per query on stdout. Off by default. |
| `--anonymise-clients` | Shorten client addresses in the log and in events to their network: `/24` for IPv4, `/48` for IPv6 |
| `--serve-stale SECONDS` | How long after it expires an answer may still be used if there is no fresh one. 0 never does. Default: 86400, one day. See [Expired answers](#expired-answers). |
| `--prefetch` | Look up a name again when it is asked for shortly before its answer expires. Off by default. See [Refreshing early](#refreshing-early). |
| `--cache-max-mib N`, `--cache-min-ttl SECONDS`, `--cache-max-ttl SECONDS`, `--cache-max-negative-ttl SECONDS`, `--cache-max-failure-ttl SECONDS` | How much the cache holds, and for how long. See [Cache](#cache). |
| `--root-hints FILE` | Testing: zone file with the addresses of the root servers to start from |
| `--trust-anchor FILE` | Testing: DNSKEY records to trust instead of the built-in root keys |
| `--upstream-port PORT` | Testing: port of every authoritative server. Needs both flags above. |
| `--allow-nameserver-net NET` | Testing: ask name servers in this normally refused network. Repeatable. Needs `--root-hints` and `--trust-anchor`. |
| `-h`, `--help` | Print the usage |
| `-V`, `--version` | Print the version |

A hidden flag, `--worker-threads N`, exists for benchmarks.

Clients allowed by default: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `::1/128`, `fc00::/7` and `fe80::/10`.

These environment variables do the same as flags. `BINNACLE_BLOCKLISTS` and `BINNACLE_ALLOW` hold any number of entries, separated by spaces or commas, and add to those of the flags. (Write a comma inside a URL as `%2C`.) `BINNACLE_SEED`, `BINNACLE_STATE_DIR`, `BINNACLE_INSTANCE_NAME`, `BINNACLE_SERVE_STALE` and those for the [cache](#cache) count only if their flag is not given. `BINNACLE_QUERY_LOG` and `BINNACLE_PREFETCH` are `true` or `false`, and `--query-log` and `--prefetch` win.

`BINNACLE_DNS_LISTEN`, `BINNACLE_HTTP_LISTEN` and those for [DNS over TLS](#dns-over-tls) and [DNS over HTTPS](#dns-over-https) have no flag. The [README](../README.md#settings) lists them.

**The [seed file](seed.md) comes last.** Its blocklists and allowed names add to those of flags and variables. A single setting in it counts only if neither a flag nor a variable gives it. The log shows which values are in use and where each comes from. [More](seed.md#together-with-flags-and-variables)

A misspelled environment variable is ignored without a message. The log shows at startup which addresses are in use.

Exit codes: 0 after SIGTERM or Ctrl-C, 1 if it cannot start or keep running, 2 for a wrong flag or variable. A broken seed file does not stop the server: see [If the file is broken](seed.md#if-the-file-is-broken).

## DNS over TLS

Clients can ask over an encrypted connection ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)). It is off unless you name a certificate.

| Variable | Meaning |
| --- | --- |
| `BINNACLE_DOT_CERT` | File with the certificate in PEM form, followed by the certificates that vouch for it, if there are any |
| `BINNACLE_DOT_KEY` | File with its private key in PEM form, without a password |
| `BINNACLE_DOT_LISTEN` | Comma-separated `ip:port` list. Default: `0.0.0.0:853` |

The two files are what a Kubernetes Secret of the type `kubernetes.io/tls` holds as `tls.crt` and `tls.key`.

- **A certificate that cannot be used turns off DNS over TLS, and nothing else.** That happens if a file is missing or damaged, or if the key does not belong to the certificate. Plain DNS goes on and port 853 stays closed. The log has an error that says why, and the metric `binnacle_dot_up` is 0. Set an alert on that: `/readyz` does not report it, because Kubernetes would then stop sending plain DNS too.
- **Devices may then use plain DNS without telling you.** Those in an automatic mode do, such as Android's "Automatic" for Private DNS. Those that are set to the name of your server report an error instead.
- **Wrong settings still stop the start:** only one of the two files is named, or the port is in use.
- **Binnacle does not check the name in the certificate or whether it has expired.** Clients do.
- **The files are read once, at the start.** After you renew or correct the certificate, restart Binnacle.
- **Answers are the same as on port 53.** The same clients are allowed, and names go through the same local zones, lists and cache.
- **The query log and events show these queries as `dot`,** with the address of the client.
- **TLS 1.2 and 1.3 work.** Older versions are refused.
- **A client that comes back can skip most of the handshake.** It gets a ticket for that, which is good for at most 12 hours and ends when Binnacle restarts. Queries are accepted only after the handshake, so nobody can record one and send it again.
- A client may say that it speaks `dot` (ALPN), or say nothing. One that only offers something else is refused.
- A client can send many queries at once on one connection. It gets the answers in the same order.

## DNS over HTTPS

Binnacle answers DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)) behind a proxy such as Traefik, which does the HTTPS. Binnacle itself speaks plain HTTP here. It is off unless you set both variables.

| Variable | Meaning |
| --- | --- |
| `BINNACLE_DOH_LISTEN` | Comma-separated `ip:port` list |
| `BINNACLE_DOH_TRUSTED_PROXIES` | Comma-separated addresses or networks of the proxies, such as `10.42.0.7` or `10.42.0.0/24` |

**Only the trusted proxies can connect.** A connection from any other address is closed before anything is read.

**The proxy says who the client is,** in the header `X-Forwarded-For`. Binnacle uses the last address in it, because that is the one that the proxy itself added. A client can send such a header too, but what it writes ends up before that address and is ignored. The list of allowed clients, the limits and the query log all go by the client's address.

- **Everybody in a trusted network can pretend to be any client.** In Kubernetes, the range of all pods is such a network. Choose a smaller one if you can, or let a NetworkPolicy permit only the proxy.
- **The proxy has to see the real address of the client.** A Kubernetes Service with `externalTrafficPolicy: Cluster` can replace it with the address of a node. Use `Local` for the Service of the proxy.
- **If there is a second proxy in front of yours,** all clients look like that one, because only the last address counts.
- **This port has nothing but `/dns-query`.** Metrics and health stay on their own port.
- **The query log and events show these queries as `doh`.**

**The proxy can use HTTP/1.1, or HTTP/2 without TLS ("h2c"), on the same port.** What the clients use does not depend on it. HTTP/1.1 needs no setting. But each query then occupies a connection until it is answered, and there can be 256. If you have many clients, choose h2c: with it, one connection carries up to 100 queries at once. For Traefik, that is the scheme `h2c` instead of `http`:

- In a configuration file, in the address of the server: `url: h2c://10.42.0.9:8053`. Tried with Traefik 3.6.7 on a single machine.
- In Kubernetes, as an annotation on the Service of Binnacle: `traefik.ingress.kubernetes.io/service.serversscheme: h2c`. This is from Traefik's documentation. **Not tried.**

Clients send the message with POST, or with GET in the parameter `dns`. An answer from DNS always has the status 200, also if it is an error such as REFUSED for a client that is not allowed. It has `Cache-Control: no-store`, so that the query log sees every query. The other answers of HTTP:

| Status | Reason |
| --- | --- |
| 400 | No DNS query in the request, or the proxy did not name the client |
| 404, 405 | Another path, or a method other than GET, HEAD and POST |
| 408 | The message did not arrive within 10 seconds |
| 413, 415 | Longer than 65,535 bytes, or a content type other than `application/dns-message` |
| 429 | Too many queries at once, of this client or of all |
| 503 | Binnacle is shutting down |

## Blocking

Nothing is blocked unless you name a list, here or in the [seed file](seed.md):

```sh
binnacle-dns --state-dir /var/lib/binnacle \
  --blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts \
  --allow s.example.com --allow '*.example.org'
```

**What a listed name stands for** depends on the format of the list:

| Format | A line | Blocks | Choose it with |
| --- | --- | --- | --- |
| Hosts file | `0.0.0.0 ads.example.com` | that name only | `hosts=URL` |
| List of domains | `ads.example.com` or `*.ads.example.com` | that name and everything under it | `domains=URL` |

Without a prefix, the kind of most lines decides. Lines that make no sense are skipped and counted. So are single words such as `com` or `*.com`, hosts entries with a real address, and rules in the syntax of browser ad blockers (`||ads.example.com^`).

**This does not protect against a careless or hostile list.** Only single words are skipped. Binnacle does not know which longer names are shared by many owners, so a list of domains with `co.uk` or `github.io` in it blocks everything below them.

**An allow always wins**, whatever the lists say. It is exact unless it begins with `*.`.

**The answer for a blocked name** is `0.0.0.0` for A, `::` for AAAA and "no such record" for other types, or NXDOMAIN for all if you choose that. Careful with NXDOMAIN if another resolver or forwarder asks Binnacle: it may take it to mean that nothing exists below the name either (RFC 8020). If a hosts file lists `example.com`, `www.example.com` can then fail too. It carries the extended error 15 (Blocked). It is never marked as validated (AD) or authoritative (AA), and the CD bit makes no difference.

**DS and DNSKEY queries are not blocked,** whatever the list and its format. They get the real answer, because a device or forwarder that validates DNSSEC itself needs the keys of `example.com` to check `www.example.com`, even if a hosts file lists `example.com` alone. Metrics, the query log and events treat them like queries for a name on no list. So such a query can still reach the name servers of a blocked domain.

A device or forwarder that validates DNSSEC itself rejects these answers if the zone is signed. The name stays blocked.

**Downloads:**

- Lists are fetched at the start and then on schedule, varied by up to a tenth. All of them are asked at once, but only two at a time are taken into memory. The rest wait, and that does not count towards `--blocklist-timeout`.
- A server has 30 seconds to respond and 30 more to begin with the list. From then on, at least 160 KiB have to arrive every 10 seconds until the list is complete. Otherwise the download has failed.
- If a download fails, the last good copy stays in use, and the next attempt follows after 10 seconds, then 20, up to an hour. If the content is refused (too large, too small, no names), the next attempt is at the usual time.
- With a state directory, the copy survives a restart and is loaded before the first query is answered. Without one, or before the first download, the log warns that the names of the list are not blocked.
- **A version with less than half the names is refused at first.** It is accepted when the server has sent it on three refreshes in a row, or versions that similar to each other. Failed downloads in between do not matter. A restart starts the count again. To accept it at once, restart with `--blocklist-min-percent 0`, or stop Binnacle, delete the saved copy and start it again. The first line of each saved copy has the URL.
- **A version with more than twice the names is accepted,** with a warning in the log and in `binnacle_blocklist_doublings_total`. It may be an attack on the list's server. If names are blocked that should not be, allow them or remove the list.
- Reading a list may take 30 seconds, on top of `--blocklist-timeout`. Otherwise it is refused.
- If a copy cannot be saved, the list is in use all the same, and the next refresh downloads it in full and tries again.
- List servers are looked up with Binnacle's own resolver, past the blocklists. Their certificates are checked against Mozilla's list, which is built in.
- Private and other special addresses are refused unless `--allow-blocklist-net` names them. Redirects from a public server to a private one, and from `https` to `http`, are never followed. At most five redirects are. "Private" goes by the address alone: a device in your network with a global IPv6 address counts as public, and so does your own address on the internet. A list server can redirect Binnacle to those, but it does not see the answer, and only a list of names can come of it.

**The label of a list** stands for its URL in logs, metrics, the query log and events, because a URL can contain a token. It is the server and the first 8 digits of a SHA-256 hash of the rest, such as `https://raw.githubusercontent.com#cd5109f9`. At the start, the log says which label belongs to the first list, the second and so on. To compute one:

```sh
printf %s '/StevenBlack/hosts/master/hosts' | sha256sum | cut -c1-8
```

Include the query (`?...`) if there is one.

**The label does not keep a short secret.** Whoever sees it and knows what such URLs look like can try every short token until the hash fits. A token in a URL has to be long and random. The server's name is not hidden at all. The full URL is in the saved copies, which only the user that runs Binnacle can read, and in the flags, which anyone who can list processes sees.

The saved copies are in `blocklists` below the state directory. A file for a list that you no longer use stays there and can be deleted.

**Memory:** a name takes its own length plus about 8 bytes, and nothing is shared between lists. Real lists come to about 28 bytes a name, so a million names take about 28 MB. During a refresh, the old names, the new names and the downloaded text are in memory together.

## Local names

Local names come from the [seed file](seed.md), which describes the format and the rules. Such an answer has the AA bit and never the AD bit.

**What a client that validates DNSSEC itself sees.** Binnacle does not sign local answers.

| Local zone | What such a client does |
| --- | --- |
| `home.arpa`, or below it | Accepts the answers. The public zone is unsigned on purpose, so that local names work ([RFC 8375](https://www.rfc-editor.org/rfc/rfc8375)). |
| A name that does not exist publicly, such as `lan` or `internal` | Rejects them. The root zone is signed and proves that there is no such name. |
| Your own domain, if its public zone is signed | Rejects them, because the signatures are missing. This includes "no such name" in lockdown. |
| Your own domain, if its public zone is unsigned | Accepts them |

Most devices do not validate and trust the resolver, so they accept all of these. With a signed domain, either delegate the local part publicly without a DS record (such as `home.example.com`), or use `home.arpa`.

DS and DNSKEY queries for names in a local zone get the public answer, except in lockdown. A DS query for the zone's own name always does, because that record belongs to the zone above.

### Names that are never looked up

Public DNS knows nothing about these names. Some are reserved, and others, such as `lan`, are only common at home. A question would only tell strangers what is in use at home, so Binnacle answers it itself, also without a seed file:

| Name, and everything under it | Answer |
| --- | --- |
| `localhost` | `127.0.0.1` and `::1` |
| `home.arpa`, `internal`, `lan`, `home`, `corp`, `intranet`, `private`, `localdomain`, `local`, `onion` | No such name |
| Reverse lookups for private addresses: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` | No such name |
| Reverse lookups for loopback, link-local and other special addresses: `0.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `255.255.255.255`, `::`, `::1`, `fe80::/10` | `localhost` for `127.0.0.1` and `::1`, otherwise no such name |

- **Your own names win.** A zone or record in the seed file is used first, for example `nas.home.arpa`. What is not in the file does not exist.
- **Blocklists are not asked** about these names.
- **One question still goes out:** DS for exactly one of these zones, such as `home.arpa` itself. A client that validates needs the answer of the zone above, and it contains no name from your home.
- **`test`, `invalid` and `example` are looked up,** although they are reserved too (RFC 6761). They are for tests and documentation, so they do not tell what is in use at home. For `test`, a zone with `lockdown: true` in the seed file stops it.
- **A domain of your own that is not in this list** is looked up. If you never registered it, make it a zone with `lockdown: true` in the seed file.
- If a public name is an alias for one of these names, the resolver still looks for the target publicly. Whoever wrote the alias knows that name already.

## Private addresses in public answers

**An answer from public DNS that contains a private address is refused.** Otherwise the owner of a web page could let the page's own name lead to a device in your home, and the browser of anybody who opens the page would let it talk to that device ("DNS rebinding").

- **These addresses count:** `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `255.255.255.255`, `::/96`, `64:ff9b:1::/48`, `fc00::/7`, `fe80::/10` and `fec0::/10`, and the IPv4 ones also when they are written as IPv6 addresses (`::ffff:0:0/96`, `64:ff9b::/96`). They count in A and AAAA records and as hints in HTTPS and SVCB records.
- **One is enough,** even if there are public addresses in the same answer.
- **The client hears "no such record",** with the extended error 15 (Blocked), for as long as `--block-ttl` says.
- **Exceptions** are in the [seed file](seed.md#private-addresses-in-public-answers). They take effect without a restart. There is no switch for all names.
- **To find out which names were refused,** look at the [query log](#query-log), at events, or at debug messages. The normal log only warns that it happened, once an hour at most, because it never says what was asked for. `binnacle_private_answers_refused_total` counts them.

**It does not protect devices with public addresses.** Most devices with IPv6 have one, and Binnacle cannot know that it belongs to your home. A firewall that blocks connections from outside does not help here, because the browser is inside. Devices should ask for a password.

## Limits

They are constants in the code. None of these can be configured yet. "One client" means one IPv4 address, or one IPv6 `/64` network.

| Limit | Value | Beyond it |
| --- | --- | --- |
| Lookups in progress | 256, and 64 for one client | SERVFAIL |
| Clients waiting for a lookup | 4,096 | SERVFAIL |
| Time for one lookup | 5 seconds | SERVFAIL |
| Queries to name servers for one lookup | 128 | SERVFAIL |
| Records in one reply from a name server | 500 | SERVFAIL |
| Size of one reply from a name server | 256 KiB in memory, by estimate (see below) | SERVFAIL |
| Addresses of a name server that has to be looked up, for each of IPv4 and IPv6 | 8 | as if it had none; asking for the name itself still gives all of them |
| Signed zones above one name | 10 | SERVFAIL |
| Aliases (CNAME) in a chain | 12 | SERVFAIL |
| UDP queries being answered | 4,096, and 512 for one client | dropped |
| TCP connections for DNS | 128, and 16 for one client | closed |
| Connections for DNS over TLS, counted apart from those | 128, and 8 for one client | closed |
| Time for a TLS handshake | 5 seconds | closed |
| Connections from proxies for DNS over HTTPS | 256 | closed |
| Queries at once on one of those, in HTTP/2 | 100 | refused; the proxy opens another connection or waits |
| Queries over HTTPS being answered | 1,024, and 64 for one client | status 429 |
| Time for a message over HTTPS to arrive | 10 seconds | status 408 |
| Time without a byte on a connection from a proxy | 120 seconds | closed |
| Time to send the next query, or to take an answer, over TCP or TLS | 10 seconds | closed |
| HTTP connections | 64, and 16 for one client | closed |
| Size of a UDP response | 1,232 bytes, or less if the client says so | truncated; the client asks again over TCP |

Clients that ask the same question at the same time share one lookup. It counts for the client that started it.

The size of a reply is what its records take in memory, not on the wire. For records made of very many tiny strings that is up to about 24 times as much. So a TXT record with thousands of one-letter strings can be refused, even if it is valid. Ordinary records stay far below the limit.

**How long a first lookup takes:** at most 5 round trips to name servers, one after another, for a signed name three zones deep with nothing in the cache. So if a name server takes 50 ms to answer, that is about a quarter of a second. This is not the number of queries: many are sent side by side, so 5 round trips take about 12 queries in total. Each zone further down adds one round trip and about 3 queries. A slow or silent name server adds to this.

A zone with more than 13 name servers still resolves, but looking it up can take a few more queries. Of the addresses that come with a list of name servers, the first 64 are used.

A name server is treated differently from an ordinary name. If a name server's address has to be looked up on its own and the name has more than 8 addresses of a type, that name server is skipped, as if it had none. In the rare case where every name server of a zone has to be looked up and each has more than 8 addresses, the zone fails to resolve. The name itself can still be looked up and returns all its addresses; the limit applies only when the name is being used as a name server.

## Cache

Answers are kept for as long as their TTL says, within these limits. Times are in seconds. Each flag has a variable with the same name, such as `BINNACLE_CACHE_MAX_TTL`, which counts only if the flag is not given.

| Setting | Default | Range | Why this default |
| --- | --- | --- | --- |
| `--cache-max-mib` | 32 MiB | 1 to 65,536 | Room for about 20,000 ordinary answers. In a simulation of a home with 100,000 queries a day, more room gained nothing. A quarter of it lost 2 points of hit rate. |
| `--cache-min-ttl` | 0 | 0 to 300 | Does what the owner of a name asked for. Short TTLs often mean that an address is about to move, so more than five minutes is refused. Unbound has the same default. |
| `--cache-max-ttl` | 86400, one day | 1 to 604,800 | A wrong answer that its owner has corrected is gone after a day. Unbound and PowerDNS have the same default, BIND a week. |
| `--cache-max-negative-ttl` | 900, 15 minutes | 0 to 86,400 | For "does not exist". A home notices the wait more than the extra lookups. See [Names that do not exist](#names-that-do-not-exist). Unbound and PowerDNS allow an hour, BIND three. |
| `--cache-max-failure-ttl` | 30 | 1 to 300 | Longest pause before a name that keeps failing is tried again. The first is 5 seconds (or this, if it is less), and each is twice the one before. |
| `--serve-stale` | 86400, one day | 0 or more | See [Expired answers](#expired-answers) |
| `--prefetch` | off | | See [Refreshing early](#refreshing-early) |

These are fixed:

| What | Value |
| --- | --- |
| Largest answer that is kept | 64 KiB, by estimate |
| "Does not exist" without an SOA record, which would say for how long | 5 seconds |
| Data that failed validation | 10 seconds |
| TTL of an expired answer | at most 30 seconds, as RFC 8767 recommends |
| Memory for remembered failures | 2 MiB |

- **The minimum does not apply to "does not exist",** only to answers.
- **An answer with a TTL of 0 is not kept.** Clients that ask at the same time share one lookup, but the next one starts another. If one of your names is asked for all the time and has such a TTL, `--cache-min-ttl 1` limits that to one lookup a second.
- **The TTL that clients see counts down** and is at least 1 while an answer is fresh, unless it was 0 from the start.
- **If the cache is full,** answers that are asked for often stay, and a name that was asked for once makes room. The TTL plays no part in that.

**Memory:** the budget covers the answers, by estimate, and is never exceeded. Because freed memory is not always returned, allow twice the budget: with 32 MiB and hostile answers, the process grew by up to 59 MiB. The resolver's own caches come on top. They hold a fixed number of replies: many small ones and, apart from those, a few large ones. In our tests with hostile name servers and up to 240 lookups in progress, from one client or from several, the whole process took at most about 260 MiB with the default budget and no blocklists. That is a measurement on x86-64, not a proven limit: if every cache were full of the largest entries that it accepts, all at once, it would be about 900 MiB by our arithmetic.

### Names that do not exist

**If a name is found missing, that is remembered for up to 15 minutes.** The same goes for a name that exists but has no record of the type asked for.

For example, you open `wiki.example.com` before its public DNS record exists, and create the record a minute later. Until 15 minutes after the first lookup, Binnacle can still answer that there is no such name. After that it asks again and finds the record. If you create the record before anybody asks for it, there is no wait.

- **A zone's own shorter limit wins.** It is the smaller of the TTL of the zone's SOA record and the last number in that record. With 300 there, the wait is at most 5 minutes. A longer one is cut to 15 minutes.
- **To change it,** use `--cache-max-negative-ttl SECONDS` or `BINNACLE_CACHE_MAX_NEGATIVE_TTL`. A lower value means a shorter wait and more lookups of missing names. With 0, nothing of this kind is remembered.
- **To end the wait now,** restart Binnacle. That empties the whole cache.

### Expired answers

If name servers cannot be reached, an answer that has expired is often better than none. So Binnacle keeps answers for a day after they expire (`--serve-stale`), and works like this:

- **A fresh lookup always comes first.** The old answer is used only if the lookup fails or takes more than 1.8 seconds. A slow lookup goes on, and its result is used from then on.
- After a failure, the old answer is given at once, until the next attempt 5 to 30 seconds later (`--cache-max-failure-ttl`).
- The old answer has a TTL of at most 30 seconds. It is not marked as validated (no AD bit), and clients that use EDNS are told that it is stale (extended error 3).
- **It never replaces an answer that fails validation.** That is SERVFAIL, and the old answer is dropped.

What to know about it:

- **It can keep an old answer in use.** Somebody who can block a domain's name servers can stretch an answer up to the limit, although its owner has changed it. A lower limit shortens that, and 0 turns it off.
- It does not help if only the DNSSEC keys of a domain cannot be fetched. Nothing can be validated then, so the answer is SERVFAIL.
- Only names that were asked for before can be answered. Old answers are in memory, so a restart loses them, and a full cache can drop them sooner.

### Refreshing early

With `--prefetch`, a name that is asked for in the last tenth of its answer's life is looked up again in the background, so that the next client does not wait. It applies to answers that were good for at least 60 seconds. It is skipped after a recent failure and while 64 lookups are in progress. It costs more queries to name servers.

## Query log

With `--query-log`, every query is stored in `query-log.sqlite3` in the state directory. Read it with any SQLite tool, also while the server runs:

```sh
sqlite3 -readonly query-log.sqlite3 \
  "SELECT time, client, name, outcome FROM query_log ORDER BY id DESC LIMIT 20"
```

**Use the view `query_log`.** The tables behind it may change.

| Column | Content |
| --- | --- |
| `id` | Sorts by time of arrival. Only unique within this file. |
| `event_id`, `instance` | The id is unique among all instances, and the same as `event.id` in the JSON events |
| `time` | Arrival, in UTC, to the millisecond |
| `client`, `protocol` | Address; `udp`, `tcp`, `dot` (DNS over TLS) or `doh` (DNS over HTTPS) |
| `name`, `type` | What was asked. Odd bytes in names are escaped as `\DDD`. If that makes a name longer than 255 characters, its first labels are left out and it begins with `(cut)`. No host name is that long. |
| `rcode` | `NOERROR`, `NXDOMAIN`, `SERVFAIL`, ... |
| `outcome` | `answered`, `blocked` (by a blocklist; or, if `cache` is not NULL, because of a [private address](#private-addresses-in-public-answers)), `allowed` (an allow rule matched, then answered; `cache` says from where), `cached`, `failed` |
| `list`, `allow` | [Label](#blocking) of the first blocklist that has the name, and the allow rule that matched, or NULL. An allowed name can have both, so look at `outcome` to see what was blocked. |
| `cache` | `hit`, `stale`, `miss`, `remembered_failure`, or NULL if the cache was not asked |
| `dnssec` | `secure`, `insecure`, `bogus`, `unchecked` |
| `total_ms`, `upstream_ms` | Time to answer, and the part spent resolving |
| `failure` | Why it failed, with the words of `binnacle_query_failures_total` |

Requests that are refused without a lookup are not in the log, only in `binnacle_requests_rejected_total`.

**DNS never waits for the log.** Queries are written in batches, at the latest after 5 seconds. If the disk cannot keep up, up to 8,192 queries wait in memory, and those beyond that are missing from the log and counted in `binnacle_query_log_dropped_total`.

**What can be lost.** A crash loses the last 5 seconds. A power failure usually loses the last half minute, but does not damage the file. The alternative is to force every batch to the disk, which is slower and wears out flash storage.

**Limits.** The oldest queries are deleted once they are older than the retention, up to an hour late, or once the log is too large. The size includes SQLite's extra files, and the file does shrink if you lower the limit. The limit also holds if somebody asks faster than old queries can be deleted. New ones then go missing, and are counted in `binnacle_query_log_dropped_total`. The same happens if the log is full and another program reads it for a long time. The files can then exceed the limit by a few megabytes until that is done.

**How much fits.** A query takes about 90 bytes if its name is in the log already, 240 if the name is new, and at most about 820. So 1 GiB holds at least 1.2 million queries, and usually about ten times as many. A device that asks for new names as fast as it can still pushes out everything older within minutes.

**What is deleted** is overwritten in the database. The last few megabytes can remain in the `-wal` file for a while, and an SSD may keep old copies that no program can reach. Copies you made are yours to delete.

**If the clock leaps** more than a day away from when the log was last used, in either direction, nothing is deleted for its age during the next 24 hours. So a machine that starts with a clock far in the future keeps its log, if the time is corrected within a day and Binnacle is not restarted meanwhile. The same delay applies after the server was off for more than a day. After that, queries dated more than a day in the future are deleted too: they were stored while the clock was wrong. The size limit always applies.

| Problem | What happens |
| --- | --- |
| The directory cannot be written, or the disk is full | One error in the log, `binnacle_query_log_up` is 0, and it is tried again, at least every 30 seconds |
| The file is damaged | It is renamed to `query-log.sqlite3.corrupt`, replacing an earlier one, and a new log starts. The renamed file is deleted after the retention time, or earlier if both together exceed the size limit. |
| The file is from a newer version, or not a query log | One error in the log. It is left alone, and there is no log until you move it away. |
| The file is deleted while the server runs | A new one starts within about 10 seconds. If the `-wal` or `-shm` file beside it is deleted, other programs may miss queries, or fail to open the log, for about as long. Then everything is there again, but a program that had the log open all the time has to open it again. |

**Going back to an older version.** Version 0.5.0 changed the format, to tell `dot` and `doh` from `tcp`. It converts an older log at its first start and keeps everything in it. Versions up to 0.4.0 cannot read the log after that. They answer DNS as usual, but keep no log until you move `query-log.sqlite3` and the files beside it that begin with the same name away. Then they start a new one. If you may want to go back with your log, copy it before the update.

The directory must be on a local file system: SQLite's write-ahead log does not work over NFS or SMB. `--anonymise-clients` applies to new queries. It does not change what is already stored. If you turn the log off, the file stays as it is until you delete it.

## JSON events

With `--query-events`, stdout gets one line of JSON per query. Messages about the server itself go to stderr. The field names follow the [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs), version 8.11, and `binnacle` holds what it has no name for. Fields may be added, but these stay:

| Field | Content |
| --- | --- |
| `@timestamp` | Arrival, in UTC, to the millisecond |
| `event.id` | Unique among all instances |
| `event.kind`, `event.category`, `event.action` | Always `event`, `["network"]`, `dns_query` |
| `event.type` | `["protocol"]`, or `["protocol", "denied"]` if blocked |
| `event.outcome` | `failure` if the outcome is `failed`, otherwise `success` |
| `event.duration` | Time to answer, in nanoseconds |
| `service.name`, `service.node.name` | `binnacle`, and the instance name |
| `client.ip` | |
| `network.protocol`, `network.transport` | Always `dns`; `udp` or `tcp`. DNS over TLS and over HTTPS are `tcp` here, because the schema means the transport layer. |
| `dns.type` | Always `answer` |
| `dns.question.name`, `dns.question.type`, `dns.question.class` | Odd bytes in names are escaped as `\DDD` |
| `dns.response_code` | |
| `binnacle.protocol` | `udp`, `tcp`, `dot` or `doh`, as in the query log |
| `binnacle.outcome`, `binnacle.dnssec` | As in the query log |
| `binnacle.list`, `binnacle.allow`, `binnacle.cache`, `binnacle.failure` | As in the query log. Left out if they do not apply. |
| `binnacle.upstream_duration` | Time spent resolving, in nanoseconds. Left out if nothing was resolved. |
| `ecs.version` | `8.11.0` |

If nobody reads stdout fast enough, events are dropped and counted. DNS does not wait.

**Binnacle does not limit how much it prints.** One device can cause thousands of events a second, up to about 2 KB each. If stdout ends up in a file, as with Docker's default log driver, limit and rotate that file (`--log-opt max-size=10m --log-opt max-file=3`). Kubernetes rotates container logs by itself.

## What is not answered

| Query | Response |
| --- | --- |
| From a client that is not allowed | REFUSED on UDP; on TCP the connection is closed, with or without TLS; over HTTPS, REFUSED with the status 200 |
| Without the "recursion desired" bit | REFUSED, except for [local names](#local-names). If a local alias leads to a public name, the answer is the alias alone. |
| Zone transfers and other meta types, or a class other than IN | REFUSED |
| ANY | One placeholder record, as [RFC 8482](https://www.rfc-editor.org/rfc/rfc8482) suggests |

If the client uses EDNS, as most do, failures and most refusals carry a code that says why ([Extended DNS Errors](https://www.rfc-editor.org/rfc/rfc8914)). Recent versions of `dig` show it as `EDE`.

## Metrics

Every DNS request that is read is counted once: in `binnacle_queries_total` if it was looked up, or in `binnacle_requests_rejected_total` if not.

| Metric | Type | Labels |
| --- | --- | --- |
| `binnacle_queries_total` | counter | `type`, `rcode`, `outcome` |
| `binnacle_query_failures_total` | counter | `reason` |
| `binnacle_requests_rejected_total` | counter | `reason` |
| `binnacle_tcp_connections_rejected_total` | counter | `reason`. Includes DNS over TLS and over HTTPS, where `client_not_allowed` is an address that is not a trusted proxy. |
| `binnacle_dot_up` | gauge | 1 if [DNS over TLS](#dns-over-tls) is served, 0 if its certificate cannot be used. Missing if it is not set up. |
| `binnacle_query_duration_seconds` | histogram | `outcome` |
| `binnacle_upstream_duration_seconds` | histogram | |
| `binnacle_cache_lookups_total` | counter | `result`: `hit`, `stale`, `miss`, `remembered_failure` |
| `binnacle_cache_entries`, `binnacle_cache_bytes` | gauge | |
| `binnacle_cache_evictions_total` | counter | |
| `binnacle_cache_prefetches_total` | counter | |
| `binnacle_cache_remembered_failures_total` | counter | |
| `binnacle_resolutions_in_flight` | gauge | |
| `binnacle_resolutions_coalesced_total` | counter | |
| `binnacle_resolutions_shed_total` | counter | |
| `binnacle_resolutions_shed_over_share_total` | counter | |
| `binnacle_resolution_deadline_timeouts_total` | counter | |
| `binnacle_resolution_limits_reached_total` | counter | |
| `binnacle_resolution_second_attempts_total` | counter | |
| `binnacle_upstream_queries_total` | counter | |
| `binnacle_upstream_timeouts_total` | counter | |
| `binnacle_upstream_refusals_total` | counter | |
| `binnacle_upstream_servers_skipped_total` | counter | |
| `binnacle_blocked_queries_total` | counter | `list`: the [label](#blocking) of the first list that has the name |
| `binnacle_allowed_queries_total` | counter | |
| `binnacle_private_answers_refused_total` | counter | |
| `binnacle_blocklist_names`, `binnacle_blocklist_bytes` | gauge | `list` |
| `binnacle_blocklist_rejected_entries` | gauge | `list` |
| `binnacle_blocklist_age_seconds` | gauge | `list`. Missing if there is no copy. |
| `binnacle_blocklist_doublings_total` | counter | `list` |
| `binnacle_blocklist_fetches_total` | counter | `list`, `result`: `updated`, `not_modified`, `failed`, `refused` |
| `binnacle_blocklist_last_fetch_success` | gauge | `list` |
| `binnacle_seed_info` | gauge, always 1 | `version` of the format, `hash` of the content in use. Missing if no file could be loaded. |
| `binnacle_seed_loads_total` | counter | `result`: `loaded`, `rejected` |
| `binnacle_seed_last_load_success` | gauge | |
| `binnacle_seed_restart_needed` | gauge | |
| `binnacle_query_log_up` | gauge | |
| `binnacle_query_log_rows_written_total` | counter | |
| `binnacle_query_log_dropped_total` | counter | |
| `binnacle_query_log_write_errors_total` | counter | |
| `binnacle_query_log_batch_duration_seconds` | histogram | |
| `binnacle_query_log_size_bytes` | gauge | |
| `binnacle_query_log_oldest_row_age_seconds` | gauge | |
| `binnacle_query_log_pruned_rows_total` | counter | `reason`: `age`, `size` |
| `binnacle_query_events_written_total` | counter | |
| `binnacle_query_events_dropped_total` | counter | |
| `binnacle_query_events_write_errors_total` | counter | |

A query for an allowed name has the outcome `answered` or `cached`, like any other. The query log and events call it `allowed`. The metrics of the query log, of events and of the seed file exist only while those are turned on.

`/metrics` itself explains each one. Some to watch:

- `binnacle_blocklist_names` at 0 means that a list has never been loaded, and `binnacle_blocklist_age_seconds` far above the refresh time that it cannot be refreshed.
- `binnacle_requests_rejected_total{reason="client_not_allowed"}` grows if one of your devices is not in an allowed network.
- `binnacle_resolutions_shed_over_share_total` grows if one client, or a forwarder, has used up its share of lookups.
- `binnacle_cache_lookups_total{result="stale"}` grows if expired answers are in use because name servers fail or are slow. For all names at once, check the internet connection.
- `binnacle_private_answers_refused_total` grows if public names lead to [private addresses](#private-addresses-in-public-answers). If one of your services stopped working, it may need an exception.
- `binnacle_query_failures_total{reason="dnssec_bogus"}` grows if answers fail validation. A sudden jump for all names points to intercepted DNS.
- `binnacle_seed_last_load_success` is 0 if the seed file as it is now is not in use, because something is wrong with it.
- `binnacle_query_log_up` is 0 if the query log does not work, for example because the disk is full.
