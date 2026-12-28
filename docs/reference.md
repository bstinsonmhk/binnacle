# Reference

What the binary accepts, limits and reports today. For how to use it, start with the [README](../README.md).

## Flags

`--flag value` and `--flag=value` both work.

| Flag | Meaning |
| --- | --- |
| `--allow-client NET` | Answer clients in this network, or at this one address. Repeatable. Replaces the default list. |
| `--state-dir DIR` | Keep the last good copy of each blocklist here. Default: none, so lists are in memory only. |
| `--blocklist [FORMAT=]URL` | Block the names in this list. Repeatable. See [Blocking](#blocking). |
| `--allow NAME` | Never block this name. Repeatable. `*.example.com` stands for `example.com` and everything under it. |
| `--block-response FORM` | `null` (default) or `nxdomain` |
| `--block-ttl SECONDS` | How long clients may keep the answer for a blocked name. Default: 2 |
| `--blocklist-refresh TIME` | Time between downloads, such as `90s`, `30m`, `24h` or `7d`. Default: `24h` |
| `--blocklist-timeout TIME` | Longest time for one download. Default: `5m` |
| `--blocklist-max-bytes N` | Largest list to accept. Default: 67,108,864 (64 MiB) |
| `--blocklist-max-names N` | Most names to accept in one list. Default: 2,000,000 |
| `--blocklist-min-percent N` | Refuse a new version with less than this share of the names in use. 0 accepts any. Default: 50 |
| `--allow-http-blocklists` | Permit lists from `http://`. Whoever can change the traffic on the way then decides what is blocked. |
| `--allow-blocklist-net NET` | Permit list servers in this network although it is not public. Repeatable. |
| `--root-hints FILE` | Testing: zone file with the addresses of the root servers to start from |
| `--trust-anchor FILE` | Testing: DNSKEY records to trust instead of the built-in root keys |
| `--upstream-port PORT` | Testing: port of every authoritative server. Needs both flags above. |
| `--allow-nameserver-net NET` | Testing: ask name servers in this normally refused network. Repeatable. Needs `--root-hints` and `--trust-anchor`. |
| `-h`, `--help` | Print the usage |
| `-V`, `--version` | Print the version |

A hidden flag, `--worker-threads N`, exists for benchmarks.

Clients allowed by default: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `::1/128`, `fc00::/7` and `fe80::/10`.

Three environment variables do the same as flags. `BINNACLE_BLOCKLISTS` and `BINNACLE_ALLOW` hold any number of entries, separated by spaces or commas, and add to those of the flags. (Write a comma inside a URL as `%2C`.) `BINNACLE_STATE_DIR` counts only if `--state-dir` is not given.

A misspelled environment variable is ignored without a message. The log shows at startup which addresses are in use.

Exit codes: 0 after SIGTERM or Ctrl-C, 1 if it cannot start or keep running, 2 for a wrong flag or variable.

## Blocking

Nothing is blocked unless you name a list:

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

Without a prefix, the kind of most lines decides. Lines that make no sense are skipped and counted. So are single words such as `com`, hosts entries with a real address, and rules in the syntax of browser ad blockers (`||ads.example.com^`).

**An allow always wins**, whatever the lists say. It is exact unless it begins with `*.`.

**The answer for a blocked name** is `0.0.0.0` for A, `::` for AAAA and "no such record" for other types, or NXDOMAIN for all if you choose that. It carries the extended error 15 (Blocked). It is never marked as validated (AD) or authoritative (AA), and the CD bit makes no difference.

A device or forwarder that validates DNSSEC itself rejects these answers if the zone is signed. The name stays blocked. But if a hosts file lists the top of a signed zone, such as `example.com`, such a client cannot check `www.example.com` either, because the keys of the zone are blocked too. Allow the name if that hurts.

**Downloads:**

- Lists are fetched at the start and then on schedule, varied by up to a tenth. Two at a time.
- If a download fails, the last good copy stays in use, and the next attempt follows after 10 seconds, then 20, up to an hour. If the content is refused (too large, too small, no names), the next attempt is at the usual time.
- With a state directory, the copy survives a restart and is loaded before the first query is answered. Without one, or before the first download, the log warns that the names of the list are not blocked.
- If a list really has shrunk by half, restart once with `--blocklist-min-percent 0`.
- List servers are looked up with Binnacle's own resolver, past the blocklists. Their certificates are checked against Mozilla's list, which is built in.
- Private and other special addresses are refused unless `--allow-blocklist-net` names them. Redirects from a public server to a private one, and from `https` to `http`, are never followed. At most five redirects are.
- A URL shows up in logs and metrics. Do not use one that contains a secret.

The files are in `blocklists` below the state directory. A file for a list that you no longer use stays there and can be deleted.

**Memory:** a name takes its own length plus about 8 bytes, and nothing is shared between lists. Real lists come to about 28 bytes a name, so a million names take about 28 MB. During a refresh, the old names, the new names and the downloaded text are in memory together.

## Limits

They are constants in the code. None can be configured yet. "One client" means one IPv4 address, or one IPv6 `/64` network.

| Limit | Value | Beyond it |
| --- | --- | --- |
| Lookups in progress | 256, and 64 for one client | SERVFAIL |
| Clients waiting for a lookup | 4,096 | SERVFAIL |
| Time for one lookup | 5 seconds | SERVFAIL |
| Queries to name servers for one lookup | 128 | SERVFAIL |
| Records in one reply from a name server | 500 | SERVFAIL |
| Signed zones above one name | 10 | SERVFAIL |
| Aliases (CNAME) in a chain | 12 | SERVFAIL |
| UDP queries being answered | 4,096, and 512 for one client | dropped |
| TCP connections for DNS | 128, and 16 for one client | closed |
| Idle time on a TCP connection | 10 seconds | closed |
| HTTP connections | 64, and 16 for one client | closed |
| Size of a UDP response | 1,232 bytes, or less if the client says so | truncated; the client asks again over TCP |

Clients that ask the same question at the same time share one lookup. It counts for the client that started it.

## Cache

| What | Value |
| --- | --- |
| Memory budget | 32 MiB, by estimate. Allow about 55 MB in the worst case. |
| Largest answer that is kept | 64 KiB, by estimate |
| Longest time an answer is kept | 1 day |
| Longest time "does not exist" is kept | 15 minutes |
| Data that failed validation | 10 seconds |
| Failed lookups | 5 seconds, doubling to 30 seconds if the name keeps failing |

Otherwise answers are kept for as long as their TTL says. Remembered failures have 2 MiB of their own. Hickory's internal caches come on top. They are limited by number of entries, not by bytes.

Using expired answers and refreshing answers early are implemented but switched off.

## What is not answered

| Query | Response |
| --- | --- |
| From a client that is not allowed | REFUSED on UDP; on TCP the connection is closed |
| Without the "recursion desired" bit | REFUSED |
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
| `binnacle_tcp_connections_rejected_total` | counter | `reason` |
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
| `binnacle_blocked_queries_total` | counter | `list`: the URL of the first list that has the name |
| `binnacle_allowed_queries_total` | counter | |
| `binnacle_blocklist_names`, `binnacle_blocklist_bytes` | gauge | `list` |
| `binnacle_blocklist_rejected_entries` | gauge | `list` |
| `binnacle_blocklist_age_seconds` | gauge | `list`. Missing if there is no copy. |
| `binnacle_blocklist_fetches_total` | counter | `list`, `result`: `updated`, `not_modified`, `failed`, `refused` |
| `binnacle_blocklist_last_fetch_success` | gauge | `list` |

A query for an allowed name has the outcome `answered` or `cached`, like any other.

`/metrics` itself explains each one. Some to watch:

- `binnacle_blocklist_names` at 0 means that a list has never been loaded, and `binnacle_blocklist_age_seconds` far above the refresh time that it cannot be refreshed.
- `binnacle_requests_rejected_total{reason="client_not_allowed"}` grows if one of your devices is not in an allowed network.
- `binnacle_resolutions_shed_over_share_total` grows if one client, or a forwarder, has used up its share of lookups.
- `binnacle_query_failures_total{reason="dnssec_bogus"}` grows if answers fail validation. A sudden jump for all names points to intercepted DNS.
