# Reference

What the binary accepts, limits and reports today. For how to use it, start with the [README](../README.md).

## Flags

`--flag value` and `--flag=value` both work.

| Flag | Meaning |
| --- | --- |
| `--allow-client NET` | Answer clients in this network, or at this one address. Repeatable. Replaces the default list. |
| `--root-hints FILE` | Testing: zone file with the addresses of the root servers to start from |
| `--trust-anchor FILE` | Testing: DNSKEY records to trust instead of the built-in root keys |
| `--upstream-port PORT` | Testing: port of every authoritative server. Needs both flags above. |
| `--allow-nameserver-net NET` | Testing: ask name servers in this normally refused network. Repeatable. Needs `--root-hints` and `--trust-anchor`. |
| `-h`, `--help` | Print the usage |
| `-V`, `--version` | Print the version |

A hidden flag, `--worker-threads N`, exists for benchmarks.

Clients allowed by default: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `::1/128`, `fc00::/7` and `fe80::/10`.

A misspelled environment variable is ignored without a message. The log shows at startup which addresses are in use.

Exit codes: 0 after SIGTERM or Ctrl-C, 1 if it cannot start or keep running, 2 for a wrong flag or variable.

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

`/metrics` itself explains each one. Three to watch:

- `binnacle_requests_rejected_total{reason="client_not_allowed"}` grows if one of your devices is not in an allowed network.
- `binnacle_resolutions_shed_over_share_total` grows if one client, or a forwarder, has used up its share of lookups.
- `binnacle_query_failures_total{reason="dnssec_bogus"}` grows if answers fail validation. A sudden jump for all names points to intercepted DNS.
