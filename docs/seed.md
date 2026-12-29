# Seed file

The seed file holds your local names, blocklists, allowed names and a few settings. It is YAML, and it is meant to be kept in Git.

```sh
binnacle-dns --state-dir /var/lib/binnacle --seed /etc/binnacle/seed.yaml
```

`BINNACLE_SEED` does the same as `--seed`. Without either there is no seed file. Check a file before you commit it. This lists everything that is wrong and exits with 2, or with 0 if the file is good:

```sh
binnacle-dns --check-seed seed.yaml
```

## Example

```yaml
version: 1

zones:
  - name: home.arpa
    lockdown: true
    note: Names inside the house
    records:
      - {name: nas.home.arpa, type: A, value: 192.168.1.10, note: Synology}
      - {name: nas.home.arpa, type: AAAA, value: ["fd00:1::10", "fd00:1::11"]}
      - {name: files.home.arpa, type: CNAME, value: nas.home.arpa}
      - {name: "*.apps.home.arpa", type: A, value: 192.168.1.20, ttl: 300}
      - {name: media.home.arpa, type: A, value: 192.168.1.10, ptr: false}
      - {name: home.arpa, type: TXT, value: "any text"}
      - name: _smb._tcp.home.arpa
        type: SRV
        value: {target: nas.home.arpa, port: 445}

reverse:
  - {network: "2001:db8:1::/48", note: Prefix from the provider}

allow:
  - {name: s.example.com, note: Needed by the TV app}
  - {name: "*.example.org"}

private_answers:
  - {name: "*.home.example.com", note: "Public names, address of Traefik"}

blocklists:
  - {url: "https://lists.example/hosts", format: hosts, note: Ads}

blocking: {response: null-address, ttl: 2}
resolver: {serve_stale: 24h, prefetch: false}
```

## Keys

Only `version` is required. Every entry of a list can have a `note` of up to 1,000 characters.

| Key | Meaning |
| --- | --- |
| `version` | Version of the format: `1` |
| `zones` | Local zones, see below |
| `reverse` | More networks whose addresses get names, see [Reverse lookups](#reverse-lookups). `network` is at least `/8` for IPv4 and `/32` for IPv6. |
| `allow` | Names that are never blocked. `name` is one name, or `*.example.org` for that name and everything under it. |
| `private_answers` | Public names that may lead to private addresses, written like those under `allow`. See [Private addresses in public answers](#private-addresses-in-public-answers). |
| `blocklists` | `url`, and `format`: `auto` (default), `hosts` or `domains`. See [Blocking](reference.md#blocking). |
| `blocking` | `response`: `null-address` (default) or `nxdomain`. `ttl`: seconds, default 2. |
| `resolver` | `mode`: `recursive`, the only one so far. `serve_stale`: a time such as `90m` or `24h` (default), at most `30d`; `0s` turns it off. `prefetch`: default `false`. **A change needs a restart.** |

| Key of a zone | Meaning |
| --- | --- |
| `name` | The zone. At least two parts, unless it [exists only at home](#zones-that-exist-only-at-home), such as `lan`. |
| `lockdown` | `true`: names that are not listed do not exist. Default: `false`. Has no effect in domains that are [never looked up](reference.md#names-that-are-never-looked-up), such as `home.arpa` and `lan`: there it is always on. |
| `whole_names` | `true`: a listed name is local for every type. `false`: only for the types in the file. Default: `true` for zones that [exist only at home](#zones-that-exist-only-at-home), otherwise `false`. Lockdown includes `true`, so this has no effect either where lockdown is always on. |
| `ttl` | Seconds, for records without their own and for "does not exist". Default: 60 |
| `records` | The records |

| Key of a record | Meaning |
| --- | --- |
| `name` | The full name, such as `nas.home.arpa`. Just `nas` is an error. |
| `type` | `A`, `AAAA`, `CNAME`, `TXT`, `SRV` or `PTR` |
| `value` | One value or a list of up to 100. For SRV: `target`, `port`, and `priority` and `weight`, which default to 0. |
| `ttl` | Seconds, 0 to 86400. Default: that of the zone |
| `ptr` | `false`: no reverse lookup for this address. Only for A and AAAA. Default: `true` |

`forward` is reserved for a later version. Using it is an error.

## Rules

- **One entry holds all values of one name and type.** A second entry for the same name and type is an error.
- **Unknown keys, repeated keys and empty values are errors.** Switches are `true` or `false`; `yes` is an error.
- **One error rejects the whole file.** Messages have the form `FILE:LINE: message`. Up to 100 are shown.
- Anchors, aliases and tags of YAML are not supported, nor are several documents in one file. The file can have 1 MiB, both as you wrote it and in its canonical form, with one line for each key, which can be longer. `reverse` and `blocklists` can have 100 entries each.
- A record belongs to the zone with the longest matching name. In any other it is an error.
- A CNAME has one value and is the only record of its name. It cannot stand at the name of the zone. At most 12 local ones can follow each other.
- NS and MX records are not supported. The SOA record is generated.
- Upper and lower case do not matter, but answers keep the case of the file. International names are possible.

## What is answered

A name that is in no zone is looked up publicly, as always. For a name in a zone:

| Question | `whole_names: false`: default if the zone can exist publicly | `whole_names: true`: default if it exists only at home | `lockdown: true` |
| --- | --- | --- | --- |
| Name and type are in the file | local | local | local |
| Name is in the file, but not with this type | **looked up publicly** | no such record | no such record |
| Name is not in the file | looked up publicly | looked up publicly | no such name |

**Zones in `home.arpa`, `lan` and most other domains that [exist only at home](#zones-that-exist-only-at-home) always behave as in the last column,** whatever the file says, because names there are [never looked up](reference.md#names-that-are-never-looked-up).

If public DNS says that a name does not exist, but it is in the file with another type, the answer is "no such record".

**In a zone that also exists publicly, IPv6 can bypass a local address.** Example: `cloud.example.com` has a public A and a public AAAA record. The file has only an A record for it, with an address in your network. A device then gets your A record and the public AAAA record. If it prefers IPv6, it does not use your local address. A local AAAA record avoids that.

**Public HTTPS records can do the same, for IPv4 too.** Browsers ask for this type as well, and the answer can contain addresses. A seed file cannot have such records, so local A and AAAA records do not help. `whole_names: true` for the zone does. **It is the safe choice whenever a name has to lead to your local address.**

**Blocklists and local names:** a local answer is never blocked, and neither is what a local alias leads to. The types of a name that come from public DNS are blocked as usual.

**Aliases:** a CNAME can lead to a public name, which is then looked up and validated as usual. The combined answer has no AD bit, because the alias is not signed, and is not kept in the cache. In the other direction, a public alias that leads to one of your local names gets the public address of that name, never the local one.

**DNSSEC:** local answers are not signed. A device that validates by itself can reject them. `home.arpa` always works. See [what such a client sees](reference.md#local-names).

### Zones that exist only at home

In these domains, and everything under them, nobody has a public name. So nothing in them is ever [looked up publicly](reference.md#names-that-are-never-looked-up), except in `test`:

| Domain | Why |
| --- | --- |
| `home.arpa` | Made for homes ([RFC 8375](https://www.rfc-editor.org/rfc/rfc8375)). **Use this one if you can choose.** |
| `internal` | Reserved by ICANN for private use |
| `lan` | Not reserved, but the default of many routers |
| `home` | ICANN does not give it away, because so many networks use it |
| `corp` | as `home` |
| `intranet` | Not reserved, but common in private networks (RFC 6762, appendix G) |
| `private` | as `intranet` |
| `localdomain` | Not reserved, but the default of some systems |
| `local` | Belongs to multicast DNS (RFC 6762). Most devices ask for such names by multicast and never ask Binnacle. If one does, it gets what is in the file. Better use another domain. |
| `test` | Reserved for tests (RFC 6761). Names that are not in the file are looked up. |

Example: the zone `lan` has only an A record for `nas.lan`. If a device asks for AAAA, the answer is "no such record". If it asks for a mistyped `nsa.lan`, the answer is "no such name". Public name servers learn about neither, and both work without the internet.

- **`lockdown` and `whole_names` change nothing there.** These zones are always in lockdown. `--check-seed` and the log say so for each zone, and warn about `whole_names: false`.
- **`test` is different:** `whole_names` is `true` by default, so listed names are local for every type. `whole_names: false` and `lockdown: true` work as in a public zone, and `--check-seed` and the log warn about the first. Subdomains of `localhost` can be zones too, and are always in lockdown.
- The reverse zones of private networks also exist only at home. They are always in lockdown, see [Reverse lookups](#reverse-lookups). A reverse zone of a public network that you list under `zones` is treated like any public zone.
- A domain of your own that you never registered, such as `myhouse.example`, is not recognised. Set `whole_names` or `lockdown` yourself.
- `--check-seed` and the log say for each zone which rule applies, and why:

  ```text
  home.arpa, lan: names that are not listed do not exist, because nothing in this domain is ever looked up publicly, whatever "lockdown" and "whole_names" say
  example.com: only the listed types of a name are local, the default for zones that can also exist publicly
  ```

### Wildcards

`*.apps.home.arpa` stands for every name under `apps.home.arpa` that is not in the file, also several levels deep. It does not stand for `apps.home.arpa` itself. If the file has `x.db.apps.home.arpa`, then `db.apps.home.arpa` exists, and the wildcard does not apply to it or to anything under it (RFC 4592).

**"Not in the file" includes names that exist publicly.** With an A record for `*.example.com`, the public address of `www.example.com` is hidden. Types that the wildcard does not have are still public, so TXT records for `_acme-challenge`, which certificates need, keep working. With `whole_names: true` or `lockdown: true` they do not. `--check-seed` and the log warn about such wildcards. To keep a public name, do not use a wildcard above it.

### Private addresses in public answers

If a public name leads to an address like `192.168.1.10`, Binnacle refuses the answer. The [reference](reference.md#private-addresses-in-public-answers) says why, and which addresses count. The names of your local zones are not affected, because their records are not public.

**Example: public names for an ingress controller at home.** The public DNS of your domain has one record for all your services, `*.home.example.com A 192.168.1.20`. That is the address of Traefik, or another ingress controller, in your network. Without an exception, `grafana.home.example.com` and all the others stop working. This line in the seed file is all it takes:

```yaml
version: 1
private_answers: [{name: "*.home.example.com", note: Traefik}]
```

It covers `home.example.com` and every name under it. It takes effect without a restart. Only do this for a domain of your own: whoever controls it can reach devices in your network through the browsers in it.

**The alternative is a local zone.** List `*.home.example.com` there with the same address. Then the address is not looked up at all, and the names also work without the internet.

What to know about exceptions:

- **The name that a device asks for counts,** not the names that an alias leads to. If `www.example.net` is an alias for `nas.home.example.com`, both need an exception.
- A local alias leads to a public name, so that public name needs the exception.
- An entry under `allow` is only about blocklists. It is not an exception here.
- Services that answer with addresses from `127.0.0.0/8` need one too, for example lists of spam senders that a mail server asks: `*.zen.spamhaus.org`.
- `*.com` is an error, like a zone `com`.

### Reverse lookups

Binnacle answers reverse lookups for private networks itself: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, and those under `reverse`. An address in them that is not in the file has no name. Such questions are never sent out. (Nor are those for [some other networks](reference.md#names-that-are-never-looked-up). To get names for one of them, such as `100.64.0.0/10`, which Tailscale uses, add it to `reverse`.)

- Every A and AAAA record in these networks gives its address a name. If several names have the same address, a lookup returns all of them. Leave one out with `ptr: false`. More than 100 names for one address are an error, unless you write a PTR record for it by hand.
- To write a name by hand, add a PTR record. It replaces the generated ones for that address:

  ```yaml
  zones:
    - name: 1.168.192.in-addr.arpa
      records:
        - {name: 1.1.168.192.in-addr.arpa, type: PTR, value: router.home.arpa}
  ```

- These zones are always in lockdown. For a network whose size does not match the parts of such names, such as `/25`, exactly that network is covered.

## Together with flags and variables

- **Blocklists and allows add up.** A list that is given twice counts once, with the format of the flag.
- **For a single setting, a flag wins, then a variable, then the file, then the default.** `BINNACLE_PREFETCH=false` counts as given.
- The log shows at the start and after each change which values are in use and where each comes from.
- Everything else stays a flag, such as addresses, clients, the state directory and the limits for downloads. So a seed file cannot permit lists from `http://` or from private servers.

## Changes

Binnacle reads the file every 2 seconds and uses a change when two readings in a row agree. A restart is needed only for `resolver`. The log says so then, and `binnacle_seed_restart_needed` is 1.

- **All changes take effect together.** Each query is answered from the old file or the new one, never from a mix.
- **Kubernetes:** mount the whole volume, not a single file with `subPath`, which is never updated. Kubernetes itself takes [one to two minutes](install.md#the-seed-file) to deliver a changed `ConfigMap`.
- **For a plain file, write a new one and rename it over the old one.** Many editors do that. If a program writes the file slowly and stops at the end of a line for more than 2 seconds, the part that is there can be a valid file with records missing. The log shows how many entries of each kind there are and how many there were before.
- **If you replace a blocklist, the old one keeps blocking until the new one has been downloaded.** If that never works, the old one blocks until the next restart. One warning in the log names the old list, and `binnacle_blocklist_names` shows both: the old list with its names, the new one with 0. After a restart, only the new list is used, so nothing is blocked by either until it can be downloaded. If you remove a list without adding another, it is gone at once.

### If the file is broken

- **While running:** nothing changes. The log says what is wrong, once, and `binnacle_seed_last_load_success` is 0. The server stays ready.
- **At the start:** the last good copy from the state directory is used, `seed/last-good.yaml`. A file is copied there when two readings in a row agree, so about 2 seconds after the start or a change.
- **At the start, without such a copy:** the server starts with its flags and variables alone, so without local names, and says so in the log. It does not stop, because Kubernetes would restart it again and again.

In both cases it goes on as soon as the file is corrected.

## Versions

- **`version: 1`** stays valid: a file that is accepted now is accepted by every later release that reads version 1, and means the same. The only exception is a fix for a security problem, and the release notes will name it.
- **The list of domains that [exist only at home](#zones-that-exist-only-at-home) is part of version 1.** Adding or removing one would change what existing files mean, so it needs a new number.
- New keys can be added without a new version number. Update Binnacle before you use them.
- A new number means that something was removed or has another meaning. A release reads the current version and the one before.

**The hash** in the log, in `--check-seed` and in the metric `binnacle_seed_info` identifies the content. It does not change with comments, order or layout, but it does with notes. It is also the serial number of the zones, so that number does not always grow.

## Security

- **Whoever can change this file decides what every name means at home** and can turn off blocking. Protect the repository like the server.
- The address of a blocklist can contain a secret token. It is not in messages or metrics, but it is in the file and its copy. Only the user that runs Binnacle can read the copy.
- The hash covers everything in the file. Somebody who can read the metrics can check whether a guess of the whole file is right.
