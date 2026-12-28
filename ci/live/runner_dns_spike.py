#!/usr/bin/env python3
"""Measures whether this machine can do iterative DNS resolution, and for how long.

The live comparison needs two resolvers to talk to the root, TLD and other name
servers over UDP and TCP port 53. Another project saw UDP on a hosted runner die
after a few hundred lookups. This prints numbers instead of guesses.

    runner_dns_spike.py --unbound 127.0.0.1:5301

Phases:
  1. 40 names, then 400 more, resolved iteratively and validated by Unbound.
  2. 200 queries straight to the root servers over TCP.
  3. 3,000 queries straight to the root servers over UDP, at 20 per second.
  4. If UDP died: does TCP still work, and when does UDP recover?
  5. 20 more names through Unbound.

The names are the top-level domains, which are real, numerous and spread over
many operators. The lines starting with SPIKE are the result. Exit codes: 0 the
live suite can run here, 1 it cannot, 75 the measurement itself failed.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import random
import re
import statistics
import sys
import time
from pathlib import Path

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.zonefile

BUCKET = 250
# This many failures in a row counts as "died", not as ordinary packet loss.
DEAD_AFTER = 25


def top_level_domains(path: Path) -> list[str]:
    """Every single-label entry of Debian's copy of the public suffix list."""
    found = set()
    for line in path.read_text("utf-8").splitlines():
        if "END ICANN DOMAINS" in line:
            break
        if re.fullmatch(r"[^\s/.*!]+", line):
            found.add(dns.name.from_unicode(line + ".").to_text())
    return sorted(found)


def root_servers(path: Path) -> list[str]:
    text = path.read_text("ascii")
    return [
        rdata.address
        for rrset in dns.zonefile.read_rrsets(text, rdclass=None)
        if rrset.rdtype == dns.rdatatype.A
        for rdata in rrset
    ]


class Sample:
    """One query's outcome. `error` is empty if any response arrived."""

    def __init__(self, ms: float, error: str = "", rcode: str = "", answers: int = 0) -> None:
        self.ms, self.error, self.rcode, self.answers = ms, error, rcode, answers


def send(query, server: str, port: int, tcp: bool, timeout: float) -> Sample:
    started = time.monotonic()
    ask = dns.query.tcp if tcp else dns.query.udp
    try:
        response = ask(query, server, port=port, timeout=timeout)
    except (dns.exception.DNSException, OSError, EOFError) as error:
        return Sample((time.monotonic() - started) * 1000, type(error).__name__)
    ms = (time.monotonic() - started) * 1000
    return Sample(ms, "", dns.rcode.to_text(response.rcode()), len(response.answer))


def summary(samples: list[Sample]) -> str:
    good = sorted(s.ms for s in samples if not s.error)
    errors = {s.error for s in samples if s.error}
    text = f"answered={len(good)}/{len(samples)}"
    if good:
        text += f" median_ms={statistics.median(good):.0f} p95_ms={good[int(len(good) * 0.95)]:.0f}"
        text += f" max_ms={good[-1]:.0f}"
    return text + (f" errors={','.join(sorted(errors))}" if errors else "")


def died_at(samples: list[Sample]) -> int | None:
    """The 1-based number of the first query in a long run of failures."""
    streak = 0
    for index, sample in enumerate(samples):
        streak = streak + 1 if sample.error else 0
        if streak == DEAD_AFTER:
            return index - DEAD_AFTER + 2
    return None


def udp_counters() -> dict[str, int]:
    """This machine's UDP datagram counts since boot (containers not included)."""
    lines = [x.split()[1:] for x in Path("/proc/net/snmp").read_text().splitlines() if x.startswith("Udp:")]
    return dict(zip(lines[0], map(int, lines[1])))


def through_unbound(names: list[str], address: tuple[str, int], label: str) -> list[Sample]:
    """Resolves the SOA of each name; four at a time, like a busy test suite."""

    def resolve(name: str) -> Sample:
        query = dns.message.make_query(name, "SOA", use_edns=0, payload=1232, want_dnssec=True)
        sample = send(query, *address, tcp=False, timeout=15)
        if sample.rcode == "SERVFAIL":
            sample.error = "SERVFAIL"
        return sample

    before = udp_counters()["OutDatagrams"]
    started = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        samples = list(pool.map(resolve, names))
    sent = udp_counters()["OutDatagrams"] - before
    seconds = time.monotonic() - started
    print(
        f"SPIKE {label}: {summary(samples)} died_at={died_at(samples) or 'never'} "
        f"seconds={seconds:.0f} udp_datagrams_sent={sent}",
        flush=True,
    )
    for name, sample in zip(names, samples):
        if sample.error:
            print(f"  {sample.error}: {name} SOA after {sample.ms:.0f} ms")
    return samples


def straight_to_roots(
    names: list[str], roots: list[str], tcp: bool, rate: float, label: str
) -> list[Sample]:
    """DS queries to the root servers, evenly spaced. Stops soon after dying."""
    samples: list[Sample] = []
    futures = []
    no_ds = set()

    def query_for(index: int):
        query = dns.message.make_query(names[index % len(names)], "DS", use_edns=0, payload=1232)
        query.flags &= ~dns.flags.RD
        return query

    with concurrent.futures.ThreadPoolExecutor(64) as pool:
        start = time.monotonic()
        for index in range(len(names)):
            time.sleep(max(0.0, start + index / rate - time.monotonic()))
            server = roots[index % len(roots)]
            futures.append(pool.submit(send, query_for(index), server, 53, tcp, 3.0))
            if len(futures) % BUCKET == 0:
                samples = [f.result() for f in futures]
                print(f"SPIKE {label} {len(samples) - BUCKET + 1}-{len(samples)}: {summary(samples[-BUCKET:])}", flush=True)
                if died_at(samples) and all(s.error for s in samples[-DEAD_AFTER:]):
                    print(f"  stopping: the last {DEAD_AFTER} queries all failed")
                    break
        samples = [f.result() for f in futures]
    for name, sample in zip(names, samples):
        if sample.rcode == "NOERROR" and not sample.answers:
            no_ds.add(name)
    print(f"SPIKE {label} total: {summary(samples)} died_at={died_at(samples) or 'never'}", flush=True)
    if no_ds:
        shown = " ".join(sorted(no_ds)[:40])
        print(f"  unsigned TLDs (no DS), candidates for the name table: {shown}")
    return samples


def wait_for_recovery(root: str, limit: int = 300) -> str:
    started = time.monotonic()
    while (waited := time.monotonic() - started) < limit:
        query = dns.message.make_query("com.", "NS")
        query.flags &= ~dns.flags.RD
        if not send(query, root, 53, tcp=False, timeout=3).error:
            return f"after {waited:.0f} s"
        time.sleep(10)
    return f"not within {limit} s"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--unbound", required=True, metavar="ADDRESS:PORT")
    parser.add_argument("--tlds", type=Path, default=Path("/usr/share/publicsuffix/public_suffix_list.dat"))
    parser.add_argument("--hints", type=Path, default=Path("/usr/share/dns/root.hints"))
    parser.add_argument("--udp-queries", type=int, default=3000)
    args = parser.parse_args()
    host, port = args.unbound.rsplit(":", 1)
    unbound = (host, int(port))
    names, roots = top_level_domains(args.tlds), root_servers(args.hints)
    if len(names) < 500 or len(roots) != 13:
        print(f"SPIKE ANSWER: unknown; {len(names)} TLDs and {len(roots)} root servers were read")
        return 75
    random.Random(38696).shuffle(names)
    print(f"{len(names)} top-level domains, {len(roots)} root servers")

    few = through_unbound(names[:40], unbound, "iterative first-40")
    many = through_unbound(names[40:440], unbound, "iterative next-400")
    tcp = straight_to_roots(names[:200], roots, True, 10, "tcp")
    cycle = (names * (args.udp_queries // len(names) + 1))[: args.udp_queries]
    udp = straight_to_roots(cycle, roots, False, 20, "udp")
    death = died_at(udp)
    if death:
        after = straight_to_roots(names[200:220], roots, True, 10, "tcp-after-udp-died")
        print(f"SPIKE recovery: tcp_still_works={not all(s.error for s in after)} udp_recovers={wait_for_recovery(roots[0])}")
    last = through_unbound(names[440:460], unbound, "iterative last-20")

    def share(samples: list[Sample]) -> float:
        return sum(not s.error for s in samples) / len(samples)

    # The suite needs about 100 names at a time on one machine.
    usable = share(few) >= 0.9 and share(many) >= 0.9 and share(tcp) >= 0.9
    print()
    print(
        f"SPIKE ANSWER: iterative_resolution={'yes' if usable else 'NO'} "
        f"iterative_440={share(few + many):.0%} tcp53={share(tcp):.0%} udp53={share(udp):.0%} "
        f"udp_sent={len(udp)} udp_died_at={death or 'never'} iterative_at_end={share(last):.0%}"
    )
    return 0 if usable else 1


if __name__ == "__main__":
    sys.exit(main())
