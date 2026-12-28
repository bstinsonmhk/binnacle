#!/usr/bin/env python3
"""Finds out what stops a hosted runner from sending DNS queries.

First run (52207965983, 2026-12-28, Azure): after about 1,300 datagrams from
Unbound and 3,000 sent straight to the root servers at 20 per second, UDP port 53
went silent. 90 seconds later dig still got nothing from three root servers of
different operators, so it was neither Unbound nor this script. That run could not
say what the limit counts. Each mode here changes one thing, on a machine of its
own:

  new-flows     Root servers, 20 per second, a new source port for each query. The
                same as the first run, without the other phases.
  reused-flows  The same queries at the same rate from 13 sockets. If this survives
                where new-flows dies, the limit counts flows, not datagrams.
  fast          new-flows at 80 per second. If it dies at the same count, the limit
                is a total; if much earlier, a rate; if later, a time.
  iterative     No raw queries. Unbound resolves up to 2,900 names spread over all
                top-level domains. This is what the live comparison does.

When queries stop being answered, a set of probes shows what still works: a new
flow and an old one to root servers, servers that were hardly used before, TCP, UDP
to another port, and the runner's own resolver. Then it waits for recovery.

    runner_dns_spike.py --mode iterative --unbound 127.0.0.1:5301

The lines starting with SPIKE are the result, and the ANSWER line sums it up. Exit
codes: 0 measured, whatever the result; 75 nothing worked from the start.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import random
import re
import selectors
import socket
import statistics
import subprocess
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

HERE = Path(__file__).resolve().parent
TIMEOUT = 3.0
# This many unanswered queries in a row, then confirmed by fresh probes.
SUSPICIOUS = 8
REPORT_EVERY = 500
RECOVERY_LIMIT = 600

# Reached for diagnosis only; nothing in Binnacle uses these.
COM_SERVER = "192.5.6.30"  # a.gtld-servers.net
PUBLIC_RESOLVERS = ("9.9.9.9", "8.8.8.8")
NTP_SERVERS = ("162.159.200.123", "216.239.35.0")  # Cloudflare, Google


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


def question(name: str, kind: str, recurse: bool = False) -> dns.message.Message:
    query = dns.message.make_query(name, kind, use_edns=0, payload=1232)
    if not recurse:
        query.flags &= ~dns.flags.RD
    return query


def datagrams_sent() -> int:
    """DNS queries that left this machine over UDP, from dns-traffic.sh."""
    line = subprocess.run(
        [HERE / "dns-traffic.sh", "count"], check=True, capture_output=True, text=True
    ).stdout
    return int(line.rsplit("total=", 1)[1])


class Sample:
    """One query. `ms` is None while there is no reply."""

    def __init__(self) -> None:
        self.sent = time.monotonic()
        self.ms: float | None = None
        self.done = False


def summary(samples: list[Sample]) -> str:
    good = sorted(s.ms for s in samples if s.ms is not None)
    text = f"answered={len(good)}/{len(samples)}"
    if good:
        text += f" median_ms={statistics.median(good):.0f} p95_ms={good[int(len(good) * 0.95)]:.0f}"
    return text


# --- Probes ------------------------------------------------------------------


def works(ask) -> bool:
    try:
        ask()
        return True
    except (dns.exception.DNSException, OSError, EOFError):
        return False


def ntp(server: str) -> None:
    """A minimal SNTP request: UDP to a port other than 53."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect((server, 123))
        sock.send(b"\x23" + bytes(47))
        sock.recv(512)


class OldFlow:
    """A socket that is opened at the start and then keeps its source port."""

    def __init__(self, server: str) -> None:
        self.server = server
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(TIMEOUT)
        self.sock.connect((server, 53))
        self.touched = time.monotonic()

    def keep_alive(self) -> None:
        """Sends something now and then, or a NAT would forget the flow."""
        if time.monotonic() - self.touched > 10:
            self.touched = time.monotonic()
            works(lambda: self.sock.send(question("com.", "NS").to_wire()))

    def ask(self) -> None:
        query = question("com.", "NS")
        self.sock.send(query.to_wire())
        # Skips late replies to earlier queries.
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            if self.sock.recv(65_535)[:2] == query.id.to_bytes(2, "big"):
                return
        raise TimeoutError


def probe(roots: list[str], old: OldFlow) -> dict[str, bool]:
    """What works right now. Three tries each, so that one lost packet is not a no."""

    def udp(server: str, name: str = "com.", kind: str = "NS", recurse: bool = False):
        return lambda: dns.query.udp(question(name, kind, recurse), server, timeout=TIMEOUT)

    def tcp(server: str):
        return lambda: dns.query.tcp(question("com.", "NS"), server, timeout=TIMEOUT)

    checks = {
        "udp53_root_old_flow": [old.ask] * 3,
        "udp53_root_new_flow": [udp(server) for server in roots[:3]],
        "udp53_com_server": [udp(COM_SERVER)] * 3,
        "udp53_public_resolver": [udp(server, recurse=True) for server in PUBLIC_RESOLVERS],
        "tcp53_root": [tcp(server) for server in roots[:3]],
        "udp123_ntp": [lambda s=server: ntp(s) for server in NTP_SERVERS],
        "runner_resolver": [udp("127.0.0.53", "github.com.", "A", True)] * 2,
    }
    return {name: any(works(attempt) for attempt in attempts) for name, attempts in checks.items()}


def show(results: dict[str, bool]) -> str:
    return " ".join(f"{name}={'ok' if good else 'DEAD'}" for name, good in results.items())


def root_is_dead(roots: list[str]) -> bool:
    """Fresh queries to every root server; all must fail."""
    with concurrent.futures.ThreadPoolExecutor(13) as pool:
        asks = [lambda s=server: dns.query.udp(question("com.", "NS"), s, timeout=TIMEOUT) for server in roots]
        return not any(pool.map(works, asks))


# --- Load --------------------------------------------------------------------


class Result:
    def __init__(self, samples: list[Sample], started: float) -> None:
        self.samples, self.started = samples, started
        self.death: int | None = None

    def look_for_death(self) -> int | None:
        """The index of the first query in an unanswered run at the end, if any."""
        streak, first = 0, None
        for index in range(len(self.samples) - 1, -1, -1):
            sample = self.samples[index]
            if sample.ms is not None:
                break
            if sample.done:
                streak, first = streak + 1, index
        return first if streak >= SUSPICIOUS else None

    def confirm_death(self) -> None:
        """Dates it to the first long unanswered run. A few later queries may have
        got through, for example by reusing the source port of an earlier one."""
        streak = 0
        for index, sample in enumerate(self.samples):
            streak = streak + 1 if sample.done and sample.ms is None else 0
            if streak == SUSPICIOUS:
                self.death = index - SUSPICIOUS + 1
                return


def flood(
    names: list[str], roots: list[str], old: OldFlow, rate: float, limit: int, reuse: bool, label: str
) -> Result:
    """DS queries to the root servers at a steady rate, until they stop answering."""
    selector = selectors.DefaultSelector()
    result = Result([], time.monotonic())
    samples = result.samples
    waiting: dict[tuple[socket.socket, bytes], Sample] = {}
    order: collections.deque = collections.deque()

    def connect(server: str) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        sock.connect((server, 53))
        selector.register(sock, selectors.EVENT_READ)
        return sock

    def finish(sock: socket.socket) -> None:
        if not reuse:
            selector.unregister(sock)
            sock.close()

    shared = [connect(server) for server in roots] if reuse else []

    def step(until: float) -> None:
        """Handles replies and timeouts until the given time."""
        while True:
            now = time.monotonic()
            for event, _ in selector.select(max(0.0, until - now)):
                sock = event.fileobj
                try:
                    wire = sock.recv(65_535)
                except OSError:
                    continue
                if sample := waiting.pop((sock, wire[:2]), None):
                    sample.ms, sample.done = (time.monotonic() - sample.sent) * 1000, True
                    finish(sock)
            now = time.monotonic()
            while order and now - order[0][1].sent > TIMEOUT:
                key, sample = order.popleft()
                if not sample.done:
                    sample.done = True
                    waiting.pop(key, None)
                    finish(key[0])
            if now >= until:
                return

    for index in range(limit):
        step(result.started + index / rate)
        if index and index % REPORT_EVERY == 0:
            print(f"SPIKE {label} sent={index}: {summary([s for s in samples[-REPORT_EVERY:] if s.done])}", flush=True)
        # Every quarter of a second is often enough.
        if index % max(1, int(rate / 4)) == 0:
            old.keep_alive()
            if result.look_for_death() is not None and root_is_dead(roots):
                result.confirm_death()
                break
        sock = shared[index % len(roots)] if reuse else connect(roots[index % len(roots)])
        query = question(names[index % len(names)], "DS")
        key, sample = (sock, query.id.to_bytes(2, "big")), Sample()
        samples.append(sample)
        waiting[key] = sample
        order.append((key, sample))
        try:
            sock.send(query.to_wire())
        except OSError:
            pass  # Counted as unanswered when it times out.
    step(time.monotonic() + TIMEOUT + 0.1)
    if result.death is None and result.look_for_death() is not None and root_is_dead(roots):
        result.confirm_death()
    return result


def iterate(
    names: list[str], roots: list[str], old: OldFlow, address: tuple[str, int], label: str
) -> Result:
    """Resolves names with Unbound, four at a time, until it gets no answers."""
    result = Result([], time.monotonic())

    def resolve(item: tuple[str, str]) -> Sample:
        sample = Sample()
        query = question(*item, recurse=True)
        query.want_dnssec(True)
        try:
            response = dns.query.udp(query, address[0], port=address[1], timeout=10)
            if response.rcode() != dns.rcode.SERVFAIL:
                sample.ms = (time.monotonic() - sample.sent) * 1000
        except (dns.exception.DNSException, OSError):
            pass
        sample.done = True
        return sample

    work = [(name, "SOA") for name in names] + [(f"nic.{name}", "A") for name in names]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for start in range(0, len(work), 20):
            result.samples += pool.map(resolve, work[start : start + 20])
            done = start + 20
            if done % 200 == 0:
                print(
                    f"SPIKE {label} names={done} datagrams={datagrams_sent()}: {summary(result.samples[-200:])}",
                    flush=True,
                )
            old.keep_alive()
            if result.look_for_death() is not None and root_is_dead(roots):
                result.confirm_death()
                break
    return result


def wait_for_recovery(roots: list[str], old: OldFlow, label: str) -> str:
    """Probes gently until a new flow works again."""
    started = time.monotonic()
    while (waited := time.monotonic() - started) < RECOVERY_LIMIT:
        if works(lambda: dns.query.udp(question("com.", "NS"), roots[int(waited) % 13], timeout=TIMEOUT)):
            print(f"SPIKE {label} after recovery: {show(probe(roots, old))}")
            return f"{waited:.0f}s"
        old.keep_alive()
        time.sleep(10)
    print(f"SPIKE {label} still dead: {show(probe(roots, old))}")
    return f"not_within_{RECOVERY_LIMIT}s"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--mode", required=True, choices=["new-flows", "reused-flows", "fast", "iterative"])
    parser.add_argument("--unbound", metavar="ADDRESS:PORT", help="needed for iterative")
    parser.add_argument("--limit", type=int, default=8000, help="raw queries to send at most")
    parser.add_argument("--tlds", type=Path, default=Path("/usr/share/publicsuffix/public_suffix_list.dat"))
    parser.add_argument("--hints", type=Path, default=Path("/usr/share/dns/root.hints"))
    args = parser.parse_args()
    mode = args.mode
    names, roots = top_level_domains(args.tlds), root_servers(args.hints)
    random.Random(38696).shuffle(names)

    old = OldFlow(roots[1])
    before = probe(roots, old)
    print(f"SPIKE {mode} before: {show(before)}", flush=True)
    if len(names) < 500 or len(roots) != 13 or not before["udp53_root_new_flow"]:
        print(f"SPIKE ANSWER mode={mode} result=unknown: no DNS from the start, or no names to ask for")
        return 75

    first = datagrams_sent()
    if mode == "iterative":
        host, port = args.unbound.rsplit(":", 1)
        result = iterate(names, roots, old, (host, int(port)), mode)
    else:
        rate = 80 if mode == "fast" else 20
        result = flood(names, roots, old, rate, args.limit, mode == "reused-flows", mode)
    seconds = time.monotonic() - result.started
    sent = datagrams_sent() - first

    unit = "names" if mode == "iterative" else "queries"
    good = result.samples[: result.death] if result.death is not None else result.samples
    answer = f"SPIKE ANSWER mode={mode} "
    if result.death is None:
        answer += f"result=no-limit-seen {unit}={len(result.samples)} datagrams={sent} seconds={seconds:.0f}"
    else:
        after = probe(roots, old)
        print(f"SPIKE {mode} after: {show(after)}", flush=True)
        at = result.samples[result.death].sent - result.started
        recovery = wait_for_recovery(roots, old, mode)
        # Datagrams include what was sent in vain before the silence was noticed.
        answer += (
            f"result=CUT-OFF after_{unit}={result.death} after_seconds={at:.0f} "
            f"datagrams_at_most={sent} recovery={recovery}"
        )
    print(f"{answer} before_that: {summary(good)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
