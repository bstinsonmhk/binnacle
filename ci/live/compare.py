#!/usr/bin/env python3
"""Compares Binnacle's answers with Unbound's for a table of real names.

    compare.py --subject 127.0.0.1:5300 --reference 127.0.0.1:5301 --group bogus

Uses dnspython, not Hickory: if one library both built and judged the answers,
its parsing bugs would cancel out. Knows nothing about GitHub beyond the optional
annotations, so it can be run at home against any two resolvers.

Verdicts, where S is the subject, U the reference and E the expectation from
names.yaml:

    PASS           S = U = E
    PASS-ON-RETRY  the same, but at first only U was right. Counts against us
    SLOW           the same, but S took over 5 s when U took under 3 s
    WRONG          U = E and S differs: our bug
    DRIFT          S = U but not E: the internet changed; update names.yaml
    REFERENCE-ODD  S = E and U differs: look at Unbound first
    DISAGREE       all three differ
    NETWORK        U did not get an answer, so nothing can be said about S
    KNOWN          differs exactly as known-differences.yaml says
    STALE-KNOWN    listed there, but S and U now agree: delete the entry

Exit codes: 0 green, 1 red, 2 bad input, 75 inconclusive (not enough evidence
to call it green).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import json
import os
import re
import socket
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import yaml

HERE = Path(__file__).resolve().parent

GREEN, RED, BAD_INPUT, INCONCLUSIVE = 0, 1, 2, 75

CLIENT_TIMEOUT = 10.0
RETRY_DELAYS = (5.0, 30.0)
PACING = 0.25
UDP_PAYLOAD = 1232
MAX_TTL = 86_400
TTL_TOLERANCE = 5
SLOW_SUBJECT_MS, FAST_REFERENCE_MS = 5000, 3000

# Floors under which a run proves nothing.
MIN_JUDGED = 0.90
MAX_DRIFT = 0.10
MAX_RETRY_PASSES = 1
# This many NETWORK rows in a row mean that DNS is gone. Going on would take
# about a minute per row, until the job is killed without a report.
GIVE_UP_AFTER = 10

RED_VERDICTS = {"WRONG", "SLOW", "REFERENCE-ODD", "DISAGREE"}
MODES = {"exact", "overlap", "chain", "shape"}
SIGNATURE_TYPES = {
    dns.rdatatype.RRSIG,
    dns.rdatatype.NSEC,
    dns.rdatatype.NSEC3,
}
# Extended DNS errors (RFC 8914) that say validation failed. With one of these a
# SERVFAIL is a finding, without one it may just be the network.
DNSSEC_ERRORS = {1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 27}


class BadInput(Exception):
    """names.yaml or known-differences.yaml cannot be used."""


# --- What to ask -------------------------------------------------------------


@dataclass(frozen=True)
class Row:
    """One question and what we expect of it."""

    id: str
    name: str
    type: str
    mode: str
    gate: bool
    source: str
    # "agree" means that no fixed answer is known: the reference decides.
    rcode: str
    ad: bool | None = None
    # "data", "none" or None for either.
    answer: str | None = None
    data: tuple[str, ...] | None = None
    data_regex: str | None = None
    count: int | None = None
    chain: tuple[str, ...] | None = None
    do: bool = True
    # The AD bit in the query (RFC 6840, section 5.7).
    ask_ad: bool = False
    # How to check with CD=1: "strict", "loose" or None.
    cd: str | None = None
    control: bool = False
    covers: str = ""

    @property
    def bogus(self) -> bool:
        return self.rcode == "SERVFAIL"


ROW_KEYS = {
    "id", "name", "names", "under", "type", "types", "mode", "gate", "source",
    "expect", "query", "cd", "control", "covers",
}  # fmt: skip
EXPECT_KEYS = {"rcode", "ad", "answer", "data", "data_regex", "count", "chain"}


def load_rows(text: str, group: str) -> tuple[list[Row], dict]:
    """Reads one group of names.yaml, expanding `names` and `types` lists."""
    document = yaml.safe_load(text)
    try:
        body = document["groups"][group]
    except (KeyError, TypeError):
        raise BadInput(f"no group {group!r} in the name table") from None
    rows = []
    for raw in body["rows"]:
        label = raw.get("id", raw)
        if unknown := set(raw) - ROW_KEYS:
            raise BadInput(f"{label}: unknown keys {sorted(unknown)}")
        expect = raw.get("expect", {})
        if unknown := set(expect) - EXPECT_KEYS:
            raise BadInput(f"{label}: unknown expectations {sorted(unknown)}")
        if raw.get("mode") not in MODES:
            raise BadInput(f"{label}: mode must be one of {sorted(MODES)}")
        if raw.get("source") not in {"S", "R", "M"}:
            raise BadInput(f"{label}: source must be S, R or M")
        if not isinstance(raw.get("gate"), bool):
            raise BadInput(f"{label}: gate must be true or false")
        rcode = expect.get("rcode")
        if rcode not in {"NOERROR", "NXDOMAIN", "SERVFAIL", "agree"}:
            raise BadInput(f"{label}: bad rcode {rcode!r}")
        names = raw.get("names") or [raw["name"]]
        types = raw.get("types") or [raw.get("type", "A")]
        answer = expect.get("answer")
        if answer is None and rcode == "NOERROR":
            answer = "data"
        query = raw.get("query", {})
        for name in names:
            for rrtype in types:
                suffix = [part for part, many in ((name, names), (rrtype, types)) if len(many) > 1]
                full = name if name.endswith(".") else f"{name}.{raw['under']}"
                dns.name.from_text(full)
                dns.rdatatype.from_text(rrtype)
                rows.append(
                    Row(
                        id="/".join([raw["id"], *suffix]),
                        name=full,
                        type=rrtype,
                        mode=raw["mode"],
                        gate=raw["gate"],
                        source=raw["source"],
                        rcode=rcode,
                        ad=expect.get("ad"),
                        answer=answer,
                        data=_tuple(expect.get("data")),
                        data_regex=expect.get("data_regex"),
                        count=expect.get("count"),
                        chain=_tuple(expect.get("chain")),
                        do=query.get("do", True),
                        ask_ad=query.get("ad", False),
                        cd=raw.get("cd"),
                        control=raw.get("control", False),
                        covers=raw.get("covers", ""),
                    )
                )
    if repeated := [id for id, n in Counter(row.id for row in rows).items() if n > 1]:
        raise BadInput(f"repeated ids: {repeated}")
    return rows, {key: value for key, value in body.items() if key != "rows"}


def _tuple(value: list[str] | None) -> tuple[str, ...] | None:
    return None if value is None else tuple(value)


def load_known(text: str) -> dict[str, dict]:
    """Reads known-differences.yaml. Every entry needs a reason and an owner."""
    entries = (yaml.safe_load(text) or {}).get("differences") or []
    known = {}
    for entry in entries:
        for key in ("id", "reason", "owner", "unbound", "binnacle"):
            if not entry.get(key):
                raise BadInput(f"known difference {entry.get('id', entry)!r} has no {key!r}")
        for side in ("unbound", "binnacle"):
            if "rcode" not in entry[side] or set(entry[side]) - {"rcode", "ad"}:
                raise BadInput(f"known difference {entry['id']!r}: {side} needs rcode and maybe ad")
        if entry["id"] in known:
            raise BadInput(f"known difference {entry['id']!r} is listed twice")
        known[entry["id"]] = entry
    return known


# --- What came back ----------------------------------------------------------


@dataclass
class Observation:
    """One resolver's reaction to one query."""

    # "answer", or why there is none: "timeout", "unreachable", "malformed".
    outcome: str
    ms: int = 0
    # When the question was sent, in seconds since 1970, to find it in the logs.
    started: float = 0.0
    transport: str = "udp"
    detail: str = ""
    rcode: str = ""
    ad: bool = False
    chain: list[tuple[str, str]] = field(default_factory=list)
    owner: str = ""
    # Canonical rdata (names in lower case) -> readable text.
    final: dict[bytes, str] = field(default_factory=dict)
    # Answer sets that came with a signature, and all of them: (owner, type).
    signed: set[tuple[str, str]] = field(default_factory=set)
    sets: set[tuple[str, str]] = field(default_factory=set)
    soa: list[str] = field(default_factory=list)
    ttl: int | None = None
    ede: list[int] = field(default_factory=list)
    ede_text: list[str] = field(default_factory=list)
    # Protocol rules the message breaks: code -> explanation.
    faults: dict[str, str] = field(default_factory=dict)

    @property
    def answered(self) -> bool:
        return self.outcome == "answer"

    @property
    def has_data(self) -> bool:
        return bool(self.final or self.chain)

    @property
    def says_bogus(self) -> bool:
        """SERVFAIL with an extended error that blames DNSSEC."""
        return self.rcode == "SERVFAIL" and bool(DNSSEC_ERRORS & set(self.ede))

    def brief(self) -> str:
        if not self.answered:
            return f"{self.outcome}{': ' + self.detail if self.detail else ''}"
        parts = [self.rcode, f"ad={int(self.ad)}"]
        parts += [f"CNAME {target}" for _, target in self.chain[:3]]
        texts = sorted(self.final.values())
        if texts:
            shown = " ".join(texts[:2])
            parts.append(f"{len(texts)} rr: {shown[:90]}{'...' if len(shown) > 90 or len(texts) > 2 else ''}")
        for code, text in zip(self.ede, self.ede_text):
            # In full, because the end of it names the record that was missing. The
            # text comes from outside, so it must not be able to start a line.
            text = re.sub(r"[^\x20-\x7e]", "?", text)
            parts.append(f"EDE {code} {text}"[:600].rstrip())
        return " ".join(parts)

    def as_json(self) -> dict:
        data = dataclasses.asdict(self)
        data["final"] = sorted(self.final.values())
        data["signed"] = sorted(map(list, self.signed))
        data["sets"] = sorted(map(list, self.sets))
        return data


def build_query(row: Row, cd: bool = False) -> dns.message.Message:
    """RD=1, EDNS size 1232, and DO, AD and CD as asked."""
    query = dns.message.make_query(
        dns.name.from_text(row.name), row.type, use_edns=0, payload=UDP_PAYLOAD, want_dnssec=row.do
    )
    query.flags &= ~(dns.flags.AD | dns.flags.CD)
    query.flags |= dns.flags.RD
    if row.ask_ad:
        query.flags |= dns.flags.AD
    if cd:
        query.flags |= dns.flags.CD
    return query


def lower(name: dns.name.Name) -> str:
    return name.to_text().lower()


def observe(
    query: dns.message.Message,
    response: dns.message.Message,
    *,
    ms: int = 0,
    transport: str = "udp",
    size: int = 0,
) -> Observation:
    """Reduces a response to what the comparison needs, and checks the protocol.

    `response` must be parsed with one_rr_per_rrset, or dnspython would silently
    merge duplicate records.
    """
    seen = Observation(outcome="answer", ms=ms, transport=transport)
    seen.rcode = dns.rcode.to_text(response.rcode())
    seen.ad = bool(response.flags & dns.flags.AD)
    for option in response.options:
        if isinstance(option, dns.edns.EDEOption):
            seen.ede.append(int(option.code))
            seen.ede_text.append(option.text or "")
    faults = seen.faults
    want_dnssec = bool(query.ednsflags & dns.flags.DO)

    if not response.flags & dns.flags.RA:
        faults["ra-clear"] = "RA is not set"
    if response.flags & dns.flags.AA:
        faults["aa-set"] = "AA is set, but a resolver is not the authority"
    if transport == "tcp" and response.flags & dns.flags.TC:
        faults["tc-over-tcp"] = "TC is set over TCP"
    if transport == "udp" and size > UDP_PAYLOAD:
        faults["udp-too-large"] = f"{size} bytes over UDP to a client that takes {UDP_PAYLOAD}"
    if seen.ad and not want_dnssec and not query.flags & dns.flags.AD:
        faults["ad-not-wanted"] = "AD is set for a query with neither DO nor AD"

    question = query.question[0]
    if len(response.question) != 1 or (
        # Compared as text: names are equal whatever their case, and case matters here.
        response.question[0].name.to_text() != question.name.to_text()
        or response.question[0].rdtype != question.rdtype
        or response.question[0].rdclass != question.rdclass
    ):
        faults["question-altered"] = "the question is not echoed exactly"

    _read_answer(seen, question, response.answer)

    if not want_dnssec:
        extra = {
            dns.rdatatype.to_text(rrset.rdtype)
            for rrset in response.answer + response.authority
            if rrset.rdtype in SIGNATURE_TYPES and rrset.rdtype != question.rdtype
        }
        if extra:
            faults["unwanted-dnssec"] = f"{', '.join(sorted(extra))} sent without DO"

    seen.soa = [lower(r.name) for r in response.authority if r.rdtype == dns.rdatatype.SOA]
    if seen.rcode == "SERVFAIL" and response.answer:
        faults["servfail-with-data"] = "SERVFAIL carries answer records"
    negative = seen.rcode == "NXDOMAIN" or (seen.rcode == "NOERROR" and not seen.final)
    if negative and len(seen.soa) != 1:
        faults["soa-count"] = f"a negative answer has {len(seen.soa)} SOA records, not one"

    ttls = [rrset.ttl for rrset in response.answer + response.authority]
    if ttls and max(ttls) > MAX_TTL:
        faults["ttl-too-long"] = f"TTL {max(ttls)} is over a day"
    return seen


def _read_answer(seen: Observation, question: dns.rrset.RRset, answer: list) -> None:
    """Follows the CNAME chain and collects the final records."""
    faults = seen.faults
    follows_cnames = question.rdtype not in (dns.rdatatype.CNAME, dns.rdatatype.ANY)
    seen.owner = lower(question.name)
    visited = {seen.owner}
    records = set()
    for rrset in answer:
        owner = lower(rrset.name)
        kind = dns.rdatatype.to_text(rrset.rdtype)
        for rdata in rrset:
            canonical = rdata.to_digestable()
            if (owner, kind, canonical) in records:
                faults["duplicate-record"] = f"{owner} {kind} is sent twice"
            records.add((owner, kind, canonical))
            if rrset.rdtype == dns.rdatatype.RRSIG and question.rdtype != dns.rdatatype.RRSIG:
                seen.signed.add((owner, dns.rdatatype.to_text(rdata.type_covered)))
                continue
            seen.sets.add((owner, kind))
            if rrset.rdtype == dns.rdatatype.DNAME and question.rdtype != dns.rdatatype.DNAME:
                continue
            if rrset.rdtype == dns.rdatatype.CNAME and follows_cnames:
                target = lower(rdata.target)
                if owner != seen.owner:
                    faults["chain-broken"] = f"CNAME at {owner}, but the chain is at {seen.owner}"
                elif seen.final:
                    faults["chain-broken"] = f"CNAME at {owner} after the final records"
                elif target in visited:
                    faults["chain-loop"] = f"CNAME loop at {target}"
                seen.chain.append((owner, target))
                visited.add(target)
                seen.owner = target
                continue
            if owner != seen.owner:
                faults["stray-record"] = f"{owner} {kind} does not belong to {seen.owner}"
            if question.rdtype not in (rrset.rdtype, dns.rdatatype.ANY):
                faults["wrong-type"] = f"{kind} in answer to {dns.rdatatype.to_text(question.rdtype)}"
                continue
            seen.final[canonical] = rdata.to_text()
            seen.ttl = rrset.ttl if seen.ttl is None else min(seen.ttl, rrset.ttl)


Address = tuple[str, int]


def _ask_udp(address: Address, query: dns.message.Message) -> tuple[dns.message.Message, int]:
    """Like dns.query.udp, but also returns the size of the datagram."""
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    deadline = time.monotonic() + CLIENT_TIMEOUT
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        # A connected socket accepts replies from this address only.
        sock.connect(address)
        sock.send(query.to_wire())
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                wire = sock.recv(65_535)
            except TimeoutError:
                break
            if wire[:2] == query.id.to_bytes(2, "big"):
                return dns.message.from_wire(wire, one_rr_per_rrset=True), len(wire)
    raise dns.exception.Timeout


def ask(address: Address, query: dns.message.Message) -> Observation:
    """Asks over UDP, and over TCP if the reply is truncated."""
    host, port = address
    started = time.monotonic()
    transport = "udp"

    def elapsed() -> int:
        return round((time.monotonic() - started) * 1000)

    try:
        response, size = _ask_udp(address, query)
        if response.flags & dns.flags.TC:
            transport, size = "tcp", 0
            left = max(0.5, CLIENT_TIMEOUT - (time.monotonic() - started))
            response = dns.query.tcp(query, host, port=port, timeout=left, one_rr_per_rrset=True)
        return observe(query, response, ms=elapsed(), transport=transport, size=size)
    except dns.exception.Timeout:
        return Observation("timeout", ms=elapsed(), transport=transport)
    except (dns.exception.DNSException, EOFError, ValueError) as error:
        detail = f"{type(error).__name__}: {error}"
        return Observation("malformed", ms=elapsed(), transport=transport, detail=detail)
    except OSError as error:
        return Observation("unreachable", ms=elapsed(), transport=transport, detail=str(error))


# --- Judging -----------------------------------------------------------------


def unmet(row: Row, seen: Observation) -> list[str]:
    """How an observation differs from the row's expectation."""
    if not seen.answered:
        return [seen.outcome]
    if row.rcode == "agree":
        return []
    if seen.rcode != row.rcode:
        return [f"rcode {seen.rcode}, not {row.rcode}"]
    wrong = []
    if row.ad is not None and seen.ad != row.ad:
        wrong.append(f"AD is {int(seen.ad)}, not {int(row.ad)}")
    if row.answer == "data" and not seen.final:
        wrong.append("no records")
    if row.answer == "none" and seen.final:
        wrong.append("records where none should exist")
    texts = {text.lower() for text in seen.final.values()}
    if row.data is not None and texts != {text.lower() for text in row.data}:
        wrong.append(f"data is not {', '.join(row.data)}")
    if row.data_regex and not any(re.search(row.data_regex, text) for text in seen.final.values()):
        wrong.append(f"no record matches {row.data_regex}")
    if row.count is not None and len(seen.final) != row.count:
        wrong.append(f"{len(seen.final)} records, not {row.count}")
    if row.chain is not None and [target for _, target in seen.chain] != list(row.chain):
        wrong.append(f"CNAME chain is not {' -> '.join(row.chain)}")
    return wrong


@dataclass
class Pool:
    """Every record either resolver has returned, for names whose addresses rotate."""

    subject: set[bytes] = field(default_factory=set)
    reference: set[bytes] = field(default_factory=set)


# The only difference that may go away on a retry without counting against us.
ROTATION = "no address in common"


def differences(row: Row, s: Observation, u: Observation, pool: Pool | None = None) -> list[str]:
    """How the subject's answer differs from the reference's. Empty means the same."""
    if not s.answered:
        return [f"no answer: {s.brief()}"]
    # A rule the reference breaks too is a mistake in the rule.
    found = [text for code, text in s.faults.items() if code not in u.faults]
    if not u.answered:
        return [*found, "the reference has no answer"]
    if s.rcode != u.rcode:
        return [*found, f"rcode {s.rcode}, reference {u.rcode}"]
    if s.ad != u.ad:
        found.append(f"AD is {int(s.ad)}, reference {int(u.ad)}")
    if s.rcode == "SERVFAIL":
        return found
    if bool(s.final) != bool(u.final):
        return [*found, f"{len(s.final)} records, reference {len(u.final)}"]
    if not s.final and s.soa and u.soa and s.soa != u.soa:
        found.append(f"SOA of {s.soa[0]}, reference {u.soa[0]}")
    if row.do and (unsigned := (u.signed & s.sets) - s.signed):
        found.append(f"no RRSIG for {' '.join(sorted(unsigned)[0])}")

    if row.mode == "shape":
        if bool(s.chain) != bool(u.chain):
            found.append("a CNAME on one side only")
        return found
    if row.mode == "chain" and s.chain != u.chain:
        found.append("different CNAME chain")
    if s.owner != u.owner:
        found.append(f"records at {s.owner}, reference at {u.owner}")
    elif row.mode == "exact":
        if s.final.keys() != u.final.keys():
            missing = [u.final[key] for key in u.final.keys() - s.final.keys()]
            extra = [s.final[key] for key in s.final.keys() - u.final.keys()]
            found.append(f"different records: missing {missing}, extra {extra}"[:300])
    elif s.final:
        pool = pool or Pool()
        pool.subject |= s.final.keys()
        pool.reference |= u.final.keys()
        if not pool.subject & pool.reference:
            found.append(ROTATION)
    return found


@dataclass
class Judgement:
    verdict: str
    reasons: list[str] = field(default_factory=list)
    # Data was returned for a name whose signatures the reference rejects.
    served_bogus: bool = False
    warnings: list[str] = field(default_factory=list)


def judge(
    row: Row, s: Observation, u: Observation, pool: Pool | None = None, known: dict | None = None
) -> Judgement:
    """The verdict for one attempt."""
    differs = differences(row, s, u, pool)
    s_unmet, u_unmet = unmet(row, s), unmet(row, u)
    got_answer = s.answered and s.rcode in ("NOERROR", "NXDOMAIN")

    # An empty answer counts only if the reference confirms that the name is bogus:
    # with no word from it, the test domain may simply have disappeared.
    refused = u.answered and u.rcode == "SERVFAIL"
    if row.bogus and got_answer and not known and (refused or (not u.answered and s.has_data)):
        return Judgement("WRONG", ["SERVED BOGUS DATA", *differs], served_bogus=True)

    if known:
        if _matches(known["binnacle"], s) and _matches(known["unbound"], u):
            return Judgement("KNOWN", [known["reason"]])
        if u.answered and not differs:
            return Judgement("STALE-KNOWN", ["both agree now; delete it from known-differences.yaml"])

    # A SERVFAIL that nobody expected and that does not blame DNSSEC is most
    # likely a name server that Unbound could not reach.
    if not u.answered:
        return Judgement("NETWORK", [f"reference: {u.brief()}"])
    if u.rcode == "SERVFAIL" and not row.bogus and not u.says_bogus:
        if row.rcode != "agree" or differs:
            return Judgement("NETWORK", [f"reference: {u.brief()}"])

    # Reached with `shape`, which compares too little to notice.
    if not differs and s_unmet and not u_unmet:
        return Judgement("WRONG", [f"expected: {why}" for why in s_unmet])
    if not differs:
        judgement = Judgement("DRIFT", u_unmet) if u_unmet else Judgement("PASS")
        if row.mode == "exact" and s.ttl is not None and u.ttl is not None:
            if s.ttl > u.ttl + TTL_TOLERANCE:
                judgement.warnings.append(f"TTL {s.ttl}, reference {u.ttl}")
        return judgement
    if not u_unmet:
        return Judgement("WRONG", differs, served_bogus=got_answer and u.says_bogus)
    if not s_unmet:
        return Judgement("REFERENCE-ODD", [*(f"reference: {why}" for why in u_unmet), *differs])
    return Judgement("DISAGREE", [*differs, *(f"expected: {why}" for why in u_unmet)])


def _matches(side: dict, seen: Observation) -> bool:
    return seen.answered and seen.rcode == side["rcode"] and side.get("ad", seen.ad) == seen.ad


@dataclass
class Attempt:
    subject: Observation
    reference: Observation
    verdict: str
    reasons: list[str]
    # "CD=1" and "CD=0 again" for the follow-ups on bogus names.
    phase: str = ""


@dataclass
class Result:
    row: Row
    verdict: str
    reasons: list[str]
    attempts: list[Attempt]
    served_bogus: bool = False
    confirmed_bogus: bool = False
    warnings: list[str] = field(default_factory=list)
    witness: str = ""

    @property
    def last(self) -> Attempt:
        """The last plain attempt, not a follow-up with CD=1."""
        return [a for a in self.attempts if not a.phase][-1]


# Asks both resolvers one question: (row, cd) -> (subject, reference).
AskBoth = Callable[[Row, bool], tuple[Observation, Observation]]


def examine(
    row: Row,
    ask_both: AskBoth,
    known: dict | None = None,
    sleep: Callable[[float], None] = time.sleep,
    retry: bool = True,
) -> Result:
    """Asks, judges, and retries what does not match, keeping every attempt."""
    attempts: list[Attempt] = []
    pool = Pool()
    our_failure = ""
    for delay in (0.0, *RETRY_DELAYS):
        if delay:
            sleep(delay)
        s, u = ask_both(row, False)
        found = judge(row, s, u, pool, known)
        attempts.append(Attempt(s, u, found.verdict, found.reasons))
        # No second chance for bogus data.
        if (found.served_bogus and row.bogus) or found.verdict in ("PASS", "DRIFT", "KNOWN", "STALE-KNOWN"):
            break
        # Dead names are expected among the advisory rows; do not wait long for them.
        if not retry or (found.verdict == "NETWORK" and not row.gate and len(attempts) == 2):
            break
        if found.verdict in ("WRONG", "DISAGREE") and found.reasons != [ROTATION]:
            our_failure = our_failure or f"attempt {len(attempts)}: {'; '.join(found.reasons)}"

    result = Result(row, found.verdict, found.reasons, attempts, found.served_bogus)
    result.warnings += found.warnings
    if result.verdict == "PASS" and row.cd:
        _check_with_cd(result, ask_both, sleep)
        our_failure = our_failure or next(
            (f"{a.phase}: {'; '.join(a.reasons)}" for a in attempts if a.phase and a.verdict == "WRONG"), ""
        )
    if row.bogus:
        with_cd = [a for a in attempts if a.phase == "CD=1"]
        result.confirmed_bogus = result.verdict in ("PASS", "PASS-ON-RETRY") and (
            u.says_bogus or any(a.subject.has_data or a.reference.has_data for a in with_cd)
        )
    if result.verdict == "PASS":
        first = attempts[0]
        if our_failure:
            result.verdict, result.reasons = "PASS-ON-RETRY", [our_failure]
        elif first.subject.ms > SLOW_SUBJECT_MS and first.reference.ms < FAST_REFERENCE_MS:
            result.verdict = "SLOW"
            result.reasons = [f"{first.subject.ms} ms, reference {first.reference.ms} ms"]
    return result


def not_asked(row: Row) -> Result:
    """The result for a row that is skipped because the network is gone."""
    nothing = Observation("not asked")
    reasons = [f"not asked: the {GIVE_UP_AFTER} rows before it got no answer"]
    return Result(row, "NETWORK", reasons, [Attempt(nothing, nothing, "NETWORK", reasons)])


def _check_with_cd(
    result: Result, ask_both: AskBoth, sleep: Callable[[float], None]
) -> None:
    """SERVFAIL is what a broken resolver says to everything. So ask with CD=1,
    which must return the data, and then check that the data did not stay in the
    cache for clients that rely on us to validate."""
    row = result.row
    strict = row.cd == "strict"
    for delay in (0.0, *RETRY_DELAYS):
        if delay:
            sleep(delay)
        s, u = ask_both(row, True)
        wrong = []
        if s.answered and s.ad:
            wrong.append("AD is set on bogus data")
        # Only the reference can say whether there is any data to return today.
        if u.answered and u.has_data and not (s.answered and s.rcode == u.rcode and s.has_data):
            wrong.append(f"{s.brief()}, reference {u.brief()}")
        elif strict and not u.has_data and not (s.answered and s.has_data):
            result.warnings.append("CD=1 returned no data from either resolver")
        elif not strict and s.answered and u.answered and s.rcode != u.rcode:
            result.warnings.append(f"CD=1: {s.rcode}, reference {u.rcode}")
        if wrong and not strict and not s.ad:
            result.warnings += [f"CD=1: {why}" for why in wrong]
            wrong = []
        result.attempts.append(Attempt(s, u, "WRONG" if wrong else "PASS", wrong, "CD=1"))
        if not wrong:
            break
    if wrong:
        result.verdict, result.reasons = "WRONG", [f"with CD=1: {why}" for why in wrong]
        return
    if not s.has_data:
        return
    s, u = ask_both(row, False)
    leaked = s.answered and s.rcode != "SERVFAIL"
    reasons = ["bogus data was served from the cache after a CD=1 query"] if leaked else []
    if not s.answered:
        result.warnings.append(f"CD=0 after CD=1: {s.brief()}")
    result.attempts.append(Attempt(s, u, "WRONG" if leaked else "PASS", reasons, "CD=0 again"))
    if leaked:
        result.verdict, result.reasons, result.served_bogus = "WRONG", reasons, True


# --- The whole run -----------------------------------------------------------


def got_nowhere(seen: Observation) -> bool:
    """No reply, or a SERVFAIL that does not blame DNSSEC."""
    return not seen.answered or (seen.rcode == "SERVFAIL" and not seen.says_bogus)


def zones(rows: list[Row]) -> str:
    """The domains that rows are in, by their last two labels, most rows first."""
    count = Counter(".".join(row.name.rstrip(".").split(".")[-2:]) or "." for row in rows)
    return ", ".join(f"{zone} ({n})" for zone, n in count.most_common())


def decide(results: list[Result], group: dict, self_check: bool = False) -> tuple[int, list[str]]:
    """The exit code for a group, and why. Red outranks inconclusive.

    In a self-check the subject is a second Unbound. If that gets no answer, or
    gets it late, the network is to blame, so it is inconclusive and not red. Two
    Unbounds that answer differently are still red: then the comparison is wrong.
    """
    gating = [r for r in results if r.row.gate]
    red = []
    unclear = []
    for r in results:
        if (r.row.gate and r.verdict in RED_VERDICTS) or r.verdict == "STALE-KNOWN":
            late = self_check and (r.verdict == "SLOW" or got_nowhere(r.last.subject))
            why = f"{r.row.id} {r.row.name} {r.row.type} is {r.verdict}"
            (unclear if late else red).append(why)
    retried = [r for r in gating if r.verdict == "PASS-ON-RETRY"]
    if len(retried) > MAX_RETRY_PASSES:
        why = f"{len(retried)} rows passed only on a retry: {', '.join(r.row.id for r in retried)}"
        # An answer that changed is a finding. One that was missing is not.
        failed = [a for r in retried for a in r.attempts if a.verdict in ("WRONG", "DISAGREE")]
        late = self_check and all(got_nowhere(a.subject) for a in failed)
        (unclear if late else red).append(why)

    if not gating:
        unclear.append("no gating rows ran")
    else:
        judged = sum(r.verdict != "NETWORK" for r in gating)
        if judged < MIN_JUDGED * len(gating):
            unclear.append(f"only {judged} of {len(gating)} gating rows could be judged")
        drifted = sum(r.verdict == "DRIFT" for r in gating)
        if drifted > MAX_DRIFT * len(gating):
            unclear.append(f"{drifted} of {len(gating)} gating rows have drifted; update names.yaml")
    for r in results:
        if r.row.control and r.verdict not in ("PASS", "PASS-ON-RETRY"):
            unclear.append(f"control {r.row.id} {r.row.name} is {r.verdict}, so SERVFAIL proves nothing")
    confirmed = {r.row.name for r in results if r.confirmed_bogus}
    if len(confirmed) < (floor := group.get("min_confirmed_bogus", 0)):
        unclear.append(f"only {len(confirmed)} names were confirmed bogus; at least {floor} are needed")
    if self_check and unclear:
        late_rows = [r.row for r in results if r.verdict not in ("PASS", "KNOWN")]
        unclear.append(f"domains to look at: {zones(late_rows) or 'none'}")

    if red:
        return RED, red + [f"also inconclusive: {why}" for why in unclear]
    if unclear:
        return INCONCLUSIVE, unclear
    return GREEN, []


TITLES = {GREEN: "GREEN", RED: "RED", INCONCLUSIVE: "INCONCLUSIVE"}


def explain(result: Result, subject: str, label: str) -> str:
    """Everything needed to reproduce and triage one row."""
    row = result.row
    kind = "gating" if row.gate else "advisory"
    width = max(len(label), len("Unbound"))
    expected = row.rcode + ("" if row.ad is None else f" ad={int(row.ad)}")
    lines = [
        f"{result.verdict:<14} {row.id} {row.name} {row.type}  ({kind}, attempts: {len(result.attempts)})",
        f"  why        {'; '.join(result.reasons)}",
        f"  expected   {expected}",
    ]
    for number, attempt in enumerate(result.attempts, 1):
        phase = f" {attempt.phase}" if attempt.phase else ""
        lines.append(f"  [{number}{phase}] {'Unbound':<{width}} {attempt.reference.ms:>5} ms  {attempt.reference.brief()}")
        lines.append(f"  [{number}{phase}] {label:<{width}} {attempt.subject.ms:>5} ms  {attempt.subject.brief()}")
    if result.witness:
        lines.append(f"  witness    {result.witness}")
    host, port = subject.rsplit(":", 1)
    flags = "+dnssec" if row.do else ("+adflag" if row.ask_ad else "+noadflag")
    lines.append(f"  reproduce  dig @{host} -p {port} {row.name} {row.type} {flags}")
    return "\n".join(lines)


def ask_witness(row: Row) -> str:
    """A third opinion from Google's resolver. Information only: it never changes
    a verdict, and nothing in Binnacle uses it."""
    query = urllib.parse.urlencode({"name": row.name, "type": row.type, "do": 1})
    try:
        with urllib.request.urlopen(f"https://dns.google/resolve?{query}", timeout=10) as reply:
            body = json.load(reply)
        answers = len(body.get("Answer", []))
        return f"dns.google: {dns.rcode.to_text(body['Status'])} ad={int(body['AD'])} {answers} rr"
    except (OSError, ValueError, KeyError) as error:
        return f"unavailable ({error})"


def _cell(text: str, limit: int = 160) -> str:
    text = " ".join(text.split())
    text = text if len(text) <= limit else text[: limit - 3] + "..."
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("`", "'")


def markdown(name: str, status: int, why: list[str], results: list[Result]) -> str:
    """The table for the job summary, worst rows first."""
    counts = Counter(r.verdict for r in results)
    lines = [f"## {TITLES[status]}: {name}", ""]
    lines += [f"- {_cell(reason, 300)}" for reason in why]
    lines += ["", ", ".join(f"{verdict}: {n}" for verdict, n in counts.most_common()), ""]
    lines += ["| Verdict | Gate | Id | Name | Type | Subject | Unbound | ms (S/U) | Why |"]
    lines += ["| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    order = {"WRONG": 0, "DISAGREE": 1, "STALE-KNOWN": 2, "REFERENCE-ODD": 3, "SLOW": 4,
             "PASS-ON-RETRY": 5, "DRIFT": 6, "NETWORK": 7, "KNOWN": 8, "PASS": 9}  # fmt: skip
    for r in sorted(results, key=lambda r: (order[r.verdict], not r.row.gate)):
        last = r.last
        first = r.attempts[0]
        notes = "; ".join(r.reasons + [f"note: {w}" for w in r.warnings])
        cells = [
            f"**{r.verdict}**" if r.verdict != "PASS" else "PASS",
            "gate" if r.row.gate else "advisory",
            r.row.id,
            _cell(r.row.name),
            r.row.type,
            _cell(last.subject.brief(), 80),
            _cell(last.reference.brief(), 80),
            f"{first.subject.ms}/{first.reference.ms}",
            _cell(notes),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    ready = [r.row.id for r in results if not r.row.gate and r.verdict == "PASS"]
    if ready:
        lines += [
            "",
            "Advisory rows that matched their expectation. After three such runs on "
            f"different days, set `gate: true`: {', '.join(ready)}",
        ]
    return "\n".join(lines) + "\n"


def report_json(args: argparse.Namespace, status: int, why: list[str], results: list[Result]) -> dict:
    return {
        "group": args.group,
        "status": TITLES[status],
        "exit_code": status,
        "why": why,
        "commit": os.environ.get("GITHUB_SHA", ""),
        "started": args.started,
        "subject": args.subject,
        "reference": args.reference,
        "rows": [
            {
                **dataclasses.asdict(r.row),
                "verdict": r.verdict,
                "reasons": r.reasons,
                "warnings": r.warnings,
                "served_bogus": r.served_bogus,
                "confirmed_bogus": r.confirmed_bogus,
                "witness": r.witness,
                "attempts": [
                    {
                        "phase": a.phase,
                        "verdict": a.verdict,
                        "reasons": a.reasons,
                        "subject": a.subject.as_json(),
                        "reference": a.reference.as_json(),
                    }
                    for a in r.attempts
                ],
            }
            for r in results
        ],
    }


def annotate(level: str, title: str, message: str) -> None:
    """Shows a message at the top of a GitHub run. Does nothing elsewhere."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        message = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        # A colon or comma would end the title.
        title = title.replace("%", "%25").replace(":", "%3A").replace(",", "%2C")
        print(f"::{level} title={title}::{message}")


def _address(text: str) -> Address:
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit():
        raise argparse.ArgumentTypeError(f"{text!r} is not ADDRESS:PORT")
    return host.strip("[]"), int(port)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--subject", required=True, metavar="ADDRESS:PORT")
    parser.add_argument("--reference", required=True, metavar="ADDRESS:PORT")
    parser.add_argument("--group", required=True)
    parser.add_argument("--label", default="Binnacle", help="what the subject is, for titles")
    parser.add_argument("--names", type=Path, default=HERE / "names.yaml")
    parser.add_argument("--known", type=Path, help="known-differences.yaml; none by default")
    parser.add_argument("--json", type=Path, help="write everything observed to this file")
    parser.add_argument("--summary", type=Path, help="append a Markdown table to this file")
    parser.add_argument("--no-retries", action="store_true", help="judge the first attempt")
    parser.add_argument(
        "--self-check", action="store_true", help="the subject is a second Unbound, not Binnacle"
    )
    parser.add_argument("--witness", action="store_true", help="ask dns.google about odd rows")
    args = parser.parse_args(argv)
    args.started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        subject, reference = _address(args.subject), _address(args.reference)
        rows, group = load_rows(args.names.read_text("utf-8"), args.group)
        known = load_known(args.known.read_text("utf-8")) if args.known else {}
        if args.known:
            every = yaml.safe_load(args.names.read_text("utf-8"))["groups"]
            ids = {row.id for name in every for row in load_rows(args.names.read_text("utf-8"), name)[0]}
            if missing := set(known) - ids:
                raise BadInput(f"known differences for rows that do not exist: {sorted(missing)}")
    except (BadInput, OSError, yaml.YAMLError, KeyError, argparse.ArgumentTypeError) as error:
        print(f"bad input: {error}", file=sys.stderr)
        annotate("error", "Bad input", str(error))
        return BAD_INPUT

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as threads:

        def ask_both(row: Row, cd: bool) -> tuple[Observation, Observation]:
            started = time.time()
            s = threads.submit(ask, subject, build_query(row, cd))
            u = threads.submit(ask, reference, build_query(row, cd))
            both = s.result(), u.result()
            for seen in both:
                seen.started = started
            return both

        for row in rows:
            tail = results[-GIVE_UP_AFTER:]
            if len(tail) == GIVE_UP_AFTER and all(r.verdict == "NETWORK" for r in tail):
                results.append(not_asked(row))
                continue
            result = examine(row, ask_both, known.get(row.id), retry=not args.no_retries)
            odd = result.verdict not in ("PASS", "KNOWN")
            if odd and args.witness and result.verdict != "NETWORK":
                result.witness = ask_witness(row)
            results.append(result)
            first = result.attempts[0]
            print(
                f"{result.verdict:<14} {'gate' if row.gate else 'advisory':<8} {row.id:<24} "
                f"{row.name} {row.type}  {first.subject.ms}/{first.reference.ms} ms  "
                # The log must be enough to review names.yaml without the artifact.
                f"| Unbound: {result.last.reference.brief()}",
                flush=True,
            )
            time.sleep(PACING)

    status, why = decide(results, group, args.self_check)
    if args.self_check and status != GREEN:
        why.append("Binnacle took no part in this check, so this says nothing against it")
    title = f"{args.label} against Unbound, group {args.group}"
    print()
    for result in results:
        if result.verdict not in ("PASS", "KNOWN"):
            print(explain(result, args.subject, args.label), end="\n\n")
        for warning in result.warnings:
            print(f"note: {result.row.id} {result.row.name}: {warning}")
        if result.served_bogus and not result.row.gate:
            annotate("warning", "Bogus data served (advisory row)", f"{result.row.id} {result.row.name}")
        elif result.verdict == "DRIFT":
            annotate("notice", "The internet changed", f"{result.row.id} {result.row.name}: {result.reasons}")
    print(f"{TITLES[status]}: {title}")
    for reason in why:
        print(f"  - {reason}")
    if status != GREEN:
        annotate("error", f"{TITLES[status]}: {title}", "\n".join(why))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report_json(args, status, why, results), indent=1), "utf-8")
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as file:
            file.write(markdown(title, status, why, results))
    return status


if __name__ == "__main__":
    sys.exit(main())
