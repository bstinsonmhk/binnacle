#!/usr/bin/env python3
"""Prints the DNS messages in a packet capture as text, each question with its reply.

    decode.py CAPTURE [--limit N] [--skip-rd]

For the job log, where a capture cannot be opened. Shows what tcpdump leaves out:
which flags were set and what is in every section. Signatures and keys are
shortened. Reads IPv4 only, like the runners. Every line starts with "  | ", so
that nothing a name server sends can be taken for a workflow command.
"""

from __future__ import annotations

import argparse
import datetime
import re
import struct
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field

import dns.dnssec
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rdtypes.ANY.RRSIG

ETHERNET, RAW_IP, LINUX_SLL, LINUX_SLL2 = 1, 101, 113, 276
UDP, TCP = 17, 6
DNS_PORT = 53
WIDTH = 220
# Seconds. A name server or a client that repeats itself takes longer.
COPY_WITHIN = 0.002


def packets(data: bytes) -> Iterator[tuple[float, bytes]]:
    """The time and the IPv4 packet of every frame in a pcap file."""
    magic = data[:4]
    order = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        raise ValueError("not a pcap file")
    fraction = 1e9 if b"\x3c" in magic else 1e6
    link = struct.unpack(order + "I", data[20:24])[0] & 0xFFFF
    offsets = {ETHERNET: (12, 14), LINUX_SLL: (14, 16), LINUX_SLL2: (0, 20), RAW_IP: (None, 0)}
    if link not in offsets:
        raise ValueError(f"unknown link type {link}")
    protocol, start = offsets[link]
    at = 24
    while at + 16 <= len(data):
        seconds, part, size, _ = struct.unpack(order + "IIII", data[at : at + 16])
        frame = data[at + 16 : at + 16 + size]
        at += 16 + size
        if len(frame) < size:
            return
        if protocol is None or frame[protocol : protocol + 2] == b"\x08\x00":
            yield seconds + part / fraction, frame[start:]


@dataclass
class Datagram:
    time: float
    transport: str
    # (address, port)
    source: tuple[str, int]
    target: tuple[str, int]
    wire: bytes


def messages(data: bytes, notes: list[str]) -> Iterator[Datagram]:
    """The DNS messages in a capture. TCP segments are put together in order."""
    streams: dict[tuple, dict] = {}
    # A capture on every interface has a container's packets twice.
    seen: dict[tuple, float] = {}
    fragments = 0
    for time, packet in packets(data):
        if len(packet) < 20 or packet[0] >> 4 != 4:
            continue
        header = (packet[0] & 15) * 4
        length = struct.unpack("!H", packet[2:4])[0]
        if struct.unpack("!H", packet[6:8])[0] & 0x3FFF:
            fragments += 1
            continue
        source, target = (".".join(map(str, packet[i : i + 4])) for i in (12, 16))
        body = packet[header:length]
        if packet[9] not in (UDP, TCP) or len(body) < 8:
            continue
        ports = struct.unpack("!HH", body[:4])
        if DNS_PORT not in ports:
            continue
        ends = (source, ports[0]), (target, ports[1])
        if packet[9] == UDP:
            copy = (*ends, body[8:])
            if time - seen.get(copy, 0) < COPY_WITHIN:
                continue
            seen[copy] = time
            yield Datagram(time, "udp", *ends, body[8:])
            continue
        if len(body) < 20:
            continue
        sequence, flags = struct.unpack("!I", body[4:8])[0], body[13]
        if flags & 2:  # SYN
            streams[ends] = {"next": (sequence + 1) % 2**32, "early": {}, "bytes": b""}
        if flags & 4:  # RST
            notes.append(f"TCP connection reset by {source}")
        stream, payload = streams.get(ends), body[(body[12] >> 4) * 4 :]
        if stream is None or not payload:
            continue
        stream["early"][sequence] = payload
        while (piece := stream["early"].pop(stream["next"], None)) is not None:
            stream["bytes"] += piece
            stream["next"] = (stream["next"] + len(piece)) % 2**32
        while len(stream["bytes"]) > 2:
            size = int.from_bytes(stream["bytes"][:2], "big")
            if len(stream["bytes"]) < 2 + size:
                break
            yield Datagram(time, "tcp", *ends, stream["bytes"][2 : 2 + size])
            stream["bytes"] = stream["bytes"][2 + size :]
    if fragments:
        notes.append(f"{fragments} IP fragments are not shown")


@dataclass
class Exchange:
    query: Datagram
    replies: list[Datagram] = field(default_factory=list)


def exchanges(found: Iterator[Datagram], notes: list[str]) -> list[Exchange]:
    """Pairs questions with replies by address, port, transport and ID."""
    result: list[Exchange] = []
    waiting: dict[tuple, Exchange] = {}
    for one in found:
        identity = one.wire[:2]
        if one.target[1] == DNS_PORT:
            exchange = Exchange(one)
            result.append(exchange)
            waiting[one.transport, one.source, one.target, identity] = exchange
        elif exchange := waiting.get((one.transport, one.target, one.source, identity)):
            exchange.replies.append(one)
        else:
            notes.append(f"a reply from {one.source[0]} matches no question in the capture")
    return result


def record(rdata) -> str:
    """The rdata, without the long keys and signatures."""
    if rdata.rdtype == dns.rdatatype.RRSIG:
        return (
            f"{dns.rdatatype.to_text(rdata.type_covered)} alg={rdata.algorithm} labels={rdata.labels} "
            f"ttl={rdata.original_ttl} {dns.rdtypes.ANY.RRSIG.posixtime_to_sigtime(rdata.inception)}-"
            f"{dns.rdtypes.ANY.RRSIG.posixtime_to_sigtime(rdata.expiration)} "
            f"tag={rdata.key_tag} signer={rdata.signer}"
        )
    if rdata.rdtype == dns.rdatatype.DNSKEY:
        return f"flags={int(rdata.flags)} alg={int(rdata.algorithm)} tag={dns.dnssec.key_id(rdata)}"
    return rdata.to_text()


def describe(wire: bytes) -> tuple[str, list[str], dns.message.Message | None]:
    """The header line and the records of a message."""
    try:
        message = dns.message.from_wire(wire, one_rr_per_rrset=True, ignore_trailing=True)
    except (dns.exception.DNSException, ValueError) as error:
        return f"{len(wire)} bytes that dnspython cannot read ({type(error).__name__}): {wire[:60].hex()}", [], None
    flags = dns.flags.to_text(message.flags).lower().replace("qr", "").split()
    if message.edns >= 0:
        flags.append(f"edns={message.payload}" + (" do" if message.ednsflags & dns.flags.DO else ""))
    else:
        flags.append("no-edns")
    errors = [f"EDE {int(o.code)} {o.text or ''}" for o in message.options if isinstance(o, dns.edns.EDEOption)]
    asked = " + ".join(f"{q.name} {dns.rdatatype.to_text(q.rdtype)}" for q in message.question)
    head = " ".join([asked or "(no question)", *flags, *errors])
    lines = []
    for section in ("answer", "authority", "additional"):
        for rrset in getattr(message, section):
            for rdata in rrset:
                kind = dns.rdatatype.to_text(rrset.rdtype)
                lines.append(f"{section:<10} {rrset.name} {rrset.ttl} {kind} {record(rdata)}")
    return head, lines, message


def render(found: list[Exchange], notes: list[str], limit: int, skip_rd: bool = False) -> list[str]:
    """One block of lines per question. If there are too many, the middle is
    left out: a failure shows at the end."""
    if skip_rd:
        found = [e for e in found if len(e.query.wire) > 2 and not e.query.wire[2] & 1]
    if not found:
        return ["no DNS messages were captured", *notes]
    start = found[0].query.time
    first = limit // 5
    left_out = max(0, len(found) - limit)
    clock = datetime.datetime.fromtimestamp(start, datetime.timezone.utc).strftime("%H:%M:%S.%f")
    unanswered = sum(not e.replies for e in found)
    lines = [f"{len(found)} questions, {unanswered} without a reply; the first at {clock} UTC"]
    for number, exchange in enumerate(found, 1):
        if left_out and first < number <= first + left_out:
            if number == first + 1:
                lines.append(f"... {left_out} questions left out ...")
            continue
        query = exchange.query
        head, _, asked = describe(query.wire)
        lines.append(f"#{number} +{query.time - start:.3f}s {query.transport} to {query.target[0]}: {head}")
        if not exchange.replies:
            lines.append("    NO REPLY")
        for reply in exchange.replies:
            head, records, message = describe(reply.wire)
            rcode = dns.rcode.to_text(message.rcode()) if message else "UNREADABLE"
            same = bool(message and asked) and [(q.name.to_text(), q.rdtype) for q in message.question] == [
                (q.name.to_text(), q.rdtype) for q in asked.question
            ]
            if same:  # Not worth repeating.
                head = head.split(" ", 2)[-1]
            else:
                head = "QUESTION DIFFERS: " + head
            took = round((reply.time - query.time) * 1000)
            lines.append(f"    {rcode} after {took} ms, {len(reply.wire)} bytes, {head}")
            shown = 24
            lines += [f"      {text}" for text in records[:shown]]
            if len(records) > shown:
                lines.append(f"      ... {len(records) - shown} more records")
    return lines + [f"note: {note}" for note in dict.fromkeys(notes)]


def safe(text: str, width: int = WIDTH) -> str:
    """One line of printable text of limited length, never a workflow command."""
    text = re.sub(r"[^\x20-\x7e]", "?", text)
    return "  | " + (text if len(text) <= width else text[: width - 3] + "...")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("capture")
    parser.add_argument("--limit", type=int, default=60, help="the most questions to print")
    parser.add_argument(
        "--skip-rd", action="store_true", help="leave out questions with RD, which a recursor never sends"
    )
    args = parser.parse_args(argv)
    notes: list[str] = []
    try:
        with open(args.capture, "rb") as file:
            found = exchanges(messages(file.read(), notes), notes)
        lines = render(found, notes, args.limit, args.skip_rd)
    except (OSError, ValueError) as error:
        lines = [f"cannot read {args.capture}: {error}"]
    print("\n".join(map(safe, lines)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
