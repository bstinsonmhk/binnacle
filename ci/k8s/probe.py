#!/usr/bin/python3
"""Asks a DNS server the same question over and over, and tells when it did not answer.

Usage: probe.py ADDRESS NAME EXPECTED_IPV4

Asks ten times a second over UDP and over TCP, each time from a new port, as devices
do. Stops at SIGTERM and prints one line per protocol:

    udp asked=412 lost=0 longest_gap_ms=104

The gap is the longest time between two right answers. While all is well, that is
about 100.
"""

import signal
import socket
import struct
import sys
import threading
import time

PAUSE = 0.1
TIMEOUT = 1.0


def question(name, number):
    """A query for the A record of a name."""
    labels = b"".join(
        bytes([len(label)]) + label.encode() for label in name.rstrip(".").split(".")
    )
    header = struct.pack("!6H", number, 0x0100, 1, 0, 0, 0)
    return header + labels + b"\0" + struct.pack("!2H", 1, 1)


def is_answer(reply, query, wanted):
    """Whether the reply belongs to the query and ends with the wanted address."""
    return (
        reply[:2] == query[:2]
        and struct.unpack("!H", reply[6:8])[0] >= 1
        and reply.endswith(socket.inet_aton(wanted))
    )


def ask_udp(address, query):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(TIMEOUT)
        client.connect((address, 53))
        client.send(query)
        return client.recv(4096)


def ask_tcp(address, query):
    with socket.create_connection((address, 53), TIMEOUT) as client:
        client.sendall(struct.pack("!H", len(query)) + query)
        with client.makefile("rb") as stream:
            length = struct.unpack("!H", stream.read(2))[0]
            return stream.read(length)


def watch(protocol, ask, address, name, wanted, stop, lines):
    asked = lost = 0
    gap = 0.0
    last = time.monotonic()
    while not stop.is_set():
        asked += 1
        query = question(name, asked % 65536)
        try:
            good = is_answer(ask(address, query), query, wanted)
        except (OSError, struct.error):
            good = False
        now = time.monotonic()
        if good:
            gap = max(gap, now - last)
            last = now
        else:
            lost += 1
        stop.wait(PAUSE)
    # Silence that lasted until the end counts too.
    gap = max(gap, time.monotonic() - last - PAUSE)
    lines.append(f"{protocol} asked={asked} lost={lost} longest_gap_ms={gap * 1000:.0f}")


def main():
    address, name, wanted = sys.argv[1:]
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    lines = []
    threads = [
        threading.Thread(
            target=watch, args=(protocol, ask, address, name, wanted, stop, lines)
        )
        for protocol, ask in (("udp", ask_udp), ("tcp", ask_tcp))
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    print("\n".join(sorted(lines)))


if __name__ == "__main__":
    main()
