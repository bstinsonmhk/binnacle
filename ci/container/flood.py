#!/usr/bin/python3
"""Asks the same question many times, one after the other, and expects an answer
to each within a second.

Usage: flood.py ADDRESS PORT COUNT NAME
"""

import socket
import struct
import sys
import time


def question(number: int, name: str) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack(">6H", number, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


def main() -> int:
    address, port, count, name = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.connect((address, port))
    client.settimeout(1)
    slowest, lost = 0.0, 0
    for number in range(count):
        message = question(number % 65536, name)
        start = time.monotonic()
        client.send(message)
        try:
            # An answer that was given up on may still arrive.
            while client.recv(4096)[:2] != message[:2]:
                pass
        except OSError:
            lost += 1
            if lost == 10:
                break
            continue
        slowest = max(slowest, time.monotonic() - start)
    print(f"{number + 1} queries, {lost} unanswered, slowest answer {slowest * 1000:.1f} ms")
    return min(lost, 1)


if __name__ == "__main__":
    sys.exit(main())
