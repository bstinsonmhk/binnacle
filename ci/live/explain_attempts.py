#!/usr/bin/env python3
"""Shows what happened during the attempts that failed in the run itself.

    explain_attempts.py RESULTS_JSON BINNACLE_LOG CAPTURE [UNBOUND_LOG]

For rows that are WRONG or passed only on a retry. A new server may not fail in the
same way (explain-wrong.sh tries that), so this shows the logs of both
resolvers and their traffic with name servers at the time. Unbound's matters when it
is the one that failed. They are found by time and not by name, because the
cause is often in a question about another name. That works because compare.py asks
one row at a time. Information only.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

import decode

# Docker's default network, which the container is in.
CONTAINERS = ipaddress.ip_network(os.environ.get("CONTAINERS", "172.17.0.0/16"))
MAX_ROWS, MAX_QUESTIONS, MAX_LINES = 8, 60, 200
# Seconds around an attempt, but never into the next question.
BEFORE, AFTER = 0.1, 1.0


def failed_attempts(row: dict) -> list[tuple[int, dict]]:
    """Also those that were not judged because the reference had no answer: what
    Binnacle learned then may be why it was wrong later."""
    return [
        (n, a) for n, a in enumerate(row["attempts"], 1) if a["verdict"] in ("WRONG", "DISAGREE", "NETWORK")
    ]


def log_lines(log: str, start: float, end: float) -> list[str]:
    """The records written in a time span, with the lines that belong to them."""
    found, inside = [], False
    for line in log.splitlines():
        try:
            time = datetime.datetime.fromisoformat(line.split(" ", 1)[0])
            inside = time.tzinfo is not None and start <= time.timestamp() <= end
        except ValueError:
            pass  # goes with the line before it
        if inside:
            found.append(line.replace("\t", " "))
    return found


def unbound_lines(log: str, start: float, end: float) -> list[str]:
    """The same for Unbound's log, whose times are whole seconds since 1970."""
    found, inside = [], False
    for line in log.splitlines():
        if stamp := re.match(r"\[(\d+)\] ", line):
            inside = int(start) <= int(stamp[1]) <= end
        if inside:
            found.append(line.replace("\t", " "))
    return found


def from_containers(one: decode.Datagram) -> bool:
    return any(ipaddress.ip_address(end[0]) in CONTAINERS for end in (one.source, one.target))


def split(every: list[decode.Datagram]) -> tuple[list[decode.Datagram], list[decode.Datagram]]:
    """Binnacle's messages, and those of Unbound, which runs on the machine itself.

    The capture has Binnacle's a second time, on their way out with the machine's
    address and perhaps another port, but the same content and the same far end."""

    def far_end(one: decode.Datagram) -> tuple:
        end = one.target if one.target[1] == decode.DNS_PORT else one.source
        return one.transport, end, one.wire

    ours = [one for one in every if from_containers(one)]
    copies = {far_end(one) for one in ours}
    return ours, [one for one in every if not from_containers(one) and far_end(one) not in copies]


def shorten(lines: list[str], limit: int) -> list[str]:
    if len(lines) <= limit:
        return lines
    first = limit // 5
    left_out = len(lines) - limit
    return [*lines[:first], f"... {left_out} lines left out ...", *lines[first + left_out :]]


def show_group(title: str, lines: list[str], width: int) -> None:
    print(f"::group::{title}")
    for line in lines:
        print(decode.safe(line, width))
    print("::endgroup::")


def main(argv: list[str]) -> int:
    results, log_file, capture = map(Path, argv[:3])
    unbound_file = Path(argv[3]) if len(argv) > 3 else None
    every_row = json.loads(results.read_text("utf-8"))["rows"]
    rows = [r for r in every_row if r["verdict"] in ("WRONG", "PASS-ON-RETRY")]
    if not rows:
        print("No row is WRONG or passed only on a retry.")
        return 0
    rows.sort(key=lambda row: (not row["gate"], row["verdict"] != "WRONG"))
    starts = sorted(a["subject"]["started"] for r in every_row for a in r["attempts"])

    log = log_file.read_text("utf-8", "replace") if log_file.exists() else ""
    print(f"{log_file.name} has {len(log.splitlines())} lines")
    unbound_log = ""
    if unbound_file and unbound_file.exists():
        unbound_log = unbound_file.read_text("utf-8", "replace")
    notes: list[str] = []
    try:
        ours, unbounds = split(list(decode.messages(capture.read_bytes(), notes)))
    except (OSError, ValueError) as error:
        ours, unbounds = [], []
        notes.append(f"cannot read {capture}: {error}")

    for number, row in enumerate(rows, 1):
        print(f"\n{row['verdict']} {row['id']} {row['name']} {row['type']}: {'; '.join(row['reasons'])}")
        if number > MAX_ROWS:
            print(f"  not explained, only {MAX_ROWS} rows are")
            continue
        for index, attempt in failed_attempts(row):
            title = f"{row['id']} original attempt {index} ({attempt['verdict']})"
            for who, side, messages in (("Binnacle", "subject", ours), ("Unbound", "reference", unbounds)):
                seen = attempt[side]
                start, end = seen["started"] - BEFORE, seen["started"] + seen["ms"] / 1000 + AFTER
                end = min([end, *(s - 0.001 for s in starts if s > seen["started"])])
                own_notes = list(notes)
                found = decode.exchanges((one for one in messages if start <= one.time <= end), own_notes)
                # A recursor never asks with RD. On the machine itself others do.
                exchange = decode.render(found, own_notes, MAX_QUESTIONS, skip_rd=who == "Unbound")
                show_group(f"{title}: {who} and the name servers", exchange, decode.WIDTH)
                lines = log_lines(log, start, end) if who == "Binnacle" else unbound_lines(unbound_log, start, end)
                lines = lines or ["nothing was logged at that time"]
                show_group(f"{title}: {who}'s log", shorten(lines, MAX_LINES), 500)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
