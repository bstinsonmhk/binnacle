#!/usr/bin/env python3
"""Shows what happened when a row failed that later passed.

    explain_retries.py RESULTS_JSON BINNACLE_LOG CAPTURE

A new server may not fail again, so this looks at the run itself: Binnacle's log
and its traffic with name servers during each failed attempt. They are found by
time and not by name, because the cause is often in a question about another name.
That works because compare.py asks one row at a time. Information only.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import sys
from pathlib import Path

import decode

# Docker's default network, which the container is in.
CONTAINERS = ipaddress.ip_network(os.environ.get("CONTAINERS", "172.17.0.0/16"))
MAX_ROWS, MAX_QUESTIONS, MAX_LINES = 8, 60, 200
# Seconds around an attempt. The next one starts 5 seconds later.
BEFORE, AFTER = 0.1, 1.0


def failed_attempts(row: dict) -> list[tuple[int, dict]]:
    return [(n, a) for n, a in enumerate(row["attempts"], 1) if a["verdict"] in ("WRONG", "DISAGREE")]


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
    results, log_file, capture = map(Path, argv)
    rows = [r for r in json.loads(results.read_text("utf-8"))["rows"] if r["verdict"] == "PASS-ON-RETRY"]
    if not rows:
        print("No row passed only on a retry.")
        return 0
    rows.sort(key=lambda row: not row["gate"])

    log = log_file.read_text("utf-8", "replace") if log_file.exists() else ""
    print(f"{log_file.name} has {len(log.splitlines())} lines")
    notes: list[str] = []
    try:
        every = [
            one
            for one in decode.messages(capture.read_bytes(), notes)
            if any(ipaddress.ip_address(end[0]) in CONTAINERS for end in (one.source, one.target))
        ]
    except (OSError, ValueError) as error:
        every = []
        notes.append(f"cannot read {capture}: {error}")

    for number, row in enumerate(rows, 1):
        print(f"\nPASS-ON-RETRY {row['id']} {row['name']} {row['type']}: {'; '.join(row['reasons'])}")
        if number > MAX_ROWS:
            print(f"  not explained, only {MAX_ROWS} rows are")
            continue
        for index, attempt in failed_attempts(row):
            seen = attempt["subject"]
            start, end = seen["started"] - BEFORE, seen["started"] + seen["ms"] / 1000 + AFTER
            title = f"{row['id']} attempt {index}"
            own_notes = list(notes)
            found = decode.exchanges((one for one in every if start <= one.time <= end), own_notes)
            exchange = decode.render(found, own_notes, MAX_QUESTIONS)
            show_group(f"{title}: Binnacle and the name servers", exchange, decode.WIDTH)
            lines = log_lines(log, start, end) or ["nothing was logged at that time"]
            show_group(f"{title}: Binnacle's log", shorten(lines, MAX_LINES), 500)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
