#!/usr/bin/env python3
"""Shows how the advisory rows of names.yaml did on each day, to decide what to promote.

Usage: history.py [ROW...]

Reads the logs of the live runs through gh. One good day is a day on which the row
passed at the first attempt in every run. With ROW, also names the runs.
"""

import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import yaml

REPOSITORY = "bstinsonmhk/binnacle"
LINE = re.compile(r"^(\S{10})T\S+ ([A-Z][A-Z-]+) +(?:gate|advisory) +(\S+) .* (\d+)/(\d+) ms ")
SLOW = 9_900  # Milliseconds. Either side waited in vain for its first answer.


def read(log: str) -> list[tuple[str, str, str, bool]]:
    """Day, row, verdict and whether it was slow, for each row in a job's log."""
    found = (LINE.match(line) for line in log.splitlines())
    return [(m[1], m[3], m[2], max(int(m[4]), int(m[5])) >= SLOW) for m in found if m]


def tally(results: list[tuple[str, str, str, bool]]) -> dict[str, dict]:
    """For each row: its good and bad days, and how often it was slow."""
    days: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    slow: dict[str, int] = defaultdict(int)
    for day, row, verdict, was_slow in results:
        days[row][day].append(verdict)
        slow[row] += was_slow
    return {
        row: {
            "good": sorted(d for d, v in by_day.items() if set(v) == {"PASS"}),
            "bad": {d: sorted(set(v) - {"PASS"}) for d, v in sorted(by_day.items()) if set(v) != {"PASS"}},
            "runs": sum(map(len, by_day.values())),
            "slow": slow[row],
        }
        for row, by_day in days.items()
    }


def gh(path: str, query: str) -> list[str]:
    done = subprocess.run(["gh", "api", "--paginate", path, "--jq", query], stdout=subprocess.PIPE, text=True, check=True)
    return done.stdout.splitlines()


def main(wanted: list[str]) -> None:
    groups = yaml.safe_load(Path(__file__).with_name("names.yaml").read_text("utf-8"))["groups"]
    advisory = {row["id"] for group in groups.values() for row in group["rows"] if not row["gate"]}
    results = []
    for run in gh(f"repos/{REPOSITORY}/actions/workflows/live.yml/runs?per_page=100", ".workflow_runs[].id"):
        jobs = '.jobs[] | select(.name | startswith("Compare (")) | select(.conclusion != "skipped") | .id'
        for job in gh(f"repos/{REPOSITORY}/actions/runs/{run}/jobs?filter=all", jobs):
            # A log is deleted after 90 days.
            log = subprocess.run(["gh", "api", f"repos/{REPOSITORY}/actions/jobs/{job}/logs"], capture_output=True, text=True)
            rows = [r for r in read(log.stdout) if r[1].split("/")[0] in advisory]
            results += rows
            for day, row, verdict, slow in rows:
                if row.split("/")[0] in wanted:
                    print(f"{row} {day} run {run}: {verdict}{' (slow)' if slow else ''}")
    for row, seen in tally(results).items():
        bad = "; ".join(f"{day} {', '.join(verdicts)}" for day, verdicts in seen["bad"].items())
        print(f"{row:12} good days: {len(seen['good'])}  runs: {seen['runs']}  slow: {seen['slow']}  {bad}")


if __name__ == "__main__":
    main(sys.argv[1:])
