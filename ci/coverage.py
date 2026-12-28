#!/usr/bin/env python3
"""Fails if the tests reach less of the code that decides about answers than before.

Usage: coverage.py REPORT.json   (from `cargo llvm-cov --json`)

Counts regions, the smallest pieces that the compiler tells apart. Test code is left
out: it nearly always runs, so it would hide what does not. There is no floor for the
rest, and none for the whole: a number that is a goal gets tests written for it.
"""

import json
import os
import sys

# Percent. A little below what was measured on 2026-12-28, because some code only
# runs when threads meet in a certain order. Raise a floor when tests were added; do
# not lower one without a reason in the commit message.
FLOORS = {"src/cache": 97.0, "src/pipeline": 96.0, "src/resolve": 91.0}
# Files that hold only tests, or what tests need. "5tests" is how the compiler writes
# the name of a module `tests` in the name of a function.
TEST_FILES = ("tests.rs", "testing.rs", "stress.rs", "properties.rs", "fake.rs")
CODE = 0  # Other kinds of region are gaps, skipped lines and macros.


def covered_regions(report: dict) -> dict[str, dict[tuple, bool]]:
    """For each file, its regions and whether any test ran them."""
    files: dict[str, dict[tuple, bool]] = {}
    for function in report["data"][0]["functions"]:
        if "5tests" in function["name"]:
            continue
        for *place, count, file, _, kind in function["regions"]:
            path = function["filenames"][file]
            if kind == CODE and not path.endswith(TEST_FILES):
                # A generic function appears once for each type it is used with.
                regions = files.setdefault(path, {})
                regions[tuple(place)] = regions.get(tuple(place), False) or count > 0
    return files


def judge(files: dict[str, dict[tuple, bool]], floors: dict[str, float]) -> tuple[list[str], bool]:
    """The lines of a table, and whether every floor was reached."""
    rows, good = ["| Code | Reached | Floor |", "| --- | --- | --- |"], True
    for directory, floor in floors.items():
        found = {path: r for path, r in files.items() if f"/{directory}/" in f"/{path}"}
        total = sum(len(r) for r in found.values())
        reached = sum(sum(r.values()) for r in found.values())
        # No code at all means that the directory was renamed.
        percent = 100 * reached / total if total else 0.0
        verdict = "" if percent >= floor and total else " **too low**"
        good = good and not verdict
        rows.append(f"| `{directory}` | {percent:.1f}% of {total} regions{verdict} | {floor:.0f}% |")
        missed = {path: [place[0] for place, ran in r.items() if not ran] for path, r in found.items()}
        for path, lines in sorted(missed.items()):
            if lines:
                name = path[path.index(directory) :]
                rows.append(f"| {name} | not reached: line {', '.join(map(str, sorted(set(lines))))} | |")
    return rows, good


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as report_file:
        table, passed = judge(covered_regions(json.load(report_file)), FLOORS)
    print("\n".join(table))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as page:
            print("## Coverage", "", *table, "", sep="\n", file=page)
    sys.exit(0 if passed else 1)
