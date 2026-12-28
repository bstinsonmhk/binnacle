#!/usr/bin/python3
"""Checks that queries are in a query log.

Usage: query_log.py STATE_DIRECTORY NAME=OUTCOME...

Works on a copy of the state directory of a server that has stopped. Prints what
it found. Exit code 1 if a query is missing or ended in another way.
"""

import pathlib
import sqlite3
import sys

# tests/hermetic/interface.rs has the same names.
VIEW = "query_log"
NAME = "name"
OUTCOME = "outcome"


def main() -> int:
    state = pathlib.Path(sys.argv[1])
    wanted = [argument.split("=") for argument in sys.argv[2:]]
    files = [path for path in state.rglob("*") if path.is_file()]
    logs = [path for path in files if path.read_bytes()[:16] == b"SQLite format 3\0"]
    if len(logs) != 1:
        print(f"wanted one SQLite file, found {logs} among {files}")
        return 1
    log = sqlite3.connect(logs[0])
    log.row_factory = sqlite3.Row
    rows = [dict(row) for row in log.execute(f"SELECT * FROM {VIEW} ORDER BY id")]
    missing = 0
    for name, outcome in wanted:
        found = [row for row in rows if row[NAME].rstrip(".").lower() == name]
        if any(row[OUTCOME] == outcome for row in found):
            print(f"ok    {name} is in the log as {outcome}")
        else:
            missing += 1
            print(f"FAIL  {name} is not in the log as {outcome}")
        for row in found[:3]:
            print(f"      | {row}")
    return min(missing, 1)


if __name__ == "__main__":
    sys.exit(main())
