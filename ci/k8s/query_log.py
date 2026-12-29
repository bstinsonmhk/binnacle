#!/usr/bin/python3
"""Prints the queries for a name from a query log, while Binnacle writes to it.

Usage: query_log.py FILE NAME

One line per query: client, instance, outcome.
"""

import sqlite3
import sys


def main():
    path, name = sys.argv[1:]
    log = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    rows = log.execute(
        "SELECT client, instance, outcome FROM query_log"
        " WHERE rtrim(lower(name), '.') = ? ORDER BY id",
        (name,),
    )
    for row in rows:
        print(*row)


if __name__ == "__main__":
    main()
