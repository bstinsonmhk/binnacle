#!/usr/bin/env python3
"""Opens an issue for each test that failed in some of the rounds of flaky-run.sh.

Usage: flaky_report.py DIRECTORY URL_OF_THE_RUN

Opens nothing for a test that has an open issue already. Needs GH_TOKEN with
issues: write, and GITHUB_REPOSITORY.
"""

import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path


def count(folder: Path) -> tuple[Counter[str], int]:
    """How often each test failed, and the number of rounds."""
    rounds = sorted(folder.glob("*.failed"))
    failed = Counter(name for file in rounds for name in file.read_text("utf-8").splitlines())
    return failed, len(rounds)


def title(test: str) -> str:
    return f"Flaky test: {test}"


def body(test: str, times: int, rounds: int, url: str) -> str:
    what = "It fails always, so it is broken and not flaky." if times == rounds else "It passed in the others."
    return (
        f"**What.** `{test}` failed in {times} of {rounds} rounds on the same commit. {what}\n\n"
        f"**Evidence.** {url} (the logs of the failed rounds are attached to the run)\n\n"
        "**Done when** the cause is known, and the test waits for an event instead of a time, "
        "or the code is fixed.\n"
    )


def gh(*arguments: str) -> str:
    return subprocess.run(["gh", *arguments], check=True, stdout=subprocess.PIPE, text=True).stdout


def main(folder: Path, url: str) -> int:
    failed, rounds = count(folder)
    if not rounds:
        print("No round was finished.", file=sys.stderr)
        return 1
    lines = [f"{len(failed)} tests failed in at least one of {rounds} rounds."]
    lines += [f"- `{test}`: {times} of {rounds}" for test, times in failed.most_common()]
    print("\n".join(lines))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as page:
            print("## Flaky tests", "", *lines, sep="\n", file=page)
    if not failed:
        return 0
    repository = os.environ["GITHUB_REPOSITORY"]
    known = gh("issue", "list", "--repo", repository, "--state", "open", "--limit", "1000", "--json", "title")
    titles = {issue["title"] for issue in json.loads(known)}
    for test, times in failed.most_common(5):  # More than that is one problem, not many.
        # A test's name is code from the repository, but it ends up on a public page.
        if title(test) in titles or not re.fullmatch(r"[\w:() ;,.-]+", test):
            continue
        gh("issue", "create", "--repo", repository, "--label", "bug", "--title", title(test),
           "--body", body(test, times, rounds, url))  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2]))
