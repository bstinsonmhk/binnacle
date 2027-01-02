#!/usr/bin/env python3
"""The board of a milestone, made from the labels of its issues.

    board.py show   OWNER/NAME MILESTONE            print it
    board.py update OWNER/NAME MILESTONE ISSUE      write it into that issue
    board.py move   OWNER/NAME ISSUE STATUS         give an issue one status label

MILESTONE is the number in the milestone's web address. STATUS is one of backlog,
ready, in-progress, in-review and blocked.

An open issue is in the column of its `status:` label, or in the backlog without
one. If it is closed, it is done. `needs-maintainer` puts it under Blocked, whatever
else it says. An issue labelled `tracking` is not work, so it is left out.

The body of an issue names who does it and what it waits for:

    **Owner:** cache developer
    **Depends on:** #44, a quiet runner
    **Review by:** security reviewer

The last line is only there if the work needs a review. The verdict is a comment with
the line `**Verdict:** accepted` or `**Verdict:** changes needed`.

`update` replaces only what is between its two marks. Uses `gh api`.
"""

from __future__ import annotations

import datetime
import json
import re
import subprocess
import sys

PREFIX = "status:"
COLUMNS = {
    "backlog": "Backlog",
    "ready": "Ready",
    "in-progress": "In progress",
    "in-review": "In review",
    "blocked": "Blocked",
    "done": "Done",
}
NOTHING = ("nothing", "none", "-")
# Whose comments count as a verdict. Anybody can comment on a public issue.
TRUSTED = ("OWNER", "MEMBER", "COLLABORATOR")
START, END = "<!-- board: made by tools/board.py -->", "<!-- end of board -->"


class Problem(Exception):
    """Something the caller has to put right."""


def labels(issue: dict) -> list[str]:
    return [label["name"] for label in issue["labels"]]


def column(issue: dict) -> str:
    if issue["state"] == "closed":
        return "done"
    names = labels(issue)
    if "needs-maintainer" in names:
        return "blocked"
    found = [name.removeprefix(PREFIX) for name in names if name.startswith(PREFIX)]
    if len(found) > 1:
        raise Problem(f"#{issue['number']} has {len(found)} status labels: {', '.join(sorted(found))}")
    if found and found[0] not in COLUMNS:
        raise Problem(f"#{issue['number']} has an unknown status: {found[0]}")
    return found[0] if found else "backlog"


def field(issue: dict, name: str) -> str:
    """The text after `**name:**` at the start of a line, or below that heading, which
    is how GitHub writes the answers to an issue form."""
    body = (issue["body"] or "").replace("\r\n", "\n")
    found = re.search(rf"^(?:\*\*{name}:?\*\*:?[ \t]*|### {name}[ \t]*\n+)(\S.*)$", body, re.M | re.I)
    return found[1].strip() if found and found[1] != "_No response_" else ""


def owner(issue: dict) -> str:
    named = field(issue, "Owner").rstrip(".")
    areas = [name.removeprefix("area:") for name in labels(issue) if name.startswith("area:")]
    return named or (f"nobody yet ({', '.join(areas)})" if areas else "nobody yet")


def plain(text: str, limit: int = 120) -> str:
    """Text from an issue, which a stranger may have written, for a table: one line, no
    markup, and no mention that notifies somebody. `#12` stays a link."""
    text = "".join(c for c in " ".join(text.split()) if c.isprintable())
    text = text if len(text) <= limit else text[: limit - 1] + "…"
    return re.sub(r"([\\`*_\[\]<>|~])", r"\\\1", text).replace("@", "@\u200b")


def reviewer(issue: dict) -> str:
    named = field(issue, "Review by").rstrip(".")
    return "" if named.lower() in NOTHING else named


def verdict(comments: list[dict]) -> str:
    """The last one, or nothing."""
    found = ""
    for comment in comments:
        if comment["author_association"] in TRUSTED:
            line = r"^\*\*Verdict:?\*\*:?[ \t]*(accepted|changes needed)\b"
            for match in re.finditer(line, comment["body"] or "", re.M | re.I):
                found = match[1].lower()
    return found


def review(issue: dict, where: str) -> str:
    """Who reviews, and the verdict once there should be one."""
    name = plain(reviewer(issue))
    if not name or not (said := issue.get("verdict")) and where not in ("in-review", "done"):
        return name
    return f"{name}: {said or '**no verdict**'}"


def note(issue: dict, where: str) -> str:
    """Why it does not move."""
    if where == "done":
        return "closed without a change" if issue.get("state_reason") == "not_planned" else ""
    waits = ["**the maintainer**"] if "needs-maintainer" in labels(issue) else []
    if depends := field(issue, "Depends on").rstrip("."):
        if depends.lower() not in NOTHING:
            waits.append(plain(depends))
    return ", ".join(waits)


def board(issues: list[dict], now: datetime.datetime) -> str:
    placed: dict[str, list[dict]] = {name: [] for name in COLUMNS}
    for issue in sorted(issues, key=lambda i: i["number"]):
        if "pull_request" not in issue and "tracking" not in labels(issue):
            placed[column(issue)].append(issue)

    lines = [START, f"Made from the labels on {now:%Y-%m-%d at %H:%M} UTC. Do not edit it by hand.", ""]
    lines += ["| " + " | ".join(COLUMNS.values()) + " |", "| " + " | ".join("---" for _ in COLUMNS) + " |"]
    lines += ["| " + " | ".join(str(len(there)) for there in placed.values()) + " |", ""]

    busy: dict[str, list[dict]] = {}
    for issue in placed["in-progress"]:
        busy.setdefault(owner(issue).lower(), []).append(issue)
    for theirs in busy.values():
        if len(theirs) > 1:
            numbers = ", ".join(f"#{issue['number']}" for issue in theirs)
            lines += [f"**Over the limit of one in progress:** {plain(owner(theirs[0]))}, {numbers}", ""]

    unreviewed = [
        f"#{issue['number']}"
        for issue in placed["done"]
        if reviewer(issue) and issue.get("verdict") != "accepted" and issue.get("state_reason") != "not_planned"
    ]
    if unreviewed:
        lines += [f"**Closed without a verdict that accepts it:** {', '.join(unreviewed)}", ""]

    # First what somebody has to act on.
    for name in ("blocked", "in-review", "in-progress", "ready", "backlog", "done"):
        lines += [f"### {COLUMNS[name]}", ""]
        if not placed[name]:
            lines += ["Nothing.", ""]
            continue
        lines += ["| Issue | Owner | Review | Waits for |", "| --- | --- | --- | --- |"]
        for issue in placed[name]:
            title = f"#{issue['number']} {plain(issue['title'])}"
            lines.append(f"| {title} | {plain(owner(issue))} | {review(issue, name)} | {note(issue, name)} |")
        lines.append("")
    return "\n".join([*lines, END])


def replace(body: str, new: str) -> str:
    """Puts the board between the marks and touches nothing else."""
    if body.count(START) != 1 or body.count(END) != 1 or body.index(START) > body.index(END):
        raise Problem(f"the issue needs these two lines once each, in this order:\n{START}\n{END}")
    before, rest = body.split(START)
    return before + new + rest.split(END)[1]


def moved(names: list[str], status: str) -> list[str]:
    """The labels of an issue with this status and no other."""
    if status not in COLUMNS or status == "done":
        raise Problem(f"unknown status {status!r}; close an issue to mark it as done")
    kept = [name for name in names if not name.startswith(PREFIX)]
    return kept if status == "backlog" else [*kept, PREFIX + status]


def api(path: str, *options: str, body: dict | None = None) -> list | dict:
    command = ["gh", "api", *options, path] + (["--input", "-"] if body is not None else [])
    text = json.dumps(body) if body is not None else None
    done = subprocess.run(command, check=True, input=text, stdout=subprocess.PIPE, text=True)
    return json.loads(done.stdout)


def main(arguments: list[str]) -> None:
    match arguments:
        case ["show" | "update" as action, repository, milestone, *rest] if len(rest) == (action == "update"):
            # `--slurp`: every page is a list of its own.
            path = f"repos/{repository}/issues?milestone={milestone}&state=all&per_page=100"
            issues = [issue for page in api(path, "--paginate", "--slurp") for issue in page]
            for issue in issues:
                if reviewer(issue):
                    path = f"repos/{repository}/issues/{issue['number']}/comments?per_page=100"
                    pages = api(path, "--paginate", "--slurp")
                    issue["verdict"] = verdict([comment for page in pages for comment in page])
            new = board(issues, datetime.datetime.now(datetime.UTC))
            if action == "show":
                print(new)
                return
            path = f"repos/{repository}/issues/{rest[0]}"
            # Read right before writing, so that somebody else's edit is not lost.
            body = replace((api(path)["body"] or "").replace("\r\n", "\n"), new)
            print(api(path, "--method", "PATCH", body={"body": body})["html_url"])
        case ["move", repository, issue, status]:
            path = f"repos/{repository}/issues/{issue}"
            wanted = moved(labels(api(path)), status)
            found = api(f"{path}/labels", "--method", "PUT", body={"labels": wanted})
            print(f"#{issue}: {', '.join(label['name'] for label in found)}")
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Problem as problem:
        sys.exit(f"error: {problem}")
