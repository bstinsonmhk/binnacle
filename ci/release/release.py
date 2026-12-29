#!/usr/bin/env python3
"""Decides whether a commit is a release, and writes the release notes.

    release.py plan  OUTPUT_DIR
    release.py notes OUTPUT_DIR VERSION [IMAGE@DIGEST]

`plan` runs for pushes to main, and before that for every pull request to main, so
that a mistake shows before the merge. A release is a version in Cargo.toml that
has no tag yet. It saves the pull request and the milestone for `notes`.

Talks to GitHub through `gh api`, reading only. Everything that comes from there may
be written by strangers, and is treated as text.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

# 0.1.0 has notes only, and the maintainer publishes it by hand.
FIRST_AUTOMATIC = (0, 2, 0)
GROUPS = (("enhancement", "Added"), ("bug", "Fixed"), ("documentation", "Documentation"))


class Refused(Exception):
    """This commit must not be released, or not be merged like this."""


@dataclass
class Plan:
    release: bool
    version: str
    reason: str
    milestone: dict | None = None
    warnings: list[str] = field(default_factory=list)


def parse(version: str) -> tuple[int, int, int]:
    match = re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version)
    if not match:
        raise Refused(f"version {version!r} is not of the form X.Y.Z")
    return tuple(map(int, match.groups()))


def section(body: str | None, *titles: str) -> str:
    """The text below the first of these headings, without comments."""
    text = re.sub(r"<!--.*?-->", "", (body or "").replace("\r\n", "\n"), flags=re.DOTALL)
    for title in titles:
        match = re.search(rf"^##[ \t]+{re.escape(title)}\b[^\n]*\n(.*?)(?=^##[ \t]|\Z)", text, re.M | re.S | re.I)
        if match and match[1].strip():
            return match[1].strip()
    return ""


def with_version(pulls: list[dict], version: str, version_at: Callable[[str], str]) -> list[dict]:
    """The pull requests merged into main with this version, oldest first.

    If the release of the first one failed, a later one finishes it, but the notes
    still belong to the first. Looks back from the newest until the version was a
    different one."""
    found = []
    merged = [p for p in pulls if p["merged_at"] and p["base"]["ref"] == "main"]
    for pull in sorted(merged, key=lambda p: p["merged_at"], reverse=True):
        if version_at(pull["merge_commit_sha"]) != version:
            break
        found.insert(0, pull)
    return found


def decide(version: str, tags: list[str], pull: dict | None, milestones: list[dict], from_milestone: bool) -> Plan:
    """The rules. `pull` is where the notes come from. `from_milestone` is true for a milestone pull request, which
    exists to be released, so for that a missing release is a mistake."""
    number = parse(version)
    reason = ""
    if f"v{version}" in tags:
        reason = f"v{version} already exists"
    elif number < FIRST_AUTOMATIC:
        reason = f"{version} is published by hand, without an image"
    if reason:
        if from_milestone:
            raise Refused(f"{reason}. Raise the version in Cargo.toml and Cargo.lock")
        return Plan(False, version, reason)

    released = [parse(tag[1:]) for tag in tags if re.fullmatch(r"v\d+\.\d+\.\d+", tag)]
    if released and number < max(released):
        raise Refused(f"{version} is lower than {'.'.join(map(str, max(released)))}, which is released")
    if pull is None:
        raise Refused(f"{version} has no release, but this commit did not come from a merged pull request")
    if not section(pull.get("body"), "Highlights"):
        raise Refused(f'pull request #{pull["number"]} has no "## Highlights" section, which starts the release notes')

    plan = Plan(True, version, f"{version} has no release yet")
    # 0.N.0 is milestone N. A fix release has none.
    if number[0] == 0 and number[2] == 0:
        title = re.compile(rf"M{number[1]}\b")
        plan.milestone = next((m for m in milestones if title.match(m["title"])), None)
        if plan.milestone is None:
            raise Refused(f"there is no GitHub milestone whose title starts with M{number[1]}")
        if released and max(released) < (0, number[1] - 1, 0):
            plan.warnings.append(f"0.{number[1] - 1}.0 is not released, and cannot be after this")
        if plan.milestone.get("open_issues"):
            plan.warnings.append(f"{plan.milestone['title']} has {plan.milestone['open_issues']} open issues")
    return plan


def merge_warning(parents: int, branch: str) -> str:
    """For a pull request from a milestone branch that is on main. It needs a
    merge commit, which has two parents. A squash or a rebase leaves one.

    Only a warning: the code is the same and was tested, and refusing would not
    undo the merge."""
    if parents > 1:
        return ""
    return (
        "This pull request was squashed or rebased, but one from a milestone branch needs a merge commit. "
        "The code on main is right, and a release goes on. But main now has copies instead of the commits that "
        f"issues refer to. Do not rewrite main. Merge main into {branch} before work goes on there, or the "
        "next milestone's pull request will list all of these commits again and may conflict"
    )


def plain(text: str) -> str:
    """A title as text: no markup, no mention that notifies somebody."""
    text = re.sub(r"([\\`*_\[\]<>#|~])", r"\\\1", " ".join(text.split()))
    return text.replace("@", "@\u200b")


def notes(version: str, pull: dict, milestone: dict | None, issues: list[dict], image: str, later: Iterable[int] = ()) -> str:
    lines = [section(pull.get("body"), "Highlights"), ""]
    # Not what was closed without a change, and not the milestone's own issue.
    left = [
        i for i in issues
        if "pull_request" not in i
        and i.get("state_reason") == "completed"
        and "tracking" not in {label["name"] for label in i["labels"]}
    ]  # fmt: skip
    for label, title in (*GROUPS, (None, "Other changes")):
        chosen = [i for i in left if label is None or label in {x["name"] for x in i["labels"]}]
        left = [i for i in left if i not in chosen]
        if chosen:
            lines += [f"## {title}", ""]
            lines += [f"- {plain(i['title'])} (#{i['number']})" for i in sorted(chosen, key=lambda i: i["number"])]
            lines.append("")
    if missing := section(pull.get("body"), "Not done"):
        lines += ["## Not done, or not verified", "", missing, ""]
    if image:
        name = image.split("@")[0]
        lines += [
            "## Image", "", "For amd64 and arm64. The digest names exactly this build:", "",
            "```sh", f"docker pull {name}:{version}", f"docker pull {image}", "```", "",
            "The licences of everything in it are in `/licenses`, and attached here.", "",
        ]  # fmt: skip
    where = f"Milestone: [{plain(milestone['title'])}]({milestone['html_url']}?closed=1). " if milestone else ""
    warning = " Before 1.0, any 0.N.0 may change settings." if version.startswith("0.") else ""
    *most, final = [f"#{number}" for number in (pull["number"], *later)]
    requests = f"Pull requests: {', '.join(most)} and {final}" if most else f"Pull request: {final}"
    lines.append(f"{where}{requests}.{warning}")
    return "\n".join(lines).strip() + "\n"


# --- GitHub ------------------------------------------------------------------


def api(path: str) -> list | dict:
    done = subprocess.run(["gh", "api", "--paginate", path], check=True, stdout=subprocess.PIPE, text=True)
    return json.loads(done.stdout)


def merged_pull(repository: str, commit: str) -> dict | None:
    """The pull request whose merge made this commit of main."""
    for attempt in range(6):
        # Right after a merge GitHub may not know the connection yet.
        time.sleep(10 if attempt else 0)
        for pull in api(f"repos/{repository}/commits/{commit}/pulls"):
            if pull["merged_at"] and pull["base"]["ref"] == "main" and pull["merge_commit_sha"] == commit:
                return pull
    return None


def version_at(repository: str, commit: str) -> str:
    """The version in Cargo.toml at an earlier commit, or "" if there is none."""
    file = api(f"repos/{repository}/contents/Cargo.toml?ref={commit}")
    return tomllib.loads(base64.b64decode(file["content"]).decode())["package"].get("version", "")


def say(level: str, title: str, message: str) -> None:
    message = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{level} title={title}::{message}")


def summarise(*lines: str) -> None:
    """Adds paragraphs to the page of this run."""
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as file:
            file.writelines(f"{line}\n\n" for line in lines)


def plan_command(out: Path) -> None:
    repository, event = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_EVENT_NAME"]
    with open("Cargo.toml", "rb") as file:
        version = tomllib.load(file)["package"]["version"]
    if event == "pull_request":
        payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text("utf-8"))
        # Asked again, so that a re-run sees a description that was changed since.
        pull = api(f"repos/{repository}/pulls/{payload['pull_request']['number']}")
    else:
        pull = merged_pull(repository, os.environ["GITHUB_SHA"])
    branch = pull["head"]["ref"] if pull else ""
    from_milestone = bool(
        pull
        and any(fnmatchcase(branch, pattern) for pattern in os.environ["MILESTONE_BRANCHES"].split())
        and (pull["head"]["repo"] or {}).get("full_name") == repository
    )
    milestone_pull = event == "pull_request" and from_milestone
    badly_merged = ""
    if event == "pull_request":
        method = '"Create a merge commit"' if from_milestone else '"Squash and merge"'
        say("notice", "Merge method", f"Merge this with {method}")
        summarise(f"Merge this with **{method}**.")
    elif from_milestone:
        # Not the "commits" endpoint, which splits a large commit over several pages.
        commit = api(f"repos/{repository}/git/commits/{os.environ['GITHUB_SHA']}")
        if badly_merged := merge_warning(len(commit["parents"]), branch):
            say("warning", "Wrong merge method", badly_merged)
            summarise(f"**Wrong merge method.** {badly_merged}.")
    tags = [ref["ref"].removeprefix("refs/tags/") for ref in api(f"repos/{repository}/git/matching-refs/tags/v")]
    milestones = api(f"repos/{repository}/milestones?state=all&per_page=100")
    source, later = pull, []
    if pull and f"v{version}" not in tags:
        merged = api(f"repos/{repository}/pulls?state=closed&base=main&sort=updated&direction=desc&per_page=100")
        with_it = with_version(merged, version, lambda commit: version_at(repository, commit))
        source = with_it[0] if with_it else pull
        later = [p["number"] for p in with_it[1:]]
        # Not merged yet, or GitHub's list is behind.
        if pull["number"] not in (source["number"], *later):
            later.append(pull["number"])
    on_main = os.environ["GITHUB_REF"] == "refs/heads/main"
    try:
        plan = decide(version, tags, source, milestones, milestone_pull)
    except Refused as refused:
        # Elsewhere this is only a rehearsal.
        level = "error" if on_main or milestone_pull or pull else "notice"
        say(level, "Release refused", str(refused))
        if level == "error":
            raise SystemExit(1) from None
        plan = Plan(False, version, str(refused))

    if plan.release:
        what = "Releasing" if on_main else "Merging this will release"
        say("notice", "Release", f"{what} v{version}")
        if later:
            say("notice", "Release notes", f"They come from #{source['number']}, which brought v{version} but did not release it")
        for warning in plan.warnings:
            say("warning", "Release", warning)
    else:
        say("notice", "No release", plan.reason)
    out.mkdir(parents=True, exist_ok=True)
    saved = {"pull": source, "later": later, "milestone": plan.milestone, "badly_merged": badly_merged}
    (out / "plan.json").write_text(json.dumps(saved), "utf-8")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
            print(f"version={version}", file=file)
            print(f"release={str(plan.release).lower()}", file=file)
            # The tip of the merged branch, where the live comparison may have run.
            print(f"tip={pull['head']['sha'] if pull else ''}", file=file)


def notes_command(out: Path, version: str, image: str = "") -> None:
    repository = os.environ["GITHUB_REPOSITORY"]
    saved = json.loads((out / "plan.json").read_text("utf-8"))
    # On the page of the run, and not in the notes, which are for users.
    if saved["badly_merged"]:
        summarise(f"**Wrong merge method.** {saved['badly_merged']}.")
    issues = []
    if milestone := saved["milestone"]:
        issues = api(f"repos/{repository}/issues?milestone={milestone['number']}&state=closed&per_page=100")
    (out / "notes.md").write_text(notes(version, saved["pull"], milestone, issues, image, saved["later"]), "utf-8")


if __name__ == "__main__":
    command, folder, *rest = sys.argv[1:]
    {"plan": plan_command, "notes": notes_command}[command](Path(folder), *rest)
