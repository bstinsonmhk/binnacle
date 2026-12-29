"""Tests the rules for releases, without GitHub.

Run from the repository root:  python3 -m unittest discover -s ci/release/tests
"""

import base64
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

RELEASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RELEASE))

import release  # noqa: E402
from release import Refused, decide, notes, section  # noqa: E402

PULL = {
    "number": 40,
    "body": "## What and why\n\nx\n\n## Highlights\r\n\r\n<!-- hint -->\r\nBlocks ads.\n\n"
    "## Not done, or not verified\n\nNo web page.\n",
}
MILESTONES = [
    {"number": 1, "title": "M2 Blocking", "open_issues": 0, "html_url": "https://example.org/1"},
    {"number": 9, "title": "M20 Later", "open_issues": 0, "html_url": "https://example.org/9"},
]


def plan(version, tags=(), pull=PULL, milestones=MILESTONES, development=False):  # noqa: B006
    return decide(version, list(tags), pull, milestones, development)


class Rules(unittest.TestCase):
    def test_a_new_milestone_version_is_released(self):
        found = plan("0.2.0", ["v0.1.0"])
        self.assertTrue(found.release)
        self.assertEqual(found.milestone["number"], 1)

    def test_a_version_with_a_tag_is_not(self):
        self.assertFalse(plan("0.2.0", ["v0.1.0", "v0.2.0"]).release)

    def test_0_1_0_is_never_published_by_the_workflow(self):
        for tags in ([], ["v0.1.0"]):
            self.assertFalse(plan("0.1.0", tags).release)
            self.assertFalse(plan("0.1.9", tags).release)

    def test_a_milestone_pull_request_must_release_something(self):
        for version in ("0.1.0", "0.2.0"):
            with self.assertRaisesRegex(Refused, "Raise the version"):
                plan(version, ["v0.2.0"], development=True)

    def test_refusals(self):
        for changes, why in (
            ({"version": "0.2"}, "form"),
            ({"version": "0.2.0-rc1"}, "form"),
            ({"version": "0.2.0; id"}, "form"),
            ({"version": "0.2.0", "tags": ["v0.3.0"]}, "lower"),
            ({"version": "0.2.0", "pull": None}, "merged pull request"),
            ({"version": "0.2.0", "pull": {"number": 1, "body": "## Highlights\n<!-- hint -->\n## Next\nx"}}, "Highlights"),
            ({"version": "0.2.0", "pull": {"number": 1, "body": None}}, "Highlights"),
            ({"version": "0.3.0"}, "M3"),
        ):
            with self.subTest(changes), self.assertRaisesRegex(Refused, why):
                plan(**changes)

    def test_versions_compare_as_numbers_and_fixes_need_no_milestone(self):
        self.assertTrue(plan("0.10.1", ["v0.9.0", "v0.10.0"]).release)

    def test_a_milestone_that_was_left_out_is_mentioned(self):
        fourth = [{"title": "M4 Zones", "number": 4}]
        self.assertIn("0.3.0 is not released", plan("0.4.0", ["v0.2.0", "v0.2.1"], milestones=fourth).warnings[0])
        for last in ("v0.3.0", "v0.3.2"):
            self.assertEqual(plan("0.4.0", [last], milestones=fourth).warnings, [])

    def test_a_fix_is_released_while_later_milestones_are_in_work(self):
        self.assertTrue(plan("0.2.1", ["v0.1.0", "v0.2.0"], milestones=[]).release)
        with self.assertRaisesRegex(Refused, "Highlights"):
            plan("0.2.1", ["v0.2.0"], pull={"number": 1, "body": "Only a fix."})

    def test_open_issues_are_mentioned(self):
        self.assertIn("3 open", plan("0.2.0", milestones=[{**MILESTONES[0], "open_issues": 3}]).warnings[0])


class MergeMethods(unittest.TestCase):
    """The whole `plan` command, with GitHub's answers after each kind of merge.

    Assumes that merge_commit_sha is the new tip of main each time: the merge commit,
    the squashed commit, or the last rebased one. If it is not, the plan is refused.
    """

    TIP = "c" * 40

    def run_plan(self, event, branch="development", parents=2, version="0.2.0", fork=False, merge_sha=TIP, earlier=()):
        """`earlier`: (pull request, version) for what was merged before, oldest first."""
        pull = {
            **PULL, "merged_at": "2026-12-28T00:00:00Z", "merge_commit_sha": merge_sha, "base": {"ref": "main"},
            "head": {"ref": branch, "sha": "d" * 40, "repo": {"full_name": "stranger/r" if fork else "o/r"}},
        }  # fmt: skip
        answers = {
            f"repos/o/r/commits/{self.TIP}/pulls": [pull],
            "repos/o/r/pulls/40": pull,
            f"repos/o/r/git/commits/{self.TIP}": {"parents": [{"sha": "e"}] * parents},
            "repos/o/r/git/matching-refs/tags/v": [{"ref": "refs/tags/v0.1.0"}],
            "repos/o/r/milestones?state=all&per_page=100": MILESTONES,
            "repos/o/r/issues?milestone=1&state=closed&per_page=100": [],
        }
        merged, versions = [pull] if event == "push" else [], {merge_sha: version}
        for number, (body, its_version) in enumerate(earlier, 30):
            merged.append({"number": number, "body": body, "merged_at": f"2026-12-27T00:00:{number}Z",
                           "merge_commit_sha": f"m{number}", "base": {"ref": "main"}})  # fmt: skip
            versions[f"m{number}"] = its_version
        merged.append({"number": 99, "merged_at": None, "base": {"ref": "main"}})
        answers["repos/o/r/pulls?state=closed&base=main&sort=updated&direction=desc&per_page=100"] = merged
        for commit, its_version in versions.items():
            text = f'[package]\nversion = "{its_version}"\n'
            answers[f"repos/o/r/contents/Cargo.toml?ref={commit}"] = {"content": base64.encodebytes(text.encode())}
        before = os.getcwd()
        with tempfile.TemporaryDirectory() as folder:
            paths = {name: Path(folder, name) for name in ("event", "output", "summary")}
            Path(folder, "Cargo.toml").write_text(f'[package]\nversion = "{version}"\n')
            paths["event"].write_text(json.dumps({"pull_request": {"number": 40}}))
            env = {
                "GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_NAME": event, "GITHUB_SHA": self.TIP,
                "GITHUB_REF": "refs/heads/main" if event == "push" else "refs/pull/40/merge",
                "MILESTONE_BRANCHES": "work/m[0-9]* development", "GITHUB_EVENT_PATH": str(paths["event"]),
                "GITHUB_OUTPUT": str(paths["output"]), "GITHUB_STEP_SUMMARY": str(paths["summary"]),
            }  # fmt: skip
            os.chdir(folder)
            try:
                with (
                    mock.patch.dict(os.environ, env), mock.patch.object(release, "api", answers.__getitem__),
                    mock.patch.object(release.time, "sleep"), redirect_stdout(io.StringIO()) as log,
                ):  # fmt: skip
                    release.plan_command(Path("out"))
                    self.planned = paths["summary"].read_text() if paths["summary"].exists() else ""
                    paths["summary"].write_text("")
                    self.notes, self.published = "", ""
                    if "release=true" in paths["output"].read_text():
                        release.notes_command(Path("out"), version)
                        self.notes, self.published = Path("out/notes.md").read_text(), paths["summary"].read_text()
                self.output = paths["output"].read_text()
            finally:
                os.chdir(before)
        return log.getvalue()

    def test_a_merge_commit_is_released_without_a_word(self):
        log = self.run_plan("push", parents=2)
        self.assertIn("release=true", self.output)
        self.assertNotIn("Wrong merge method", log + self.planned + self.published)

    def test_a_squash_or_a_rebase_is_released_with_a_loud_warning(self):
        # They look the same from here: one parent, and the tip of main.
        log = self.run_plan("push", parents=1)
        self.assertIn("release=true", self.output)
        self.assertIn("::warning title=Wrong merge method::", log)
        for page in (self.planned, self.published):
            self.assertIn("Merge main into development", page)
        self.assertNotIn("merge method", self.notes)

    MILESTONE = "## Highlights\n\nThe milestone's text."

    def test_a_later_pull_request_finishes_a_release_with_the_notes_of_the_first(self):
        # As for 0.2.0: the milestone was merged, its release was stopped, and a fix
        # with no highlights of its own follows. #30 belongs to the version before.
        earlier = [("## Highlights\nold", "0.1.0"), (self.MILESTONE, "0.2.0"), ("a small one", "0.2.0")]
        for event in ("pull_request", "push"):
            for body in ("Only a fix.", "## Highlights\n\nNot these."):
                with self.subTest(event=event, body=body), mock.patch.dict(PULL, body=body):
                    log = self.run_plan(event, earlier=earlier)
                    self.assertIn("release=true", self.output)
                    self.assertIn(f"tip={'d' * 40}", self.output)  # What was tested is still the fix.
                    self.assertIn("They come from #31", log)
                    self.assertTrue(self.notes.startswith("The milestone's text."))
                    self.assertIn("Milestone: [M2 Blocking]", self.notes)
                    self.assertIn("Pull requests: #31, #32 and #40.", self.notes)
                    self.assertNotIn("Not these", self.notes)

    def test_a_new_version_uses_its_own_pull_request(self):
        for event in ("pull_request", "push"):
            self.run_plan(event, earlier=[(self.MILESTONE, "0.1.0")])
            self.assertTrue(self.notes.startswith("Blocks ads."))
            self.assertIn("Pull request: #40.", self.notes)

    def test_no_highlights_anywhere_is_refused(self):
        with mock.patch.dict(PULL, body="Only a fix."), self.assertRaises(SystemExit):
            self.run_plan("pull_request", earlier=[("nothing", "0.2.0")])

    def test_other_pull_requests_may_be_squashed(self):
        for changes in ({"branch": "fix"}, {"fork": True}):
            with self.subTest(changes):
                log = self.run_plan("push", parents=1, version="0.1.0", **changes)
                self.assertNotIn("Wrong merge method", log + self.planned)

    def test_a_commit_that_is_not_the_result_of_the_merge_is_refused(self):
        # Such as an earlier commit of a rebase.
        with self.assertRaises(SystemExit):
            self.run_plan("push", merge_sha="f" * 40)

    def test_the_pull_request_says_how_to_merge_it(self):
        for changes, method in (
            ({}, "Create a merge commit"),
            ({"branch": "fix", "version": "0.1.0"}, "Squash and merge"),
            ({"fork": True}, "Squash and merge"),
        ):
            with self.subTest(changes):
                self.assertIn(f'Merge this with "{method}"', self.run_plan("pull_request", **changes))
                self.assertIn(method, self.planned)

    def test_every_milestone_branch_counts_as_one(self):
        for branch in ("development", "work/m4-zones"):
            with self.subTest(branch):
                self.assertIn('"Create a merge commit"', self.run_plan("pull_request", branch=branch))
                self.assertIn(f"Merge main into {branch}", self.run_plan("push", branch=branch, parents=1))
                # Without a new version it would release nothing, which is a mistake here.
                with self.assertRaises(SystemExit):
                    self.run_plan("pull_request", branch=branch, version="0.1.0")
        for branch in ("work/typo", "development2", "agent/x/1"):
            with self.subTest(branch):
                self.assertIn('"Squash and merge"', self.run_plan("pull_request", branch=branch, version="0.1.0"))


class Notes(unittest.TestCase):
    def issue(self, number, title, *labels, **changes):
        names = [{"name": label} for label in labels]
        return {"number": number, "title": title, "labels": names, "state_reason": "completed", **changes}

    def test_the_whole_text(self):
        issues = [
            self.issue(7, "Crash", "bug", "area:server"),
            self.issue(5, "Log queries", "enhancement"),
            self.issue(6, "Tidy up", "chore"),
            self.issue(23, "Milestone 2", "tracking"),
            self.issue(8, "Declined", "bug", state_reason="not_planned"),
            self.issue(9, "A pull request", pull_request={}),
        ]
        text = notes("0.2.0", PULL, MILESTONES[0], issues, "ghcr.io/x/y@sha256:abc")
        self.assertTrue(text.startswith("Blocks ads.\n"))
        order = ["## Added", "Log queries (#5)", "## Fixed", "Crash (#7)", "## Other changes", "Tidy up (#6)",
                 "## Not done", "No web page.", "ghcr.io/x/y:0.2.0", "ghcr.io/x/y@sha256:abc", "#40"]  # fmt: skip
        places = [text.index(part) for part in order]
        self.assertEqual(places, sorted(places))
        for absent in ("Milestone 2 ", "Declined", "A pull request", "hint"):
            self.assertNotIn(absent, text)

    def test_titles_from_strangers_are_only_text(self):
        text = notes("0.2.0", PULL, None, [self.issue(1, "@all [x](http://e) <img>\n# Big `a`")], "")
        self.assertNotIn("@all", text)
        self.assertIn(r"\[x\](http://e) \<img\> \# Big \`a\` (#1)", text)

    def test_sections(self):
        self.assertEqual(section("## Highlightsmore\nno\n## Highlights\nyes", "Highlights"), "yes")
        self.assertEqual(section("## Highlights\none\n### Sub\ntwo\n## Next", "Highlights"), "one\n### Sub\ntwo")


class WaitForRun(unittest.TestCase):
    """ci/wait-for-run.sh with a stand-in for gh."""

    SHA = "a" * 40

    def wait(self, *runs, event="push"):
        """Each call to gh answers with the next of `runs`; the last one repeats."""
        with tempfile.TemporaryDirectory() as folder:
            for number, answer in enumerate(runs, 1):
                items = ", ".join(
                    f'{{"event": "{e}", "status": "{s}", "conclusion": "{c}", "html_url": "u"}}' for e, s, c in answer
                )
                Path(folder, f"{number}.json").write_text(f'{{"workflow_runs": [{items}]}}')
            gh = Path(folder, "gh")
            gh.write_text(
                f'#!/bin/bash\ncd {folder}; n=$(($(cat n 2>/dev/null || echo 0) + 1)); echo $n >n\n'
                f"[ $n -le {len(runs)} ] || n={len(runs)}; cat $n.json\n"
            )
            gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
            env = {"PATH": f"{folder}:{os.environ['PATH']}", "GITHUB_REPOSITORY": "o/r",
                   "WAIT_PAUSE": "0.05", "WAIT_PATIENCE": "1"}  # fmt: skip
            command = [RELEASE.parent / "wait-for-run.sh", "ci.yml", "1", event, self.SHA, ""]
            return subprocess.run(command, env=env, capture_output=True, text=True, timeout=50).returncode

    def test_waits_for_success(self):
        done, busy = ("push", "completed", "success"), ("push", "in_progress", "")
        self.assertEqual(self.wait([done]), 0)
        self.assertEqual(self.wait([], [busy], [busy], [done]), 0)
        self.assertEqual(self.wait([("push", "completed", "failure"), done]), 0)

    def accept(self, runs, jobs):
        """Like `wait` with --judge. `runs` has the conclusion of each run, or None while
        it goes on. `jobs` has those of its jobs "Good" and "No red", None for no such job."""
        with tempfile.TemporaryDirectory() as folder:
            items = [
                {"id": n, "event": "push", "status": "completed" if c else "in_progress", "conclusion": c, "html_url": f"u{n}"}
                for n, c in enumerate(runs)
            ]
            Path(folder, "runs.json").write_text(json.dumps({"workflow_runs": items}))
            for n, conclusions in enumerate(jobs):
                found = [{"name": "Live DNS verdict", "conclusion": "failure"}]
                found += [{"name": k, "conclusion": c} for k, c in zip(("Good", "No red"), conclusions, strict=True) if c]
                Path(folder, f"jobs{n}.json").write_text(json.dumps({"jobs": found}))
            gh = Path(folder, "gh")
            gh.write_text(
                f'#!/bin/bash\ncd {folder}\ncase "$2" in\n'
                '*/actions/runs/*/jobs*) n=${2#*/actions/runs/}; cat "jobs${n%%/*}.json" ;;\n*) cat runs.json ;;\nesac\n'
            )
            gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
            summary, output = Path(folder, "summary"), Path(folder, "output")
            env = {"PATH": f"{folder}:{os.environ['PATH']}", "GITHUB_REPOSITORY": "o/r", "WAIT_PAUSE": "0.05",
                   "WAIT_PATIENCE": "1", "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(output)}  # fmt: skip
            # No minutes at all, so that a run that goes on is given up at once.
            command = [RELEASE.parent / "wait-for-run.sh", "--judge", "Good", "No red", "live.yml", "0", "any", self.SHA]
            code = subprocess.run(command, env=env, capture_output=True, text=True, timeout=50).returncode
            warned = summary.exists() and "not green" in summary.read_text() and "warning=" in output.read_text()
            return code, warned

    # What the two jobs say after each kind of run.
    GREEN = SLOW = ("success", "success")  # SLOW: only two Unbounds did not agree.
    UNSURE = ("failure", "success")
    RED = ("failure", "failure")
    NONE = (None, None)

    def test_one_good_run_is_enough(self):
        self.assertEqual(self.accept(["success"], [self.GREEN]), (0, False))
        self.assertEqual(self.accept(["failure"], [self.SLOW]), (0, True))
        for other, jobs in (("failure", self.UNSURE), ("cancelled", self.NONE), ("cancelled", ("cancelled", "cancelled"))):
            with self.subTest(other=other, jobs=jobs):
                self.assertEqual(self.accept(["success", other], [self.GREEN, jobs]), (0, False))
                self.assertEqual(self.accept([other, "failure"], [jobs, self.SLOW]), (0, True))

    def test_a_wrong_answer_on_either_commit_stops_it(self):
        for good, jobs in (("success", self.GREEN), ("failure", self.SLOW)):
            for bad in ("failure", "cancelled", "timed_out"):
                with self.subTest(good=good, bad=bad):
                    self.assertEqual(self.accept([good, bad], [jobs, self.RED]), (1, False))
                    self.assertEqual(self.accept([bad, good], [self.RED, jobs]), (1, False))
            # No answer from a run that failed, or not yet, might be a wrong one.
            self.assertEqual(self.accept([good, "failure"], [jobs, self.NONE]), (1, False))
            self.assertEqual(self.accept([good, "failure"], [jobs]), (1, False))
            self.assertEqual(self.accept([good, None], [jobs]), (1, False))

    def test_nothing_good_is_not_enough(self):
        for runs, jobs in (
            ([], []),
            (["failure"], [self.UNSURE]),
            (["failure"], [("skipped", "success")]),
            (["failure"], [("cancelled", "success")]),
            (["failure"], [(None, "success")]),
            (["cancelled"], [self.GREEN]),
            (["timed_out"], [self.GREEN]),
        ):
            with self.subTest(runs=runs, jobs=jobs):
                self.assertEqual(self.accept(runs, jobs), (1, False))
        self.assertEqual(self.wait([("push", "completed", "failure")]), 1)

    def test_nothing_else_is_success(self):
        for conclusion in ("failure", "cancelled", "skipped", "timed_out"):
            with self.subTest(conclusion):
                self.assertEqual(self.wait([("push", "completed", conclusion)]), 1)
        self.assertEqual(self.wait([]), 1)

    def test_other_events_do_not_count_unless_asked(self):
        pull = ("pull_request", "completed", "success")
        self.assertEqual(self.wait([pull]), 1)
        self.assertEqual(self.wait([pull], event="any"), 0)


if __name__ == "__main__":
    unittest.main()
