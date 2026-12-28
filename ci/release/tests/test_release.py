"""Tests the rules for releases, without GitHub.

Run from the repository root:  python3 -m unittest discover -s ci/release/tests
"""

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RELEASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RELEASE))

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
            ({"version": "0.2.0", "pull": {"body": "## Highlights\n<!-- hint -->\n## Next\nx"}}, "Highlights"),
            ({"version": "0.2.0", "pull": {"body": None}}, "Highlights"),
            ({"version": "0.3.0"}, "M3"),
        ):
            with self.subTest(changes), self.assertRaisesRegex(Refused, why):
                plan(**changes)

    def test_versions_compare_as_numbers_and_fixes_need_no_milestone(self):
        self.assertTrue(plan("0.10.1", ["v0.9.0", "v0.10.0"]).release)

    def test_open_issues_are_mentioned(self):
        self.assertIn("3 open", plan("0.2.0", milestones=[{**MILESTONES[0], "open_issues": 3}]).warnings[0])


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
