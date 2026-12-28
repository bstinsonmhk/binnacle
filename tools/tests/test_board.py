"""Tests the rules of tools/board.py, without GitHub.

Run from the repository root:  python3 -m unittest discover -s tools/tests
"""

import datetime
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from board import END, START, Problem, board, column, field, moved, owner, replace  # noqa: E402

NOW = datetime.datetime(2026, 1, 2, 3, 4, tzinfo=datetime.UTC)


def issue(number, *names, title="A title", body="", **changes):
    found = {"number": number, "title": title, "body": body, "state": "open", "labels": [{"name": n} for n in names]}
    return {**found, **changes}


def parts(text):
    """The rows below each heading."""
    found = {}
    for part in text.split("### ")[1:]:
        heading, *rows = part.splitlines()
        found[heading] = [row for row in rows if row.startswith("| #")]
    return found


class Columns(unittest.TestCase):
    def test_labels_decide(self):
        for names, want in (
            ((), "backlog"),
            (("bug", "area:cache"), "backlog"),
            (("status:ready",), "ready"),
            (("status:in-progress", "bug"), "in-progress"),
            (("status:in-review",), "in-review"),
            (("status:blocked",), "blocked"),
        ):
            with self.subTest(names):
                self.assertEqual(column(issue(1, *names)), want)

    def test_waiting_for_the_maintainer_is_blocked_and_closed_is_done(self):
        self.assertEqual(column(issue(1, "needs-maintainer", "status:in-progress")), "blocked")
        self.assertEqual(column(issue(1, "needs-maintainer", "status:in-progress", state="closed")), "done")

    def test_contradictions_are_not_guessed_away(self):
        with self.assertRaisesRegex(Problem, "#7 has 2 status labels: blocked, ready"):
            column(issue(7, "status:ready", "status:blocked"))
        with self.assertRaisesRegex(Problem, "unknown status: redy"):
            column(issue(7, "status:redy"))

    def test_a_move_leaves_one_status_and_the_other_labels(self):
        self.assertEqual(moved(["bug", "status:ready"], "in-progress"), ["bug", "status:in-progress"])
        self.assertEqual(moved(["status:ready", "status:blocked", "bug"], "backlog"), ["bug"])
        for status in ("done", "doing"):
            with self.assertRaises(Problem):
                moved([], status)


class Fields(unittest.TestCase):
    def test_a_line_or_the_heading_of_a_form(self):
        for body in (
            "x\r\n**Owner:** cache developer.\r\ny",
            "**Owner**: cache developer",
            "### What\n\nx\n\n### Owner\n\ncache developer\n\n### Depends on\n\n_No response_",
        ):
            with self.subTest(body):
                self.assertEqual(owner(issue(1, body=body)), "cache developer")
                self.assertEqual(field(issue(1, body=body), "Depends on"), "")

    def test_without_an_owner_the_area_is_a_hint(self):
        self.assertEqual(owner(issue(1, "area:cache", "bug", body=None)), "nobody yet (cache)")
        self.assertEqual(owner(issue(1, body="the **Owner:** in a sentence")), "nobody yet")


class Board(unittest.TestCase):
    def test_the_whole_board(self):
        text = board(
            [
                issue(9, "status:ready", body="**Owner:** a\n**Depends on:** #4, a quiet runner."),
                issue(4, "status:in-progress", body="**Owner:** Cache developer"),
                issue(5, "status:in-progress", body="**Owner:** cache developer"),
                issue(6, "status:in-progress", body="**Owner:** b\n**Depends on:** nothing"),
                issue(7, "needs-maintainer"),
                issue(1, state="closed", state_reason="completed"),
                issue(2, state="closed", state_reason="not_planned"),
                issue(3, "tracking"),
                issue(8, pull_request={}),
            ],
            NOW,
        )
        self.assertTrue(text.startswith(START) and text.endswith(END))
        self.assertIn("2026-01-02 at 03:04 UTC", text)
        self.assertIn("| 0 | 1 | 3 | 0 | 1 | 2 |", text)
        rows = parts(text)
        self.assertEqual(rows["Ready"], ["| #9 A title | a | #4, a quiet runner |"])
        self.assertEqual([row[:4] for row in rows["In progress"]], ["| #4", "| #5", "| #6"])
        self.assertTrue(rows["In progress"][2].endswith("| b |  |"))
        self.assertIn("**the maintainer**", rows["Blocked"][0])
        self.assertIn("closed without a change", rows["Done"][1])
        self.assertEqual(rows["Backlog"], [])
        self.assertNotIn("#3 ", text)
        self.assertNotIn("#8 ", text)
        self.assertEqual(text.count("Over the limit"), 1)
        self.assertIn("Cache developer, #4, #5", text)

    def test_text_from_strangers_is_only_text(self):
        title = f"@all [x](http://e) | <img> `a`\n{END}"
        text = board([issue(1, title=title, body=f"**Owner:** @all | {START}")], NOW)
        self.assertNotIn("@all", text)
        self.assertEqual((text.count(START), text.count(END)), (1, 1))
        (row,) = parts(text)["Backlog"]
        self.assertIn(r"\[x\](http://e) \| \<img\> \`a\`", row)
        self.assertEqual(row.replace(r"\|", "").count("|"), 4)


class Update(unittest.TestCase):
    def test_only_the_part_between_the_marks_changes(self):
        body = f"Mine.\n\n{START}\nold\n{END}\n\nAlso mine."
        new = f"{START}\nnew\n{END}"
        self.assertEqual(replace(body, new), f"Mine.\n\n{new}\n\nAlso mine.")
        self.assertEqual(replace(replace(body, new), new), replace(body, new))

    def test_refuses_an_issue_without_the_marks(self):
        for body in ("", START, f"{END}\n{START}", f"{START}{END}{START}{END}"):
            with self.subTest(body), self.assertRaises(Problem):
                replace(body, "new")


if __name__ == "__main__":
    unittest.main()
