"""Tests for the scripts that look at the tests: coverage, mutants and flaky tests."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CI = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(CI))

import coverage  # noqa: E402
import flaky_report  # noqa: E402


def run_with(program: str, script: str, command: list, folder: str, **env: str) -> subprocess.CompletedProcess:
    """Runs a command that finds `script` where it looks for `program`."""
    tool = Path(folder, program)
    tool.write_text(f"#!/bin/bash\n{script}\n")
    tool.chmod(0o755)
    path = f"{folder}:{os.environ['PATH']}"
    return subprocess.run(command, cwd=folder, env={"PATH": path, **env}, capture_output=True, text=True)


class Coverage(unittest.TestCase):
    def report(self, *functions):
        return {"data": [{"functions": [
            {"name": name, "filenames": [f"/work/{file}"], "regions": [[line, 1, line, 9, count, 0, 0, kind]]}
            for name, file, line, count, kind in functions
        ]}]}  # fmt: skip

    def judge(self, floor, *functions):
        table, good = coverage.judge(coverage.covered_regions(self.report(*functions)), {"src/cache": floor})
        return "\n".join(table), good

    def test_floors(self):
        half = [("a", "src/cache/store.rs", 1, 3, 0), ("b", "src/cache/store.rs", 2, 0, 0)]
        self.assertTrue(self.judge(50, *half)[1])
        table, good = self.judge(51, *half)
        self.assertFalse(good)
        self.assertIn("50.0% of 2 regions **too low**", table)
        self.assertIn("not reached: line 2", table)

    def test_tests_do_not_count(self):
        table, good = self.judge(
            1,
            ("a", "src/cache/store.rs", 1, 0, 0),
            ("x5cache5store5tests3one", "src/cache/store.rs", 50, 1, 0),
            ("b", "src/cache/properties.rs", 1, 1, 0),
            ("c", "src/block/store.rs", 1, 1, 0),
            ("d", "src/cache/store.rs", 3, 1, 3),  # A gap, not code.
        )
        self.assertFalse(good)
        self.assertIn("0.0% of 1 regions", table)

    def test_one_use_of_a_generic_function_is_enough(self):
        self.assertTrue(self.judge(100, ("a", "src/cache/x.rs", 1, 0, 0), ("b", "src/cache/x.rs", 1, 2, 0))[1])

    def test_a_directory_that_is_gone_fails(self):
        self.assertFalse(self.judge(0, ("a", "src/kache/x.rs", 1, 1, 0))[1])

    def test_the_floors_name_real_directories(self):
        for directory in coverage.FLOORS:
            self.assertTrue((CI.parent / directory).is_dir(), directory)


class Mutants(unittest.TestCase):
    def run_script(self, code, missed=(), caught=(), planned=4):
        with tempfile.TemporaryDirectory() as folder:
            lines = [f"echo {name!r} >>mutants.out/missed.txt" for name in missed]
            lines += [f"echo {name!r} >>mutants.out/caught.txt" for name in caught]
            mutants = json.dumps([{}] * planned)
            script = "\n".join(["mkdir mutants.out", f"echo '{mutants}' >mutants.out/mutants.json", *lines, f"exit {code}"])
            done = run_with("cargo", script, [CI / "mutants.sh", "x.diff", "0/4"], folder)
            return done.returncode, done.stdout

    def test_what_was_missed_is_reported_and_does_not_fail(self):
        code, text = self.run_script(2, missed=["src/a.rs:1: replace f"], caught=["src/a.rs:2: b", "src/a.rs:3: c"])
        self.assertEqual(code, 0)
        self.assertIn("3 of 4 tried: 2 noticed by a test", text)
        self.assertIn("src/a.rs:1: replace f", text)
        self.assertEqual(self.run_script(0, planned=0)[0], 0)
        self.assertEqual(self.run_script(3)[0], 0)

    def test_running_out_of_time_is_fine_if_something_was_tried(self):
        self.assertEqual(self.run_script(130, caught=["x"])[0], 0)
        self.assertEqual(self.run_script(130)[0], 1)

    def test_a_run_that_says_nothing_fails(self):
        for code in (1, 4, 70):
            self.assertEqual(self.run_script(code)[0], 1)


class Flaky(unittest.TestCase):
    def test_rounds_name_the_failed_tests(self):
        script = """
            [[ " $* " != *" --no-run "* ]] || exit 0
            echo x >>rounds
            case $(wc -l <rounds) in
                2) echo "test a::b ... FAILED"; echo "test a::p - should panic ... FAILED"; echo "test a::c ... ok"; exit 101 ;;
                3) echo "Segmentation fault"; exit 101 ;;
            esac"""
        with tempfile.TemporaryDirectory() as folder:
            done = run_with("cargo", script, [CI / "flaky-run.sh", "3", "out"], folder, FLAKY_ID="7")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(Path(folder, "out/7-2.failed").read_text(), "a::b\na::p\n")
            self.assertEqual(sorted(p.name for p in Path(folder, "out").glob("*.log")), ["7-2.log", "7-3.log"])
            failed, rounds = flaky_report.count(Path(folder, "out"))
            self.assertEqual((failed["a::b"], rounds, len(failed)), (1, 3, 3))

    def report(self, rounds, known=()):
        """The titles and bodies of the issues that are opened."""
        opened = []

        def gh(*arguments):
            if arguments[1] == "create":
                opened.append((arguments[arguments.index("--title") + 1], arguments[arguments.index("--body") + 1]))
            return json.dumps([{"title": t} for t in known])

        with tempfile.TemporaryDirectory() as folder, mock.patch.object(flaky_report, "gh", gh):
            for n, names in enumerate(rounds):
                Path(folder, f"{n}.failed").write_text("".join(f"{name}\n" for name in names))
            with mock.patch.dict(os.environ, GITHUB_REPOSITORY="o/r"), mock.patch("builtins.print"):
                return flaky_report.main(Path(folder), "https://run"), opened

    def test_one_issue_for_each_test_and_none_twice(self):
        self.assertEqual(self.report([[], []]), (0, []))
        code, opened = self.report([["a::b"], [], ["a::b", "c"]])
        self.assertEqual([title for title, _ in opened], ["Flaky test: a::b", "Flaky test: c"])
        self.assertIn("failed in 2 of 3 rounds", opened[0][1])
        self.assertEqual(self.report([["a::b"], []], known=["Flaky test: a::b"]), (0, []))

    def test_always_failing_is_called_broken(self):
        self.assertIn("broken and not flaky", self.report([["a"], ["a"]])[1][0][1])

    def test_many_failures_do_not_flood_the_issues(self):
        self.assertEqual(len(self.report([[f"t{n}" for n in range(30)], []])[1]), 5)

    def test_no_rounds_is_a_failure(self):
        self.assertEqual(self.report([])[0], 1)


if __name__ == "__main__":
    unittest.main()
