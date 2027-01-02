"""Tests of the judge. No measurement needed:

python3 -m unittest discover -s ci/perf/tests
"""
import copy
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import judge  # noqa: E402


def window(**changes):
    return {
        "sound": True, "offered_qps": 10000.0, "sent": 1000, "lost": 0, "wrong": 0,
        "p50_us": 40, "p99_us": 200, "p999_us": 900, "server_cpu_us_per_query": 20,
    } | changes


def scenario(name, windows, capacity=(), **more):
    return {"name": name, "windows": windows, "capacity_qps": list(capacity)} | more


def result(*scenarios):
    machine = {
        "cpu": "Test", "processors": 4, "physical_cores": 2, "memory_mib": 16000, "kernel": "6",
        "github_runner": False, "server_on": "0,1", "generator_on": "2,3",
    }
    return {"machine": machine, "upstream_delay_ms": 10, "scenarios": list(scenarios)}


def limits(*found, enforce=True):
    return {
        "enforce": enforce, "max_failed_share": 0.001, "min_sound_windows": 3,
        "limits": list(found),
    }


P99 = {"scenario": "cached", "measure": "p99_us", "max": 300}


class Verdict(unittest.TestCase):
    def code(self, found, thresholds):
        return judge.verdict(found, thresholds)[0]

    def test_a_fast_server_passes(self):
        self.assertEqual(self.code(result(scenario("cached", [window()] * 3)), limits(P99)), 0)

    def test_a_slow_one_fails_only_if_limits_are_enforced(self):
        slow = result(scenario("cached", [window(p99_us=301)] * 3))
        self.assertEqual(self.code(slow, limits(P99)), 1)
        code, lines = judge.verdict(slow, limits(P99, enforce=False))
        self.assertEqual((code, [level for level, _ in lines]), (0, ["warning"]))

    def test_the_median_decides(self):
        windows = [window(), window(), window(p99_us=9999)]
        self.assertEqual(self.code(result(scenario("cached", windows)), limits(P99)), 0)

    def test_unsound_windows_do_not_count(self):
        late = window(sound=False, p99_us=9999, lost=500)
        found = result(scenario("cached", [window()] * 3 + [late] * 4))
        self.assertEqual(self.code(found, limits(P99)), 0)
        found = result(scenario("cached", [window()] * 2 + [late] * 4))
        self.assertEqual(self.code(found, limits(P99)), judge.INCONCLUSIVE)
        self.assertEqual(self.code(found, limits(P99, enforce=False)), judge.INCONCLUSIVE)

    def test_failed_queries_fail_it_even_if_nothing_is_enforced(self):
        for bad in [window(lost=5), window(wrong=5), window(wrong=9, sound=False)]:
            found = result(scenario("cached", [window(), window(), window(), bad]))
            self.assertEqual(self.code(found, limits(enforce=False)), 1, bad)

    def test_a_scenario_about_a_limit_may_fail_queries(self):
        found = result(scenario("one-client", [window(wrong=900)], measures_a_limit=True))
        self.assertEqual(self.code(found, limits()), 0)

    def test_too_little_capacity(self):
        least = {"scenario": "cached", "measure": "capacity_qps", "min": 50000}
        for qps, code in [(49999, 1), (50000, 0), (0, judge.INCONCLUSIVE)]:
            found = result(scenario("cached", [window()] * 3, [qps]))
            self.assertEqual(self.code(found, limits(least)), code, qps)

    def test_a_generator_that_stopped_early_is_no_verdict(self):
        least = {"scenario": "cached", "measure": "capacity_qps", "min": 50000}
        for qps, code in [(49999, judge.INCONCLUSIVE), (50000, 0)]:
            found = result(scenario("cached", [window()] * 3, [qps], capacity_at_least=[True]))
            self.assertEqual(self.code(found, limits(least)), code, qps)
            self.assertIn(f"≥ {qps:,}", judge.table(found))

    def test_a_limit_for_each_processor(self):
        limit = {"scenario": "cached", "measure": "p99_us", "max": {"Test": 199}}
        found = result(scenario("cached", [window()] * 3))
        self.assertEqual(self.code(found, limits(limit)), 1)
        # On another one nothing has looked for a slowdown.
        found["machine"]["cpu"] = "New"
        code, lines = judge.verdict(found, limits(limit))
        self.assertEqual((code, [level for level, _ in lines]), (judge.INCONCLUSIVE, ["warning"]))

    def test_several_runs_need_one_pass_and_no_failure(self):
        good, slow, unclear = (
            result(scenario("cached", windows))
            for windows in ([window()] * 3, [window(p99_us=301)] * 3, [window()])
        )
        for runs, enforce, code in [
            ([good, unclear], True, 0),
            ([unclear, unclear], True, judge.INCONCLUSIVE),
            ([unclear], False, judge.INCONCLUSIVE),
            ([good, slow, unclear], True, 1),
            ([good, slow], False, 0),
        ]:
            self.assertEqual(judge.together(runs, limits(P99, enforce=enforce)), code)

    def test_a_missing_scenario_or_limit_is_not_a_pass(self):
        self.assertEqual(self.code(result(), limits(P99)), 1)
        found = result(scenario("cached", [window()] * 3))
        self.assertEqual(self.code(found, limits(P99 | {"max": None})), 1)


class Values(unittest.TestCase):
    def test_ratios_to_the_yardstick(self):
        found = judge.measures(result(
            scenario("yardstick", [window(server_cpu_us_per_query=5)], [100000]),
            scenario("cached", [window()], [50000, 40000, 60000]),
        ))
        self.assertEqual(found["cached"]["cpu_vs_yardstick"], 4)
        self.assertEqual(found["cached"]["capacity_qps"], 50000)

    def test_the_noise_of_a_lower_bound_does_not_claim_to_notice_anything(self):
        least = {"scenario": "cached", "measure": "capacity_qps", "min": 1}
        for bound, claimed in [(True, False), (False, True)]:
            found = result(scenario("cached", [window()], [9], capacity_at_least=[bound]))
            self.assertEqual("100%" in judge.noise([found], limits(least)), claimed)

    def test_the_noise_is_split_by_processor_where_the_limit_is(self):
        limit = {"scenario": "cached", "measure": "p50_us", "max": {}}
        found = [result(scenario("cached", [window(p50_us=n)])) for n in (40, 80)]
        found[1]["machine"]["cpu"] = "New"
        text = judge.noise(found, limits(limit))
        self.assertIn("p50_us, New | 1 | 80.00", text)
        self.assertIn("p50_us, Test | 1 | 40.00", text)

    def test_a_proposed_limit_passes_all_runs_and_says_what_it_misses(self):
        limit, caught = judge.proposal([100, 101, 102], True)
        self.assertGreater(limit, 102)
        self.assertEqual(caught, 1)
        # So much noise that a slowdown hides in it.
        self.assertEqual(judge.proposal([100, 100, 100, 200], True)[1], 0.25)
        limit, caught = judge.proposal([50, 49], False)
        self.assertLess(limit, 49)
        self.assertEqual(caught, 1)


class Files(unittest.TestCase):
    def test_the_real_thresholds_can_be_used(self):
        thresholds = json.loads(judge.THRESHOLDS.read_text())
        known = judge.measures(result(scenario("cached", [window()])))["cached"]
        for limit in thresholds["limits"]:
            self.assertIn(limit["measure"], known)
            self.assertEqual(len({"min", "max"} & limit.keys()), 1, limit)
            bound = limit.get("max", limit.get("min"))
            if isinstance(bound, dict):
                self.assertEqual(bound.keys(), limit["noise"].keys(), limit)
            if thresholds["enforce"]:
                self.assertIsNotNone(limit["noise"], limit)
        names = {limit["scenario"] for limit in thresholds["limits"]}
        found = result(*(scenario(name, [window()] * 3, [1]) for name in names))
        judge.table(copy.deepcopy(found))
        self.assertIn("cached", judge.noise([found, found], thresholds))


if __name__ == "__main__":
    unittest.main()
