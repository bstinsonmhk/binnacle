#!/usr/bin/env python3
"""Reads what tests/perf measured. Needs only Python's standard library.

    judge.py judge RESULT.json      a table, and a verdict by thresholds.json
    judge.py together RESULT.json...  one verdict for runs of the same binary
    judge.py noise RESULT.json...   how much several runs differ, and which limits
                                    would have passed all of them

Exit codes of the first two: 0 passed, 1 failed, 75 inconclusive (the machine was
too busy to say, or there is no limit for its processor). Queries without a right
answer always fail it. The speed limits only do if "enforce" is true in
thresholds.json; until then a miss is a warning. Inconclusive is never 0.
"""
import argparse
import json
import os
import pathlib
import statistics
import sys

THRESHOLDS = pathlib.Path(__file__).with_name("thresholds.json")
INCONCLUSIVE = 75
YARDSTICK = "yardstick"

# A limit has to pass every run so far with this much to spare.
MARGIN = 0.05
# What it should still catch.
REGRESSION = 0.20


def sound(scenario):
    return [window for window in scenario["windows"] if window["sound"]]


def middle(windows, key):
    return statistics.median(window[key] for window in windows) if windows else None


def failed_share(windows):
    sent = sum(window["sent"] for window in windows)
    return sum(window["lost"] + window["wrong"] for window in windows) / sent if sent else 0


def is_lower_bound(scenario):
    """Whether something other than the server ended a search for the capacity. Old
    results do not say."""
    return any(scenario.get("capacity_at_least", []))


def for_machine(bound, result):
    """A limit is one number, or one for each processor model it is known for."""
    if isinstance(bound, dict):
        return bound.get(result["machine"]["cpu"])
    return bound


def ratio(value, base):
    return value / base if value is not None and base else None


def measures(result):
    """{scenario: {measure: value or None}}. Medians of the sound windows."""
    found = {}
    for scenario in result["scenarios"]:
        windows = sound(scenario)
        searches = [qps for qps in scenario["capacity_qps"] if qps]
        found[scenario["name"]] = {
            "p50_us": middle(windows, "p50_us"),
            "p99_us": middle(windows, "p99_us"),
            "p999_us": middle(windows, "p999_us"),
            "cpu_us": middle(windows, "server_cpu_us_per_query"),
            "capacity_qps": statistics.median(searches) if searches else None,
            "rss_mib": scenario.get("rss_mib"),
            "peak_rss_mib": scenario.get("peak_rss_mib"),
            "upstream_queries_per_miss": scenario.get("upstream_queries_per_miss"),
        }
    base = found.get(YARDSTICK, {})
    for values in found.values():
        # Much of the difference between two machines cancels out, but not all of it:
        # compare only machines with the same processor model.
        values["cpu_vs_yardstick"] = ratio(values["cpu_us"], base.get("cpu_us"))
    return found


def number(value, digits=0):
    return "-" if value is None else f"{value:,.{digits}f}"


def machine(result):
    about = result["machine"]
    where = "GitHub runner" if about["github_runner"] else "NOT a GitHub runner"
    return (
        f"{about['cpu']}, {about['processors']} processors on {about['physical_cores']} cores, "
        f"{about['memory_mib'] / 1024:.1f} GiB, kernel {about['kernel']} ({where}); "
        f"server on processors {about['server_on']}, generator on {about['generator_on']}"
    )


def table(result):
    values = measures(result)
    lines = [
        f"**Machine:** {machine(result)}",
        "",
        "| Scenario | Offered /s | Failed | p50 µs | p99 µs (range) | p99.9 µs | Capacity /s "
        "| CPU µs/query | x yardstick | RSS MiB | Sound |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for scenario in result["scenarios"]:
        windows, value = sound(scenario), values[scenario["name"]]
        if not scenario["windows"]:
            continue
        p99 = [window["p99_us"] for window in windows]
        spread = f" ({number(min(p99))}-{number(max(p99))})" if p99 else ""
        bound = "≥ " if value["capacity_qps"] and is_lower_bound(scenario) else ""
        lines.append(
            f"| {scenario['name']} | {number(scenario['windows'][0]['offered_qps'])} "
            f"| {failed_share(windows or scenario['windows']):.3%} | {number(value['p50_us'])} "
            f"| {number(value['p99_us'])}{spread} | {number(value['p999_us'])} "
            f"| {bound}{number(value['capacity_qps'])} | {number(value['cpu_us'], 1)} "
            f"| {number(value['cpu_vs_yardstick'], 2)} | {number(value['rss_mib'])} "
            f"| {len(windows)} of {len(scenario['windows'])} |"
        )
    return "\n".join(lines + details(result))


def details(result):
    """What does not fit the table."""
    lines = []
    for scenario in result["scenarios"]:
        name = scenario["name"]
        for row in scenario.get("first_answers", []):
            lines.append(
                f"- cold, {row['names']}, {row['delay_ms']} ms to each name server: "
                f"{number(row['median_ms'])} ms, {row['upstream_queries']:.0f} queries, "
                f"{row['failed']} of {row['samples']} failed"
            )
        for row in scenario.get("comparison", []):
            lines.append(
                f"- prefetch {'on' if row['prefetch'] else 'off'}, {row['qps']:.0f}/s: "
                f"{row['waited_percent']}% waited, mean {row['mean_ms']} ms, "
                f"p99 {row['p99_ms']} ms, {row['upstream_queries']:.0f} upstream queries"
            )
        for row in scenario.get("loads", []):
            lines.append(
                f"- 64 MiB list, {row['list']}: read {row['median_s']} s after the start, "
                f"{row['median_cpu_s']} s of processor time, {row['names_accepted']:,.0f} names "
                f"accepted, {row['peak_rss_mib']} MiB at the peak"
            )
        if "swaps" in scenario:
            lines.append(
                f"- {name}: {scenario['swaps']} swaps, memory {scenario['rss_before_mib']} MiB "
                f"before, {scenario['rss_mib']} after, {scenario['peak_rss_mib']} at the peak"
            )
        if "log_rows_dropped" in scenario:
            lines.append(f"- {name}: {scenario['log_rows_dropped']:,.0f} rows missing from the log")
        if "upstream_queries_per_miss" in scenario:
            count = scenario["upstream_queries_per_miss"]
            lines.append(
                f"- {name}: {count} upstream queries each, {result['upstream_delay_ms']} ms apart"
            )
        if scenario.get("installed"):
            ours, theirs = scenario["ours_at_fixed_rate"], scenario["dnsperf_at_fixed_rate"]
            most = scenario["dnsperf_with_400_in_progress"]
            lines.append(
                f"- cross-check at {number(ours['offered_qps'])}/s: mean {ours['mean_us']} µs "
                f"here, {theirs['mean_us']} µs by dnsperf, which reached {number(most['qps'])}/s "
                "with 400 queries in progress"
            )
    return [""] + lines if lines else []


def check(result, thresholds):
    """Returns (failures, misses of a limit, reasons why there is no verdict, limits
    that are not known for this processor)."""
    failures, missed, unclear, unknown = [], [], [], []
    scenarios = {scenario["name"]: scenario for scenario in result["scenarios"]}
    values = measures(result)
    for name, scenario in scenarios.items():
        if scenario.get("measures_a_limit") or not scenario["windows"]:
            continue
        # Wrong answers are never the machine's fault, lost ones can be.
        wrong = sum(window["wrong"] for window in scenario["windows"])
        sent = sum(window["sent"] for window in scenario["windows"])
        share = max(failed_share(sound(scenario)), wrong / sent)
        if share > thresholds["max_failed_share"]:
            failures.append(
                f"{name}: {share:.3%} of the queries got no right answer; "
                f"{thresholds['max_failed_share']:.3%} are allowed"
            )
        if len(sound(scenario)) < thresholds["min_sound_windows"]:
            unclear.append(f"{name}: only {len(sound(scenario))} sound windows")
    for limit in thresholds["limits"]:
        name, measure = limit["scenario"], limit["measure"]
        if name not in scenarios:
            failures.append(f"{name}: not measured")
            continue
        most, least = limit.get("max"), limit.get("min")
        if most is None and least is None:
            if thresholds["enforce"]:
                failures.append(f"{name} {measure}: enforced without a limit")
            continue
        if isinstance(most, dict) or isinstance(least, dict):
            most, least = for_machine(most, result), for_machine(least, result)
            if most is None and least is None:
                unknown.append(f"{name} {measure}: no limit for {result['machine']['cpu']}")
                continue
        value = values[name][measure]
        if value is None:
            unclear.append(f"{name} {measure}: no value")
        elif most is not None and value > most:
            missed.append(f"{name} {measure}: {value:,.2f}, limit {most:,}")
        elif least is not None and value < least:
            if measure == "capacity_qps" and is_lower_bound(scenarios[name]):
                unclear.append(f"{name} {measure}: the generator stopped at {value:,.0f}")
                continue
            missed.append(f"{name} {measure}: {value:,.2f}, at least {least:,} needed")
    return failures, missed, unclear, unknown


def verdict(result, thresholds):
    """Returns an exit code and lines of (level, message)."""
    failures, missed, unclear, unknown = check(result, thresholds)
    enforce = thresholds["enforce"]
    level = "error" if enforce else "warning"
    lines = [("error", text) for text in failures]
    lines += [(level, text) for text in missed]
    lines += [(level, f"INCONCLUSIVE: {text}") for text in unclear]
    # Not the fault of the change: which machine one gets is chance. But nothing has
    # looked for a slowdown either.
    lines += [("warning", f"INCONCLUSIVE: {text}") for text in unknown]
    if failures or (missed and enforce):
        return 1, lines
    return INCONCLUSIVE if unclear or unknown else 0, lines


def together(results, thresholds):
    """The exit code for several runs of one binary: one failure is enough to fail,
    and otherwise one pass is enough to pass."""
    codes = [verdict(result, thresholds)[0] for result in results]
    if any(code not in (0, INCONCLUSIVE) for code in codes):
        return 1
    return 0 if 0 in codes else INCONCLUSIVE


def proposal(values, higher_is_worse):
    """The tightest limit that all of them pass with the margin, and in how many of
    these runs it would have noticed the regression."""
    if higher_is_worse:
        limit = max(values) * (1 + MARGIN)
        caught = [value * (1 + REGRESSION) > limit for value in values]
    else:
        limit = min(values) * (1 - MARGIN)
        caught = [value * (1 - REGRESSION) < limit for value in values]
    return limit, sum(caught) / len(caught)


def noise_row(results, name, measure, model, higher_is_worse):
    """One line of the table: for one processor model, or for all of them."""
    title = f"{name} | {measure}" + (f", {model}" if model else "")
    chosen = [r for r in results if model in (None, r["machine"]["cpu"])]
    found = [measures(result).get(name, {}).get(measure) for result in chosen]
    found = [value for value in found if value is not None]
    if not found:
        return f"| {title} | 0 | - | - | - | - | - | - |"
    bound, caught = proposal(found, higher_is_worse)
    notices = f"{caught:.0%}"
    if measure == "capacity_qps" and any(
        is_lower_bound(s) for r in chosen for s in r["scenarios"] if s["name"] == name
    ):
        # Where the generator is the limit, a slower server may measure the same.
        notices = "unknown, lower bounds"
    spread = statistics.pstdev(found) / statistics.mean(found)
    return (
        f"| {title} | {len(found)} | {number(min(found), 2)} "
        f"| {number(statistics.median(found), 2)} | {number(max(found), 2)} | {spread:.1%} "
        f"| {number(bound, 2)} | {notices} |"
    )


def noise(results, thresholds):
    lines = [f"{len(results)} runs on:", ""]
    models = [result["machine"]["cpu"] for result in results]
    lines += [f"- {models.count(model)} x {model}" for model in sorted(set(models))]
    lines += [
        "",
        f"The limit passes every run with {MARGIN:.0%} to spare. The last column says in how "
        f"many of these runs it would notice a server that is {REGRESSION:.0%} worse.",
        "",
        "| Scenario | Measure | Runs | Lowest | Median | Highest | Std. dev. | Limit | Notices |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for limit in thresholds["limits"]:
        name, measure = limit["scenario"], limit["measure"]
        by_model = isinstance(limit.get("max", limit.get("min")), dict)
        for model in sorted(set(models)) if by_model else [None]:
            lines.append(noise_row(results, name, measure, model, "max" in limit))
    return "\n".join(lines)


def show(text):
    print(text)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as summary:
            summary.write(text + "\n\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["judge", "together", "noise"])
    parser.add_argument("results", nargs="+", type=pathlib.Path)
    parser.add_argument("--thresholds", type=pathlib.Path, default=THRESHOLDS)
    options = parser.parse_args()
    thresholds = json.loads(options.thresholds.read_text())
    results = [json.loads(path.read_text()) for path in options.results]
    if options.command == "noise":
        show(noise(results, thresholds))
        return 0
    if options.command == "together":
        code = together(results, thresholds)
        word = {0: "passed", 1: "FAILED"}.get(code, "INCONCLUSIVE")
        show(f"**Performance: {word}**, from {len(results)} run(s).")
        if code == INCONCLUSIVE:
            show("No run could tell. Choose \"Re-run all jobs\" to try other machines.")
        if not thresholds["enforce"]:
            show("The limits on speed are not enforced yet.")
        return code
    worst = 0
    for result in results:
        show(table(result))
        code, lines = verdict(result, thresholds)
        for level, text in lines:
            on_github = os.environ.get("GITHUB_ACTIONS") == "true"
            print(f"::{level} title=Performance::{text}" if on_github else f"{level}: {text}")
        if not thresholds["enforce"]:
            show("The limits on speed are not enforced yet.")
        worst = max(worst, code)
    return worst


if __name__ == "__main__":
    sys.exit(main())
