# Testing

## On your machine

```sh
cargo test
```

This needs no internet. The suite in `tests/hermetic/` starts the real binary against fake name servers on loopback addresses such as `127.0.0.2`. A test that cannot run on your machine, for example because it has no IPv6, prints `SKIPPED` and why. Cargo still counts it as passed. In GitHub Actions a skipped test is a failure.

To check the suite itself, run it against Unbound. That needs `unbound` installed and the right to use port 53:

```sh
BINNACLE_TEST_SUBJECT=unbound cargo test --test hermetic
```

To look for files that crash the reader of the [seed file](seed.md), let `cargo-fuzz` try random ones. This needs a nightly toolchain and does not run in GitHub Actions. Run it before an update of the YAML library:

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run seed -- -max_total_time=300
```

## In GitHub Actions

| Workflow | What it does | When |
| --- | --- | --- |
| `ci.yml` | Lints, runs the tests, compiles with the oldest supported Rust, checks that a build with Docker or Podman sees only the files it needs, builds the image for amd64 and arm64, and checks the running container: its answers with `dig`, blocking and the query log against a local list server, and one real blocklist. Installs the Helm chart on a small k3s cluster, see [On Kubernetes](#on-kubernetes). Pushes the image to a registry inside the job and checks it with the script that checks a release | every push to `main`, `claude/...` (milestones), `agent/...` and `fix/...`, and every pull request. If the pull request comes from one of these branches, it waits for the result of the push instead of running again |
| `supply-chain.yml` | `cargo deny`: known vulnerabilities, licences, banned crates, sources | as above, and daily on `main` |
| `kubernetes-faults.yml` | Puts one fault at a time into the chart or the cluster, and passes only if the test on Kubernetes notices it. Cannot block a merge | pushes to `claude/...` and `agent/...` that change the chart, `ci/k8s` or this workflow. Not for changes to the program, and never on `main` |
| `kubernetes-handover.yml` | Switches a running k3s from ServiceLB to MetalLB, as the [install guide](install.md#before-you-start) says. Needs the internet. Cannot block a merge | pushes to `claude/...` and `agent/...` that change `ci/k8s`, the install guide or this workflow. Never on `main` |
| `live.yml` | Compares the container with Unbound on real names | relevant pushes to `main`, `claude/...` and `fix/...`, daily on `main`, and by hand. Never for pull requests |
| `quality.yml` | Measures how much of the cache, the pipeline and the resolver the tests reach, with a lowest value for each. Also makes small changes to the changed lines and lists those that no test notices. Neither can block a merge | pushes to `claude/...` and pull requests from elsewhere, if they change the program or its tests |
| `flaky.yml` | Runs the tests 20 times and opens an issue for each one that fails | by hand |
| `perf.yml` | Measures the speed of the release build on several runners, and how much they differ. See [Performance](#performance) | every push to the branch of milestone 4, pull requests to `main`, and by hand. Other milestone branches are not measured, because the runs are collected to set the limits and each one takes six machines. When milestone 4 is on `main`, the branch of milestone 5 takes its place |
| `runner-dns.yml` | Measures how many DNS queries a hosted runner can send | by hand |
| `release.yml` | Publishes a tag, release notes and the image | when a merge into `main` brings a new version. For a pull request to `main` it only says what would happen, and how to merge it. It warns if a milestone was squashed or rebased, but still releases it. If a release was stopped, the next merge with the same version finishes it, with the notes of the pull request that brought that version |

The arm64 image is tested less. It runs in an emulator, which only shows that it starts and can write a query log.

## On Kubernetes

The job `kubernetes` in CI starts k3s in three Docker containers, with MetalLB, and installs the Helm chart. It then checks from outside the cluster what the chart promises: both protocols, real client addresses in the query log, changes to the ConfigMap, upgrades without a gap, and answers while the Kubernetes API is stopped. It also stops the node that has the address, once with the API running and once without, and fails if another node takes more than 15 seconds to answer. With Docker, Helm, kubectl and `dig`:

```sh
docker build -f Containerfile -t binnacle-dns:ci .
ci/k8s/cluster.sh up target/k8s binnacle-dns:ci      # the directory must be empty
ci/k8s/acceptance.sh target/k8s binnacle-dns:ci      # takes about 7 minutes, needs sudo
ci/k8s/cluster.sh down
```

If the cluster does not start, the exit code is 75, and the message says that Binnacle is not the cause. `python3 -m unittest discover -s ci/k8s/tests` checks what the chart renders and needs only Helm and PyYAML.

**Not covered:** a node that fails soon after it restarted, or that restarts while the API is stopped; moving from one released version to another; a node whose directory cannot be used; a real network with switches, a router and Wi-Fi; more than one k3s server; IPv6; arm64; SELinux; the Prometheus Operator.

## The comparison with Unbound

The names are in `ci/live/names.yaml`: ordinary names, names that do not exist, unusual signature algorithms, and names that are broken on purpose. Rows marked `gate: true` can fail the run. The others are **advisory**: they are asked and reported, but a difference does not fail the run. A row starts as advisory if we know the name only from memory or undated documents. It is promoted by hand after it matched in three runs on different days.

Differences that we accept are listed with a reason in `ci/live/known-differences.yaml`.

A run ends in one of these ways:

| Result | Meaning |
| --- | --- |
| GREEN | Binnacle agrees with Unbound, and the comparison was shown to notice a resolver that does not validate |
| RED | Binnacle gave a wrong answer |
| INCONCLUSIVE | The network kept us from judging. The job fails, because this is not a pass. |
| NOT JUDGED, NOT ACCEPTED | Another part of the run failed, so there is no verdict |

Each run also compares two Unbounds with each other. If they are too slow to agree, the run is INCONCLUSIVE, although Binnacle was not involved. **A release may go on after that, with a warning,** but only if all three comparisons of Binnacle succeeded, and the comparison was shown to notice a resolver that does not validate. The job "Good enough for a release" decides this. A wrong answer from Binnacle stops the release, even if a second run was green. The runs on the merge commit and on the last commit of the pull request both count.

### When a row looks strange

WRONG means that the two answers differ, not who is at fault. Names on the internet break, and Unbound can fail too. There is no verdict for "Unbound was wrong", because such an excuse could hide a mistake of ours. So somebody has to look. The job's log shows for each row that did not pass:

- **every attempt**, with the time, the response code and the AD flag of both sides
- **`witness`**, what dns.google says. It only helps to judge and never changes a verdict
- below that, for WRONG rows, **what was asked and answered** between Binnacle and the name servers, and Binnacle's log
- **questions without a reply**, which show an unreliable name server

| What you see | What it probably is |
| --- | --- |
| Unbound timed out first and then says SERVFAIL within a millisecond, which is its remembered failure. Binnacle gives the same answer in every attempt, and the witness agrees with it, also on AD | Unbound failed. Run it again. |
| Both sides have good answers with different records | The zone changed, or answers differ by place. Compare with the witness. |
| Binnacle says SERVFAIL, times out or lacks AD, and Unbound and the witness agree with each other | Our mistake, until shown otherwise |
| Binnacle answers a name that is broken on purpose | Our mistake, always. Do not run it again to get rid of it. |

If you run it again, write down why, with a link to the first run. If the same row does it twice, open an issue. An example of the first case is P31 in [run 52342686716](https://github.com/bstinsonmhk/binnacle/actions/runs/52342686716).

You can compare any two resolvers at home. It needs Python with `dnspython` and `PyYAML`:

```sh
ci/live/compare.py --subject 127.0.0.1:5300 --reference 127.0.0.1:5301 --group bogus
python3 -m unittest discover -s ci/live/tests    # the script's own tests; no network
```

The groups are `positive`, `negative-and-algorithms` and `bogus`.

## Performance

```sh
ci/perf/run.sh                                    # builds and measures; about 15 minutes
ci/perf/judge.py judge target/perf/result.json    # a table and a verdict
```

The target is in the [README](../README.md#speed). This needs Linux with at least two processors, `taskset` and `jq`, and a machine with nothing else to do. It is not part of `cargo test`. Figures from different machines cannot be compared, and only those from the GitHub runner count for the target.

`PERF_SCENARIOS=cached,miss ci/perf/run.sh measure` measures some scenarios with what was built before.

| Scenario | What is asked | Where the time goes |
| --- | --- | --- |
| `yardstick` | the same questions, but a tiny program returns each packet unchanged | the kernel and the load generator. Shows what this machine can do |
| `cached` | 1,400 questions that are in the cache: A, AAAA and HTTPS, signed and unsigned, some for names that do not exist | the normal case |
| `blocked` | 10,000 names out of a blocklist with a million | |
| `query-log` | as `cached`, with `--query-log` | what the log costs |
| `tcp` | as `cached`, over 50 TCP connections | reported only |
| `miss`, `miss-signed` | 200 new names a second. Each fake name server answers after 10 ms | recursion, and DNSSEC |
| `one-client` | one address looks up far more names than the 64 at a time that it may | shows the limit, not the speed. Most of these queries are meant to fail |
| `dead-upstream` | as `cached`, while no name server answers and other clients ask for new names | |
| `stalled-log` | as `cached`, while another program locks the query log | |
| `list-swap` | as `cached`, while a list of a million names is replaced ten times | memory, too |
| `list-load` | nothing. A server starts with a list of 64 MiB, the largest it accepts: once 1.7 million names, once names that are slow to read and all refused | reading a list |
| `cold` | the first question after a start, with 50, 150 and 400 ms to every name server | round trips |
| `cross-check` | as `cached`, measured by `dnsperf` if it is installed | whether our own generator is right |
| `prefetch`, `soak` | studies: only if named in `PERF_SCENARIOS` | whether `--prefetch` is worth it; memory over 200,000 names |

How it is measured:

- **Queries leave at fixed times.** Latency counts from the time a query was due. So if the server stops for 50 ms, every query that falls into that time is slow. A client that waits for its answers would record one slow query.
- **Every answer is checked:** the question, the response code, whether there are records, and the AD bit for signed names. A query without a right answer counts as failed, and its latency as the full time that the client waits.
- Latency is measured at 10,000 queries a second (misses at 200), in five windows of five seconds. The scenarios take turns. The median window counts.
- **Capacity** is the highest rate at which at most 0.1% of the queries fail and 99% are answered within 10 ms (50 ms for misses), to about 5%. **"≥" marks a lower bound:** the load generator gave up before the server did, so the true value may be far higher. On GitHub's runners that is the usual case for `yardstick`, `cached` and `blocked`. Such a figure can show that the server reaches a rate, but not that it became slower.
- The server is confined to one half of the processors, at most two, and everything else to the other half. Two processors of one physical core are never on different sides. The 4 virtual processors of the GitHub runner are 2 physical cores with 2 threads each, so the server has one physical core.
- **A window is "sound"** if the generator was at most 0.5 ms late (for misses, 5% of the median latency) for 99% of the queries, and the hypervisor took less than 5% of the processor time. Others are repeated and do not count. With fewer than three sound windows the result is INCONCLUSIVE.
- "x yardstick" is processor time per query, compared with the yardstick on the same machine. For answers from the cache it differs by 1 to 4% (standard deviation) between runners with the same processor model, but by up to 28% between models. For `miss` it varies too much to be a limit.

### Results on GitHub's runners

GitHub decides which processor a run gets. `cached` in the first 25 runs (five commits, 28 and 29 December 2026), each value the lowest and highest of the runs:

| Processor | Runs | p99 at 10,000/s, µs | Capacity /s | CPU µs/query | x yardstick | Std. dev. |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AMD EPYC 9V74 | 5 | 50-65 | ≥ 90,000-135,000 | 18.2-23.4 | 1.75-1.83 | 1.8% |
| AMD EPYC 7763 | 5 | 69-79 | ≥ 90,000 | 27.4-28.8 | 1.99-2.03 | 1.0% |
| AMD EPYC 9V45 | 5 | 43-181 | ≥ 135,000-202,500 | 14.6-16.8 | 1.59-1.65 | 1.4% |
| Intel Xeon 6975P-C | 6 | 54-144 | 242,000-248,000 | 17.4-19.0 | 1.61-1.79 | 3.7% |
| Intel Xeon 8573C | 3 | 45-59 | 165,000 to ≥ 202,500 | 14.6-18.2 | 1.78-1.83 | 1.2% |
| Intel Xeon 8370C | 1 | 62 | ≥ 135,000 | 20.0 | 1.92 | - |

### What fails a run

`ci/perf/thresholds.json` has the limits. While `enforce` is `false`, a missed limit is a warning. Failed queries and crashes always turn the run red. What each limit is for:

- **Processor time per query** (`cpu_vs_yardstick`) of `cached`, `blocked` and `query-log` is the one that notices a slowdown of 20%. It has a limit for each processor model with at least three runs, 5% above the highest of them when it was set.
- `peak_rss_mib` of `list-swap` notices more memory.
- `upstream_queries_per_miss` and `p50_us` notice additional queries and round trips for a miss.
- `p99_us` and `capacity_qps` only guard against something far slower, and against missing what the README promises. A 20% slowdown can pass them.

What they do not notice:

- **Slower recursion or DNSSEC code.** Processor time per miss differs by up to 37% between runs on the same processor model, and most of the median is the fake name servers' delay.
- **Small slowdowns.** One of up to 18% can pass, depending on the processor and the run.
- The limits rest on 3 to 6 runs for each model, so they may have to be corrected.

**INCONCLUSIVE is never green.** It means that the machine was too busy, that the load generator could not reach the rate, or that there is no limit for the processor, so that nothing looked for a slowdown. The job "Performance result" gives one verdict for all runs of a commit. One that failed is enough to fail it. Otherwise it needs at least one that passed. After an inconclusive result, choose "Re-run all jobs" to get other machines.

For the pull request of a milestone, "Performance result" waits for the run of the push. Other pull requests to `main` are measured on one machine.

To choose limits from several results:

```sh
ci/perf/judge.py noise result-*.json
```

It prints, for each processor model where the limits differ by model, how much the runs differ, the tightest limit that all of them pass with 5% to spare, and in how many of the runs that limit would notice a server that is 20% worse. To switch the limits on, write them into the file with the measured noise next to them, and set `enforce` to `true`.

To measure something of your own, `tests/perf/load.rs` is a load generator that works against any address, and `PERF_SCENARIOS=soak PERF_SOAK_NAMES=200000 ci/perf/run.sh measure` is an example of its use.
