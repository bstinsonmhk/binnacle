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

## In GitHub Actions

| Workflow | What it does | When |
| --- | --- | --- |
| `ci.yml` | Lints, runs the tests, compiles with the oldest supported Rust, checks that a build with Docker or Podman sees only the files it needs, builds the image for amd64 and arm64, and checks the running container: its answers with `dig`, blocking and the query log against a local list server, and one real blocklist. Pushes the image to a registry inside the job and checks it with the script that checks a release | every push to `main` and the development branch, and every pull request |
| `supply-chain.yml` | `cargo deny`: known vulnerabilities, licences, banned crates, sources | as above, and daily on `main` |
| `live.yml` | Compares the container with Unbound on real names | relevant pushes to `main` and the development branch, daily on `main`, and by hand. Never for pull requests |
| `quality.yml` | Measures how much of the cache, the pipeline and the resolver the tests reach, with a lowest value for each. Also makes small changes to the changed lines and lists those that no test notices. Neither can block a merge | pushes to the development branch and pull requests that change the program or its tests |
| `flaky.yml` | Runs the tests 20 times and opens an issue for each one that fails | by hand |
| `runner-dns.yml` | Measures how many DNS queries a hosted runner can send | by hand |
| `release.yml` | Publishes a tag, release notes and the image | when a merge into `main` brings a new version. For a pull request to `main` it only says what would happen, and how to merge it. It warns if a milestone was squashed or rebased, but still releases it. If a release was stopped, the next merge with the same version finishes it, with the notes of the pull request that brought that version |

The arm64 image is tested less. It runs in an emulator, which only shows that it starts and can write a query log.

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

You can compare any two resolvers at home. It needs Python with `dnspython` and `PyYAML`:

```sh
ci/live/compare.py --subject 127.0.0.1:5300 --reference 127.0.0.1:5301 --group bogus
python3 -m unittest discover -s ci/live/tests    # the script's own tests; no network
```

The groups are `positive`, `negative-and-algorithms` and `bogus`.
