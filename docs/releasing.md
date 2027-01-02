# Releasing

A merge into `main` that brings a new version in `Cargo.toml` is a release. `release.yml` then waits for the checks, publishes the image, and creates the tag last. [testing.md](testing.md#in-github-actions) describes the workflows.

| Version | What it is | How it reaches `main` |
| --- | --- | --- |
| 0.N.0 | Milestone N, up to 10 | The milestone's pull request, with a merge commit |
| 1.0.0 | Milestone 11, the checks before 1.0. There is no 0.11.0. | The same |
| 0.N.1, 0.N.2 | Fixes for the last release, and nothing else | A small pull request, squashed. See below. |

Make a fix release if a released version has a vulnerability, gives wrong answers, or fails for somebody, and the next milestone is not about to be released. Everything else waits for the milestone.

**The version is in several files,** and every release raises it in all of them:

- `Cargo.toml` and `Cargo.lock`
- `charts/binnacle-dns/Chart.yaml`, as `version` and as `appVersion`. Both must be the version in `Cargo.toml`, or the job `scripts` in CI fails, and with it the release.
- the container example in the README
- [install.md](install.md): the tag in `git clone`, and the image that checks a seed file

Nothing checks the last two.

## A fix release

1. **Start from `main`,** never from a milestone branch, which has unfinished work: `git switch -c fix/0.N.1 origin/main`. Make the smallest change that fixes it, with a test that fails without it.
2. **In the same branch, raise the version** in all the files listed above.
3. **Open a pull request to `main`.** Its "Highlights" section starts the release notes: who is affected, what to do, and what was wrong. A fix release has no milestone, so issues are not listed by themselves. Name them here.
4. **Read "Release plan"** on the pull request. It says whether the merge will release that version, and shows the notes.
5. The maintainer **squashes** it when the checks are green. The release takes its course.
6. **Look at the result:** the release exists, and the image answers. If a job failed, choose "Re-run failed jobs". Never re-run an old release.
7. **Bring the fix into every milestone branch** with `git merge origin/main`. Merge and do not rebase, because issues name the commits of these branches. If a branch already has the fix in another form, keep the released one, unless the code around it has changed. Then close the issue.

## A vulnerability

As a rule, the fix stays private until it can be installed. Until the pull request in step 6, nothing public may point to it: no issue, comment, commit on a public branch, or branch name. That includes branches that only run CI.

**Agents cannot work in an advisory's private fork.** Their GitHub app could not be installed on it. So the maintainer chooses one of these before work on the fix starts:

- **A private mirror.** A separate private repository with a copy of `main` and the app installed. It has to exist before it is needed. The table below applies, with the mirror in place of the fork. None exists yet.
- **In the open.** The maintainer accepts that the fix can be read before it is released. The fix is developed on a public branch, with the usual checks and review, and released as in "A fix release": if it was made on the development branch, only the fix goes onto the branch from `main`. The draft advisory stays as the record and is published with the release (step 7). Public text says what changes, not how to misuse the fault. This is a decision for one fault, not a new default.
- **Folded into the next milestone.** If the next milestone release is close, the maintainer may let the fix ride with it instead of a separate fix release. The hardening lands on the development branch like any other change; the milestone pull request's "Highlights" carry a neutral security entry that says what changes, not how to misuse the fault, and names no library; and the draft advisory is published when that release goes out, with the milestone version as the first fixed one, so the release and the advisory happen together. A decision for one fault, not a new default.

| Step | Who |
| --- | --- |
| 1. Create a draft advisory: the repository's "Security" tab → Advisories → New draft security advisory. Fill in what is affected. A report through GitHub's form is already one. | Maintainer |
| 2. Bring the private mirror up to date with `main`. Without a mirror, and if a person makes the fix: choose "Start a temporary private fork" in the advisory. | Maintainer |
| 3. Make the fix as in steps 1 and 2 above, on top of `main`. Push it to the mirror or the fork. | Author, maintainer |
| 4. **Run everything by hand.** GitHub runs no checks in a private fork, and nobody has tried our workflows in a mirror: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `python3 -m unittest discover -s ci/k8s/tests` (the chart; needs Helm and PyYAML), and a build of the image. | Coordinator, on a machine with nothing else to do |
| 5. Review it. The verdict is written in the advisory. Prepare the text of the pull request. | Security reviewer |
| 6. **Release day.** Push the same commit to a branch of this repository and open the pull request. From now on the fix is public. Go on without a break: checks, squash, release. | Coordinator, maintainer |
| 7. When the image can be downloaded, close any pull request in the mirror or the fork without merging it. Copy what is worth keeping. In the advisory, enter the affected versions and the first fixed one. Then **publish it**. | Maintainer |
| 8. Bring the fix into the milestone branches, as above. | Coordinator |
| 9. Open an issue for what was learned, if a test or a rule was missing. | Scrum master |

- **Do not merge from inside the advisory.** GitHub offers that, but the fix would be on `main` before any check ran on it. Our release workflow also refuses a version that did not come from a pull request of this repository, so a second pull request would be needed anyway. The fix is public for no less time that way.
- **Between step 6 and the image** the fix can be read and not yet installed. Allow for half an hour. Choose a time when the maintainer can stay until the end.
- **If the release fails after the merge,** the hole is public. If there is a way to avoid it, such as a setting, publish the advisory with that at once and say that a version follows.
- **A CVE number** is a separate request in the advisory. Publishing does not need one.
- **Publishing deletes the private fork,** so nothing may be left in it.

## What was tried

- The ways of versions 0.1.0, 0.2.0 and 0.3.0, and the rules of the release script for a fix version, including the one that refuses a version without a pull request.
- An advisory's private fork, once. The maintainer could create the draft and the fork, but not install the agents' app on the fork.
- A fix folded into the next milestone, with 0.3.0. The advisory was published a few minutes after the release.
- **Not tried:** a fix release from start to end, and a private mirror. What GitHub does there is from its documentation, read in search results. Correct this page after the first time.
