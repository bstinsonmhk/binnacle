# Contributing

Issues and pull requests are both welcome. Binnacle has one maintainer, who reviews as time allows.

## Start with an issue

Everything starts as an [issue](https://github.com/bstinsonmhk/binnacle/issues): bugs, ideas and questions. For a small fix, a pull request alone is fine. For anything larger, please open an issue first, so that nobody does work that does not fit the plan.

Security problems are the exception. See [SECURITY.md](SECURITY.md).

- **GitHub milestones** match the [roadmap](README.md#roadmap). An issue without a milestone is not planned yet. Each milestone has one issue labelled `tracking`, with the condition for calling it done.
- **`needs-maintainer`** marks issues that wait for the maintainer.
- **An issue is closed with evidence:** a commit, a test or a CI run. If it is closed without a change, it says why.

## Branches

| Branch | What it is |
| --- | --- |
| `main` | The default branch: accepted work. Releases are cut from it. |
| Milestone branches, `claude/...` | Where milestones are built. At the moment there are three: `claude/m4-local-zone` for milestone 4, `claude/m5-encrypted-transport` for milestone 5 and `claude/m6-runtime-api` for milestone 6. |
| `fix/...` | A fix release, made from `main`. |
| `agent/ROLE/ISSUE` | One agent's work on one issue, such as `agent/zone-developer/59`. Pushed only by its owner, and deleted after the merge. |

Each milestone reaches `main` through one pull request, which the maintainer reviews and merges. Use a merge commit: issues refer to the commits of the milestone branch, and the next milestone may build on them. Smaller pull requests are squashed. Rebase merges are not used. The "Release plan" check on a pull request to `main` says which one it needs.

After such a merge, move the development branch to the merge commit on your machine, but push it only together with the next work. If it is pushed on its own, GitHub checks a second time what it has just checked on `main`.

If you contribute from a fork, open your pull request against `main`.

A fix for a released version starts from `main` and not from a milestone branch. [docs/releasing.md](docs/releasing.md) says how, also for a vulnerability that has to stay private at first.

## Before you open a pull request

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`cargo test` needs no internet. [docs/testing.md](docs/testing.md) explains the tests, including those that run only in GitHub Actions. Add a test for what you change, and update the documentation in the same pull request.

## How the agents work with issues

Binnacle is built with AI coding agents, under the maintainer's review. Every piece of their work is an issue first. A "Work item" says what, why, when it is done, who owns it and what it depends on. The owner is a role, such as "resolver developer".

| Step | Who | Status label |
| --- | --- | --- |
| Not ready to start | | none: the backlog |
| Ready to start | Coordinator | `status:ready` |
| Work begins. Each owner has at most one issue here. | Owner | `status:in-progress` |
| The report is a comment on the issue: what changed, what was run, what is not verified, doubts | Owner | `status:in-review` |
| Waits for something else. The issue says what. | Owner | `status:blocked` |
| Merged into the development branch, and closed with evidence for each condition. Or sent back, with what is missing. | Coordinator | closed |

- **The closing comment names the merge commit and quotes each line of "Done when" with its evidence:** a test, a CI run, a number or a passage. A line without evidence keeps the issue open, unless a comment changes that condition and says why. The scrum master audits closed issues and reopens those that fail.
- **Some changes need a reviewer.** The issue then has the line `**Review by:** security reviewer`, or another role, before work begins. The reviewer is never the author. This holds for a change that
  - claims a limit on memory, time, traffic or access, or another protection
  - reads input that somebody else controls: packets, blocklists, files, HTTP requests
  - touches how a release is made or what a workflow may do.
- **The verdict is a comment by the reviewer** with the line `**Verdict:** accepted` or `**Verdict:** changes needed`, the commit, and what was tried. The issue is not closed before the last verdict says accepted. If the change is altered afterwards, more than in wording, it needs a new one.
- **A closed issue can still be missing from `main`.** The fix gets there with the milestone's pull request.
- **A finding in somebody else's area becomes an issue for that owner,** not a remark in a report.
- **Reports and comments are concise, in plain, standard technical English.** They give the result, the evidence and helpful background, not every step. The coordinator tells the maintainer about outcomes, decisions needed and risks.
- **A vulnerability that is not fixed yet never becomes a public issue.** It goes to the coordinator, and [SECURITY.md](SECURITY.md) applies.

### Work is accepted on the result of CI

The agents share one machine, so a test can fail there because of somebody else's work. CI runs every push to an `agent/...` branch on a clean one.

1. **The owner merges the current milestone branch into the agent branch,** pushes, and puts the full commit hash on the issue. GitHub reads the workflows from the pushed commit, so a branch without the current ones may get no run.
2. **The coordinator waits for a green "CI result" on exactly that commit:** `ci/wait-for-run.sh ci.yml 30 push COMMIT`. Cancelled, skipped or missing is not green.
3. **The coordinator reads the diff,** runs the tests of the changed area, and merges the branch into the milestone branch. No pull request is made from an agent branch.
4. **The branch is deleted.** Agent sessions cannot do that yet. Until [#73](https://github.com/bstinsonmhk/binnacle/issues/73) is done, the maintainer deletes merged branches.

- **Everything pushed is public at once, and stays readable after the branch is deleted.** So it has no secrets, no personal data, and no fix, test or hint for a vulnerability that is still private.
- **The coordinator reads a change to `.github/` before it is pushed,** because a workflow runs as it is written on the branch.

Live DNS, Test quality, Performance and Release do not run on agent branches. [docs/testing.md](docs/testing.md#in-github-actions) says what runs where.

Each milestone has a board, which its `tracking` issue links to. It is made from the labels, so change those and not the board:

```sh
tools/board.py move bstinsonmhk/binnacle 17 in-review
tools/board.py update bstinsonmhk/binnacle MILESTONE BOARD_ISSUE
```
