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
| Milestone branches, `claude/...` | Where milestones are built. At the moment there are two: `claude/eloquent-goodall-l1un1i` for milestone 3 and `claude/m4-local-zone` for milestone 4. |
| `fix/...` | A fix release, made from `main`. |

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

Each milestone has a board, which its `tracking` issue links to. It is made from the labels, so change those and not the board:

```sh
tools/board.py move bstinsonmhk/binnacle 17 in-review
tools/board.py update bstinsonmhk/binnacle MILESTONE BOARD_ISSUE
```
