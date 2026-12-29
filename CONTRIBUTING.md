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
| Development branch | Where the current milestone is built. At the moment it is `claude/eloquent-goodall-l1un1i`. |

Each milestone reaches `main` through one pull request, which the maintainer reviews and merges. Use a merge commit: the development branch continues afterwards, and issues refer to its commits. Smaller pull requests are squashed. Rebase merges are not used. The "Release plan" check on a pull request to `main` says which one it needs.

After such a merge, move the development branch to the merge commit on your machine, but push it only together with the next work. If it is pushed on its own, GitHub checks a second time what it has just checked on `main`.

If you contribute from a fork, open your pull request against `main`.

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
| Merged into the development branch, and closed with that commit as evidence. Or sent back, with what is missing. | Coordinator | closed |

- **A closed issue can still be missing from `main`.** The fix gets there with the milestone's pull request.
- **A finding in somebody else's area becomes an issue for that owner,** not a remark in a report.
- **Reports and comments are concise, in plain, standard technical English.** They give the result, the evidence and helpful background, not every step. The coordinator tells the maintainer about outcomes, decisions needed and risks.
- **A vulnerability that is not fixed yet never becomes a public issue.** It goes to the coordinator, and [SECURITY.md](SECURITY.md) applies.

Each milestone has a board, which its `tracking` issue links to. It is made from the labels, so change those and not the board:

```sh
tools/board.py move bstinsonmhk/binnacle 17 in-review
tools/board.py update bstinsonmhk/binnacle MILESTONE BOARD_ISSUE
```
