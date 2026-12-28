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

If you contribute from a fork, open your pull request against `main`.

## Before you open a pull request

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`cargo test` needs no internet. [docs/testing.md](docs/testing.md) explains the tests, including those that run only in GitHub Actions. Add a test for what you change, and update the documentation in the same pull request.

## Issues and the internal ledger

Binnacle is built with AI coding agents, which keep a working list of review findings while a milestone is in progress. That list is not in the repository. Issues are the public record:

- A finding that is fixed within the same milestone stays in the working list.
- A finding that is still open when the milestone's pull request is opened gets an issue, and the list notes its number.
- At each milestone pull request the two are compared, and every open entry must have an issue or a written reason.
