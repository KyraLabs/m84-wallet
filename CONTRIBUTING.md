# Contributing to m84-wallet

The contribution process is adapted from the [Bitcoin Core contributing guide](https://github.com/bitcoin/bitcoin/blob/master/CONTRIBUTING.md). Discussion about code changes happens in GitHub issues and pull requests.

## Contributor Workflow

All changes are submitted via pull requests:

1. Fork the repository.
2. Create a topic branch from `main`.
3. Commit patches following the rules below.
4. Run the checks listed in [Code Checks](#code-checks).
5. Open a pull request against `main`.
6. Address review feedback and request a re-review.

Pull requests must be focused on a single change. Do not mix refactoring, bug fixes and new features in the same pull request, and avoid unrelated "drive-by" changes. This keeps review manageable.

## Commits

### Atomic commits

- Each commit is one logical change.
- Each commit must build and pass `cargo fmt --check`, `cargo clippy` and `cargo test` on its own, so the history stays bisectable.
- Separate code moves, renames and formatting changes from behavior changes, in different commits.
- Fixup commits added during review are squashed before merge.
- Keep branches up to date by rebasing on `main`. Merge commits are not accepted in pull requests.

### Commit messages

Format:

```
area: short summary in imperative mood

Body wrapped at 72 characters explaining what changed and why, not
how. The code shows how.
```

Rules:

1. The subject line starts with one or more area prefixes, lowercase, followed by a colon.
2. The subject is 50 characters or fewer, in imperative mood, lowercase after the prefix, without a trailing period.
3. A blank line separates the subject from the body.
4. The body is wrapped at 72 characters and explains the motivation for the change.
5. Commit messages never contain GitHub `@` mentions.
6. Issues are referenced in the body, e.g. `Fixes #12` or `Refs #34`.

Area prefixes:

| Prefix | Scope |
|--------|-------|
| `crypto` | Entropy, BIP-39, key encryption (`src/crypto/`) |
| `wallet` | BDK wallet, addresses, transactions (`src/wallet/`) |
| `net` | Bitcoin Core RPC sync and broadcast (`src/network/`) |
| `tui` | Screens, widgets, event handling (`src/tui/`) |
| `cli` | Command line entry point and arguments |
| `test` | Tests only |
| `refactor` | Code changes with no behavior change |
| `build` | `Cargo.toml`, `Cargo.lock`, build configuration |
| `ci` | Continuous integration |
| `doc` | Documentation only |

Multiple prefixes are separated by a comma, e.g. `build, doc: rename project to m84-wallet`.

Examples:

```
crypto: add BIP-39 seed derivation
test: add BIP-39 reference vectors
refactor: move mnemonic generation to crypto module
```

### Signing

Signing commits with GPG or SSH is recommended. See the [GitHub documentation on commit signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification).

## Pull Requests

- The title follows the same `area: summary` format as commit messages.
- The description explains the motivation, references related issues and lists how the change was tested.
- The description contains no `@` mentions, since it may end up in the merge commit message.
- Work in progress is opened as a draft pull request.

## Code Checks

Every commit must pass:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Tests that need a Bitcoin Core node are marked `#[ignore]` and run with `cargo test --features bitcoind-download -- --ignored`. The README describes how the node binary is obtained.

## Test-Driven Development

- Development is test-driven: every behavior starts with a failing test that describes it, then the minimal implementation that makes it pass, then refactoring with the tests green.
- A bug fix starts with a test that reproduces the bug.
- Cryptographic code starts with the published BIP reference vectors. The end-to-end regtest test in `tests/` is the v0 acceptance test.
- The failing test is committed together with the implementation that makes it pass, so every commit passes `cargo test`.

## Rust Guidelines

- Rust 2024 edition, minimum Rust 1.89 (`rust-version` in `Cargo.toml`), formatted with `rustfmt` defaults.
- Naming follows the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/naming.html): `snake_case` for functions and variables, `PascalCase` for types, `SCREAMING_SNAKE_CASE` for constants.
- Fallible operations return `Result`. Errors are propagated with `?`.
- `.unwrap()`, `.expect()` and `panic!` are only allowed in tests.
- Library code defines error types with `thiserror`. `anyhow` is limited to the binary entry point.
- `unsafe` code is not allowed.
- Every public item has a `///` doc comment.
- Unit tests live in the same file under `#[cfg(test)] mod tests`. Integration tests live in `tests/`.
- Tests use reference vectors from the relevant BIP whenever one exists.
- Secret material (entropy, seeds, mnemonics, private keys) is wrapped with `secrecy`, zeroized after use, and never implements or derives `Debug` or `Display` in a way that exposes its contents.

## Dependencies

- New dependencies are proposed in an issue or in the pull request description with a justification.
- Unused default features are disabled.
- `Cargo.lock` is committed.
- Dependency updates go in their own commit with the `build` prefix.

## Peer Review

Anyone may participate in review by commenting on pull requests. Reviewers check the code for errors, test the change and comment on its technical merits. Maintainers take review into account when deciding whether there is consensus to merge. The following terms are used in review comments:

- `Concept ACK`: agrees with the goal of the change, without having reviewed the code.
- `Approach ACK`: agrees with the goal and the approach taken.
- `ACK <commit>`: has reviewed and tested the code at the given commit and agrees it should be merged.
- `utACK <commit>`: has reviewed the code at the given commit but not tested it, and agrees it should be merged.
- `NACK`: disagrees with merging. Must include a technical justification, otherwise it may be disregarded.
- `Nit`: trivial, non-blocking issue.

Pull requests with an unaddressed `NACK` or "Changes requested" review are closed after 30 days of inactivity.
