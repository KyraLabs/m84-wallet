# m84-wallet — Repository Guidelines

Educational Bitcoin wallet for the terminal, written in Rust and built around BIP-84 native SegWit (`m/84'`).

Educational Bitcoin wallet with a terminal interface. Development is organized in phases described in [docs/m84-wallet-planning.md](docs/m84-wallet-planning.md). The current phase is tracked in the README.

## Project Structure

Current layout:

```
m84-wallet/
├── src/
│   ├── main.rs              # Entry point, CLI arguments
│   └── crypto/
│       ├── mod.rs           # Module exports
│       └── mnemonic.rs      # BIP-39 mnemonic generation
├── docs/
│   └── m84-wallet-planning.md
├── AGENTS.md
├── CONTRIBUTING.md
├── Cargo.toml
├── Cargo.lock
└── README.md
```

Target layout, created as each phase starts:

```
src/
├── main.rs          # Entry point, TUI initialization
├── lib.rs           # Public API, re-exports
├── crypto/          # Entropy, BIP-39, BIP-32
├── wallet/          # Addresses, UTXOs, balances
├── network/         # Electrum client, blockchain queries
└── tui/             # Screens, widgets, event handling
tests/               # Integration tests
```

Do not create empty modules ahead of their phase. Split a module into submodules when a file exceeds ~300 lines or handles multiple distinct responsibilities.

## Module Responsibilities

- `crypto/` — Entropy generation, BIP-39 mnemonics, BIP-32 HD key derivation. No network or UI code.
- `wallet/` — Address generation, UTXO tracking, balance calculation. No UI code.
- `network/` — Electrum protocol, server connection, blockchain data fetching. No UI code.
- `tui/` — Screens, widgets, event handling, rendering. No business logic.

Dependencies point downwards: `tui` uses `wallet` and `network`, `wallet` uses `crypto`. `crypto` depends on no other module, and no module depends on `tui`.

## Build and Development Commands

- `cargo build` — Compile debug build.
- `cargo run` — Generate a 12-word mnemonic. `cargo run -- 24` generates a 24-word one.
- `cargo test` — Run all tests.
- `cargo fmt` — Format code.
- `cargo fmt --check` — Verify formatting without changing files.
- `cargo clippy --all-targets -- -D warnings` — Lint, warnings are errors.

Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` after every change. A change is not done until all three pass.

## Coding Style

- Rust 2024 edition, `rustfmt` defaults.
- `snake_case` for functions and variables, `PascalCase` for types, `SCREAMING_SNAKE_CASE` for constants.
- Document every public item with `///` doc comments.
- Library code uses `thiserror` for error types. `anyhow` only in the binary entry point.
- Use `Result<T, E>` and `?` for fallible operations. No `.unwrap()`, `.expect()` or `panic!` outside tests.
- No `unsafe` code.
- Validate external input (CLI arguments, user input, server responses) and return an error on invalid values instead of silently falling back to a default.
- Code, comments, documentation and commit messages in English.

## Bitcoin Conventions

- Development and testing on **testnet4 or signet only**. Never mainnet.
- The network is an explicit parameter (`bitcoin::Network`), never hardcoded.
- Amounts are handled in satoshis. Use `bitcoin::Amount` once the `bitcoin` crate is in use, raw `u64` before that. Convert to BTC only for display.
- Parse addresses as unchecked and validate them against the active network before use.
- Follow the relevant BIP exactly (BIP-39, BIP-32, BIP-84) and link it in the doc comment of the implementing item.

## Security

- This is a learning project, but keys are treated as if they held real funds.
- Secret material (entropy, seeds, mnemonics, private keys) is wrapped with `secrecy` and zeroized after use.
- Secret types never derive `Debug`, and their `Display` output never contains the secret.
- Secrets never appear in logs, error messages or panic messages, in any build. Showing a recovery phrase to the user is only allowed on screens dedicated to it.
- Never commit wallet files or mnemonics. The only mnemonics allowed in the repository are published BIP test vectors.
- Local wallet data is excluded via `.gitignore`.

## Testing Guidelines

- Unit tests live in the same file under `#[cfg(test)] mod tests`. Integration tests live in `tests/`.
- Use descriptive test names: `generates_valid_bip39_mnemonic`, `derives_correct_address_at_path`.
- Use reference vectors from the BIPs over invented test data.
- Tests are deterministic: test functions that take entropy or keys as input instead of asserting on random output.
- Tests that need network access are marked `#[ignore]` so `cargo test` works offline. They target testnet4 or signet Electrum servers, or mocks.

## Dependencies

Do not add, remove or update dependencies without explicit approval from a maintainer.

Current dependencies:

| Purpose | Crate |
|---------|-------|
| BIP-39 mnemonics | `bip39` |
| Secure randomness | `rand` |
| Hex encoding | `hex` |

Planned, to be added in the phase that needs them:

| Purpose | Crate |
|---------|-------|
| Bitcoin primitives, secp256k1 (re-exported) | `bitcoin` |
| Electrum client | `electrum-client` |
| TUI framework | `ratatui` |
| Terminal backend | `crossterm` |
| Async runtime | `tokio` |
| Serialization | `serde`, `serde_json` |
| Error handling | `thiserror`, `anyhow` |
| Secret handling | `secrecy`, `zeroize` |

Use `bitcoin::secp256k1` instead of depending on `secp256k1` directly, to avoid version mismatches.

## Commit Guidelines

Follows the Bitcoin Core style. Full rules in [CONTRIBUTING.md](CONTRIBUTING.md).

- Base work on a topic branch from `main`. Rebase, never merge `main` into it.
- One logical change per commit. Every commit must pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test`.
- Keep moves, renames and formatting separate from behavior changes.
- Subject: `area: short summary`, lowercase prefix, imperative mood, ≤50 chars, no trailing period.
- Areas: `crypto`, `wallet`, `net`, `tui`, `cli`, `test`, `refactor`, `build`, `ci`, `doc`. Combine with a comma when needed, e.g. `build, doc: rename project to m84-wallet`.
- Body separated by a blank line, wrapped at 72 chars, explaining what and why.
- No `@` mentions in commit messages or pull request descriptions.
- Pull request titles use the same `area: summary` format.

## Documentation

- When a phase or roadmap item is completed, update the status table and feature list in `README.md`.
- When the project structure changes, update the layout in this file and in `README.md`.
- Keep `AGENTS.md`, `CONTRIBUTING.md` and `README.md` consistent with each other.
