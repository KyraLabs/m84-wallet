# m84-wallet — Repository Guidelines

Single-signature Bitcoin software wallet for the terminal, written in Rust and built around BIP-84 native SegWit (`m/84'`). The goal is a wallet usable with real funds; v0 targets regtest only. The v0 scope, its progress and the mainnet gate are tracked in the README.

## Project Structure

Current layout:

```
m84-wallet/
├── src/
│   ├── main.rs              # Entry point, CLI arguments
│   ├── lib.rs               # Library crate root
│   ├── crypto/
│   │   ├── mod.rs           # Module exports
│   │   ├── descriptor.rs    # BIP-32 keys and BIP-84 descriptors
│   │   ├── encrypted_file/
│   │   │   ├── mod.rs       # Module exports
│   │   │   ├── cipher.rs    # Argon2id key and XChaCha20-Poly1305
│   │   │   ├── error.rs     # File errors
│   │   │   ├── header.rs    # File header and Argon2id parameters
│   │   │   └── password.rs  # File password
│   │   ├── key_file.rs      # Contents of keys.m84
│   │   └── mnemonic.rs      # BIP-39 mnemonics and seed derivation
│   └── network/
│       ├── mod.rs           # Module exports
│       └── rpc.rs           # Bitcoin Core RPC client and block emission
├── tests/
│   └── regtest.rs           # Tests against a local regtest node
├── AGENTS.md
├── CONTRIBUTING.md
├── Cargo.toml
├── Cargo.lock
└── README.md
```

Target layout, created as v0 work needs each module:

```
src/
├── main.rs          # Entry point, TUI initialization
├── lib.rs           # Public API, re-exports
├── crypto/          # Entropy, BIP-39, BIP-32/BIP-84 descriptors, encrypted key storage
├── wallet/          # BDK wallet: addresses, persistence, transactions
├── network/         # Bitcoin Core RPC sync and broadcast
└── tui/             # Screens, widgets, confirmation flows
tests/               # Integration tests, including regtest flows
```

Do not create empty modules ahead of the work that needs them. Split a module into submodules when a file exceeds ~300 lines or handles multiple distinct responsibilities.

## Module Responsibilities

- `crypto/` — Entropy, BIP-39 mnemonics and seeds, BIP-32/BIP-84 public descriptor derivation, encryption of key material at rest. The only module that handles secrets in plaintext. No network or UI code.
- `wallet/` — Wraps `bdk_wallet`: address issuance, persistence, balance, transaction building and signing. Receives public descriptors and signing keys from `crypto`, never stores secrets unencrypted. No UI code.
- `network/` — Chain sync and broadcast against Bitcoin Core via `bdk_bitcoind_rpc`. No access to seeds or private keys. No UI code.
- `tui/` — Screens, widgets, event handling, rendering, confirmation prompts. No business logic.

Dependencies point downwards: `tui` uses `wallet` and `network`, `wallet` uses `crypto`. `crypto` depends on no other module, and no module depends on `tui`.

## Build and Development Commands

- `cargo build` — Compile debug build.
- `cargo run` — Run `m84`. Currently a placeholder that prints a 12-word mnemonic (`cargo run -- 24` for 24 words).
- `cargo test` — Run all tests that do not need a Bitcoin Core node.
- `cargo test --features bitcoind-download -- --ignored` — Run the regtest tests, each against its own node started by `corepc-node`. The feature downloads Bitcoin Core 30.2; without it, the node binary comes from `BITCOIND_EXE` or `PATH`.
- `cargo fmt` — Format code.
- `cargo fmt --check` — Verify formatting without changing files.
- `cargo clippy --all-targets -- -D warnings` — Lint, warnings are errors.

Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` after every change. A change is not done until all three pass.

## Coding Style

- Rust 2024 edition, minimum Rust 1.89 (`rust-version` in `Cargo.toml`), `rustfmt` defaults.
- `snake_case` for functions and variables, `PascalCase` for types, `SCREAMING_SNAKE_CASE` for constants.
- Document every public item with `///` doc comments.
- Library code uses `thiserror` for error types. `anyhow` only in the binary entry point.
- Use `Result<T, E>` and `?` for fallible operations. No `.unwrap()`, `.expect()` or `panic!` outside tests.
- No `unsafe` code.
- Validate external input (CLI arguments, user input, server responses) and return an error on invalid values instead of silently falling back to a default.
- Code, comments, documentation and commit messages in English.

## Bitcoin Conventions

- Development and testing on **regtest only**, against a local Bitcoin Core node. Mainnet stays disabled until every item of the mainnet gate in the README is met.
- Use BDK and other maintained libraries. Do not implement cryptographic primitives, key derivation, coin selection or transaction formats by hand.
- The network is an explicit parameter (`bitcoin::Network`), never hardcoded.
- Amounts are handled in satoshis. Use `bitcoin::Amount` once the `bitcoin` crate is in use, raw `u64` before that. Convert to BTC only for display.
- Parse addresses as unchecked and validate them against the active network before use.
- Follow the relevant BIP exactly (BIP-39, BIP-32, BIP-84) and link it in the doc comment of the implementing item.
- Persist the address index before showing an address. An address that failed to persist is never handed out.
- Writes to wallet files are atomic: a failed write or a wrong password never destroys the last valid state.
- Every spend shows destination, amount, change and fee and requires explicit confirmation before signing. Cancelling neither signs nor broadcasts.

## Security

- Keys are treated as if they held real funds, even on regtest.
- The key file password is distinct from the optional BIP-39 passphrase.
- Secret material (entropy, seeds, mnemonics, private keys) is wrapped with `secrecy` and zeroized after use.
- Secret types never derive `Debug`, and their `Display` output never contains the secret.
- Secrets never appear on stdout, in logs, error messages or panic messages, in any build. The recovery phrase is shown only through the explicit backup action in the TUI.
- Never commit wallet files or mnemonics. The only mnemonics allowed in the repository are published BIP test vectors.
- Local wallet data is excluded via `.gitignore`.

## Testing Guidelines

- Development is test-driven: every behavior starts with a failing test that describes it, then the minimal implementation that makes it pass, then refactoring with the tests green.
- A bug fix starts with a test that reproduces the bug.
- Cryptographic code starts with the published BIP reference vectors. The end-to-end regtest test in `tests/` is the v0 acceptance test.
- The failing test is committed together with the implementation that makes it pass, so every commit passes `cargo test`.
- Unit tests live in the same file under `#[cfg(test)] mod tests`. Integration tests live in `tests/`.
- Use descriptive test names: `generates_valid_bip39_mnemonic`, `derives_correct_address_at_path`.
- Use reference vectors from the BIPs over invented test data.
- Tests are deterministic: test functions that take entropy or keys as input instead of asserting on random output.
- Tests that need a running Bitcoin Core node are marked `#[ignore]` so `cargo test` works offline. They target a local regtest node, never public servers.

## Dependencies

Do not add, remove or update dependencies without explicit approval from a maintainer.

Current dependencies:

| Purpose | Crate |
|---------|-------|
| Key derivation from the file password, Argon2id | `argon2` |
| Chain source | `bdk_bitcoind_rpc` |
| Wallet logic, BIP-32 and descriptors | `bdk_wallet` |
| BIP-39 mnemonics | `bip39` |
| File encryption, XChaCha20-Poly1305 | `chacha20poly1305` |
| Regtest node in tests, Bitcoin Core 30.2 downloaded with the `bitcoind-download` feature (dev-dependency) | `corepc-node` |
| OS entropy | `getrandom` |
| Hex encoding in tests (dev-dependency) | `hex` |
| Secret handling | `secrecy` |
| Library error types | `thiserror` |
| Zeroizing secrets in memory | `zeroize` |

Planned for v0, to be added when the work needs them:

| Purpose | Crate |
|---------|-------|
| TUI framework | `ratatui` |
| Terminal backend | `crossterm` |
| Binary error handling | `anyhow` |

Use the `bitcoin` types re-exported by `bdk_wallet` instead of depending on `bitcoin` or `secp256k1` directly, to avoid version mismatches. Files are encrypted with Argon2id and XChaCha20-Poly1305. The persistence backend is not yet chosen.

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

- When a v0 step or checklist item is completed, update its status in `README.md`.
- When the project structure changes, update the layout in this file and in `README.md`.
- Keep `AGENTS.md`, `CONTRIBUTING.md` and `README.md` consistent with each other.
