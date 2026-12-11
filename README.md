# m84-wallet

[![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/KyraLabs/m84-wallet?utm_source=oss&utm_medium=github&utm_campaign=KyraLabs%2Fm84-wallet&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)](https://coderabbit.ai)

Single-signature Bitcoin software wallet for the terminal, written in Rust and built around BIP-84 native SegWit (`m/84'`). The command is `m84`.

> **Warning:** This project is under active development and has not been audited. It must not be used with real funds. All development and testing happens on regtest with disposable mnemonics.

## About

m84-wallet creates and backs up keys, receives, and spends without an external signing device. It is keyboard-driven and shows what a transaction does before signing: destination, amount, change returning to the wallet, and fee.

Wallet logic is built on [BDK](https://github.com/bitcoindevkit/bdk) and other maintained libraries rather than custom primitives. The terminal interface uses [Ratatui](https://ratatui.rs/).

## v0 Scope

A single-signature P2WPKH (BIP-84) wallet connected to a local Bitcoin Core node on regtest. Signing happens inside m84-wallet.

v0 is complete when the following flow works end to end:

| Step | Description | Status |
|------|-------------|--------|
| 1 | **Create and back up.** Create a wallet. The mnemonic is revealed only through an explicit backup action, never on stdout or in logs. Keys are stored encrypted. The file password is distinct from the optional BIP-39 passphrase. | Pending |
| 2 | **Receive.** Show a regtest address, receive a test payment, and display balance and confirmation status. Receive and change branches stay separate. | Pending |
| 3 | **Reopen and restore.** Close and reopen the wallet. Restore the backup into a clean directory and recover the same configuration, addresses and test payment. A wrong password or a failed write never loses the last valid state, and an address that could not be persisted is never handed out. | Pending |
| 4 | **Spend.** Build a transaction, show destination, amount, change and fee, and require confirmation before signing and broadcasting. Cancelling neither signs nor broadcasts. The test transaction confirms on the local node. | Pending |

Before step 1, BIP-39 seed generation, BIP-32/BIP-84 derivation and regtest address encoding are verified against published reference vectors:

- [x] Secure entropy generation (128 or 256 bits)
- [x] BIP-39 mnemonic generation (12 or 24 words)
- [x] Seed derivation checked against the BIP-39 reference vectors
- [x] BIP-32/BIP-84 derivation checked against reference vectors
- [x] Regtest address encoding checked against Bitcoin Core `deriveaddresses`

**Out of scope for v0:** mainnet, multisig, hardware wallets, watch-only mode as a product, public Electrum servers, Tor and additional address formats.

### Before enabling mainnet

Completing v0 on regtest demonstrates the flow. Enabling real funds is a separate decision with no committed date, gated on:

- [ ] Keys encrypted at rest with reviewed components, never leaked to stdout or logs.
- [ ] Backups restore and recover test funds, not only open the file.
- [ ] Write failures and restarts neither corrupt the wallet nor reissue an already issued address.
- [ ] Pre-signing review, network validation and cancellation covered by tests.
- [ ] Independent security review of dependencies and design.

## Getting Started

### Requirements

- Rust 1.89 or later (Rust 2024 edition), installed via [rustup](https://rustup.rs/)
- Bitcoin Core for the regtest tests only, downloaded by the build or provided as a binary (see below)

### Build and run

```bash
git clone https://github.com/KyraLabs/m84-wallet.git
cd m84-wallet
cargo build
cargo run
```

The current binary is a placeholder that prints a newly generated mnemonic to standard output (`cargo run -- 24` for 24 words). It will be replaced by the v0 create-and-backup flow, which never prints the mnemonic.

### Regtest tests

Tests that need a Bitcoin Core node live in `tests/` and are marked `#[ignore]`. `cargo test` neither runs them nor downloads anything, so it works offline. Each regtest test starts its own node in a temporary directory:

```bash
cargo test --features bitcoind-download -- --ignored
```

The `bitcoind-download` feature makes the `corepc-node` dev-dependency download Bitcoin Core 30.2 at build time and check it against the SHA256 sums shipped with the crate. The binary is reused from `target/` afterwards. Without the feature, the tests use the binary in `BITCOIND_EXE`, or `bitcoind` from `PATH`:

```bash
BITCOIND_EXE=/path/to/bitcoind cargo test -- --ignored
```

`BITCOIND_DOWNLOAD_DIR` sets the download directory, to share one copy across build directories.

Chain sync uses `bdk_bitcoind_rpc`, whose RPC client (`bitcoincore-rpc` 0.19) is archived and tested upstream against Bitcoin Core 25. The regtest tests pass against Bitcoin Core 30.2 and 32.1, the latter through `BITCOIND_EXE`.

## Project Structure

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
├── AGENTS.md                # Guidelines for coding agents
├── CONTRIBUTING.md          # Contribution guidelines
├── Cargo.toml
└── README.md
```

New modules (`wallet`, `tui`) are added when v0 work needs them. The target layout is described in [AGENTS.md](AGENTS.md).

## Dependencies

| Crate | Purpose |
|-------|---------|
| [`argon2`](https://crates.io/crates/argon2) | Argon2id key derivation from the file password |
| [`bdk_bitcoind_rpc`](https://crates.io/crates/bdk_bitcoind_rpc) | Chain sync against Bitcoin Core RPC |
| [`bdk_wallet`](https://crates.io/crates/bdk_wallet) | Wallet logic, BIP-32 derivation and descriptors |
| [`bip39`](https://crates.io/crates/bip39) | BIP-39 mnemonic encoding and decoding |
| [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305) | XChaCha20-Poly1305 file encryption |
| [`corepc-node`](https://crates.io/crates/corepc-node) | Regtest Bitcoin Core node in tests (dev-dependency) |
| [`getrandom`](https://crates.io/crates/getrandom) | Entropy from the operating system |
| [`hex`](https://crates.io/crates/hex) | Hexadecimal encoding in tests (dev-dependency) |
| [`secrecy`](https://crates.io/crates/secrecy) | Wrappers that keep secrets out of formatted output |
| [`thiserror`](https://crates.io/crates/thiserror) | Library error types |
| [`zeroize`](https://crates.io/crates/zeroize) | Zeroizing secrets in memory |

Planned for v0: `ratatui`, `crossterm`, `anyhow`. Files are encrypted with Argon2id and XChaCha20-Poly1305. The persistence backend is not yet chosen.

## Contributing

Contributions follow the Bitcoin Core workflow: focused pull requests, atomic commits and `area: summary` commit messages, e.g. `crypto: add BIP-39 seed derivation`. Development is test-driven: each behavior starts with a failing test. Every commit must pass:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guidelines, including the list of area prefixes and the review process.

## References

- [BIP-39: Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- [BIP-32: Hierarchical deterministic wallets](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
- [BIP-84: Derivation scheme for P2WPKH based accounts](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki)
- [BIP-173: Base32 address format for native v0-16 witness outputs](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki)
- [Bitcoin Dev Kit](https://github.com/bitcoindevkit/bdk)
- [Ratatui](https://ratatui.rs/)

## License

MIT License. See [LICENSE](LICENSE) for details.
