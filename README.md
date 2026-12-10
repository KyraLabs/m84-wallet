# m84-wallet

[![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/KyraLabs/m84-wallet?utm_source=oss&utm_medium=github&utm_campaign=KyraLabs%2Fm84-wallet&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)](https://coderabbit.ai)

Educational Bitcoin wallet for the terminal, written in Rust and built around BIP-84 native SegWit (`m/84'`).

> **Warning:** This is a learning project under active development. It has not been audited and must not be used with real funds. All development and testing happens on testnet4 or signet.

## About

m84-wallet implements a light Bitcoin wallet step by step, with the goal of understanding each layer from the ground up:

- Entropy generation and BIP-39 mnemonics
- BIP-32 hierarchical deterministic key derivation
- BIP-84 native SegWit address generation
- Balance and transaction queries through the Electrum protocol
- A terminal user interface built with `ratatui`

The first milestone is a read-only wallet that generates addresses and checks balances on testnet. Transaction building and signing come after that.

## Status

Phase 1 is in progress. Progress within the current phase:

- [x] Secure entropy generation (128 or 256 bits)
- [x] BIP-39 mnemonic generation (12 or 24 words)
- [ ] BIP-39 passphrase support
- [ ] Seed derivation from mnemonic (PBKDF2)
- [ ] Tests against the BIP-39 reference vectors

| Phase | Description | Status |
|-------|-------------|--------|
| 0 | Project foundation and setup | Done |
| 1 | Entropy and BIP-39 mnemonic generation | In progress |
| 2 | BIP-32 HD key derivation | Pending |
| 3 | Address generation (P2WPKH, P2PKH) | Pending |
| 4 | Electrum network connection | Pending |
| 5 | Balance and transaction history | Pending |
| 6 | Terminal user interface | Pending |
| 7 | Encrypted wallet persistence | Pending |

Each phase is described in [docs/m84-wallet-planning.md](docs/m84-wallet-planning.md).

## Getting Started

### Requirements

- Rust 1.85 or later (Rust 2024 edition), installed via [rustup](https://rustup.rs/)

### Build and run

```bash
git clone https://github.com/KyraLabs/m84-wallet.git
cd m84-wallet
cargo build
```

Generate a 12-word mnemonic:

```bash
cargo run
```

Generate a 24-word mnemonic:

```bash
cargo run -- 24
```

The mnemonic is printed to standard output in plain text. It is meant for testing only and must not be used to hold real funds.

## Project Structure

```
m84-wallet/
├── src/
│   ├── main.rs              # Entry point, CLI arguments
│   └── crypto/
│       ├── mod.rs           # Module exports
│       └── mnemonic.rs      # BIP-39 mnemonic generation
├── docs/
│   └── m84-wallet-planning.md
├── AGENTS.md                # Guidelines for coding agents
├── CONTRIBUTING.md          # Contribution guidelines
├── Cargo.toml
└── README.md
```

New modules (`wallet`, `network`, `tui`) are added as their phase starts. The target layout is described in [AGENTS.md](AGENTS.md).

## Dependencies

| Crate | Purpose |
|-------|---------|
| [`bip39`](https://crates.io/crates/bip39) | BIP-39 mnemonic encoding and decoding |
| [`rand`](https://crates.io/crates/rand) | Cryptographically secure random number generation |
| [`hex`](https://crates.io/crates/hex) | Hexadecimal encoding |

## Contributing

Contributions follow the Bitcoin Core workflow: focused pull requests, atomic commits and `area: summary` commit messages, e.g. `crypto: add BIP-39 seed derivation`. Every commit must pass:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guidelines, including the list of area prefixes and the review process.

## Learning Resources

- [BIP-39: Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- [BIP-32: Hierarchical deterministic wallets](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
- [BIP-84: Derivation scheme for P2WPKH based accounts](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki)
- [BIP-173: Base32 address format for native v0-16 witness outputs](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki)
- [Electrum protocol documentation](https://electrum-protocol.readthedocs.io/)
- [Mastering Bitcoin](https://github.com/bitcoinbook/bitcoinbook)

## License

MIT License. See [LICENSE](LICENSE) for details.
