//! Single-signature BIP-84 Bitcoin wallet library.

#![forbid(unsafe_code)]

/// Entropy, BIP-39 mnemonics, seed derivation, BIP-84 descriptors and
/// encrypted wallet files.
pub mod crypto;
/// Chain sync against Bitcoin Core.
pub mod network;
