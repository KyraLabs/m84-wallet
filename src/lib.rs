//! Single-signature BIP-84 Bitcoin wallet library.

#![forbid(unsafe_code)]

/// Entropy, BIP-39 mnemonics, seed derivation and BIP-84 descriptors.
pub mod crypto;
/// Chain sync against Bitcoin Core.
pub mod network;
