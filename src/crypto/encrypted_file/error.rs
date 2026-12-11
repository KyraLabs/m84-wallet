/// Errors from encrypting or decrypting a wallet file.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// The password is wrong or the file is damaged, truncated or of another
    /// kind. The causes are deliberately indistinguishable.
    #[error("wrong password or unreadable file")]
    Unreadable,
    /// The file declares a format version newer than this build supports.
    #[error("file created by a newer version of m84 (format version {0})")]
    UnsupportedVersion(u8),
    /// Argon2id could not derive the key, e.g. out of memory.
    #[error("key derivation failed: {0}")]
    KeyDerivation(#[source] argon2::Error),
    /// The plaintext is too long to encrypt.
    #[error("encryption failed")]
    Encryption,
    /// Mainnet stays disabled until the mainnet gate in the README is met.
    #[error("mainnet is disabled")]
    MainnetDisabled,
    /// The operating system could not provide random bytes.
    #[error("operating system entropy source failed: {0}")]
    EntropySource(#[source] getrandom::Error),
}
