//! Contents of `keys.m84`: everything needed to rebuild the wallet.

use super::encrypted_file::{FileError, FileKey, FileKind, NewPassword, Password, decrypt_file};
use super::mnemonic::{Mnemonic, entropy_to_mnemonic};
use bdk_wallet::bitcoin::Network;
use bdk_wallet::bitcoin::p2p::Magic;
use secrecy::{ExposeSecret, SecretString};
use std::fmt;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Payload padding granularity in bytes so `keys.m84` does not reveal whether
/// the mnemonic has 12 or 24 words or the length of a typical BIP-39
/// passphrase.
const PAYLOAD_PAD_BLOCK: usize = 256;

/// The secrets and settings stored in `keys.m84`.
///
/// Payload layout: entropy length (`u8`) and entropy, BIP-39 passphrase
/// length (`u32` LE) and UTF-8 bytes, network magic (4 bytes), birth height
/// (`u32` LE), zero-padded to a multiple of 256 bytes.
pub struct KeyFile {
    mnemonic: Mnemonic,
    passphrase: SecretString,
    network: Network,
    birth_height: u32,
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyFile")
            .field("network", &self.network)
            .field("birth_height", &self.birth_height)
            .finish_non_exhaustive()
    }
}

impl ZeroizeOnDrop for KeyFile {}

impl KeyFile {
    /// Bundles a mnemonic with its BIP-39 passphrase (empty if unused), the
    /// network and the block height at which the wallet was created.
    ///
    /// Rejects mainnet until the mainnet gate in the README is met.
    pub fn new(
        mnemonic: Mnemonic,
        passphrase: SecretString,
        network: Network,
        birth_height: u32,
    ) -> Result<Self, FileError> {
        if network == Network::Bitcoin {
            return Err(FileError::MainnetDisabled);
        }
        Ok(Self {
            mnemonic,
            passphrase,
            network,
            birth_height,
        })
    }

    /// Returns the mnemonic.
    pub fn mnemonic(&self) -> &Mnemonic {
        &self.mnemonic
    }

    /// Returns the BIP-39 passphrase, empty if unused.
    pub fn passphrase(&self) -> &SecretString {
        &self.passphrase
    }

    /// Returns the network.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Returns the block height at which the wallet was created.
    pub fn birth_height(&self) -> u32 {
        self.birth_height
    }

    /// Encrypts the key file with a fresh salt and nonce.
    pub fn encrypt(&self, password: &NewPassword) -> Result<Vec<u8>, FileError> {
        self.encrypt_with_key(&FileKey::new(password, FileKind::Keys)?)
    }

    fn encrypt_with_key(&self, key: &FileKey) -> Result<Vec<u8>, FileError> {
        key.encrypt(&self.encode()?)
    }

    /// Decrypts a `keys.m84` file.
    pub fn decrypt(password: &Password, file: &[u8]) -> Result<Self, FileError> {
        let (_, payload) = decrypt_file(password, FileKind::Keys, file)?;
        Self::decode(&payload)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, FileError> {
        let entropy = self.mnemonic.to_entropy();
        let passphrase = self.passphrase.expose_secret().as_bytes();
        let entropy_len = u8::try_from(entropy.len()).map_err(|_| FileError::Encryption)?;
        let passphrase_len = u32::try_from(passphrase.len()).map_err(|_| FileError::Encryption)?;
        let raw_len = 1usize
            .checked_add(entropy.len())
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(passphrase.len()))
            .and_then(|n| n.checked_add(8))
            .ok_or(FileError::Encryption)?;
        let padded_len = raw_len
            .checked_next_multiple_of(PAYLOAD_PAD_BLOCK)
            .ok_or(FileError::Encryption)?;
        let mut payload = Zeroizing::new(Vec::new());
        payload
            .try_reserve_exact(padded_len)
            .map_err(|_| FileError::Encryption)?;
        payload.push(entropy_len);
        payload.extend_from_slice(&entropy);
        payload.extend_from_slice(&passphrase_len.to_le_bytes());
        payload.extend_from_slice(passphrase);
        payload.extend_from_slice(&self.network.magic().to_bytes());
        payload.extend_from_slice(&self.birth_height.to_le_bytes());
        payload.resize(padded_len, 0);
        Ok(payload)
    }

    // The payload was authenticated, so a malformed one comes from a bug or
    // from someone holding the password. It still gets the generic error.
    fn decode(payload: &[u8]) -> Result<Self, FileError> {
        if payload.is_empty() || !payload.len().is_multiple_of(PAYLOAD_PAD_BLOCK) {
            return Err(FileError::Unreadable);
        }
        let mut reader = Reader(payload);
        let entropy_len = usize::from(reader.array::<1>()?[0]);
        let mnemonic =
            entropy_to_mnemonic(reader.take(entropy_len)?).map_err(|_| FileError::Unreadable)?;
        let passphrase_len = usize::try_from(u32::from_le_bytes(reader.array()?))
            .map_err(|_| FileError::Unreadable)?;
        let passphrase =
            std::str::from_utf8(reader.take(passphrase_len)?).map_err(|_| FileError::Unreadable)?;
        let passphrase = SecretString::from(passphrase);
        let network =
            Network::from_magic(Magic::from_bytes(reader.array()?)).ok_or(FileError::Unreadable)?;
        let birth_height = u32::from_le_bytes(reader.array()?);
        if reader.0.len() >= PAYLOAD_PAD_BLOCK || reader.0.iter().any(|&b| b != 0) {
            return Err(FileError::Unreadable);
        }
        Self::new(mnemonic, passphrase, network, birth_height)
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], FileError> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(FileError::Unreadable)?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], FileError> {
        self.take(N)?.try_into().map_err(|_| FileError::Unreadable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP-39 reference vectors with all-zero entropy.
    /// Source: <https://github.com/trezor/python-mnemonic/blob/master/vectors.json>
    const ZERO_ENTROPY_12: [u8; 16] = [0; 16];
    const ZERO_ENTROPY_24: [u8; 32] = [0; 32];

    fn key_file(entropy: &[u8], passphrase: &str) -> KeyFile {
        key_file_on(entropy, passphrase, Network::Regtest)
    }

    fn key_file_on(entropy: &[u8], passphrase: &str, network: Network) -> KeyFile {
        KeyFile::new(
            entropy_to_mnemonic(entropy).unwrap(),
            SecretString::from(passphrase),
            network,
            101,
        )
        .unwrap()
    }

    fn password() -> Password {
        Password::new(SecretString::from("correct horse"))
    }

    fn fast_key(kind: FileKind) -> FileKey {
        FileKey::fast_for_tests(&password(), kind).unwrap()
    }

    #[test]
    fn payload_matches_documented_layout() {
        let payload = key_file(&ZERO_ENTROPY_12, "TREZOR").encode().unwrap();
        let unpadded_len = 1 + 16 + 4 + 6 + 4 + 4;
        let expected = [
            "10",
            &"00".repeat(16),
            "06000000",
            &hex::encode("TREZOR"),
            "fabfb5da",
            "65000000",
            &"00".repeat(PAYLOAD_PAD_BLOCK - unpadded_len),
        ]
        .concat();
        assert_eq!(payload.len(), PAYLOAD_PAD_BLOCK);
        assert_eq!(hex::encode(payload.as_slice()), expected);
    }

    #[test]
    fn round_trip_keeps_every_field() {
        let long_passphrase = "a".repeat(PAYLOAD_PAD_BLOCK);
        for (entropy, passphrase) in [
            (&ZERO_ENTROPY_12[..], ""),
            (&ZERO_ENTROPY_24[..], "TREZOR"),
            (&ZERO_ENTROPY_12[..], "contraseña ✓"),
            (&ZERO_ENTROPY_24[..], long_passphrase.as_str()),
        ] {
            let original = key_file(entropy, passphrase);
            let file = original
                .encrypt_with_key(&fast_key(FileKind::Keys))
                .unwrap();

            let decrypted = KeyFile::decrypt(&password(), &file).unwrap();

            assert_eq!(decrypted.mnemonic(), original.mnemonic());
            assert_eq!(decrypted.passphrase().expose_secret(), passphrase);
            assert_eq!(decrypted.network(), Network::Regtest);
            assert_eq!(decrypted.birth_height(), 101);
        }
    }

    #[test]
    fn round_trip_preserves_non_mainnet_networks() {
        for network in [
            Network::Testnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            let payload = key_file_on(&ZERO_ENTROPY_12, "", network).encode().unwrap();
            let decoded = KeyFile::decode(&payload).unwrap();
            assert_eq!(decoded.network(), network);
        }
    }

    #[test]
    fn hides_mnemonic_and_passphrase_length_with_padding() {
        let key = fast_key(FileKind::Keys);
        let twelve_empty = key_file(&ZERO_ENTROPY_12, "")
            .encrypt_with_key(&key)
            .unwrap();
        let twenty_four_empty = key_file(&ZERO_ENTROPY_24, "")
            .encrypt_with_key(&key)
            .unwrap();
        let twenty_four_pass = key_file(&ZERO_ENTROPY_24, "TREZOR")
            .encrypt_with_key(&key)
            .unwrap();
        assert_eq!(twelve_empty.len(), twenty_four_empty.len());
        assert_eq!(twelve_empty.len(), twenty_four_pass.len());
    }

    #[test]
    fn rejects_mainnet() {
        let result = KeyFile::new(
            entropy_to_mnemonic(&ZERO_ENTROPY_12).unwrap(),
            SecretString::from(""),
            Network::Bitcoin,
            0,
        );
        assert!(matches!(result, Err(FileError::MainnetDisabled)));

        let mut payload = key_file(&ZERO_ENTROPY_12, "").encode().unwrap().to_vec();
        payload[21..25].copy_from_slice(&Network::Bitcoin.magic().to_bytes());
        assert!(matches!(
            KeyFile::decode(&payload),
            Err(FileError::MainnetDisabled)
        ));
    }

    #[test]
    fn rejects_wallet_file() {
        let key = fast_key(FileKind::Wallet);
        let payload = key_file(&ZERO_ENTROPY_12, "").encode().unwrap();
        let file = key.encrypt(&payload).unwrap();
        assert!(matches!(
            KeyFile::decrypt(&password(), &file),
            Err(FileError::Unreadable)
        ));
    }

    #[test]
    fn rejects_truncated_payload() {
        let payload = key_file(&ZERO_ENTROPY_12, "TREZOR").encode().unwrap();
        for len in 0..payload.len() {
            assert!(
                matches!(KeyFile::decode(&payload[..len]), Err(FileError::Unreadable)),
                "length {len}"
            );
        }
    }

    #[test]
    fn rejects_invalid_field() {
        let valid = key_file(&ZERO_ENTROPY_12, "TREZOR").encode().unwrap();
        for (field, offset, byte) in [
            ("entropy length", 0, 20),
            ("passphrase UTF-8", 21, 0xff),
            ("network magic", 27, 0x00),
            ("non-zero padding", PAYLOAD_PAD_BLOCK - 1, 0x01),
        ] {
            let mut payload = valid.to_vec();
            payload[offset] = byte;
            assert!(
                matches!(KeyFile::decode(&payload), Err(FileError::Unreadable)),
                "{field}"
            );
        }
    }

    #[test]
    fn rejects_trailing_bytes() {
        let valid = key_file(&ZERO_ENTROPY_12, "TREZOR").encode().unwrap();

        let mut unaligned = valid.to_vec();
        unaligned.push(0);
        assert!(matches!(
            KeyFile::decode(&unaligned),
            Err(FileError::Unreadable)
        ));

        let mut extra_block = valid.to_vec();
        extra_block.resize(valid.len() + PAYLOAD_PAD_BLOCK, 0);
        assert!(matches!(
            KeyFile::decode(&extra_block),
            Err(FileError::Unreadable)
        ));
    }

    #[test]
    fn key_file_is_zeroized_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<KeyFile>();
    }

    #[test]
    fn debug_output_omits_secrets() {
        let debug = format!("{:?}", key_file(&ZERO_ENTROPY_12, "TREZOR"));
        assert!(!debug.contains("abandon"));
        assert!(!debug.contains("TREZOR"));
    }
}
