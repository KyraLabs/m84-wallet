//! Wallet file encryption with Argon2id and XChaCha20-Poly1305.

use super::FileError;
use super::header::{FileKind, HEADER_LEN, Header, KdfParams, NONCE_LEN, SALT_LEN};
use super::password::{NewPassword, Password};
use argon2::{Algorithm, Argon2, Block, Version};
use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use std::fmt;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

#[cfg(test)]
thread_local! {
    static DERIVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The key of one wallet file, derived from the file password.
///
/// Keeps the salt and Argon2id parameters it was derived with, so the file
/// can be rewritten under a fresh nonce without running Argon2id again.
pub struct FileKey {
    key: SecretBox<[u8; KEY_LEN]>,
    kind: FileKind,
    params: KdfParams,
    salt: [u8; SALT_LEN],
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKey")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl ZeroizeOnDrop for FileKey {}

impl FileKey {
    /// Derives the key for a new file with a random salt and the RFC 9106
    /// parameters.
    pub fn new(password: &NewPassword, kind: FileKind) -> Result<Self, FileError> {
        Self::with_params(password.as_password(), kind, KdfParams::RECOMMENDED)
    }

    #[cfg(test)]
    pub(crate) fn fast_for_tests(password: &Password, kind: FileKind) -> Result<Self, FileError> {
        Self::with_params(password, kind, KdfParams::FAST)
    }

    fn with_params(
        password: &Password,
        kind: FileKind,
        params: KdfParams,
    ) -> Result<Self, FileError> {
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(FileError::EntropySource)?;
        Self::derive(password, kind, params, salt)
    }

    fn derive(
        password: &Password,
        kind: FileKind,
        params: KdfParams,
        salt: [u8; SALT_LEN],
    ) -> Result<Self, FileError> {
        #[cfg(test)]
        DERIVATIONS.with(|count| count.set(count.get() + 1));
        let argon2_params = params.argon2_params().map_err(FileError::KeyDerivation)?;
        // argon2's own allocation is freed without zeroizing, and it holds
        // state derived from the password.
        let block_count = argon2_params.block_count();
        let mut memory = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(block_count)
            .map_err(|_| FileError::KeyDerivation(argon2::Error::OutOfMemory))?;
        memory.resize(block_count, Block::new());
        // Derive directly into heap memory so moving FileKey never copies the
        // key across stack frames.
        let mut key = SecretBox::new(Box::new([0u8; KEY_LEN]));
        Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params)
            .hash_password_into_with_memory(
                password.as_bytes(),
                &salt,
                key.expose_secret_mut(),
                memory.as_mut_slice(),
            )
            .map_err(FileError::KeyDerivation)?;
        Ok(Self {
            key,
            kind,
            params,
            salt,
        })
    }

    /// Encrypts `plaintext` under a fresh random nonce and returns the
    /// complete file, header included.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, FileError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(FileError::EntropySource)?;
        self.encrypt_with_nonce(plaintext, nonce)
    }

    fn encrypt_with_nonce(
        &self,
        plaintext: &[u8],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Vec<u8>, FileError> {
        let header = Header {
            kind: self.kind,
            params: self.params,
            salt: self.salt,
            nonce,
        }
        .to_bytes();
        // The only copy of the plaintext goes into this buffer, sized for the
        // tag so it never reallocates, and zeroized if encryption fails.
        let total_len = HEADER_LEN
            .checked_add(plaintext.len())
            .and_then(|n| n.checked_add(TAG_LEN))
            .ok_or(FileError::Encryption)?;
        let mut file = Zeroizing::new(Vec::new());
        file.try_reserve_exact(total_len)
            .map_err(|_| FileError::Encryption)?;
        file.extend_from_slice(&header);
        file.extend_from_slice(plaintext);
        let tag = self
            .cipher()
            .encrypt_inout_detached(
                &XNonce::from(nonce),
                &header,
                InOutBuf::from(&mut file[HEADER_LEN..]),
            )
            .map_err(|_| FileError::Encryption)?;
        file.extend_from_slice(&tag);
        Ok(std::mem::take(&mut *file))
    }

    fn decrypt(
        &self,
        raw_header: &[u8],
        nonce: [u8; NONCE_LEN],
        ciphertext: &[u8],
        tag: &Tag,
    ) -> Result<Zeroizing<Vec<u8>>, FileError> {
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        self.cipher()
            .decrypt_inout_detached(
                &XNonce::from(nonce),
                raw_header,
                InOutBuf::from(plaintext.as_mut_slice()),
                tag,
            )
            .map_err(|_| FileError::Unreadable)?;
        Ok(plaintext)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.key.expose_secret().into())
    }
}

/// Decrypts a wallet file of the expected kind and returns its key and
/// plaintext. The key re-encrypts the file without running Argon2id again.
pub fn decrypt_file(
    password: &Password,
    kind: FileKind,
    file: &[u8],
) -> Result<(FileKey, Zeroizing<Vec<u8>>), FileError> {
    let (header, raw_header, body) = Header::parse(file)?;
    if header.kind != kind {
        return Err(FileError::Unreadable);
    }
    // Every check that needs no password runs before the costly derivation.
    let (ciphertext, tag) = body
        .split_last_chunk::<TAG_LEN>()
        .ok_or(FileError::Unreadable)?;
    let tag = Tag::from(*tag);
    let key = FileKey::derive(password, kind, header.params, header.salt)?;
    let plaintext = key.decrypt(raw_header, header.nonce, ciphertext, &tag)?;
    Ok((key, plaintext))
}

#[cfg(test)]
mod tests {
    use super::super::header::{NONCE_OFFSET, VERSION_OFFSET};
    use super::*;
    use secrecy::SecretString;

    const PLAINTEXT: &[u8] = b"wallet state";

    fn password(text: &str) -> Password {
        Password::new(SecretString::from(text))
    }

    fn new_password(text: &str) -> NewPassword {
        NewPassword::new(SecretString::from(text)).unwrap()
    }

    fn sealed_file() -> Vec<u8> {
        let key = FileKey::derive(
            &password("correct horse"),
            FileKind::Wallet,
            KdfParams::FAST,
            [0x11; SALT_LEN],
        )
        .unwrap();
        key.encrypt_with_nonce(PLAINTEXT, [0x22; NONCE_LEN])
            .unwrap()
    }

    fn open(file: &[u8]) -> Result<Zeroizing<Vec<u8>>, FileError> {
        decrypt_file(&password("correct horse"), FileKind::Wallet, file).map(|(_, data)| data)
    }

    #[test]
    fn round_trip_returns_original_plaintext() {
        assert_eq!(open(&sealed_file()).unwrap().as_slice(), PLAINTEXT);
    }

    #[test]
    fn round_trip_handles_empty_plaintext() {
        let key = FileKey::fast_for_tests(&password("correct horse"), FileKind::Wallet).unwrap();
        let file = key.encrypt(b"").unwrap();
        assert_eq!(file.len(), HEADER_LEN + TAG_LEN);
        assert!(open(&file).unwrap().is_empty());
    }

    #[test]
    fn file_is_header_ciphertext_and_tag() {
        let file = sealed_file();
        assert_eq!(file.len(), HEADER_LEN + PLAINTEXT.len() + TAG_LEN);
        assert!(
            !file
                .windows(PLAINTEXT.len())
                .any(|window| window == PLAINTEXT)
        );
    }

    /// Computed independently: the key with the Argon2 reference CLI
    /// (`argon2 <salt> -id -t 1 -k 32 -p 4 -l 32 -r`), the encryption with
    /// libsodium's `crypto_aead_xchacha20poly1305_ietf_encrypt` and the header
    /// as associated data.
    #[test]
    fn matches_independent_implementations() {
        let expected = [
            "4d3834570102200000000100000004000000",
            &"11".repeat(SALT_LEN),
            &"22".repeat(NONCE_LEN),
            "095858248efd0675c8665bdad04748e0e61c798d7980f9b0cca57862",
        ]
        .concat();
        assert_eq!(hex::encode(sealed_file()), expected);
    }

    #[test]
    fn rejects_wrong_password() {
        for wrong in ["wrong horse", "short"] {
            let result = decrypt_file(&password(wrong), FileKind::Wallet, &sealed_file());
            assert!(matches!(result, Err(FileError::Unreadable)), "{wrong}");
        }
    }

    #[test]
    fn decrypts_file_with_password_shorter_than_current_minimum() {
        let short = password("short");
        let key = FileKey::fast_for_tests(&short, FileKind::Wallet).unwrap();
        let file = key.encrypt(PLAINTEXT).unwrap();
        let (_, plaintext) = decrypt_file(&short, FileKind::Wallet, &file).unwrap();
        assert_eq!(plaintext.as_slice(), PLAINTEXT);
    }

    #[test]
    fn rejects_any_modified_byte() {
        let file = sealed_file();
        for i in 0..file.len() {
            if i == VERSION_OFFSET {
                continue;
            }
            let mut modified = file.clone();
            modified[i] ^= 0x01;
            assert!(
                matches!(open(&modified), Err(FileError::Unreadable)),
                "byte {i}"
            );
        }
        // Modifying the version byte either drops below the supported version
        // (generic error) or exceeds it (newer-version error).
        let mut older = file.clone();
        older[VERSION_OFFSET] = 0;
        assert!(matches!(open(&older), Err(FileError::Unreadable)));
        let mut newer = file;
        newer[VERSION_OFFSET] += 1;
        assert!(matches!(
            open(&newer),
            Err(FileError::UnsupportedVersion(_))
        ));
    }

    #[test]
    fn rejects_truncated_file() {
        let file = sealed_file();
        for len in 0..file.len() {
            assert!(
                matches!(open(&file[..len]), Err(FileError::Unreadable)),
                "length {len}"
            );
        }
    }

    #[test]
    fn rejects_missing_tag_before_deriving_key() {
        let mut file = sealed_file();
        file.truncate(HEADER_LEN + TAG_LEN - 1);
        let before = DERIVATIONS.with(|count| count.get());

        let result = open(&file);

        assert!(matches!(result, Err(FileError::Unreadable)));
        assert_eq!(DERIVATIONS.with(|count| count.get()), before);
    }

    #[test]
    fn rejects_appended_bytes() {
        let mut file = sealed_file();
        file.push(0);
        assert!(matches!(open(&file), Err(FileError::Unreadable)));
    }

    #[test]
    fn rejects_file_of_another_kind() {
        let result = decrypt_file(&password("correct horse"), FileKind::Keys, &sealed_file());
        assert!(matches!(result, Err(FileError::Unreadable)));
    }

    #[test]
    fn reports_newer_format_version() {
        let mut file = sealed_file();
        file[VERSION_OFFSET] = 2;
        assert!(matches!(open(&file), Err(FileError::UnsupportedVersion(2))));
    }

    #[test]
    fn returned_key_rewrites_file_readable_with_password() {
        let (key, _) =
            decrypt_file(&password("correct horse"), FileKind::Wallet, &sealed_file()).unwrap();
        let rewritten = key.encrypt(b"new state").unwrap();
        assert_eq!(open(&rewritten).unwrap().as_slice(), b"new state");
    }

    #[test]
    fn each_encryption_uses_a_fresh_nonce() {
        let key = FileKey::fast_for_tests(&password("correct horse"), FileKind::Wallet).unwrap();
        let first = key.encrypt(PLAINTEXT).unwrap();
        let second = key.encrypt(PLAINTEXT).unwrap();
        assert_eq!(first[..NONCE_OFFSET], second[..NONCE_OFFSET]);
        assert_ne!(
            first[NONCE_OFFSET..HEADER_LEN],
            second[NONCE_OFFSET..HEADER_LEN]
        );
        assert_eq!(open(&first).unwrap().as_slice(), PLAINTEXT);
        assert_eq!(open(&second).unwrap().as_slice(), PLAINTEXT);
    }

    #[test]
    fn new_files_use_recommended_params() {
        let key = FileKey::new(&new_password("correct horse"), FileKind::Wallet).unwrap();
        let file = key.encrypt(PLAINTEXT).unwrap();
        let (header, _, _) = Header::parse(&file).unwrap();
        assert_eq!(header.params, KdfParams::RECOMMENDED);
    }

    #[test]
    fn new_keys_use_a_fresh_salt() {
        let first = FileKey::fast_for_tests(&password("correct horse"), FileKind::Wallet).unwrap();
        let second = FileKey::fast_for_tests(&password("correct horse"), FileKind::Wallet).unwrap();
        assert_ne!(first.salt, second.salt);
    }

    #[test]
    fn file_key_is_zeroized_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<FileKey>();
    }

    #[test]
    fn debug_output_omits_key() {
        let key = FileKey::derive(
            &password("correct horse"),
            FileKind::Wallet,
            KdfParams::FAST,
            [0x11; SALT_LEN],
        )
        .unwrap();
        let debug = format!("{key:?}");
        assert!(!debug.contains(&format!("{:?}", key.key.expose_secret().as_slice())));
        assert!(!debug.contains(&hex::encode(key.key.expose_secret().as_slice())));
    }
}
