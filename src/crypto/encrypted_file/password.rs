//! The password that encrypts wallet files.

use secrecy::{ExposeSecret, SecretString};
use std::fmt;
use zeroize::ZeroizeOnDrop;

/// Minimum length of a new file password, in Unicode scalar values.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// A file password entered to unlock `keys.m84` or `wallet.m84`.
///
/// Distinct from the optional BIP-39 passphrase. It is not normalized, so the
/// same text typed in a different Unicode normal form is a different password.
/// Accepts any length so raising [`MIN_PASSWORD_CHARS`] later never locks out
/// existing files, and a short mistyped password fails with the same generic
/// error as any other wrong password.
pub struct Password(SecretString);

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Password").finish_non_exhaustive()
    }
}

impl ZeroizeOnDrop for Password {}

impl Password {
    /// Wraps a file password for unlocking existing files.
    pub fn new(password: SecretString) -> Self {
        Self(password)
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        self.0.expose_secret().as_bytes()
    }
}

/// A file password validated for creating new wallet files.
///
/// Enforces at least [`MIN_PASSWORD_CHARS`] characters (Unicode scalar values).
pub struct NewPassword(Password);

impl fmt::Debug for NewPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPassword").finish_non_exhaustive()
    }
}

impl ZeroizeOnDrop for NewPassword {}

impl NewPassword {
    /// Accepts a password of at least [`MIN_PASSWORD_CHARS`] characters.
    pub fn new(password: SecretString) -> Result<Self, PasswordError> {
        if password.expose_secret().chars().count() < MIN_PASSWORD_CHARS {
            return Err(PasswordError::TooShort);
        }
        Ok(Self(Password::new(password)))
    }

    /// Borrows this password for decrypting files created with it.
    pub fn as_password(&self) -> &Password {
        &self.0
    }
}

/// Errors from validating a new file password.
#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    /// The password has fewer than [`MIN_PASSWORD_CHARS`] characters.
    #[error("the file password must have at least {MIN_PASSWORD_CHARS} characters")]
    TooShort,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_password_of_minimum_length() {
        assert!(NewPassword::new(SecretString::from("12345678")).is_ok());
    }

    #[test]
    fn rejects_password_shorter_than_minimum() {
        let result = NewPassword::new(SecretString::from("1234567"));
        assert!(matches!(result, Err(PasswordError::TooShort)));
    }

    #[test]
    fn counts_characters_not_bytes() {
        let seven_chars = "ñññññññ";
        assert!(seven_chars.len() >= MIN_PASSWORD_CHARS);
        let result = NewPassword::new(SecretString::from(seven_chars));
        assert!(matches!(result, Err(PasswordError::TooShort)));
    }

    #[test]
    fn unlock_password_accepts_any_length() {
        let short = Password::new(SecretString::from("123"));
        assert_eq!(short.as_bytes(), b"123");
    }

    #[test]
    fn passwords_are_zeroized_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Password>();
        assert_zeroize_on_drop::<NewPassword>();
    }

    #[test]
    fn debug_output_omits_password() {
        let new_password = NewPassword::new(SecretString::from("correct horse")).unwrap();
        let debug_new = format!("{new_password:?}");
        let debug_unlock = format!("{:?}", new_password.as_password());
        assert!(!debug_new.contains("correct horse"));
        assert!(!debug_unlock.contains("correct horse"));
    }
}
