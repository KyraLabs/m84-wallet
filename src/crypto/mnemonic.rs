//! BIP-39 mnemonic generation and seed derivation.

use std::fmt;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const MAX_ENTROPY_BYTES: usize = WordCount::TwentyFour.entropy_bytes();

/// Length in bytes of a BIP-39 seed.
pub const SEED_BYTES: usize = 64;

/// A validated
/// [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
/// recovery phrase.
///
/// The word indices are zeroized on drop. Unlike `bip39::Mnemonic`, this type
/// does not implement `Display`, `Clone`, or `Serialize`, so it cannot be
/// formatted or copied by accident.
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct Mnemonic(bip39::Mnemonic);

impl fmt::Debug for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mnemonic").finish_non_exhaustive()
    }
}

impl ZeroizeOnDrop for Mnemonic {}

impl Mnemonic {
    /// Returns the number of words in the mnemonic.
    pub fn word_count(&self) -> usize {
        self.0.word_count()
    }

    /// Returns an iterator over the words of the mnemonic.
    ///
    /// Expose words only through an explicit user backup action, never on
    /// stdout or in logs.
    pub fn words(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.words()
    }

    pub(super) fn to_entropy(&self) -> Zeroizing<Vec<u8>> {
        let (array, len) = self.0.to_entropy_array();
        let array = Zeroizing::new(array);
        Zeroizing::new(array[..len].to_vec())
    }
}

/// Number of words in a generated mnemonic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordCount {
    /// 12 words, from 128 bits of entropy.
    Twelve,
    /// 24 words, from 256 bits of entropy.
    TwentyFour,
}

impl WordCount {
    /// Entropy length in bytes for this word count.
    pub const fn entropy_bytes(self) -> usize {
        match self {
            WordCount::Twelve => 16,
            WordCount::TwentyFour => 32,
        }
    }
}

/// Errors from mnemonic operations.
#[derive(Debug, thiserror::Error)]
pub enum MnemonicError {
    /// The entropy is not 16 or 32 bytes long.
    #[error("entropy must be 16 or 32 bytes, got {0}")]
    InvalidEntropyLength(usize),
    /// The operating system could not provide entropy.
    #[error("operating system entropy source failed: {0}")]
    EntropySource(#[source] getrandom::Error),
    /// The `bip39` crate rejected the input.
    #[error("BIP-39 error: {0}")]
    Bip39(bip39::Error),
}

/// Encodes entropy as a
/// [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki#generating-the-mnemonic)
/// mnemonic.
///
/// Accepts only 16 or 32 bytes. Callers are responsible for zeroizing
/// `entropy` after use. Intermediate copies inside `bip39` (the bit array
/// and SHA-256 checksum) are not zeroized.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<Mnemonic, MnemonicError> {
    if entropy.len() != WordCount::Twelve.entropy_bytes()
        && entropy.len() != WordCount::TwentyFour.entropy_bytes()
    {
        return Err(MnemonicError::InvalidEntropyLength(entropy.len()));
    }
    bip39::Mnemonic::from_entropy(entropy)
        .map(Mnemonic)
        .map_err(MnemonicError::Bip39)
}

/// Generates a new mnemonic with `word_count` words from operating system
/// entropy.
///
/// Errors from [`getrandom::fill`] are returned, never replaced by another
/// source.
pub fn generate_mnemonic(word_count: WordCount) -> Result<Mnemonic, MnemonicError> {
    generate_mnemonic_from(word_count, getrandom::fill)
}

fn generate_mnemonic_from(
    word_count: WordCount,
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<Mnemonic, MnemonicError> {
    let mut buffer = Zeroizing::new([0u8; MAX_ENTROPY_BYTES]);
    let entropy = &mut buffer[..word_count.entropy_bytes()];
    fill(entropy).map_err(MnemonicError::EntropySource)?;
    entropy_to_mnemonic(entropy)
}

/// Derives the 64-byte
/// [BIP-39 seed](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki#from-mnemonic-to-seed)
/// from a mnemonic and an optional passphrase (empty if unused). The
/// passphrase is not the wallet file password.
///
/// The returned seed is zeroized on drop. Borrow it via `as_slice` or `as_ref`
/// rather than dereferencing by value (`*seed`), which would copy the `[u8; 64]`
/// out of `Zeroizing`. Because `Zeroizing<[u8; SEED_BYTES]>` lives on the
/// stack, moving it can leave stack copies; copies inside `bip39` are also not
/// zeroized (the PBKDF2 state, the seed array returned by value, and the
/// passphrase normalized to NFKD).
pub fn mnemonic_to_seed(mnemonic: &Mnemonic, passphrase: &str) -> Zeroizing<[u8; SEED_BYTES]> {
    Zeroizing::new(mnemonic.0.to_seed(passphrase))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP-39 reference vectors for 12 and 24 words: entropy, mnemonic and
    /// seed with the passphrase `TREZOR`.
    /// Source: <https://github.com/trezor/python-mnemonic/blob/master/vectors.json>
    const VECTORS: [(&str, &str, &str); 16] = [
        (
            "00000000000000000000000000000000",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        ),
        (
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
        ),
        (
            "80808080808080808080808080808080",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
            "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8",
        ),
        (
            "ffffffffffffffffffffffffffffffff",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
            "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8",
        ),
        (
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
            "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87",
        ),
        (
            "8080808080808080808080808080808080808080808080808080808080808080",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
            "c0c519bd0e91a2ed54357d9d1ebef6f5af218a153624cf4f2da911a0ed8f7a09e2ef61af0aca007096df430022f7a2b6fb91661a9589097069720d015e4e982f",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
            "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad",
        ),
        (
            "9e885d952ad362caeb4efe34a8e91bd2",
            "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
            "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028",
        ),
        (
            "68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
            "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
            "64c87cde7e12ecf6704ab95bb1408bef047c22db4cc7491c4271d170a1b213d20b385bc1588d9c7b38f1b39d415665b8a9030c9ec653d75e65f847d8fc1fc440",
        ),
        (
            "c0ba5a8e914111210f2bd131f3d5e08d",
            "scheme spot photo card baby mountain device kick cradle pact join borrow",
            "ea725895aaae8d4c1cf682c1bfd2d358d52ed9f0f0591131b559e2724bb234fca05aa9c02c57407e04ee9dc3b454aa63fbff483a8b11de949624b9f1831a9612",
        ),
        (
            "9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863",
            "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside",
            "72be8e052fc4919d2adf28d5306b5474b0069df35b02303de8c1729c9538dbb6fc2d731d5f832193cd9fb6aeecbc469594a70e3dd50811b5067f3b88b28c3e8d",
        ),
        (
            "23db8160a31d3e0dca3688ed941adbf3",
            "cat swing flag economy stadium alone churn speed unique patch report train",
            "deb5f45449e615feff5640f2e49f933ff51895de3b4381832b3139941c57b59205a42480c52175b6efcffaa58a2503887c1e8b363a707256bdd2b587b46541f5",
        ),
        (
            "066dca1a2bb7e8a1db2832148ce9933eea0f3ac9548d793112d9a95c9407efad",
            "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform",
            "26e975ec644423f4a4c4f4215ef09b4bd7ef924e85d1d17c4cf3f136c2863cf6df0a475045652c57eb5fb41513ca2a2d67722b77e954b4b3fc11f7590449191d",
        ),
        (
            "f30f8c1da665478f49b001d94c5fc452",
            "vessel ladder alter error federal sibling chat ability sun glass valve picture",
            "2aaa9242daafcee6aa9d7269f17d4efe271e1b9a529178d7dc139cd18747090bf9d60295d0ce74309a78852a9caadf0af48aae1c6253839624076224374bc63f",
        ),
        (
            "f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
            "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
            "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998",
        ),
    ];

    fn phrase(mnemonic: &Mnemonic) -> String {
        mnemonic.words().collect::<Vec<_>>().join(" ")
    }

    fn parse_vector(phrase: &str) -> Mnemonic {
        Mnemonic(bip39::Mnemonic::parse(phrase).unwrap())
    }

    #[test]
    fn entropy_to_mnemonic_matches_bip39_vectors() {
        for (entropy_hex, expected_mnemonic, _) in VECTORS {
            let entropy = hex::decode(entropy_hex).unwrap();
            let mnemonic = entropy_to_mnemonic(&entropy).unwrap();
            assert_eq!(phrase(&mnemonic), expected_mnemonic);
        }
    }

    #[test]
    fn entropy_to_mnemonic_rejects_unsupported_lengths() {
        for len in [0, 15, 20, 24, 28, 33] {
            let entropy = vec![0u8; len];
            assert!(matches!(
                entropy_to_mnemonic(&entropy),
                Err(MnemonicError::InvalidEntropyLength(l)) if l == len
            ));
        }
    }

    #[test]
    fn generation_encodes_entropy_from_source() {
        for (word_count, (entropy_hex, expected_mnemonic, _)) in [
            (WordCount::Twelve, VECTORS[1]),
            (WordCount::TwentyFour, VECTORS[5]),
        ] {
            let source = hex::decode(entropy_hex).unwrap();
            let mnemonic = generate_mnemonic_from(word_count, |buf| {
                assert_eq!(buf.len(), source.len());
                buf.copy_from_slice(&source);
                Ok(())
            })
            .unwrap();
            assert_eq!(phrase(&mnemonic), expected_mnemonic);
        }
    }

    #[test]
    fn generation_propagates_entropy_source_failure() {
        let err = generate_mnemonic_from(WordCount::Twelve, |_| Err(getrandom::Error::UNSUPPORTED))
            .unwrap_err();
        assert!(matches!(err, MnemonicError::EntropySource(_)));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn generates_valid_mnemonics_from_os_entropy() {
        for (word_count, expected_words) in [(WordCount::Twelve, 12), (WordCount::TwentyFour, 24)] {
            let mnemonic = generate_mnemonic(word_count).unwrap();
            assert_eq!(mnemonic.word_count(), expected_words);
            assert_eq!(parse_vector(&phrase(&mnemonic)), mnemonic);
        }
    }

    #[test]
    fn mnemonic_is_zeroized_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Mnemonic>();
        assert_zeroize_on_drop::<bip39::Mnemonic>();
    }

    #[test]
    fn mnemonic_debug_does_not_leak_words() {
        let mnemonic = parse_vector(VECTORS[0].1);
        let debug = format!("{mnemonic:?}");
        for word in mnemonic.words() {
            assert!(!debug.contains(word));
        }
    }

    #[test]
    fn mnemonic_to_seed_matches_bip39_vectors() {
        for (_, mnemonic, expected_seed) in VECTORS {
            let mnemonic = parse_vector(mnemonic);
            let seed = mnemonic_to_seed(&mnemonic, "TREZOR");
            assert_eq!(hex::encode(seed.as_slice()), expected_seed);
        }
    }

    #[test]
    fn mnemonic_to_seed_normalizes_passphrase_to_nfkd() {
        let mnemonic = parse_vector(VECTORS[0].1);
        let composed = mnemonic_to_seed(&mnemonic, "caf\u{e9}");
        let decomposed = mnemonic_to_seed(&mnemonic, "cafe\u{301}");
        assert_eq!(composed.as_slice(), decomposed.as_slice());
        assert_ne!(
            composed.as_slice(),
            mnemonic_to_seed(&mnemonic, "").as_slice()
        );
    }

    #[test]
    fn mnemonic_to_seed_without_passphrase_matches_reference() {
        // Expected seed computed independently with Python's hashlib.pbkdf2_hmac.
        let expected = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
        let mnemonic = parse_vector(VECTORS[0].1);
        assert_eq!(
            hex::encode(mnemonic_to_seed(&mnemonic, "").as_slice()),
            expected
        );
    }
}
