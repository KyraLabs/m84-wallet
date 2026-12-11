//! Unencrypted header of a wallet file, authenticated as associated data.

use super::FileError;

const MAGIC: [u8; 4] = *b"M84W";
const FORMAT_VERSION: u8 = 1;
pub(super) const VERSION_OFFSET: usize = MAGIC.len();
const KIND_OFFSET: usize = VERSION_OFFSET + 1;
const PARAMS_OFFSET: usize = KIND_OFFSET + 1;
const SALT_OFFSET: usize = PARAMS_OFFSET + 3 * size_of::<u32>();
pub(super) const NONCE_OFFSET: usize = SALT_OFFSET + SALT_LEN;

pub(super) const SALT_LEN: usize = 16;
pub(super) const NONCE_LEN: usize = 24;
pub(super) const HEADER_LEN: usize = NONCE_OFFSET + NONCE_LEN;

/// Which wallet file a header belongs to, so one cannot be read as the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// `keys.m84`: mnemonic, BIP-39 passphrase, network and birth height.
    Keys,
    /// `wallet.m84`: BDK wallet state.
    Wallet,
}

impl FileKind {
    const fn to_byte(self) -> u8 {
        match self {
            FileKind::Keys => 1,
            FileKind::Wallet => 2,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(FileKind::Keys),
            2 => Some(FileKind::Wallet),
            _ => None,
        }
    }
}

/// [Argon2id](https://www.rfc-editor.org/rfc/rfc9106) cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl KdfParams {
    /// The second recommended option of RFC 9106, section 4: 64 MiB, 3 passes,
    /// 4 lanes. Every new file uses it.
    pub(super) const RECOMMENDED: Self = Self {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 4,
    };

    #[cfg(test)]
    pub(super) const FAST: Self = Self {
        m_cost_kib: 32,
        t_cost: 1,
        p_cost: 4,
    };

    // Bounds a crafted header so it cannot exhaust memory or stall the unlock.
    const MAX_M_COST_KIB: u32 = 1024 * 1024;
    const MAX_T_COST: u32 = 10;
    const MAX_P_COST: u32 = 16;

    /// Accepts memory in KiB, passes and lanes valid for Argon2id and within
    /// 1 GiB, 10 passes and 16 lanes.
    pub(super) fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Option<Self> {
        if m_cost_kib > Self::MAX_M_COST_KIB
            || t_cost > Self::MAX_T_COST
            || p_cost > Self::MAX_P_COST
        {
            return None;
        }
        let params = Self {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        params.argon2_params().ok()?;
        Some(params)
    }

    pub(super) fn argon2_params(self) -> Result<argon2::Params, argon2::Error> {
        argon2::Params::new(self.m_cost_kib, self.t_cost, self.p_cost, None)
    }
}

/// Header fields: magic, format version, file kind, Argon2id parameters as
/// little-endian `u32`, salt and nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Header {
    pub(super) kind: FileKind,
    pub(super) params: KdfParams,
    pub(super) salt: [u8; SALT_LEN],
    pub(super) nonce: [u8; NONCE_LEN],
}

impl Header {
    pub(super) fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut bytes = [0u8; HEADER_LEN];
        bytes[..VERSION_OFFSET].copy_from_slice(&MAGIC);
        bytes[VERSION_OFFSET] = FORMAT_VERSION;
        bytes[KIND_OFFSET] = self.kind.to_byte();
        let params = [
            self.params.m_cost_kib,
            self.params.t_cost,
            self.params.p_cost,
        ];
        for (i, value) in params.iter().enumerate() {
            let offset = PARAMS_OFFSET + 4 * i;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[SALT_OFFSET..NONCE_OFFSET].copy_from_slice(&self.salt);
        bytes[NONCE_OFFSET..].copy_from_slice(&self.nonce);
        bytes
    }

    /// Splits a file into its parsed header, the raw header bytes and the
    /// encrypted body.
    ///
    /// Only a newer format version gets its own error. Anything else that is
    /// wrong is [`FileError::Unreadable`], like a wrong password.
    pub(super) fn parse(file: &[u8]) -> Result<(Self, &[u8], &[u8]), FileError> {
        if file.get(..VERSION_OFFSET) != Some(MAGIC.as_slice()) {
            return Err(FileError::Unreadable);
        }
        match file.get(VERSION_OFFSET) {
            Some(&FORMAT_VERSION) => {}
            Some(&version) if version > FORMAT_VERSION => {
                return Err(FileError::UnsupportedVersion(version));
            }
            _ => return Err(FileError::Unreadable),
        }
        let (raw, body) = file
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(FileError::Unreadable)?;
        let kind = FileKind::from_byte(raw[KIND_OFFSET]).ok_or(FileError::Unreadable)?;
        let params = KdfParams::new(
            read_u32(raw, PARAMS_OFFSET),
            read_u32(raw, PARAMS_OFFSET + 4),
            read_u32(raw, PARAMS_OFFSET + 8),
        )
        .ok_or(FileError::Unreadable)?;
        let header = Self {
            kind,
            params,
            salt: read_array(raw, SALT_OFFSET),
            nonce: read_array(raw, NONCE_OFFSET),
        };
        Ok((header, raw.as_slice(), body))
    }
}

fn read_array<const N: usize>(raw: &[u8], offset: usize) -> [u8; N] {
    let mut array = [0u8; N];
    array.copy_from_slice(&raw[offset..offset + N]);
    array
}

fn read_u32(raw: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(read_array(raw, offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header() -> Header {
        Header {
            kind: FileKind::Keys,
            params: KdfParams::RECOMMENDED,
            salt: [0x11; SALT_LEN],
            nonce: [0x22; NONCE_LEN],
        }
    }

    #[test]
    fn header_bytes_match_documented_layout() {
        let expected = [
            "4d383457",
            "01",
            "01",
            "00000100",
            "03000000",
            "04000000",
            &"11".repeat(SALT_LEN),
            &"22".repeat(NONCE_LEN),
        ]
        .concat();
        assert_eq!(hex::encode(sample_header().to_bytes()), expected);
    }

    #[test]
    fn parses_header_and_splits_body() {
        let mut file = sample_header().to_bytes().to_vec();
        file.extend_from_slice(b"body");

        let (header, raw, body) = Header::parse(&file).unwrap();

        assert_eq!(header, sample_header());
        assert_eq!(raw, sample_header().to_bytes());
        assert_eq!(body, b"body");
    }

    #[test]
    fn rejects_wrong_magic() {
        let mut file = sample_header().to_bytes();
        file[0] ^= 1;
        assert!(matches!(Header::parse(&file), Err(FileError::Unreadable)));
    }

    #[test]
    fn rejects_truncated_header() {
        let file = sample_header().to_bytes();
        for len in 0..HEADER_LEN {
            assert!(
                matches!(Header::parse(&file[..len]), Err(FileError::Unreadable)),
                "length {len}"
            );
        }
    }

    #[test]
    fn reports_newer_format_version() {
        let mut file = sample_header().to_bytes();
        file[VERSION_OFFSET] = FORMAT_VERSION + 1;
        assert!(matches!(
            Header::parse(&file),
            Err(FileError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn rejects_version_zero() {
        let mut file = sample_header().to_bytes();
        file[VERSION_OFFSET] = 0;
        assert!(matches!(Header::parse(&file), Err(FileError::Unreadable)));
    }

    #[test]
    fn rejects_unknown_file_kind() {
        let mut file = sample_header().to_bytes();
        file[KIND_OFFSET] = 3;
        assert!(matches!(Header::parse(&file), Err(FileError::Unreadable)));
    }

    #[test]
    fn rejects_kdf_params_out_of_range_in_header() {
        let mut file = sample_header().to_bytes();
        file[PARAMS_OFFSET..PARAMS_OFFSET + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(Header::parse(&file), Err(FileError::Unreadable)));
    }

    #[test]
    fn recommended_params_follow_rfc_9106() {
        assert_eq!(KdfParams::new(65536, 3, 4), Some(KdfParams::RECOMMENDED));
    }

    #[test]
    fn fast_test_params_are_valid() {
        assert_eq!(KdfParams::new(32, 1, 4), Some(KdfParams::FAST));
    }

    #[test]
    fn rejects_params_above_maximum() {
        assert!(KdfParams::new(1024 * 1024, 10, 16).is_some());
        for (m, t, p) in [(1024 * 1024 + 1, 1, 1), (64, 11, 1), (256, 1, 17)] {
            assert!(KdfParams::new(m, t, p).is_none(), "m={m} t={t} p={p}");
        }
    }

    #[test]
    fn rejects_params_below_argon2_minimum() {
        for (m, t, p) in [(7, 1, 1), (31, 1, 4), (8, 0, 1), (8, 1, 0)] {
            assert!(KdfParams::new(m, t, p).is_none(), "m={m} t={t} p={p}");
        }
    }
}
