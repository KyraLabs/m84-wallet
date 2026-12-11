//! BIP-84 descriptors derived from a BIP-39 seed.

use crate::crypto::SEED_BYTES;
use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpriv, Xpub};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{Network, NetworkKind};
use bdk_wallet::descriptor::{Descriptor, DescriptorPublicKey};
use bdk_wallet::template::{Bip84Public, DescriptorTemplate};

/// Public receive and change
/// [BIP-84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki)
/// descriptors for account 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bip84Descriptors {
    /// External (receive) descriptor (`.../0/*`).
    pub receive: Descriptor<DescriptorPublicKey>,
    /// Internal (change) descriptor (`.../1/*`).
    pub change: Descriptor<DescriptorPublicKey>,
}

/// Errors from descriptor derivation.
#[derive(Debug, thiserror::Error)]
pub enum DescriptorError {
    /// Mainnet stays disabled until the mainnet gate in the README is met.
    #[error("mainnet is disabled")]
    MainnetDisabled,
    /// Key derivation or descriptor construction failed.
    #[error("descriptor derivation failed")]
    Derivation(#[source] bdk_wallet::descriptor::DescriptorError),
}

/// Builds the public receive and change
/// [BIP-84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki)
/// descriptors `wpkh([fingerprint/84'/1'/0']tpub.../{0,1}/*)`, with keys
/// derived per
/// [BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki).
///
/// Rejects mainnet. The private keys derived on the way are discarded but not
/// zeroized: `Xpriv` is `Copy` and can leave copies in memory.
pub fn bip84_descriptors(
    seed: &[u8; SEED_BYTES],
    network: Network,
) -> Result<Bip84Descriptors, DescriptorError> {
    let network_kind = match network {
        Network::Bitcoin => return Err(DescriptorError::MainnetDisabled),
        Network::Testnet | Network::Testnet4 | Network::Signet | Network::Regtest => {
            NetworkKind::Test
        }
    };
    derive_bip84_descriptors(seed, network_kind)
}

fn derive_bip84_descriptors(
    seed: &[u8; SEED_BYTES],
    network_kind: NetworkKind,
) -> Result<Bip84Descriptors, DescriptorError> {
    let secp = Secp256k1::signing_only();
    let master =
        Xpriv::new_master(network_kind, seed).map_err(|e| DescriptorError::Derivation(e.into()))?;
    let coin_type = match network_kind {
        NetworkKind::Main => 0,
        NetworkKind::Test => 1,
    };
    let account_path = [
        ChildNumber::Hardened { index: 84 },
        ChildNumber::Hardened { index: coin_type },
        ChildNumber::Hardened { index: 0 },
    ];
    let account = master
        .derive_priv(&secp, &account_path)
        .map_err(|e| DescriptorError::Derivation(e.into()))?;
    let account_xpub = Xpub::from_priv(&secp, &account);
    let fingerprint = master.fingerprint(&secp);

    // Bip84Public keeps the master xprv out of the descriptor key map, a
    // heap allocation that is freed without being zeroized.
    let (receive, _, _) = Bip84Public(account_xpub, fingerprint, KeychainKind::External)
        .build(network_kind)
        .map_err(DescriptorError::Derivation)?;
    let (change, _, _) = Bip84Public(account_xpub, fingerprint, KeychainKind::Internal)
        .build(network_kind)
        .map_err(DescriptorError::Derivation)?;
    Ok(Bip84Descriptors { receive, change })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{entropy_to_mnemonic, mnemonic_to_seed};
    use bdk_wallet::bitcoin::Address;
    use bdk_wallet::bitcoin::address::NetworkUnchecked;
    use bdk_wallet::bitcoin::bip32::{DerivationPath, Fingerprint};
    use bdk_wallet::miniscript::descriptor::Wildcard;
    use bdk_wallet::template::Bip84;
    use std::collections::HashSet;
    use std::str::FromStr;
    use zeroize::Zeroizing;

    /// BIP-32 test vectors 1, 2 and 3. Each chain lists its path, extended
    /// public key and extended private key.
    /// Source: <https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vectors>
    const BIP32_VECTOR_1_SEED: &str = "000102030405060708090a0b0c0d0e0f";
    const BIP32_VECTOR_1_CHAINS: [(&str, &str, &str); 6] = [
        (
            "m",
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        ),
        (
            "m/0'",
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
        ),
        (
            "m/0'/1",
            "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
            "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
        ),
        (
            "m/0'/1/2'",
            "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
            "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
        ),
        (
            "m/0'/1/2'/2",
            "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
            "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
        ),
        (
            "m/0'/1/2'/2/1000000000",
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
        ),
    ];

    const BIP32_VECTOR_2_SEED: &str = "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542";
    const BIP32_VECTOR_2_CHAINS: [(&str, &str, &str); 6] = [
        (
            "m",
            "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
        ),
        (
            "m/0",
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
            "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
        ),
        (
            "m/0/2147483647'",
            "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
            "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
        ),
        (
            "m/0/2147483647'/1",
            "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon",
            "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
        ),
        (
            "m/0/2147483647'/1/2147483646'",
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
            "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        ),
        (
            "m/0/2147483647'/1/2147483646'/2",
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt",
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
        ),
    ];

    const BIP32_VECTOR_3_SEED: &str = "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be";
    const BIP32_VECTOR_3_CHAINS: [(&str, &str, &str); 2] = [
        (
            "m",
            "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13",
            "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
        ),
        (
            "m/0'",
            "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y",
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
        ),
    ];

    /// Root public key of the BIP-84 test vectors, in SLIP-132 `zpub` encoding.
    /// Source: <https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki#test-vectors>
    const BIP84_ROOT_ZPUB: &str = "zpub6jftahH18ngZxLmXaKw3GSZzZsszmt9WqedkyZdezFtWRFBZqsQH5hyUmb4pCEeZGmVfQuP5bedXTB8is6fTv19U1GQRyQUKQGUTzyHACMF";

    /// Derives the BIP-39 seed of the BIP-84 test mnemonic ("abandon" x11
    /// "about", all-zero 128-bit entropy) without passphrase.
    fn bip84_seed() -> Zeroizing<[u8; SEED_BYTES]> {
        let mnemonic = entropy_to_mnemonic(&[0u8; 16]).unwrap();
        mnemonic_to_seed(&mnemonic, "")
    }

    /// Reads the master fingerprint from the BIP-84 root key, replacing the
    /// `zpub` version bytes with those of a mainnet `xpub`.
    fn bip84_fingerprint() -> Fingerprint {
        let mut data = bdk_wallet::bitcoin::base58::decode_check(BIP84_ROOT_ZPUB).unwrap();
        data[..4].copy_from_slice(&[0x04, 0x88, 0xb2, 0x1e]);
        Xpub::decode(&data).unwrap().fingerprint()
    }

    fn address(
        descriptor: &Descriptor<DescriptorPublicKey>,
        index: u32,
        network: Network,
    ) -> String {
        descriptor
            .at_derivation_index(index)
            .unwrap()
            .address(network)
            .unwrap()
            .to_string()
    }

    fn assert_bip84_descriptor(
        descriptor: &Descriptor<DescriptorPublicKey>,
        expected_fingerprint: Fingerprint,
        expected_network_kind: NetworkKind,
        expected_coin_type: u32,
        expected_branch: u32,
    ) {
        let Descriptor::Wpkh(wpkh) = descriptor else {
            panic!("expected wpkh descriptor, got {descriptor}");
        };
        let DescriptorPublicKey::XPub(xkey) = wpkh.as_inner() else {
            panic!("expected xpub descriptor key, got {descriptor}");
        };
        let expected_origin_path =
            DerivationPath::from_str(&format!("m/84'/{expected_coin_type}'/0'")).unwrap();
        assert_eq!(
            xkey.origin,
            Some((expected_fingerprint, expected_origin_path))
        );
        assert_eq!(xkey.xkey.network, expected_network_kind);
        assert_eq!(
            xkey.derivation_path,
            DerivationPath::from(vec![ChildNumber::Normal {
                index: expected_branch
            }])
        );
        assert_eq!(xkey.wildcard, Wildcard::Unhardened);
    }

    #[test]
    fn derivation_matches_bip32_vectors() {
        let secp = Secp256k1::signing_only();
        for (seed_hex, chains) in [
            (BIP32_VECTOR_1_SEED, &BIP32_VECTOR_1_CHAINS[..]),
            (BIP32_VECTOR_2_SEED, &BIP32_VECTOR_2_CHAINS[..]),
            (BIP32_VECTOR_3_SEED, &BIP32_VECTOR_3_CHAINS[..]),
        ] {
            let seed = hex::decode(seed_hex).unwrap();
            let master = Xpriv::new_master(NetworkKind::Main, &seed).unwrap();
            for (path, expected_xpub, expected_xprv) in chains {
                let path = DerivationPath::from_str(path).unwrap();
                let xprv = master.derive_priv(&secp, &path).unwrap();
                assert_eq!(xprv.to_string(), *expected_xprv);
                assert_eq!(Xpub::from_priv(&secp, &xprv).to_string(), *expected_xpub);
            }
        }
    }

    #[test]
    fn mainnet_derivation_matches_bip84_vectors() {
        let seed = bip84_seed();
        let descriptors = derive_bip84_descriptors(&seed, NetworkKind::Main).unwrap();
        let fingerprint = bip84_fingerprint();

        assert_bip84_descriptor(&descriptors.receive, fingerprint, NetworkKind::Main, 0, 0);
        assert_bip84_descriptor(&descriptors.change, fingerprint, NetworkKind::Main, 0, 1);
        assert_eq!(
            address(&descriptors.receive, 0, Network::Bitcoin),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        assert_eq!(
            address(&descriptors.receive, 1, Network::Bitcoin),
            "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"
        );
        assert_eq!(
            address(&descriptors.change, 0, Network::Bitcoin),
            "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"
        );
    }

    #[test]
    fn test_networks_use_coin_type_one_and_keychain_branches() {
        let seed = bip84_seed();
        let fingerprint = bip84_fingerprint();

        for network in [
            Network::Testnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            let descriptors = bip84_descriptors(&seed, network).unwrap();
            assert_bip84_descriptor(&descriptors.receive, fingerprint, NetworkKind::Test, 1, 0);
            assert_bip84_descriptor(&descriptors.change, fingerprint, NetworkKind::Test, 1, 1);
        }
    }

    #[test]
    fn account_key_matches_bdk_private_template() {
        let seed = bip84_seed();
        for network_kind in [NetworkKind::Main, NetworkKind::Test] {
            let master = Xpriv::new_master(network_kind, &*seed).unwrap();
            let (expected_receive, _, _) = Bip84(master, KeychainKind::External)
                .build(network_kind)
                .unwrap();
            let (expected_change, _, _) = Bip84(master, KeychainKind::Internal)
                .build(network_kind)
                .unwrap();
            let descriptors = derive_bip84_descriptors(&seed, network_kind).unwrap();
            assert_eq!(descriptors.receive, expected_receive);
            assert_eq!(descriptors.change, expected_change);
        }
    }

    #[test]
    fn receive_and_change_addresses_differ() {
        let seed = bip84_seed();
        let descriptors = bip84_descriptors(&seed, Network::Regtest).unwrap();

        let count = 25;
        let receive: HashSet<_> = (0..count)
            .map(|i| address(&descriptors.receive, i, Network::Regtest))
            .collect();
        let change: HashSet<_> = (0..count)
            .map(|i| address(&descriptors.change, i, Network::Regtest))
            .collect();
        assert_eq!(receive.len(), count as usize);
        assert_eq!(change.len(), count as usize);
        assert!(receive.is_disjoint(&change));
    }

    #[test]
    fn regtest_addresses_are_valid_only_on_regtest() {
        let seed = bip84_seed();
        let descriptors = bip84_descriptors(&seed, Network::Regtest).unwrap();
        for descriptor in [&descriptors.receive, &descriptors.change] {
            let encoded = address(descriptor, 0, Network::Regtest);
            assert!(encoded.starts_with("bcrt1q"));

            let parsed: Address<NetworkUnchecked> = encoded.parse().unwrap();
            assert!(parsed.clone().require_network(Network::Regtest).is_ok());
            for network in [
                Network::Bitcoin,
                Network::Testnet,
                Network::Testnet4,
                Network::Signet,
            ] {
                assert!(parsed.clone().require_network(network).is_err());
            }
        }
    }

    #[test]
    fn rejects_mainnet() {
        let seed = bip84_seed();
        assert!(matches!(
            bip84_descriptors(&seed, Network::Bitcoin),
            Err(DescriptorError::MainnetDisabled)
        ));
    }
}
