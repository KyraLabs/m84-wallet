//! Tests against a local regtest Bitcoin Core node, started per test by
//! `corepc-node`. Run with `cargo test --features bitcoind-download -- --ignored`.
//!
//! The node binary is the one set in `BITCOIND_EXE`, otherwise the version
//! downloaded by the `bitcoind-download` feature, otherwise `bitcoind` from
//! `PATH`.

use bdk_wallet::bitcoin::base58;
use bdk_wallet::bitcoin::bip32::Xpriv;
use bdk_wallet::bitcoin::{Amount, Network};
use bdk_wallet::{KeychainKind, Wallet};
use corepc_node::Node;
use m84_wallet::crypto::{
    Bip84Descriptors, bip84_descriptors, entropy_to_mnemonic, mnemonic_to_seed,
};
use m84_wallet::network::{NetworkError, NodeClient, RpcConfig};

/// Root private key of the BIP-84 test vectors, in SLIP-132 `zprv` encoding.
/// Source: <https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki#test-vectors>
const BIP84_ROOT_ZPRV: &str = "zprvAWgYBBk7JR8Gjrh4UJQ2uJdG1r3WNRRfURiABBE3RvMXYSrRJL62XuezvGdPvG6GFBZduosCc1YP5wixPox7zhZLfiUm8aunE96BBa4Kei5";

fn start_node() -> Node {
    let exe = corepc_node::exe_path()
        .expect("no bitcoind: set BITCOIND_EXE or enable the bitcoind-download feature");
    Node::new(exe).unwrap()
}

fn rpc_config(node: &Node) -> RpcConfig {
    RpcConfig {
        url: node.rpc_url(),
        cookie_file: node.params.cookie_file.clone(),
    }
}

/// Regtest descriptors of the BIP-84 test mnemonic ("abandon" x11 "about").
fn bip84_regtest_descriptors() -> Bip84Descriptors {
    let mnemonic = entropy_to_mnemonic(&[0u8; 16]).unwrap();
    let seed = mnemonic_to_seed(&mnemonic, "");
    bip84_descriptors(&seed, Network::Regtest).unwrap()
}

/// Re-encodes the BIP-84 root key as a testnet `tprv`.
fn bip84_root_tprv() -> String {
    let mut data = base58::decode_check(BIP84_ROOT_ZPRV).unwrap();
    // BIP-32 testnet private key version bytes (`tprv`).
    data[..4].copy_from_slice(&[0x04, 0x35, 0x83, 0x94]);
    Xpriv::decode(&data).unwrap().to_string()
}

fn regtest_wallet() -> Wallet {
    let descriptors = bip84_regtest_descriptors();
    Wallet::create(descriptors.receive, descriptors.change)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .unwrap()
}

/// Applies every block after the wallet's checkpoint and returns how many
/// were applied.
fn sync(wallet: &mut Wallet, client: &NodeClient) -> usize {
    let mut blocks = client.blocks(wallet.latest_checkpoint());
    let mut applied = 0;
    while let Some(synced) = blocks.next_block().unwrap() {
        wallet
            .apply_block_connected_to(&synced.block, synced.height, synced.connected_to)
            .unwrap();
        applied += 1;
    }
    applied
}

fn assert_tip_matches_node(wallet: &Wallet, node: &Node, height: u32) {
    let best_hash = node
        .client
        .get_best_block_hash()
        .unwrap()
        .block_hash()
        .unwrap();
    let tip = wallet.latest_checkpoint();
    assert_eq!(tip.height(), height);
    assert_eq!(tip.hash(), best_hash);
}

#[test]
#[ignore = "needs bitcoind"]
fn syncs_wallet_to_node_tip() {
    let node = start_node();
    let mut wallet = regtest_wallet();

    let receive = wallet.peek_address(KeychainKind::External, 0).address;
    node.client.generate_to_address(1, &receive).unwrap();
    let other = node.client.new_address().unwrap();
    node.client.generate_to_address(100, &other).unwrap();

    let client = NodeClient::connect(&rpc_config(&node), Network::Regtest).unwrap();
    sync(&mut wallet, &client);

    assert_tip_matches_node(&wallet, &node, 101);
    let balance = wallet.balance();
    assert_eq!(balance.confirmed, Amount::from_sat(5_000_000_000));
    assert_eq!(balance.immature, Amount::ZERO);
}

#[test]
#[ignore = "needs bitcoind"]
fn resumes_sync_from_wallet_checkpoint() {
    let node = start_node();
    let mut wallet = regtest_wallet();
    let other = node.client.new_address().unwrap();
    node.client.generate_to_address(10, &other).unwrap();
    let client = NodeClient::connect(&rpc_config(&node), Network::Regtest).unwrap();
    assert_eq!(sync(&mut wallet, &client), 10);

    let receive = wallet.peek_address(KeychainKind::External, 0).address;
    node.client.generate_to_address(1, &receive).unwrap();

    assert_eq!(sync(&mut wallet, &client), 1);
    assert_eq!(sync(&mut wallet, &client), 0);
    assert_tip_matches_node(&wallet, &node, 11);
    assert_eq!(wallet.balance().immature, Amount::from_sat(5_000_000_000));
}

#[test]
#[ignore = "needs bitcoind"]
fn follows_reorg_that_drops_wallet_block() {
    let node = start_node();
    let mut wallet = regtest_wallet();
    let other = node.client.new_address().unwrap();
    node.client.generate_to_address(10, &other).unwrap();
    let receive = wallet.peek_address(KeychainKind::External, 0).address;
    let mined = node.client.generate_to_address(1, &receive).unwrap();
    let client = NodeClient::connect(&rpc_config(&node), Network::Regtest).unwrap();
    sync(&mut wallet, &client);
    assert_eq!(wallet.balance().immature, Amount::from_sat(5_000_000_000));

    let wallet_block = mined.0[0].parse().unwrap();
    node.client.invalidate_block(wallet_block).unwrap();
    node.client.generate_to_address(2, &other).unwrap();

    assert_eq!(sync(&mut wallet, &client), 2);
    assert_tip_matches_node(&wallet, &node, 12);
    assert_eq!(wallet.balance().total(), Amount::ZERO);
}

#[test]
#[ignore = "needs bitcoind"]
fn rejects_node_on_another_network() {
    let node = start_node();
    assert!(matches!(
        NodeClient::connect(&rpc_config(&node), Network::Testnet),
        Err(NetworkError::WrongNetwork {
            expected: Network::Testnet
        })
    ));
}

#[test]
#[ignore = "needs bitcoind"]
fn addresses_match_bitcoin_core_deriveaddresses() {
    let node = start_node();
    let descriptors = bip84_regtest_descriptors();
    let root = bip84_root_tprv();

    for (branch, descriptor) in [(0, &descriptors.receive), (1, &descriptors.change)] {
        for index in 0..3 {
            let core_descriptor = format!("wpkh({root}/84h/1h/0h/{branch}/{index})");
            let checksum = node
                .client
                .get_descriptor_info(&core_descriptor)
                .unwrap()
                .checksum;
            let derived = node
                .client
                .derive_addresses(&format!("{core_descriptor}#{checksum}"))
                .unwrap()
                .0;
            let ours = descriptor
                .at_derivation_index(index)
                .unwrap()
                .address(Network::Regtest)
                .unwrap()
                .to_string();
            assert_eq!(derived, [ours], "branch {branch}, index {index}");
        }
    }
}
