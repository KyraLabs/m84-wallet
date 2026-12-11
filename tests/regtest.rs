//! Tests against a local regtest Bitcoin Core node, started per test by
//! `corepc-node`. Run with `cargo test --features bitcoind-download -- --ignored`.
//!
//! The node binary is the one set in `BITCOIND_EXE`, otherwise the version
//! downloaded by the `bitcoind-download` feature, otherwise `bitcoind` from
//! `PATH`.

use bdk_wallet::bitcoin::{Amount, Network};
use bdk_wallet::{KeychainKind, Wallet};
use corepc_node::Node;
use m84_wallet::crypto::{
    Bip84Descriptors, bip84_descriptors, entropy_to_mnemonic, mnemonic_to_seed,
};
use m84_wallet::network::{NetworkError, NodeClient, RpcConfig};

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

#[test]
#[ignore = "needs bitcoind"]
fn syncs_wallet_to_node_tip() {
    let node = start_node();
    let descriptors = bip84_regtest_descriptors();
    let mut wallet = Wallet::create(descriptors.receive, descriptors.change)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .unwrap();

    let receive = wallet.peek_address(KeychainKind::External, 0).address;
    node.client.generate_to_address(1, &receive).unwrap();
    let other = node.client.new_address().unwrap();
    node.client.generate_to_address(100, &other).unwrap();

    let client = NodeClient::connect(&rpc_config(&node), Network::Regtest).unwrap();
    let mut blocks = client.blocks(wallet.latest_checkpoint());
    while let Some(synced) = blocks.next_block().unwrap() {
        wallet
            .apply_block_connected_to(&synced.block, synced.height, synced.connected_to)
            .unwrap();
    }

    let tip = wallet.latest_checkpoint();
    let best_hash = node
        .client
        .get_best_block_hash()
        .unwrap()
        .block_hash()
        .unwrap();
    assert_eq!(tip.height(), 101);
    assert_eq!(tip.hash(), best_hash);
    let balance = wallet.balance();
    assert_eq!(balance.confirmed, Amount::from_sat(5_000_000_000));
    assert_eq!(balance.immature, Amount::ZERO);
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
