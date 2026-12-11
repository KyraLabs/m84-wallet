//! Bitcoin Core RPC client and block emission.

use std::path::PathBuf;

use bdk_bitcoind_rpc::bitcoincore_rpc::{Auth, Client, RpcApi};
use bdk_bitcoind_rpc::{Emitter, NO_EXPECTED_MEMPOOL_TXS};
use bdk_wallet::bitcoin::constants::genesis_block;
use bdk_wallet::bitcoin::{Block, Network};
use bdk_wallet::chain::{BlockId, CheckPoint};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Connection settings for a Bitcoin Core node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcConfig {
    /// RPC endpoint, for example `http://127.0.0.1:18443`.
    pub url: String,
    /// Cookie file written by the node, used for authentication.
    pub cookie_file: PathBuf,
}

/// Errors from talking to the node.
#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    /// The node's genesis block does not belong to the expected network.
    #[error("node is not on {expected}")]
    WrongNetwork {
        /// Network the caller asked for.
        expected: Network,
    },
    /// Reading the cookie file or an RPC request failed.
    #[error("node RPC request failed")]
    Rpc(#[source] BoxError),
}

impl NetworkError {
    fn rpc(error: impl Into<BoxError>) -> Self {
        Self::Rpc(error.into())
    }
}

/// RPC client for a Bitcoin Core node whose chain has been checked against
/// the expected network.
pub struct NodeClient {
    client: Client,
}

impl NodeClient {
    /// Connects with cookie authentication and checks that the node's genesis
    /// block matches `network`.
    pub fn connect(config: &RpcConfig, network: Network) -> Result<Self, NetworkError> {
        let client = Client::new(&config.url, Auth::CookieFile(config.cookie_file.clone()))
            .map_err(NetworkError::rpc)?;
        let genesis = client.get_block_hash(0).map_err(NetworkError::rpc)?;
        if genesis != genesis_block(network).block_hash() {
            return Err(NetworkError::WrongNetwork { expected: network });
        }
        Ok(Self { client })
    }

    /// Emits the node's best-chain blocks that come after `tip`, the
    /// caller's latest checkpoint.
    pub fn blocks(&self, tip: CheckPoint) -> BlockStream<'_> {
        BlockStream {
            emitter: Emitter::new(&self.client, tip, 0, NO_EXPECTED_MEMPOOL_TXS),
        }
    }
}

/// Iterator-like source of blocks, in chain order.
pub struct BlockStream<'a> {
    emitter: Emitter<&'a Client>,
}

impl BlockStream<'_> {
    /// Returns the next block, or `None` once the node's tip is reached.
    pub fn next_block(&mut self) -> Result<Option<SyncedBlock>, NetworkError> {
        let Some(event) = self.emitter.next_block().map_err(NetworkError::rpc)? else {
            return Ok(None);
        };
        Ok(Some(SyncedBlock {
            height: event.block_height(),
            connected_to: event.connected_to(),
            block: event.block,
        }))
    }
}

/// A block from the node with the earlier block it connects to.
#[derive(Debug)]
pub struct SyncedBlock {
    /// The block.
    pub block: Block,
    /// Height of the block.
    pub height: u32,
    /// Block already known to the caller that this block builds on.
    pub connected_to: BlockId,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_fails_without_cookie_file() {
        let config = RpcConfig {
            url: "http://127.0.0.1:18443".to_owned(),
            cookie_file: PathBuf::from("/nonexistent/m84/.cookie"),
        };
        assert!(matches!(
            NodeClient::connect(&config, Network::Regtest),
            Err(NetworkError::Rpc(_))
        ));
    }
}
