//! Bitcoin Core RPC client and block emission.

use std::path::PathBuf;

use bdk_bitcoind_rpc::bitcoincore_rpc::{self, Auth, Client, RpcApi};
use bdk_bitcoind_rpc::{Emitter, NO_EXPECTED_MEMPOOL_TXS};
use bdk_wallet::bitcoin::constants::ChainHash;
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
    /// Mainnet stays disabled until the mainnet gate in the README is met.
    #[error("mainnet is disabled")]
    MainnetDisabled,
    /// The RPC URL is not an explicit `http://host:port` endpoint without
    /// embedded credentials or control characters.
    #[error("invalid node RPC URL")]
    InvalidUrl,
    /// The node's genesis block does not belong to the expected network.
    #[error("node is not on {expected}")]
    WrongNetwork {
        /// Network the caller asked for.
        expected: Network,
    },
    /// Reading the cookie file or talking to the node failed.
    #[error("Bitcoin Core RPC error")]
    Rpc(#[source] BoxError),
}

impl NetworkError {
    fn rpc(error: bitcoincore_rpc::Error) -> Self {
        Self::Rpc(Box::new(error))
    }
}

/// Validates an RPC URL before handing it to `bitcoincore-rpc`.
///
/// `jsonrpc`'s `SimpleHttpTransport` accepts `https://` while speaking plain
/// HTTP, falls back to port 8332 when no scheme is given, silently drops
/// `user:pass@` prefixes, and writes the path straight into the HTTP request
/// line. Reject those upfront instead of silently falling back or leaking
/// credentials.
fn validate_rpc_url(url: &str) -> Result<(), NetworkError> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(NetworkError::InvalidUrl);
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(NetworkError::InvalidUrl);
    };
    let authority = rest.split_once('/').map_or(rest, |(auth, _)| auth);
    if authority.contains('@') {
        return Err(NetworkError::InvalidUrl);
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((host, after)) = after_bracket.split_once(']') else {
            return Err(NetworkError::InvalidUrl);
        };
        let Some(port) = after.strip_prefix(':') else {
            return Err(NetworkError::InvalidUrl);
        };
        (host, port)
    } else {
        let Some((host, port)) = authority.rsplit_once(':') else {
            return Err(NetworkError::InvalidUrl);
        };
        if host.contains(':') {
            return Err(NetworkError::InvalidUrl);
        }
        (host, port)
    };
    if host.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NetworkError::InvalidUrl);
    }
    match port.parse::<u16>() {
        Ok(1..) => Ok(()),
        _ => Err(NetworkError::InvalidUrl),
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
    ///
    /// Rejects mainnet and requires an explicit `http://host:port` URL without
    /// embedded credentials.
    pub fn connect(config: &RpcConfig, network: Network) -> Result<Self, NetworkError> {
        if network == Network::Bitcoin {
            return Err(NetworkError::MainnetDisabled);
        }
        validate_rpc_url(&config.url)?;

        let client = Client::new(&config.url, Auth::CookieFile(config.cookie_file.clone()))
            .map_err(NetworkError::rpc)?;
        let genesis = client.get_block_hash(0).map_err(NetworkError::rpc)?;
        if ChainHash::from_genesis_block_hash(genesis)
            != ChainHash::using_genesis_block_const(network)
        {
            return Err(NetworkError::WrongNetwork { expected: network });
        }
        Ok(Self { client })
    }

    /// Emits the node's best-chain blocks that come after `tip`, the
    /// caller's latest checkpoint.
    #[must_use]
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

    fn test_config(url: &str) -> RpcConfig {
        RpcConfig {
            url: url.to_owned(),
            cookie_file: PathBuf::from("/nonexistent/m84/.cookie"),
        }
    }

    #[test]
    fn connect_rejects_mainnet() {
        assert!(matches!(
            NodeClient::connect(&test_config("http://127.0.0.1:8332"), Network::Bitcoin),
            Err(NetworkError::MainnetDisabled)
        ));
    }

    #[test]
    fn connect_rejects_invalid_rpc_urls() {
        for url in [
            "",
            "127.0.0.1:18443",
            "https://127.0.0.1:18443",
            "ftp://127.0.0.1:18443",
            "http://127.0.0.1",
            "http://[::1]",
            "http://:18443",
            "http://[]:18443",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:+18443",
            "http://127.0.0.1:abc",
            "http://user:pass@127.0.0.1:18443",
            "http://user@127.0.0.1:18443",
            "http://127.0.0.1:18443/wallet/a\r\nX-Injected: 1",
            "http://127.0.0.1:18443/wallet/with space",
        ] {
            assert!(
                matches!(
                    NodeClient::connect(&test_config(url), Network::Regtest),
                    Err(NetworkError::InvalidUrl)
                ),
                "expected InvalidUrl for {url:?}"
            );
        }
    }

    #[test]
    fn connect_accepts_valid_rpc_urls_before_cookie_read() {
        for url in [
            "http://127.0.0.1:18443",
            "http://127.0.0.1:18443/",
            "http://127.0.0.1:18443/wallet/default",
            "http://localhost:18443",
            "http://[::1]:18443",
        ] {
            assert!(
                matches!(
                    NodeClient::connect(&test_config(url), Network::Regtest),
                    Err(NetworkError::Rpc(_))
                ),
                "expected valid URL {url:?} to reach cookie file read"
            );
        }
    }

    #[test]
    fn connect_fails_without_cookie_file() {
        let config = test_config("http://127.0.0.1:18443");
        assert!(matches!(
            NodeClient::connect(&config, Network::Regtest),
            Err(NetworkError::Rpc(_))
        ));
    }
}
