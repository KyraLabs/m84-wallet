//! Chain sync against a Bitcoin Core node over RPC.

mod rpc;

pub use rpc::{BlockStream, NetworkError, NodeClient, RpcConfig, SyncedBlock};
