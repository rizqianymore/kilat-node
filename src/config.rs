use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chain_core::Address;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct NodeConfig {
    pub node_id: String,
    pub validator_address: Address,
    #[serde(default)]
    pub validator_secret_hex: Option<String>,
    pub p2p_addr: String,
    pub rpc_addr: String,
    #[serde(default)]
    pub rpc_api_key: Option<String>,
    pub db_path: String,
    pub genesis_path: String,
    #[serde(default)]
    pub peers: Vec<String>,
    /// Minimum seconds between blocks produced by this node (RPC or ticker).
    #[serde(default = "default_min_block_interval")]
    pub min_block_interval_secs: u64,
}

fn default_min_block_interval() -> u64 {
    crate::producer::MIN_BLOCK_INTERVAL_SECS
}

impl NodeConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let raw = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)?;
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct GenesisConfig {
    pub chain_id: String,
    #[serde(default = "default_block_time")]
    pub block_time_secs: u64,
    pub genesis_timestamp: u64,
    pub validators: Vec<Address>,
    pub alloc: BTreeMap<String, u64>,
}

fn default_block_time() -> u64 {
    5
}

impl GenesisConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let raw = fs::read_to_string(path)?;
        let cfg: Self = serde_json::from_str(&raw)?;
        Ok(cfg)
    }
}
