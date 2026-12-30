mod config;
mod mempool;
mod p2p;
mod producer;
mod ratelimit;
mod rpc;
mod storage;
mod web;

use std::sync::Arc;
use std::time::Duration;

use chain_core::{Block, Keypair, PoAConsensus, State};
use clap::Parser;
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::config::{GenesisConfig, NodeConfig};
use crate::mempool::Mempool;
use crate::p2p::{run_p2p_server, P2pHandle};
use crate::producer::{run_producer, AppState};
use crate::ratelimit::RateLimiter;
use crate::storage::Storage;

#[derive(Parser, Debug)]
#[command(name = "kilat-node", about = "Kilat blockchain node daemon")]
struct Args {
    #[arg(long, default_value = "config/node-1.toml")]
    config: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let node_cfg = NodeConfig::load(&args.config)?;
    let genesis = GenesisConfig::load(&node_cfg.genesis_path)?;
    let consensus = PoAConsensus::new(genesis.validators.clone())?;

    if !consensus.is_validator(&node_cfg.validator_address) {
        return Err(format!(
            "validator_address {} is not in the genesis validator set ({})",
            node_cfg.validator_address,
            genesis
                .validators
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
        .into());
    }

    let storage = Storage::open(&node_cfg.db_path)?;

    // Genesis is fixed by the genesis file; its hash (which commits to the
    // initial state root) binds the whole database.
    let genesis_state = if storage.get_tip_height()?.is_none() {
        Some(State::with_alloc(genesis.alloc.clone()))
    } else {
        None
    };
    let genesis_block = match storage.get_tip_height()? {
        Some(_) => storage
            .get_block(0)?
            .ok_or_else(|| "database has blocks but no genesis block".to_string())?,
        None => {
            let first = genesis
                .validators
                .first()
                .cloned()
                .ok_or_else(|| "genesis.validators must not be empty".to_string())?;
            let state_root = genesis_state
                .as_ref()
                .map(|state| state.compute_state_root())
                .unwrap_or_default();
            Block::genesis(genesis.genesis_timestamp, first, state_root)?
        }
    };
    storage.ensure_chain_identity(&genesis.chain_id, &genesis_block.hash)?;

    let initial_state = match genesis_state {
        Some(mut state) => {
            storage.save_block_and_state(&genesis_block, &state)?;
            state.mark_clean();
            info!(hash = %genesis_block.hash, "initialized genesis block");
            state
        }
        None => storage.load_state()?.unwrap_or_default(),
    };

    let validator_keypair = match node_cfg.validator_secret_hex.as_deref() {
        Some(secret_hex) => Some(Keypair::from_secret_hex(
            secret_hex,
            &node_cfg.validator_address,
        )?),
        None => None,
    };
    if validator_keypair.is_none() {
        warn!(
            node = %node_cfg.node_id,
            "no validator_secret_hex configured: this node will relay but never produce blocks"
        );
    }

    let p2p_handle = P2pHandle::new(
        node_cfg.peers.clone(),
        genesis.chain_id.clone(),
        genesis_block.hash.clone(),
    );

    if node_cfg.rpc_api_key.is_none() {
        warn!(
            node = %node_cfg.node_id,
            "rpc_api_key is not set: POST /mine is unauthenticated (only the scheduled proposer can use it)"
        );
    }

    let app = Arc::new(AppState {
        chain_id: genesis.chain_id,
        node_id: node_cfg.node_id.clone(),
        genesis_hash: genesis_block.hash.clone(),
        rpc_api_key: node_cfg.rpc_api_key.clone(),
        validator_address: node_cfg.validator_address.clone(),
        validator_keypair,
        consensus,
        storage,
        state: RwLock::new(initial_state),
        mempool: RwLock::new(Mempool::new()),
        p2p: p2p_handle,
        rate: RateLimiter::new(rpc::RATE_LIMIT_PER_SEC, rpc::RATE_LIMIT_BURST),
        min_block_interval: node_cfg.min_block_interval_secs.max(1),
    });

    let start_tip = app.storage.get_tip_height()?.unwrap_or(0);

    tokio::spawn(run_p2p_server(node_cfg.p2p_addr.clone(), Arc::clone(&app)));

    // Initial catch-up plus a cheap periodic retry, so a node that missed a
    // gossip message does not stay behind forever.
    {
        let sync_app = Arc::clone(&app);
        tokio::spawn(async move {
            sync_app.p2p.request_sync(start_tip + 1).await;
            let mut ticker = tokio::time::interval(Duration::from_secs(10));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if sync_app.p2p.peers().is_empty() {
                    continue;
                }
                let tip = sync_app
                    .storage
                    .get_tip_height()
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                sync_app.p2p.request_sync(tip + 1).await;
            }
        });
    }

    tokio::spawn(run_producer(Arc::clone(&app), genesis.block_time_secs));

    let router = rpc::router(app);
    let listener = tokio::net::TcpListener::bind(&node_cfg.rpc_addr).await?;
    info!(
        node = %node_cfg.node_id,
        rpc = %node_cfg.rpc_addr,
        p2p = %node_cfg.p2p_addr,
        "kilat node started"
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("shutdown signal received, stopping node gracefully");
        })
        .await?;
    Ok(())
}
