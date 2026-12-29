use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chain_core::{Address, Block, ChainError, ChainResult, Keypair, PoAConsensus, State};
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::mempool::Mempool;
use crate::p2p::P2pHandle;
use crate::ratelimit::RateLimiter;
use crate::storage::Storage;

/// Default minimum wall-clock spacing between two blocks; overridable per node
/// via `min_block_interval_secs`.
pub const MIN_BLOCK_INTERVAL_SECS: u64 = 1;

pub struct AppState {
    pub chain_id: String,
    pub node_id: String,
    pub genesis_hash: String,
    pub rpc_api_key: Option<String>,
    pub validator_address: Address,
    pub validator_keypair: Option<Keypair>,
    pub consensus: PoAConsensus,
    pub storage: Storage,
    pub state: RwLock<State>,
    pub mempool: RwLock<Mempool>,
    pub p2p: P2pHandle,
    pub rate: RateLimiter,
    pub min_block_interval: u64,
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn storage_err(e: impl std::fmt::Display) -> ChainError {
    ChainError::Storage(e.to_string())
}

/// Shared block-production path used by the background PoA producer and the
/// on-demand `POST /mine` RPC endpoint.
///
/// Invariants enforced here:
/// - the node must hold its validator key (blocks are never emitted unsigned);
/// - only the validator scheduled for `height` may produce it;
/// - the block timestamp must be at least `MIN_BLOCK_INTERVAL_SECS` after the tip;
/// - the block subsidy is always credited to the proposer, exactly as remote
///   peers will apply it, so local and remote state cannot diverge.
pub async fn produce_next_block(app: &AppState) -> ChainResult<Block> {
    let keypair = app
        .validator_keypair
        .as_ref()
        .ok_or(ChainError::NoValidatorKey)?;

    let tip_height = app
        .storage
        .get_tip_height()
        .map_err(storage_err)?
        .unwrap_or(0);
    let prev_block = app
        .storage
        .get_block(tip_height)
        .map_err(storage_err)?
        .ok_or_else(|| ChainError::Storage("missing tip block".into()))?;
    let next_height = tip_height + 1;

    let expected = app.consensus.expected_proposer(next_height);
    if expected != &app.validator_address {
        return Err(ChainError::UnauthorizedProposer(format!(
            "node {} is not scheduled for height {next_height} (expected {expected})",
            app.validator_address
        )));
    }

    let now = now_secs();
    let min_interval = app.min_block_interval.max(1);
    let earliest = prev_block.header.timestamp.saturating_add(min_interval);
    if now < earliest {
        return Err(ChainError::BlockTooSoon {
            previous: prev_block.header.timestamp,
            now,
        });
    }

    let pending = app.mempool.write().await.drain_sorted(100);
    let mut state_guard = app.state.write().await;
    let mut next_state = state_guard.clone();
    let mut included = Vec::new();
    let mut remaining = pending;

    // Fee-priority passes: a transaction whose nonce is not yet executable is
    // retried after lower-fee transactions from the same account make progress.
    // Only permanently invalid transactions are discarded.
    for _pass in 0..8 {
        if remaining.is_empty() {
            break;
        }
        let mut progressed = false;
        let mut leftovers = Vec::new();
        for tx in remaining.drain(..) {
            match next_state.apply_tx(&tx, &app.validator_address, &app.chain_id, now) {
                Ok(()) => {
                    included.push(tx);
                    progressed = true;
                }
                Err(ChainError::InvalidNonce { .. })
                | Err(ChainError::InsufficientBalance { .. })
                // A time-locked transaction stays in the mempool until a block
                // timestamp reaches its unlock time.
                | Err(ChainError::TxLocked { .. }) => leftovers.push(tx),
                Err(_) => {}
            }
        }
        remaining = leftovers;
        if !progressed {
            break;
        }
    }

    next_state.apply_block_reward(next_height, &app.validator_address)?;
    let state_root = next_state.compute_state_root();

    let block = Block::new_signed(
        next_height,
        prev_block.hash.clone(),
        state_root,
        now,
        keypair,
        included,
    )?;

    app.storage
        .save_block_and_state(&block, &next_state)
        .map_err(storage_err)?;
    next_state.mark_clean();
    *state_guard = next_state;
    drop(state_guard);

    if !remaining.is_empty() {
        let mut mp = app.mempool.write().await;
        for tx in remaining {
            mp.reinsert(tx);
        }
    }
    app.p2p.broadcast_block(&block).await;
    Ok(block)
}

pub async fn run_producer(app: Arc<AppState>, block_time_secs: u64) {
    let period = Duration::from_secs(block_time_secs.max(1));
    // First tick after one full period: a restart must not emit an immediate block.
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    // Skip missed ticks instead of firing a burst of catch-up blocks.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let tip_height = match app.storage.get_tip_height() {
            Ok(Some(h)) => h,
            Ok(None) => continue,
            Err(e) => {
                warn!("failed to read tip height: {e}");
                continue;
            }
        };
        if app.validator_keypair.is_none() {
            continue;
        }
        if app.consensus.expected_proposer(tip_height + 1) != &app.validator_address {
            continue;
        }
        match produce_next_block(&app).await {
            Ok(block) => info!(
                node = %app.node_id,
                height = block.header.height,
                txs = block.transactions.len(),
                hash = %block.hash,
                "produced block"
            ),
            Err(e) => warn!("failed to produce block #{}: {e}", tip_height + 1),
        }
    }
}
