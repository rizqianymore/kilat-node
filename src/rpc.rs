use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, Path, Query, Request, State as AxumState},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chain_core::{
    block_reward, ct_eq, format_amount, Address, Block, ChainError, Transaction, MAX_SUPPLY,
};
use serde::{Deserialize, Serialize};

use crate::producer::{now_secs, AppState};

const RPC_BODY_LIMIT_BYTES: usize = 256 * 1024;
pub const RATE_LIMIT_PER_SEC: f64 = 200.0;
pub const RATE_LIMIT_BURST: f64 = 400.0;

#[derive(Serialize)]
struct StatusResponse {
    node_id: String,
    chain_id: String,
    genesis_hash: String,
    tip_height: u64,
    mempool_size: usize,
    validator_address: String,
    next_proposer: String,
    rpc_requires_api_key: bool,
}

#[derive(Serialize)]
struct BalanceResponse {
    address: String,
    balance: u64,
    nonce: u64,
}

#[derive(Serialize)]
struct TxSubmitResponse {
    tx_hash: String,
    status: String,
}

#[derive(Serialize)]
struct TxLookupResponse {
    tx_hash: String,
    status: String,
    block_height: Option<u64>,
    transaction: Transaction,
}

#[derive(Serialize)]
struct SupplyResponse {
    circulating_supply: u64,
    circulating_formatted: String,
    max_supply: u64,
    next_block_reward: u64,
    tip_height: u64,
}

#[derive(Serialize)]
struct AddressTxEntry {
    tx_hash: String,
    block_height: u64,
    transaction: Transaction,
}

#[derive(Deserialize, Default)]
struct MineRequest {
    miner_address: Option<String>,
}

#[derive(Serialize)]
struct MineResponse {
    height: u64,
    hash: String,
    tx_count: usize,
    proposer: String,
    reward: u64,
}

#[derive(Serialize)]
struct HealthResponse {
    ok: bool,
    tip_height: u64,
}

#[derive(Deserialize, Default)]
struct LimitQuery {
    limit: Option<usize>,
}

fn bounded_limit(limit: Option<usize>, default: usize, max: usize) -> usize {
    limit.unwrap_or(default).clamp(1, max)
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn rate_limit(
    AxumState(app): AxumState<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if !app.rate.allow().await {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            "rate limit exceeded",
        )
            .into_response();
    }
    next.run(req).await
}

fn authorize_mine(app: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    let Some(expected) = app.rpc_api_key.as_deref() else {
        // No key configured: the endpoint stays available for local single-node
        // development, but consensus rules (proposer turn + signed blocks) still
        // apply, so it cannot be used to mint out-of-turn blocks.
        return Ok(());
    };
    let provided = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if ct_eq(provided.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            "invalid or missing X-API-Key".into(),
        ))
    }
}

pub fn router(app: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(get_health))
        .route("/peers", get(get_peers))
        .route("/mempool", get(get_mempool))
        .route("/status", get(get_status))
        .route("/supply", get(get_supply))
        .route("/mine", post(mine_block))
        .route("/balance/:address", get(get_balance))
        .route("/address/:address/txs", get(get_address_txs))
        .route("/tx", post(submit_tx))
        .route("/tx/:hash", get(get_tx_by_hash))
        .route("/blocks", get(get_latest_blocks))
        .route("/blocks/:height", get(get_block_by_height))
        .layer(middleware::from_fn_with_state(Arc::clone(&app), rate_limit))
        .layer(middleware::from_fn(security_headers))
        .layer(DefaultBodyLimit::max(RPC_BODY_LIMIT_BYTES))
        .with_state(app)
}

async fn get_health(AxumState(app): AxumState<Arc<AppState>>) -> Json<HealthResponse> {
    let tip_height = app.storage.get_tip_height().ok().flatten().unwrap_or(0);
    Json(HealthResponse {
        ok: true,
        tip_height,
    })
}

async fn get_peers(AxumState(app): AxumState<Arc<AppState>>) -> Json<Vec<String>> {
    Json(app.p2p.peers().to_vec())
}

async fn get_mempool(AxumState(app): AxumState<Arc<AppState>>) -> Json<Vec<Transaction>> {
    Json(app.mempool.read().await.list())
}

async fn mine_block(
    AxumState(app): AxumState<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<MineRequest>>,
) -> Result<Json<MineResponse>, (StatusCode, String)> {
    authorize_mine(&app, &headers)?;

    if let Some(ref requested) = body.and_then(|Json(r)| r.miner_address) {
        let requested =
            Address::from_hex(requested).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if requested != app.validator_address {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "block subsidies always go to the scheduled proposer {}; \
                     mine with that address or omit miner_address",
                    app.validator_address
                ),
            ));
        }
    }

    match crate::producer::produce_next_block(&app).await {
        Ok(block) => {
            let reward = block_reward(block.header.height);
            Ok(Json(MineResponse {
                height: block.header.height,
                hash: block.hash,
                tx_count: block.transactions.len(),
                proposer: block.header.proposer.to_string(),
                reward,
            }))
        }
        Err(ChainError::UnauthorizedProposer(msg)) => Err((StatusCode::CONFLICT, msg)),
        Err(ChainError::NoValidatorKey) => Err((
            StatusCode::FORBIDDEN,
            "node has no validator key; it cannot produce blocks".into(),
        )),
        Err(ChainError::BlockTooSoon { previous, now }) => Err((
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "next block may be produced {}s after the tip; tip timestamp {previous}, now {now}",
                app.min_block_interval.max(1)
            ),
        )),
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

async fn get_status(AxumState(app): AxumState<Arc<AppState>>) -> Json<StatusResponse> {
    let tip_height = app.storage.get_tip_height().ok().flatten().unwrap_or(0);
    let mempool_size = app.mempool.read().await.len();
    Json(StatusResponse {
        node_id: app.node_id.clone(),
        chain_id: app.chain_id.clone(),
        genesis_hash: app.genesis_hash.clone(),
        tip_height,
        mempool_size,
        validator_address: app.validator_address.to_string(),
        next_proposer: app.consensus.expected_proposer(tip_height + 1).to_string(),
        rpc_requires_api_key: app.rpc_api_key.is_some(),
    })
}

async fn get_supply(AxumState(app): AxumState<Arc<AppState>>) -> Json<SupplyResponse> {
    let tip_height = app.storage.get_tip_height().ok().flatten().unwrap_or(0);
    let state = app.state.read().await;
    Json(SupplyResponse {
        circulating_supply: state.total_supply,
        circulating_formatted: format_amount(state.total_supply),
        max_supply: MAX_SUPPLY,
        next_block_reward: block_reward(tip_height + 1),
        tip_height,
    })
}

async fn get_address_txs(
    AxumState(app): AxumState<Arc<AppState>>,
    Path(address): Path<String>,
    Query(page): Query<LimitQuery>,
) -> Result<Json<Vec<AddressTxEntry>>, (StatusCode, String)> {
    let addr = Address::from_hex(&address).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let tip = app
        .storage
        .get_tip_height()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .unwrap_or(0);
    let window = bounded_limit(page.limit, 100, 500) as u64;
    let start = tip.saturating_sub(window.saturating_sub(1));
    let mut entries = Vec::new();
    for h in (start..=tip).rev() {
        if let Ok(Some(block)) = app.storage.get_block(h) {
            for tx in block.transactions {
                if tx.from == addr || tx.to == addr {
                    if let Ok(tx_hash) = tx.hash() {
                        entries.push(AddressTxEntry {
                            tx_hash,
                            block_height: h,
                            transaction: tx,
                        });
                    }
                }
            }
        }
    }
    Ok(Json(entries))
}

async fn get_balance(
    AxumState(app): AxumState<Arc<AppState>>,
    Path(address): Path<String>,
) -> Result<Json<BalanceResponse>, (StatusCode, String)> {
    let addr = Address::from_hex(&address).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let state = app.state.read().await;
    let account = state.get_account(&addr);
    Ok(Json(BalanceResponse {
        address: addr.to_string(),
        balance: account.balance,
        nonce: account.nonce,
    }))
}

async fn submit_tx(
    AxumState(app): AxumState<Arc<AppState>>,
    Json(tx): Json<Transaction>,
) -> Result<Json<TxSubmitResponse>, (StatusCode, String)> {
    let tx_hash = app
        .mempool
        .write()
        .await
        .add_tx(tx.clone(), &app.chain_id, now_secs())
        .map_err(|e| match e {
            ChainError::InvalidChainId { .. } => (StatusCode::BAD_REQUEST, e.to_string()),
            ChainError::MempoolFull => (StatusCode::TOO_MANY_REQUESTS, e.to_string()),
            _ => (StatusCode::BAD_REQUEST, e.to_string()),
        })?;
    app.p2p.broadcast_tx(&tx).await;
    Ok(Json(TxSubmitResponse {
        tx_hash,
        status: "pending".into(),
    }))
}

async fn get_tx_by_hash(
    AxumState(app): AxumState<Arc<AppState>>,
    Path(hash): Path<String>,
) -> Result<Json<TxLookupResponse>, (StatusCode, String)> {
    if let Some(tx) = app.mempool.read().await.get(&hash).cloned() {
        return Ok(Json(TxLookupResponse {
            tx_hash: hash,
            status: "pending".into(),
            block_height: None,
            transaction: tx,
        }));
    }

    if let Some(height) = app
        .storage
        .get_tx_location(&hash)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        if let Some(block) = app
            .storage
            .get_block(height)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        {
            if let Some(tx) = block
                .transactions
                .into_iter()
                .find(|t| t.hash().ok().as_deref() == Some(hash.as_str()))
            {
                return Ok(Json(TxLookupResponse {
                    tx_hash: hash,
                    status: "confirmed".into(),
                    block_height: Some(height),
                    transaction: tx,
                }));
            }
        }
    }

    Err((StatusCode::NOT_FOUND, "transaction not found".into()))
}

async fn get_latest_blocks(
    AxumState(app): AxumState<Arc<AppState>>,
    Query(page): Query<LimitQuery>,
) -> Result<Json<Vec<Block>>, (StatusCode, String)> {
    let tip = app
        .storage
        .get_tip_height()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .unwrap_or(0);
    let limit = bounded_limit(page.limit, 20, 200) as u64;
    let start = tip.saturating_sub(limit.saturating_sub(1));
    let mut blocks = Vec::new();
    for h in start..=tip {
        if let Ok(Some(b)) = app.storage.get_block(h) {
            blocks.push(b);
        }
    }
    Ok(Json(blocks))
}

async fn get_block_by_height(
    AxumState(app): AxumState<Arc<AppState>>,
    Path(height): Path<u64>,
) -> Result<Json<Block>, (StatusCode, String)> {
    match app
        .storage
        .get_block(height)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        Some(block) => Ok(Json(block)),
        None => Err((StatusCode::NOT_FOUND, "block not found".into())),
    }
}
