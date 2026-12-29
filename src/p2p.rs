use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chain_core::{Block, Transaction};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::producer::{now_secs, AppState};

const MAX_SYNC_BATCH: u64 = 50;
const MAX_P2P_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_P2P_CONNECTIONS: usize = 128;
const MAX_CONNECTIONS_PER_IP: usize = 8;
const P2P_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const P2P_IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FAILURES_PER_CONNECTION: u32 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum P2pMessage {
    /// Sent first on every connection. Peers on another chain or another
    /// genesis are rejected before any tx/block is accepted.
    Hello {
        chain_id: String,
        genesis_hash: String,
    },
    Ping,
    Pong,
    NewTx(Transaction),
    NewBlock(Block),
    GetBlocks {
        from_height: u64,
    },
    Blocks(Vec<Block>),
}

#[derive(Clone)]
pub struct P2pHandle {
    peers: Vec<String>,
    chain_id: String,
    genesis_hash: String,
}

impl P2pHandle {
    pub fn new(peers: Vec<String>, chain_id: String, genesis_hash: String) -> Self {
        Self {
            peers,
            chain_id,
            genesis_hash,
        }
    }

    pub fn peers(&self) -> &[String] {
        &self.peers
    }

    pub async fn broadcast_tx(&self, tx: &Transaction) {
        self.broadcast(P2pMessage::NewTx(tx.clone()));
    }

    pub async fn broadcast_block(&self, block: &Block) {
        self.broadcast(P2pMessage::NewBlock(block.clone()));
    }

    pub async fn request_sync(&self, from_height: u64) {
        self.broadcast(P2pMessage::GetBlocks { from_height });
    }

    fn hello(&self) -> P2pMessage {
        P2pMessage::Hello {
            chain_id: self.chain_id.clone(),
            genesis_hash: self.genesis_hash.clone(),
        }
    }

    fn broadcast(&self, msg: P2pMessage) {
        if self.peers.is_empty() {
            return;
        }
        let hello = self.hello();
        for peer in &self.peers {
            let peer = peer.clone();
            let hello = hello.clone();
            let msg = msg.clone();
            tokio::spawn(async move {
                send_message(&peer, &hello, &msg).await;
            });
        }
    }
}

fn encode(msg: &P2pMessage) -> Option<Vec<u8>> {
    let mut line = serde_json::to_string(msg).ok()?;
    line.push('\n');
    Some(line.into_bytes())
}

async fn send_message(peer: &str, hello: &P2pMessage, msg: &P2pMessage) {
    let Some(hello_bytes) = encode(hello) else {
        return;
    };
    let Some(msg_bytes) = encode(msg) else {
        return;
    };

    let stream = match timeout(P2P_CONNECT_TIMEOUT, TcpStream::connect(peer)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            debug!("p2p connect to {peer} failed: {e}");
            return;
        }
        Err(_) => {
            debug!("p2p connect to {peer} timed out");
            return;
        }
    };
    let mut stream = stream;
    let result = timeout(P2P_IO_TIMEOUT, async {
        stream.write_all(&hello_bytes).await?;
        stream.write_all(&msg_bytes).await?;
        stream.flush().await
    })
    .await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => debug!("p2p write to {peer} failed: {e}"),
        Err(_) => debug!("p2p write to {peer} timed out"),
    }
}

/// Reads one newline-terminated message without ever buffering more than
/// `max` bytes, so a peer cannot exhaust memory with an endless line.
async fn read_line_capped<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut out: Vec<u8> = Vec::with_capacity(256);
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(if out.is_empty() { None } else { Some(out) });
        }
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                out.extend_from_slice(&buf[..pos]);
                reader.consume(pos + 1);
                return Ok(Some(out));
            }
            None => {
                if out.len() + buf.len() > max {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "p2p message exceeds size limit",
                    ));
                }
                out.extend_from_slice(buf);
                let len = buf.len();
                reader.consume(len);
            }
        }
    }
}

async fn apply_incoming_block(app: &AppState, block: Block, peer_addr: &str) -> Result<(), String> {
    if block.header.height == 0 {
        return Err("refusing genesis from the network".into());
    }
    let tip_height = app
        .storage
        .get_tip_height()
        .map_err(|e| e.to_string())?
        .unwrap_or(0);
    if block.header.height != tip_height + 1 {
        return Err(format!(
            "block #{} is not the next block (#{})",
            block.header.height,
            tip_height + 1
        ));
    }
    let prev = app
        .storage
        .get_block(tip_height)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing tip block".to_string())?;

    block
        .verify_integrity(Some(&prev))
        .map_err(|e| e.to_string())?;
    app.consensus
        .verify_proposer(&block)
        .map_err(|e| e.to_string())?;

    let mut state_guard = app.state.write().await;
    let mut next_state = state_guard.clone();
    for tx in &block.transactions {
        next_state
            .apply_tx(
                tx,
                &block.header.proposer,
                &app.chain_id,
                block.header.timestamp,
            )
            .map_err(|e| e.to_string())?;
    }
    next_state
        .apply_block_reward(block.header.height, &block.header.proposer)
        .map_err(|e| e.to_string())?;
    // Reject a block whose authenticated state commitment does not match the
    // state its transactions actually produce.
    block
        .verify_state_root(&next_state)
        .map_err(|e| e.to_string())?;

    app.storage
        .save_block_and_state(&block, &next_state)
        .map_err(|e| e.to_string())?;
    next_state.mark_clean();
    *state_guard = next_state;
    drop(state_guard);

    {
        let mut mempool = app.mempool.write().await;
        for tx in &block.transactions {
            mempool.remove(tx);
        }
    }

    info!(
        height = block.header.height,
        hash = %block.hash,
        from = %peer_addr,
        "accepted block"
    );
    Ok(())
}

/// Per-IP connection limiter to mitigate eclipse / slot-exhaustion attacks
/// (Heilman et al., USENIX Security 2015).
struct IpLimiter {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct IpPermit {
    limiter: Arc<IpLimiter>,
    ip: IpAddr,
}

impl Drop for IpPermit {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.limiter.counts.lock() {
            if let Some(count) = counts.get_mut(&self.ip) {
                if *count <= 1 {
                    counts.remove(&self.ip);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

impl IpLimiter {
    fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip,
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpPermit> {
        let mut counts = self.counts.lock().ok()?;
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(IpPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

pub async fn run_p2p_server(addr: String, app: Arc<AppState>) {
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            warn!("failed to bind P2P listener on {addr}: {e}");
            return;
        }
    };
    info!("P2P server listening on {addr}");
    let conn_limit = Arc::new(Semaphore::new(MAX_P2P_CONNECTIONS));
    let ip_limit = Arc::new(IpLimiter::new(MAX_CONNECTIONS_PER_IP));

    loop {
        let Ok((stream, peer_addr)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
            warn!("dropping p2p connection from {peer_addr}: max connections reached");
            continue;
        };
        let Some(ip_permit) = ip_limit.try_acquire(peer_addr.ip()) else {
            warn!(
                ip = %peer_addr.ip(),
                "dropping p2p connection: per-IP limit ({MAX_CONNECTIONS_PER_IP}) reached"
            );
            continue;
        };
        let app_clone = Arc::clone(&app);
        let peer_str = peer_addr.to_string();
        tokio::spawn(async move {
            let _permits = (permit, ip_permit);
            handle_connection(stream, app_clone, peer_str).await;
        });
    }
}

async fn handle_connection(stream: TcpStream, app: Arc<AppState>, peer_str: String) {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut authenticated = false;
    let mut failures: u32 = 0;

    loop {
        let line = match timeout(
            P2P_IO_TIMEOUT,
            read_line_capped(&mut reader, MAX_P2P_MESSAGE_BYTES),
        )
        .await
        {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                warn!("p2p read error from {peer_str}: {e}");
                break;
            }
            Err(_) => {
                debug!("p2p read from {peer_str} timed out");
                break;
            }
        };
        if line.is_empty() {
            continue;
        }
        let msg: P2pMessage = match serde_json::from_slice(&line) {
            Ok(msg) => msg,
            Err(e) => {
                debug!("malformed p2p message from {peer_str}: {e}");
                failures += 1;
                if failures >= MAX_FAILURES_PER_CONNECTION {
                    warn!("closing {peer_str} after {failures} bad messages");
                    break;
                }
                continue;
            }
        };

        match msg {
            P2pMessage::Hello {
                chain_id,
                genesis_hash,
            } => {
                if chain_id != app.chain_id || genesis_hash != app.genesis_hash {
                    warn!(
                        from = %peer_str,
                        "rejecting peer: chain/genesis mismatch ({} / {})",
                        chain_id,
                        genesis_hash
                    );
                    break;
                }
                authenticated = true;
            }
            P2pMessage::Ping => {
                if let Some(out) = encode(&P2pMessage::Pong) {
                    let _ = writer.write_all(&out).await;
                }
            }
            P2pMessage::Pong => {
                debug!("received pong from {peer_str}");
            }
            // Everything below changes state and requires a valid handshake.
            _ if !authenticated => {
                warn!("p2p message before Hello from {peer_str}; closing");
                break;
            }
            P2pMessage::NewTx(tx) => {
                match app
                    .mempool
                    .write()
                    .await
                    .add_tx(tx, &app.chain_id, now_secs())
                {
                    Ok(hash) => debug!("received gossip tx {hash} from {peer_str}"),
                    Err(e) => {
                        debug!("rejected gossip tx from {peer_str}: {e}");
                        failures += 1;
                    }
                }
            }
            P2pMessage::NewBlock(block) => {
                let tip_height = app.storage.get_tip_height().ok().flatten().unwrap_or(0);
                if block.header.height > tip_height + 1 {
                    app.p2p.request_sync(tip_height + 1).await;
                } else if let Err(e) = apply_incoming_block(&app, block, &peer_str).await {
                    debug!("rejected block from {peer_str}: {e}");
                    failures += 1;
                }
            }
            P2pMessage::GetBlocks { from_height } => {
                let tip = app.storage.get_tip_height().ok().flatten().unwrap_or(0);
                if from_height > tip {
                    continue;
                }
                let end = tip.min(from_height.saturating_add(MAX_SYNC_BATCH - 1));
                let mut blocks = Vec::new();
                for h in from_height..=end {
                    if let Ok(Some(b)) = app.storage.get_block(h) {
                        blocks.push(b);
                    }
                }
                if !blocks.is_empty() {
                    if let Some(out) = encode(&P2pMessage::Blocks(blocks)) {
                        let _ = writer.write_all(&out).await;
                    }
                }
            }
            P2pMessage::Blocks(blocks) => {
                if blocks.len() as u64 > MAX_SYNC_BATCH {
                    failures += 1;
                } else {
                    for block in blocks {
                        if let Err(e) = apply_incoming_block(&app, block, &peer_str).await {
                            debug!("stopped applying sync batch from {peer_str}: {e}");
                            failures += 1;
                            break;
                        }
                    }
                }
            }
        }

        if failures >= MAX_FAILURES_PER_CONNECTION {
            warn!("closing {peer_str} after {failures} failed messages");
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn capped_reader_stops_oversized_lines() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut reader = BufReader::new(server);

        // A 4 KB line against a 1 KB cap must be rejected, not buffered.
        let payload = vec![b'x'; 4 * 1024];
        tokio::spawn(async move {
            let _ = client.write_all(&payload).await;
            let _ = client.write_all(b"\n").await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(client);
        });

        let err = read_line_capped(&mut reader, 1024).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn capped_reader_reads_normal_lines() {
        let (mut client, server) = tokio::io::duplex(256);
        let mut reader = BufReader::new(server);
        tokio::spawn(async move {
            let _ = client
                .write_all(b"{\"type\":\"Ping\",\"payload\":null}\n")
                .await;
            let _ = client.write_all(b"second\n").await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(client);
        });

        let first = read_line_capped(&mut reader, 1024).await.unwrap().unwrap();
        let parsed: P2pMessage = serde_json::from_slice(&first).unwrap();
        assert!(matches!(parsed, P2pMessage::Ping));

        let second = read_line_capped(&mut reader, 1024).await.unwrap().unwrap();
        assert_eq!(second, b"second".to_vec());
    }

    #[test]
    fn ip_limiter_enforces_cap_and_releases_on_drop() {
        let limiter = Arc::new(IpLimiter::new(2));
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let other: IpAddr = "127.0.0.2".parse().unwrap();

        let p1 = limiter.try_acquire(ip).unwrap();
        let p2 = limiter.try_acquire(ip).unwrap();
        assert!(limiter.try_acquire(ip).is_none());
        // Different IP still has its own budget.
        let _p_other = limiter.try_acquire(other).unwrap();

        drop(p1);
        assert!(limiter.try_acquire(ip).is_some());
        drop(p2);
    }
}
