//! End-to-end test: boots the real node binary against a temporary genesis and
//! exercises the HTTP RPC surface, consensus rules and the tx lifecycle.

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use chain_core::{Keypair, Transaction, INITIAL_BLOCK_REWARD};
use serde_json::{json, Value};

struct NodeGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kilat-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(path: &Path, contents: &str) {
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(contents.as_bytes()).unwrap();
}

async fn wait_for_health(base: &str) -> bool {
    let client = reqwest::Client::new();
    for _ in 0..150 {
        if let Ok(resp) = client.get(format!("{base}/health")).send().await {
            if resp.status().is_success() {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

async fn get_json(client: &reqwest::Client, url: String) -> Value {
    let resp = client.get(url).send().await.unwrap();
    assert!(resp.status().is_success(), "GET failed: {}", resp.status());
    resp.json().await.unwrap()
}

async fn post_json(
    client: &reqwest::Client,
    url: String,
    body: &Value,
    api_key: Option<&str>,
) -> reqwest::Response {
    let mut req = client.post(url).json(body);
    if let Some(key) = api_key {
        req = req.header("x-api-key", key);
    }
    req.send().await.unwrap()
}

#[tokio::test]
async fn node_rpc_and_consensus_end_to_end() {
    let dir = scratch_dir("rpc");
    let validator = Keypair::from_secret_bytes(&[0x11; 32]);
    let alice = Keypair::from_secret_bytes(&[0x22; 32]);
    let chain_id = "kilat-e2e-1";
    let api_key = "e2e-secret-key";

    let rpc_port = free_port();
    let p2p_port = free_port();
    let base = format!("http://127.0.0.1:{rpc_port}");

    let genesis = json!({
        "chain_id": chain_id,
        "block_time_secs": 3600,
        "genesis_timestamp": 1_700_000_000u64,
        "validators": [validator.address().to_string()],
        "alloc": {
            alice.address().to_string(): 1_000_000_000u64,
        }
    });
    write_file(
        &dir.join("genesis.json"),
        &serde_json::to_string_pretty(&genesis).unwrap(),
    );

    let secret_hex = hex::encode(validator.secret_bytes());
    let node_toml = format!(
        r#"node_id = "e2e"
validator_address = "{}"
validator_secret_hex = "{}"
p2p_addr = "127.0.0.1:{p2p_port}"
rpc_addr = "127.0.0.1:{rpc_port}"
rpc_api_key = "{}"
db_path = "{}"
genesis_path = "{}"
peers = []
min_block_interval_secs = 2
"#,
        validator.address(),
        secret_hex,
        api_key,
        dir.join("chain.redb").display(),
        dir.join("genesis.json").display(),
    );
    write_file(&dir.join("node.toml"), &node_toml);

    let child = Command::new(env!("CARGO_BIN_EXE_node"))
        .arg("--config")
        .arg(dir.join("node.toml"))
        .env("RUST_LOG", "error")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("node binary should start");
    let _guard = NodeGuard { child, dir };

    assert!(wait_for_health(&base).await, "node did not become healthy");

    let client = reqwest::Client::new();

    // Fresh chain, correct identity, auth required, no blocks produced yet.
    let status = get_json(&client, format!("{base}/status")).await;
    assert_eq!(status["chain_id"], chain_id);
    assert_eq!(status["tip_height"], 0);
    assert_eq!(status["validator_address"], validator.address().to_string());
    assert_eq!(status["rpc_requires_api_key"], true);
    assert_eq!(status["genesis_hash"].as_str().unwrap().len(), 64);

    // /mine without the API key is rejected.
    let resp = post_json(&client, format!("{base}/mine"), &json!({}), None).await;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Rewards cannot be redirected away from the scheduled proposer.
    let resp = post_json(
        &client,
        format!("{base}/mine"),
        &json!({ "miner_address": alice.address().to_string() }),
        Some(api_key),
    )
    .await;
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // Authorized on-turn mining succeeds and is signed by the validator.
    let resp = post_json(&client, format!("{base}/mine"), &json!({}), Some(api_key)).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let block: Value = resp.json().await.unwrap();
    assert_eq!(block["height"], 1);
    assert_eq!(block["proposer"], validator.address().to_string());
    assert_eq!(block["reward"], INITIAL_BLOCK_REWARD);

    // Second block inside the 2s window is refused.
    let resp = post_json(&client, format!("{base}/mine"), &json!({}), Some(api_key)).await;
    assert_eq!(resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    // Balance of the proposer got exactly the subsidy.
    let bal = get_json(&client, format!("{base}/balance/{}", validator.address())).await;
    assert_eq!(bal["balance"], INITIAL_BLOCK_REWARD);

    // A transaction signed for another chain is rejected.
    let wrong_chain = Transaction::new_signed(
        &alice,
        "evil-chain".into(),
        validator.address(),
        1_000,
        0,
        0,
        unix_now(),
    )
    .unwrap();
    let resp = post_json(
        &client,
        format!("{base}/tx"),
        &serde_json::to_value(&wrong_chain).unwrap(),
        None,
    )
    .await;
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // Valid transaction enters the mempool and is gossiped (no peers here).
    let amount = 100_000_000u64; // 1 KLT
    let fee = 10_000_000u64; // 0.1 KLT
    let tx = Transaction::new_signed(
        &alice,
        chain_id.into(),
        validator.address(),
        amount,
        fee,
        0,
        unix_now(),
    )
    .unwrap();
    let tx_hash = tx.hash().unwrap();
    let resp = post_json(
        &client,
        format!("{base}/tx"),
        &serde_json::to_value(&tx).unwrap(),
        None,
    )
    .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let submitted: Value = resp.json().await.unwrap();
    assert_eq!(submitted["status"], "pending");

    let lookup = get_json(&client, format!("{base}/tx/{tx_hash}")).await;
    assert_eq!(lookup["status"], "pending");

    // Wait out the block interval, then mine the tx into block #2.
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    let resp = post_json(&client, format!("{base}/mine"), &json!({}), Some(api_key)).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let block: Value = resp.json().await.unwrap();
    assert_eq!(block["height"], 2);
    assert_eq!(block["tx_count"], 1);

    let lookup = get_json(&client, format!("{base}/tx/{tx_hash}")).await;
    assert_eq!(lookup["status"], "confirmed");
    assert_eq!(lookup["block_height"], 2);

    let alice_bal = get_json(&client, format!("{base}/balance/{}", alice.address())).await;
    assert_eq!(alice_bal["balance"], 1_000_000_000u64 - amount - fee);
    assert_eq!(alice_bal["nonce"], 1);

    let supply = get_json(&client, format!("{base}/supply")).await;
    assert_eq!(supply["tip_height"], 2);
    assert_eq!(
        supply["circulating_supply"],
        1_000_000_000u64 + 2 * INITIAL_BLOCK_REWARD
    );
    assert_eq!(supply["next_block_reward"], INITIAL_BLOCK_REWARD);

    let blocks = get_json(&client, format!("{base}/blocks?limit=1")).await;
    assert_eq!(blocks.as_array().unwrap().len(), 1);
    assert_eq!(blocks[0]["header"]["height"], 2);

    let mempool = get_json(&client, format!("{base}/mempool")).await;
    assert_eq!(mempool.as_array().unwrap().len(), 0);
}
