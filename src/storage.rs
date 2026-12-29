use std::fs;
use std::path::Path;

use chain_core::{Account, Block, State};
use redb::{Database, ReadableTable, TableDefinition};
use tracing::info;

const BLOCKS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("blocks");
const TX_INDEX_TABLE: TableDefinition<&str, u64> = TableDefinition::new("tx_index");
const ACCOUNTS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("accounts");
const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("meta");

const LEGACY_STATE_KEY: &str = "state";
const TIP_HEIGHT_KEY: &str = "tip_height";
const SCHEMA_VERSION_KEY: &str = "schema_version";
const CHAIN_ID_KEY: &str = "chain_id";
const GENESIS_HASH_KEY: &str = "genesis_hash";
const CURRENT_SCHEMA_VERSION: u32 = 3;

pub struct Storage {
    db: Database,
}

impl Storage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if let Some(parent) = path.as_ref().parent() {
            fs::create_dir_all(parent)?;
        }
        let db = Database::create(path)?;
        // Ensure tables exist.
        let write_txn = db.begin_write()?;
        {
            let _ = write_txn.open_table(BLOCKS_TABLE)?;
            let _ = write_txn.open_table(TX_INDEX_TABLE)?;
            let _ = write_txn.open_table(ACCOUNTS_TABLE)?;
            let _ = write_txn.open_table(META_TABLE)?;
        }
        write_txn.commit()?;

        let storage = Self { db };
        storage.migrate()?;
        Ok(storage)
    }

    /// Automatically migrates on-disk schema to `CURRENT_SCHEMA_VERSION`.
    fn migrate(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let current_version: u32 = {
            let read_txn = self.db.begin_read()?;
            let meta = read_txn.open_table(META_TABLE)?;
            meta.get(SCHEMA_VERSION_KEY)?
                .and_then(|v| v.value().parse().ok())
                .unwrap_or(1)
        };
        if current_version >= CURRENT_SCHEMA_VERSION {
            return Ok(());
        }

        info!(
            from = current_version,
            to = CURRENT_SCHEMA_VERSION,
            "running automatic storage migration"
        );

        let legacy_state: Option<State> = {
            let read_txn = self.db.begin_read()?;
            let meta = read_txn.open_table(META_TABLE)?;
            meta.get(LEGACY_STATE_KEY)?
                .and_then(|v| serde_json::from_str(v.value()).ok())
        };

        let write_txn = self.db.begin_write()?;
        {
            if current_version < 2 {
                let blocks = write_txn.open_table(BLOCKS_TABLE)?;
                let mut tx_index = write_txn.open_table(TX_INDEX_TABLE)?;
                for entry in blocks.iter()? {
                    let (height, val) = entry?;
                    if let Ok(block) = serde_json::from_str::<Block>(val.value()) {
                        for tx in &block.transactions {
                            if let Ok(tx_hash) = tx.hash() {
                                tx_index.insert(tx_hash.as_str(), height.value())?;
                            }
                        }
                    }
                }
            }
            if current_version < 3 {
                if let Some(mut state) = legacy_state {
                    state.reconcile_supply();
                    let mut accounts = write_txn.open_table(ACCOUNTS_TABLE)?;
                    for (addr, acct) in &state.accounts {
                        let json = serde_json::to_string(acct)?;
                        accounts.insert(addr.as_str(), json.as_str())?;
                    }
                }
            }
            let mut meta = write_txn.open_table(META_TABLE)?;
            if current_version < 3 {
                // The full-state blob is replaced by the per-account table.
                let _ = meta.remove(LEGACY_STATE_KEY)?;
            }
            let version_str = CURRENT_SCHEMA_VERSION.to_string();
            meta.insert(SCHEMA_VERSION_KEY, version_str.as_str())?;
        }
        write_txn.commit()?;
        info!(
            version = CURRENT_SCHEMA_VERSION,
            "storage migration complete"
        );
        Ok(())
    }

    /// Binds the database to a single chain. Refuses to open a database that
    /// belongs to a different chain or genesis block.
    pub fn ensure_chain_identity(
        &self,
        chain_id: &str,
        genesis_hash: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        let stored_chain = meta.get(CHAIN_ID_KEY)?.map(|v| v.value().to_string());
        let stored_genesis = meta.get(GENESIS_HASH_KEY)?.map(|v| v.value().to_string());
        drop(meta);
        drop(read_txn);

        if let Some(chain) = stored_chain {
            if chain != chain_id {
                return Err(format!(
                    "database belongs to chain '{chain}', config says '{chain_id}'; refusing to start"
                )
                .into());
            }
            if let Some(genesis) = stored_genesis {
                if genesis != genesis_hash {
                    return Err(format!(
                        "database genesis {genesis} does not match config genesis {genesis_hash}; \
                         delete the database or fix genesis_path"
                    )
                    .into());
                }
            }
            return Ok(());
        }

        let write_txn = self.db.begin_write()?;
        {
            let mut meta = write_txn.open_table(META_TABLE)?;
            meta.insert(CHAIN_ID_KEY, chain_id)?;
            meta.insert(GENESIS_HASH_KEY, genesis_hash)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Writes the block, its transaction index entries, every dirty account,
    /// and the new tip height in one atomic transaction.
    pub fn save_block_and_state(
        &self,
        block: &Block,
        state: &State,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let block_json = serde_json::to_string(block)?;
        let tip_str = block.header.height.to_string();

        let write_txn = self.db.begin_write()?;
        {
            let mut blocks = write_txn.open_table(BLOCKS_TABLE)?;
            blocks.insert(block.header.height, block_json.as_str())?;

            let mut tx_index = write_txn.open_table(TX_INDEX_TABLE)?;
            for tx in &block.transactions {
                if let Ok(tx_hash) = tx.hash() {
                    tx_index.insert(tx_hash.as_str(), block.header.height)?;
                }
            }

            let mut accounts = write_txn.open_table(ACCOUNTS_TABLE)?;
            for key in state.dirty_keys() {
                if let Some(acct) = state.accounts.get(key) {
                    let acct_json = serde_json::to_string(acct)?;
                    accounts.insert(key.as_str(), acct_json.as_str())?;
                }
            }

            let mut meta = write_txn.open_table(META_TABLE)?;
            meta.insert(TIP_HEIGHT_KEY, tip_str.as_str())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn get_tx_location(
        &self,
        tx_hash: &str,
    ) -> Result<Option<u64>, Box<dyn std::error::Error + Send + Sync>> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TX_INDEX_TABLE)?;
        match table.get(tx_hash)? {
            Some(val) => Ok(Some(val.value())),
            None => Ok(None),
        }
    }

    pub fn get_block(
        &self,
        height: u64,
    ) -> Result<Option<Block>, Box<dyn std::error::Error + Send + Sync>> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(BLOCKS_TABLE)?;
        match table.get(height)? {
            Some(val) => Ok(Some(serde_json::from_str(val.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_tip_height(&self) -> Result<Option<u64>, Box<dyn std::error::Error + Send + Sync>> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(META_TABLE)?;
        match table.get(TIP_HEIGHT_KEY)? {
            Some(val) => Ok(Some(val.value().parse()?)),
            None => Ok(None),
        }
    }

    pub fn load_state(&self) -> Result<Option<State>, Box<dyn std::error::Error + Send + Sync>> {
        let read_txn = self.db.begin_read()?;
        let accounts = read_txn.open_table(ACCOUNTS_TABLE)?;
        let mut state = State::new();
        for entry in accounts.iter()? {
            let (addr, val) = entry?;
            let acct: Account = serde_json::from_str(val.value())?;
            state.accounts.insert(addr.value().to_string(), acct);
        }
        let is_empty = state.accounts.is_empty();
        drop(accounts);

        if is_empty {
            // Pre-v3 databases stored a single JSON blob under "state".
            let meta = read_txn.open_table(META_TABLE)?;
            if let Some(val) = meta.get(LEGACY_STATE_KEY)? {
                state = serde_json::from_str(val.value())?;
            }
        }

        state.reconcile_supply();
        if state.accounts.is_empty() {
            Ok(None)
        } else {
            Ok(Some(state))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_core::{Keypair, Transaction};

    fn scratch_path(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("kilat-storage-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir.join("chain.redb")
    }

    #[test]
    fn roundtrip_only_persists_dirty_accounts() {
        let path = scratch_path("dirty");
        let kp = Keypair::from_secret_bytes(&[40u8; 32]);
        let mut alloc = std::collections::BTreeMap::new();
        alloc.insert(kp.address().to_string(), 1_000);
        let mut state = State::with_alloc(alloc);
        let genesis = Block::genesis(1, kp.address(), state.compute_state_root()).unwrap();
        let expected_hash: String;

        {
            let storage = Storage::open(&path).unwrap();
            storage
                .ensure_chain_identity("chain-a", &genesis.hash)
                .unwrap();
            storage.save_block_and_state(&genesis, &state).unwrap();
            state.mark_clean();

            let to = Keypair::from_secret_bytes(&[41u8; 32]).address();
            let tx = Transaction::new_signed(&kp, "chain-a".into(), to, 25, 1, 0, 2).unwrap();
            state.apply_tx(&tx, &kp.address(), "chain-a", 2).unwrap();
            state.apply_block_reward(1, &kp.address()).unwrap();
            let block = Block::new_signed(
                1,
                genesis.hash.clone(),
                state.compute_state_root(),
                3,
                &kp,
                vec![tx],
            )
            .unwrap();
            expected_hash = block.hash.clone();
            storage.save_block_and_state(&block, &state).unwrap();
        }

        let expected = state;
        {
            let storage = Storage::open(&path).unwrap();
            storage
                .ensure_chain_identity("chain-a", &genesis.hash)
                .unwrap();
            let loaded = storage.load_state().unwrap().unwrap();
            assert_eq!(
                loaded.get_balance(&kp.address()),
                expected.get_balance(&kp.address())
            );
            assert_eq!(loaded.total_supply, expected.total_supply);
            assert!(loaded.dirty.is_empty());
            assert_eq!(storage.get_tip_height().unwrap(), Some(1));
            assert_eq!(storage.get_block(1).unwrap().unwrap().hash, expected_hash);
        }
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn refuses_mismatched_chain_identity() {
        let path = scratch_path("identity");
        let genesis = Block::genesis(
            1,
            Keypair::from_secret_bytes(&[42u8; 32]).address(),
            State::new().compute_state_root(),
        )
        .unwrap();
        {
            let storage = Storage::open(&path).unwrap();
            storage
                .ensure_chain_identity("chain-a", &genesis.hash)
                .unwrap();
        }
        let storage = Storage::open(&path).unwrap();
        assert!(storage
            .ensure_chain_identity("chain-b", &genesis.hash)
            .is_err());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
