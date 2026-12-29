use std::collections::HashMap;

use chain_core::{ChainError, ChainResult, Transaction};

pub const MAX_MEMPOOL_SIZE: usize = 5_000;
/// Transactions older than this (by their own signed timestamp) are dropped.
pub const TX_TTL_SECS: u64 = 3_600;
/// Tolerated clock skew for transactions dated in the future.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

#[derive(Debug)]
pub struct Mempool {
    txs: HashMap<String, Transaction>,
    max_txs: usize,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::with_limit(MAX_MEMPOOL_SIZE)
    }
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limit(max_txs: usize) -> Self {
        Self {
            txs: HashMap::new(),
            max_txs: max_txs.max(1),
        }
    }

    /// Validates and admits a transaction. `chain_id` and `now` are supplied by
    /// the caller so gossip, RPC and tests all apply the same rules.
    pub fn add_tx(&mut self, tx: Transaction, chain_id: &str, now: u64) -> ChainResult<String> {
        if tx.chain_id != chain_id {
            return Err(ChainError::InvalidChainId {
                expected: chain_id.to_string(),
                actual: tx.chain_id.clone(),
            });
        }
        if tx.amount == 0 {
            return Err(ChainError::ZeroAmount);
        }
        // A time-locked transaction is allowed to be older than the TTL: it has
        // to sit in the pool until its unlock time, which may be far in the
        // future. Future-dated timestamps are still rejected.
        let locked = tx.unlock_time > now;
        if (!locked && tx.timestamp.saturating_add(TX_TTL_SECS) < now)
            || tx.timestamp > now.saturating_add(MAX_CLOCK_SKEW_SECS)
        {
            return Err(ChainError::TxTimestampOutOfRange {
                timestamp: tx.timestamp,
                now,
            });
        }
        tx.verify_signature()?;
        let hash = tx.hash()?;
        if self.txs.contains_key(&hash) {
            return Ok(hash);
        }

        self.evict_expired(now);
        if self.txs.len() >= self.max_txs {
            self.evict_cheapest();
        }

        self.txs.insert(hash.clone(), tx);
        Ok(hash)
    }

    fn evict_expired(&mut self, now: u64) {
        self.txs.retain(|_, tx| {
            tx.timestamp.saturating_add(TX_TTL_SECS) >= now || tx.unlock_time > now
        });
    }

    /// Drops the lowest-fee (and oldest as tiebreak) transaction to make room.
    fn evict_cheapest(&mut self) {
        let victim = self
            .txs
            .iter()
            .min_by_key(|(_, tx)| (tx.fee, std::cmp::Reverse(tx.timestamp)))
            .map(|(hash, _)| hash.clone());
        if let Some(hash) = victim {
            self.txs.remove(&hash);
        }
    }

    pub fn list(&self) -> Vec<Transaction> {
        let mut list: Vec<Transaction> = self.txs.values().cloned().collect();
        list.sort_by_key(|tx| (std::cmp::Reverse(tx.fee), tx.timestamp));
        list
    }

    pub fn drain_sorted(&mut self, max_txs: usize) -> Vec<Transaction> {
        let mut list: Vec<Transaction> = self.txs.drain().map(|(_, tx)| tx).collect();
        list.sort_by(|a, b| {
            b.fee
                .cmp(&a.fee)
                .then_with(|| a.timestamp.cmp(&b.timestamp))
                .then_with(|| a.nonce.cmp(&b.nonce))
        });
        if list.len() > max_txs {
            let remaining = list.split_off(max_txs);
            for tx in remaining {
                self.reinsert(tx);
            }
        }
        list
    }

    pub fn get(&self, hash: &str) -> Option<&Transaction> {
        self.txs.get(hash)
    }

    pub fn reinsert(&mut self, tx: Transaction) {
        if let Ok(hash) = tx.hash() {
            self.txs.entry(hash).or_insert(tx);
        }
    }

    pub fn remove(&mut self, tx: &Transaction) {
        if let Ok(hash) = tx.hash() {
            self.txs.remove(&hash);
        }
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.txs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_core::{Keypair, TxBuilder};

    fn tx(kp: &Keypair, to: &Keypair, fee: u64, nonce: u64, ts: u64, chain: &str) -> Transaction {
        Transaction::new_signed(kp, chain.into(), to.address(), 1, fee, nonce, ts).unwrap()
    }

    #[test]
    fn rejects_foreign_chain_and_stale_or_future_tx() {
        let alice = Keypair::from_secret_bytes(&[50u8; 32]);
        let bob = Keypair::from_secret_bytes(&[51u8; 32]);
        let mut mp = Mempool::new();

        assert_eq!(
            mp.add_tx(tx(&alice, &bob, 1, 0, 10, "other"), "kilat", 10),
            Err(ChainError::InvalidChainId {
                expected: "kilat".into(),
                actual: "other".into()
            })
        );
        assert!(matches!(
            mp.add_tx(tx(&alice, &bob, 1, 0, 0, "kilat"), "kilat", 10_000),
            Err(ChainError::TxTimestampOutOfRange { .. })
        ));
        assert!(matches!(
            mp.add_tx(tx(&alice, &bob, 1, 0, 20_000, "kilat"), "kilat", 10),
            Err(ChainError::TxTimestampOutOfRange { .. })
        ));
        assert!(mp
            .add_tx(tx(&alice, &bob, 1, 0, 10, "kilat"), "kilat", 10)
            .is_ok());
    }

    #[test]
    fn evicts_lowest_fee_when_full() {
        let alice = Keypair::from_secret_bytes(&[52u8; 32]);
        let bob = Keypair::from_secret_bytes(&[53u8; 32]);
        let mut mp = Mempool::with_limit(2);

        let cheap = tx(&alice, &bob, 1, 0, 10, "kilat");
        let cheap_hash = cheap.hash().unwrap();
        mp.add_tx(cheap, "kilat", 10).unwrap();
        let mid = tx(&alice, &bob, 5, 1, 10, "kilat");
        let mid_hash = mid.hash().unwrap();
        mp.add_tx(mid, "kilat", 10).unwrap();

        let rich = tx(&alice, &bob, 9, 2, 10, "kilat");
        let rich_hash = rich.hash().unwrap();
        mp.add_tx(rich, "kilat", 10).unwrap();

        assert_eq!(mp.len(), 2);
        assert!(mp.get(&cheap_hash).is_none());
        assert!(mp.get(&mid_hash).is_some());
        assert!(mp.get(&rich_hash).is_some());
    }

    #[test]
    fn time_locked_tx_survives_ttl_until_unlock() {
        let alice = Keypair::from_secret_bytes(&[56u8; 32]);
        let bob = Keypair::from_secret_bytes(&[57u8; 32]);
        let mut mp = Mempool::new();

        let locked = TxBuilder::new(&alice, "kilat", bob.address(), 1, 1, 0, 10)
            .with_unlock_time(100_000)
            .sign_ed25519(&alice)
            .unwrap();
        let hash = locked.hash().unwrap();

        // Creation timestamp is far past the 1h TTL, but the lock keeps it valid.
        mp.add_tx(locked, "kilat", 50_000).unwrap();
        assert!(mp.get(&hash).is_some());

        // A regular stale transaction is still rejected, so the bypass does not
        // weaken the anti-spam rule.
        let stale = tx(&alice, &bob, 1, 0, 10, "kilat");
        assert!(matches!(
            mp.add_tx(stale, "kilat", 50_000),
            Err(ChainError::TxTimestampOutOfRange { .. })
        ));

        mp.add_tx(
            TxBuilder::new(&alice, "kilat", bob.address(), 2, 1, 1, 50_000)
                .sign_ed25519(&alice)
                .unwrap(),
            "kilat",
            50_000,
        )
        .unwrap();
        assert_eq!(mp.len(), 2);
    }

    #[test]
    fn drain_sorts_by_fee_and_keeps_overflow() {
        let alice = Keypair::from_secret_bytes(&[54u8; 32]);
        let bob = Keypair::from_secret_bytes(&[55u8; 32]);
        let mut mp = Mempool::new();
        for (fee, nonce) in [(1u64, 0u64), (7, 1), (3, 2)] {
            mp.add_tx(tx(&alice, &bob, fee, nonce, 10, "kilat"), "kilat", 10)
                .unwrap();
        }
        let drained = mp.drain_sorted(2);
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].fee, 7);
        assert_eq!(drained[1].fee, 3);
        assert_eq!(mp.len(), 1);
    }
}
