use crate::error::{NodeError, Result};
use crate::transaction::Transaction;
use crate::types::TransactionId;
use std::collections::{BTreeMap, BTreeSet};

/// Deterministic mempool with input and delegated-capability reservation.
#[derive(Clone, Debug, Default)]
pub struct Mempool {
    transactions: BTreeMap<TransactionId, PendingEntry>,
    reserved_inputs: BTreeSet<(TransactionId, u32)>,
    reserved_capability_sequences: BTreeSet<(TransactionId, u64)>,
    total_bytes: u64,
}

#[derive(Clone, Debug)]
struct PendingEntry {
    transaction: Transaction,
    admitted_at_ms: u64,
    serialized_bytes: u64,
}

impl Mempool {
    /// Create an empty mempool.
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit a transaction if its id, inputs, and delegated sequence are unreserved.
    pub fn insert(
        &mut self,
        tx: Transaction,
        admitted_at_ms: u64,
        max_count: usize,
        max_bytes: u64,
    ) -> Result<()> {
        if self.transactions.contains_key(&tx.id) {
            return Err(NodeError::Mempool("transaction already pending".to_owned()));
        }
        let capability_sequence = capability_sequence(&tx);
        if capability_sequence
            .as_ref()
            .is_some_and(|key| self.reserved_capability_sequences.contains(key))
        {
            return Err(NodeError::Mempool(
                "capability sequence already reserved".to_owned(),
            ));
        }
        if self.transactions.len() >= max_count {
            return Err(NodeError::Mempool(
                "mempool transaction limit reached".to_owned(),
            ));
        }
        let tx_bytes = u64::try_from(crate::json_size::serialized_len(&tx)?)
            .map_err(|_| NodeError::Mempool("transaction size overflow".to_owned()))?;
        if self.total_bytes.saturating_add(tx_bytes) > max_bytes {
            return Err(NodeError::Mempool("mempool byte limit reached".to_owned()));
        }
        for input in &tx.inputs {
            let key = (input.tx_id.clone(), input.output_index);
            if self.reserved_inputs.contains(&key) {
                return Err(NodeError::Mempool("input already reserved".to_owned()));
            }
        }
        for input in &tx.inputs {
            self.reserved_inputs
                .insert((input.tx_id.clone(), input.output_index));
        }
        if let Some(key) = capability_sequence {
            self.reserved_capability_sequences.insert(key);
        }
        self.total_bytes = self.total_bytes.saturating_add(tx_bytes);
        self.transactions.insert(
            tx.id.clone(),
            PendingEntry {
                transaction: tx,
                admitted_at_ms,
                serialized_bytes: tx_bytes,
            },
        );
        Ok(())
    }

    /// Remove a transaction.
    pub fn remove(&mut self, tx_id: &TransactionId) -> Option<Transaction> {
        let entry = self.transactions.remove(tx_id)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.serialized_bytes);
        let tx = entry.transaction;
        for input in &tx.inputs {
            self.reserved_inputs
                .remove(&(input.tx_id.clone(), input.output_index));
        }
        if let Some(key) = capability_sequence(&tx) {
            self.reserved_capability_sequences.remove(&key);
        }
        Some(tx)
    }

    /// Remove transactions whose input or delegated sequence was consumed by a block.
    pub fn remove_conflicts(
        &mut self,
        spent: &BTreeSet<(TransactionId, u32)>,
        consumed_capability_sequences: &BTreeSet<(TransactionId, u64)>,
    ) {
        let conflicts = self
            .transactions
            .values()
            .map(|entry| &entry.transaction)
            .filter(|tx| {
                tx.inputs
                    .iter()
                    .any(|input| spent.contains(&(input.tx_id.clone(), input.output_index)))
                    || capability_sequence(tx)
                        .is_some_and(|key| consumed_capability_sequences.contains(&key))
            })
            .map(|tx| tx.id.clone())
            .collect::<Vec<_>>();
        for tx_id in conflicts {
            self.remove(&tx_id);
        }
    }

    /// Evict expired or over-age entries and release their reservations.
    pub fn evict_expired(&mut self, now_ms: u64, max_age_ms: u64, next_height: u64) {
        let expired = self
            .transactions
            .values()
            .filter(|entry| {
                entry
                    .transaction
                    .expiry_height
                    .is_some_and(|height| next_height > height)
                    || now_ms.saturating_sub(entry.admitted_at_ms) > max_age_ms
            })
            .map(|entry| entry.transaction.id.clone())
            .collect::<Vec<_>>();
        for tx_id in expired {
            self.remove(&tx_id);
        }
    }

    /// Return pending transactions in deterministic client-time order.
    pub fn pending(&self) -> Vec<Transaction> {
        self.pending_page(0, usize::MAX).0
    }

    /// Return a bounded page in deterministic client-time order and the total count.
    pub fn pending_page(&self, offset: usize, limit: usize) -> (Vec<Transaction>, usize) {
        let total = self.transactions.len();
        let page = self
            .pending_refs()
            .into_iter()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect();
        (page, total)
    }

    /// Borrow pending transactions in deterministic client-time order.
    pub(crate) fn pending_refs(&self) -> Vec<&Transaction> {
        ordered_pending(self.transactions.values().map(|entry| &entry.transaction))
    }

    /// Borrow pending transactions and their admission-counted sizes in client-time order.
    pub(crate) fn pending_refs_with_sizes(&self) -> Vec<(&Transaction, u64)> {
        let mut entries = self
            .transactions
            .values()
            .map(|entry| (&entry.transaction, entry.serialized_bytes))
            .collect::<Vec<_>>();
        entries.sort_by(|left, right| {
            left.0
                .timestamp_ms
                .cmp(&right.0.timestamp_ms)
                .then_with(|| left.0.id.cmp(&right.0.id))
        });
        entries
    }

    /// Borrow distinct matching transactions in deterministic client-time order.
    pub(crate) fn pending_refs_by_ids(&self, tx_ids: &[TransactionId]) -> Vec<&Transaction> {
        let requested = tx_ids.iter().collect::<BTreeSet<_>>();
        ordered_pending(
            requested
                .into_iter()
                .filter_map(|tx_id| self.transactions.get(tx_id))
                .map(|entry| &entry.transaction),
        )
    }

    /// Return a bounded transaction-id ordered page and the total count.
    pub fn pending_page_by_id(&self, offset: usize, limit: usize) -> (Vec<Transaction>, usize) {
        let total = self.transactions.len();
        let page = self
            .transactions
            .values()
            .skip(offset)
            .take(limit)
            .map(|entry| entry.transaction.clone())
            .collect();
        (page, total)
    }

    /// Return pending ids.
    pub fn pending_ids(&self) -> Vec<TransactionId> {
        self.transactions.keys().cloned().collect()
    }

    /// Return a bounded lexicographically ordered id page and the total count.
    pub fn pending_ids_page(&self, offset: usize, limit: usize) -> (Vec<TransactionId>, usize) {
        let total = self.transactions.len();
        let page = self
            .transactions
            .keys()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect();
        (page, total)
    }

    /// Current pending count.
    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    /// Clear all pending state.
    pub fn clear(&mut self) {
        self.transactions.clear();
        self.reserved_inputs.clear();
        self.reserved_capability_sequences.clear();
        self.total_bytes = 0;
    }
}

fn ordered_pending<'a>(
    transactions: impl IntoIterator<Item = &'a Transaction>,
) -> Vec<&'a Transaction> {
    let mut pending = transactions.into_iter().collect::<Vec<_>>();
    pending.sort_by(|left, right| {
        left.timestamp_ms
            .cmp(&right.timestamp_ms)
            .then_with(|| left.id.cmp(&right.id))
    });
    pending
}

fn capability_sequence(tx: &Transaction) -> Option<(TransactionId, u64)> {
    tx.capability_authorization()
        .map(|authorization| (authorization.capability_id.clone(), authorization.sequence))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{
        CapabilityAuthorization, FilePayload, TransactionPayload, TransactionType, TxInput,
        TxOutput,
    };
    use crate::types::{Address, Amount, ChainId};

    fn id(digit: char) -> TransactionId {
        TransactionId::parse(digit.to_string().repeat(64)).unwrap()
    }

    fn address(digit: u8) -> Address {
        Address::parse(format!("0x{digit:040x}")).unwrap()
    }

    fn transaction(
        tx_id: char,
        input_id: char,
        timestamp_ms: u64,
        expiry_height: Option<u64>,
    ) -> Transaction {
        Transaction {
            id: id(tx_id),
            chain_id: ChainId::parse("mempool-test").unwrap(),
            tx_type: TransactionType::Transfer,
            inputs: vec![TxInput {
                tx_id: id(input_id),
                output_index: 0,
                address: address(1),
                signature: "sig".to_owned(),
            }],
            outputs: vec![TxOutput {
                address: address(2),
                amount_satoshis: Amount::from_satoshis(1),
            }],
            payload: TransactionPayload::Transfer,
            timestamp_ms,
            expiry_height,
            gas_limit: None,
        }
    }

    fn delegated_transaction(
        tx_id: char,
        capability_id: char,
        sequence: u64,
        timestamp_ms: u64,
        expiry_height: Option<u64>,
    ) -> Transaction {
        Transaction {
            id: id(tx_id),
            chain_id: ChainId::parse("mempool-test").unwrap(),
            tx_type: TransactionType::File,
            inputs: Vec::new(),
            outputs: Vec::new(),
            payload: TransactionPayload::File(FilePayload {
                cid: format!("cid-{tx_id}"),
                size: 1,
                storage: "inline".to_owned(),
                filename: None,
                mime_type: None,
                authorization: Some(CapabilityAuthorization {
                    capability_id: id(capability_id),
                    sequence,
                    signature: "signature".to_owned(),
                }),
            }),
            timestamp_ms,
            expiry_height,
            gas_limit: None,
        }
    }

    #[test]
    fn enforces_exact_count_and_byte_boundaries_without_leaking_capacity() {
        let first = transaction('1', 'a', 1, None);
        let second = transaction('2', 'b', 2, None);
        let first_bytes = serde_json::to_vec(&first).unwrap().len() as u64;

        let mut count_bounded = Mempool::new();
        count_bounded
            .insert(first.clone(), 10, 1, u64::MAX)
            .unwrap();
        let error = count_bounded
            .insert(second.clone(), 11, 1, u64::MAX)
            .unwrap_err();
        assert!(error.to_string().contains("transaction limit"));
        assert_eq!(count_bounded.pending_ids(), vec![first.id.clone()]);

        let mut byte_bounded = Mempool::new();
        byte_bounded
            .insert(first.clone(), 10, 2, first_bytes)
            .unwrap();
        let error = byte_bounded
            .insert(second.clone(), 11, 2, first_bytes)
            .unwrap_err();
        assert!(error.to_string().contains("byte limit"));
        assert_eq!(byte_bounded.pending_ids(), vec![first.id.clone()]);

        byte_bounded.remove(&first.id).unwrap();
        byte_bounded
            .insert(second.clone(), 12, 2, first_bytes)
            .unwrap();
        assert_eq!(byte_bounded.pending_ids(), vec![second.id]);
    }

    #[test]
    fn duplicate_and_input_reservations_are_released_on_remove_and_clear() {
        let first = transaction('1', 'a', 1, None);
        let conflict = transaction('2', 'a', 2, None);
        let mut pool = Mempool::new();
        pool.insert(first.clone(), 1, 10, u64::MAX).unwrap();

        let duplicate = pool.insert(first.clone(), 2, 10, u64::MAX).unwrap_err();
        assert!(duplicate.to_string().contains("already pending"));
        let reserved = pool.insert(conflict.clone(), 2, 10, u64::MAX).unwrap_err();
        assert!(reserved.to_string().contains("input already reserved"));

        pool.remove(&first.id).unwrap();
        pool.insert(conflict.clone(), 3, 10, u64::MAX).unwrap();
        pool.clear();
        assert!(pool.is_empty());
        pool.insert(first, 4, 10, u64::MAX).unwrap();
    }

    #[test]
    fn capability_sequence_reservations_reject_conflicts_and_release_on_all_removals() {
        let first = delegated_transaction('1', 'a', 7, 1, None);
        let conflict = delegated_transaction('2', 'a', 7, 2, Some(5));
        let next_sequence = delegated_transaction('3', 'a', 8, 3, None);
        let other_capability = delegated_transaction('4', 'b', 7, 4, None);
        let mut pool = Mempool::new();

        pool.insert(first.clone(), 1, 10, u64::MAX).unwrap();
        let error = pool.insert(conflict.clone(), 2, 10, u64::MAX).unwrap_err();
        assert_eq!(
            error.to_string(),
            "mempool rejection: capability sequence already reserved"
        );
        pool.insert(next_sequence.clone(), 2, 10, u64::MAX).unwrap();
        pool.insert(other_capability, 2, 10, u64::MAX).unwrap();

        pool.remove(&first.id).unwrap();
        pool.insert(conflict.clone(), 3, 10, u64::MAX).unwrap();
        pool.evict_expired(3, u64::MAX, 6);
        pool.insert(first.clone(), 4, 10, u64::MAX).unwrap();

        let consumed = BTreeSet::from([(id('a'), 7)]);
        pool.remove_conflicts(&BTreeSet::new(), &consumed);
        assert_eq!(pool.pending_ids(), vec![next_sequence.id.clone(), id('4')]);
        pool.insert(conflict, 5, 10, u64::MAX).unwrap();

        pool.clear();
        pool.insert(first, 6, 10, u64::MAX).unwrap();
    }

    #[test]
    fn eviction_honors_inclusive_age_and_height_boundaries() {
        let age_boundary = transaction('1', 'a', 1, None);
        let age_expired = transaction('2', 'b', 2, None);
        let height_boundary = transaction('3', 'c', 3, Some(5));
        let height_expired = transaction('4', 'd', 4, Some(4));
        let mut pool = Mempool::new();
        pool.insert(age_boundary.clone(), 100, 10, u64::MAX)
            .unwrap();
        pool.insert(age_expired.clone(), 99, 10, u64::MAX).unwrap();
        pool.insert(height_boundary.clone(), 1_100, 10, u64::MAX)
            .unwrap();
        pool.insert(height_expired.clone(), 1_100, 10, u64::MAX)
            .unwrap();

        pool.evict_expired(1_100, 1_000, 5);
        assert_eq!(
            pool.pending_ids(),
            vec![age_boundary.id.clone(), height_boundary.id.clone()]
        );

        let reused_age_input = transaction('5', 'b', 5, None);
        let reused_height_input = transaction('6', 'd', 6, None);
        pool.insert(reused_age_input, 1_100, 10, u64::MAX).unwrap();
        pool.insert(reused_height_input, 1_100, 10, u64::MAX)
            .unwrap();
        assert_eq!(pool.len(), 4);
    }

    #[test]
    fn borrowed_pending_selection_preserves_order_and_distinct_id_matches() {
        let mut pool = Mempool::new();
        pool.transactions = (0..640)
            .map(|index| {
                let mut tx = transaction('0', '0', (639 - index) / 3, None);
                tx.id = TransactionId::parse(format!("{index:064x}")).unwrap();
                (
                    tx.id.clone(),
                    PendingEntry {
                        serialized_bytes: crate::json_size::serialized_len(&tx).unwrap() as u64,
                        transaction: tx,
                        admitted_at_ms: 0,
                    },
                )
            })
            .collect();

        let pending = pool.pending_refs();
        assert_eq!(pending.len(), 640);
        assert!(pending.windows(2).all(|pair| {
            (pair[0].timestamp_ms, &pair[0].id) < (pair[1].timestamp_ms, &pair[1].id)
        }));
        assert!(
            pending.iter().all(|tx| {
                std::ptr::eq(*tx, &pool.transactions.get(&tx.id).unwrap().transaction)
            })
        );
        assert_eq!(
            pool.pending(),
            pending.into_iter().cloned().collect::<Vec<_>>()
        );

        let tx_id = |index| TransactionId::parse(format!("{index:064x}")).unwrap();
        for indices in [
            vec![638, 1, 637, 638, 900, 2],
            vec![2, 900, 638, 637, 1, 638],
        ] {
            let ids = indices.into_iter().map(tx_id).collect::<Vec<_>>();
            let selected = pool.pending_refs_by_ids(&ids);
            assert_eq!(
                selected.iter().map(|tx| tx.id.clone()).collect::<Vec<_>>(),
                [637, 638, 1, 2].map(tx_id)
            );
            assert!(selected.iter().all(|tx| {
                std::ptr::eq(*tx, &pool.transactions.get(&tx.id).unwrap().transaction)
            }));
            let requested = ids.iter().collect::<BTreeSet<_>>();
            let previous = pool
                .pending()
                .into_iter()
                .filter(|tx| requested.contains(&tx.id))
                .collect::<Vec<_>>();
            assert_eq!(previous, selected.into_iter().cloned().collect::<Vec<_>>());
        }
        assert!(pool.pending_refs_by_ids(&[]).is_empty());
        assert!(
            pool.pending_refs_by_ids(&[tx_id(900), tx_id(901)])
                .is_empty()
        );
        assert_eq!(pool.pending_refs_by_ids(&[tx_id(1), tx_id(1)]).len(), 1);
        assert!(Mempool::new().pending_refs().is_empty());
    }

    #[test]
    fn large_payload_capacity_is_reclaimed_by_each_removal_path() {
        let mut first = transaction('1', 'a', 1, Some(5));
        first.tx_type = TransactionType::File;
        first.payload = TransactionPayload::File(FilePayload {
            cid: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned(),
            size: 0,
            storage: "helia".to_owned(),
            filename: Some("🦀\"\\\n".repeat(16_384)),
            mime_type: None,
            authorization: None,
        });
        let second = transaction('2', 'b', 2, None);
        let mut replacement = first.clone();
        replacement.id = id('3');
        replacement.inputs[0].tx_id = id('c');
        let max_bytes = (serde_json::to_vec(&first).unwrap().len()
            + serde_json::to_vec(&second).unwrap().len()) as u64;

        for removal in ["remove", "conflict", "expiry", "age"] {
            let mut pool = Mempool::new();
            pool.insert(first.clone(), 1, 3, max_bytes).unwrap();
            pool.insert(second.clone(), 10, 3, max_bytes).unwrap();
            assert!(pool.insert(replacement.clone(), 10, 3, max_bytes).is_err());
            match removal {
                "remove" => assert_eq!(pool.remove(&first.id), Some(first.clone())),
                "conflict" => {
                    pool.remove_conflicts(&BTreeSet::from([(id('a'), 0)]), &BTreeSet::new())
                }
                "expiry" => pool.evict_expired(10, u64::MAX, 6),
                "age" => pool.evict_expired(10, 8, 5),
                _ => unreachable!(),
            }
            assert_eq!(pool.pending_ids(), vec![second.id.clone()], "{removal}");
            pool.insert(replacement.clone(), 10, 3, max_bytes).unwrap();
            assert_eq!(pool.len(), 2, "{removal}");
            assert!(pool.insert(first.clone(), 10, 3, max_bytes).is_err());
            pool.clear();
            pool.insert(first.clone(), 1, 3, max_bytes).unwrap();
            pool.insert(second.clone(), 10, 3, max_bytes).unwrap();
        }
    }

    #[test]
    fn pending_order_is_timestamp_then_transaction_id() {
        let early = transaction('c', 'c', 5, None);
        let same_time_a = transaction('a', 'a', 10, None);
        let same_time_b = transaction('b', 'b', 10, None);
        let mut pool = Mempool::new();
        pool.insert(same_time_b.clone(), 1, 10, u64::MAX).unwrap();
        pool.insert(early.clone(), 1, 10, u64::MAX).unwrap();
        pool.insert(same_time_a.clone(), 1, 10, u64::MAX).unwrap();

        assert_eq!(
            pool.pending()
                .into_iter()
                .map(|tx| tx.id)
                .collect::<Vec<_>>(),
            vec![
                early.id.clone(),
                same_time_a.id.clone(),
                same_time_b.id.clone()
            ]
        );
        assert_eq!(pool.pending_ids(), vec![id('a'), id('b'), id('c')]);
        let sized = pool.pending_refs_with_sizes();
        assert_eq!(
            sized
                .iter()
                .map(|(tx, _)| tx.id.clone())
                .collect::<Vec<_>>(),
            vec![
                early.id.clone(),
                same_time_a.id.clone(),
                same_time_b.id.clone()
            ]
        );
        for (tx, bytes) in sized {
            assert_eq!(bytes, serde_json::to_vec(tx).unwrap().len() as u64);
        }

        let (page, total) = pool.pending_page(1, 1);
        assert_eq!(total, 3);
        assert_eq!(
            page.into_iter().map(|tx| tx.id).collect::<Vec<_>>(),
            vec![same_time_a.id]
        );
        let (id_page, total) = pool.pending_ids_page(1, 1);
        assert_eq!(total, 3);
        assert_eq!(id_page, vec![id('b')]);
        let (transaction_page, total) = pool.pending_page_by_id(1, 1);
        assert_eq!(total, 3);
        assert_eq!(
            transaction_page
                .into_iter()
                .map(|tx| tx.id)
                .collect::<Vec<_>>(),
            vec![id('b')]
        );
    }
}
