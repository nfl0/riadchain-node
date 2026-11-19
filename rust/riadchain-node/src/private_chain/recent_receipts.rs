//! Bounded retention of committed execution results for block RPC reads.

use super::recent_events::json_heap_bytes;
use crate::executor::ExecutionReceipt;
use crate::state::ContractEvent;
use crate::vm::ContractCallTrace;
use std::collections::VecDeque;
use std::mem::size_of;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub(super) struct ReceiptCacheLimits {
    pub(super) blocks: NonZeroU64,
    pub(super) bytes: NonZeroUsize,
}

impl Default for ReceiptCacheLimits {
    fn default() -> Self {
        Self {
            blocks: NonZeroU64::new(10_000).unwrap(),
            bytes: NonZeroUsize::new(128 * 1024 * 1024).unwrap(),
        }
    }
}

pub(super) struct RecentReceipts {
    blocks: VecDeque<ReceiptBlock>,
    bytes: usize,
    limits: ReceiptCacheLimits,
}

struct ReceiptBlock {
    height: u64,
    receipts: Arc<[ExecutionReceipt]>,
    bytes: usize,
}

impl RecentReceipts {
    pub(super) fn new(limits: ReceiptCacheLimits) -> Self {
        Self {
            blocks: VecDeque::new(),
            bytes: 0,
            limits,
        }
    }

    pub(super) fn limits(&self) -> ReceiptCacheLimits {
        self.limits
    }

    pub(super) fn get(&self, height: u64) -> Option<Arc<[ExecutionReceipt]>> {
        let index = self
            .blocks
            .binary_search_by_key(&height, |block| block.height)
            .ok()?;
        Some(self.blocks[index].receipts.clone())
    }

    /// Record committed heights in ascending order. A block larger than the
    /// byte budget leaves a gap without displacing other eligible blocks.
    pub(super) fn record(&mut self, height: u64, receipts: Arc<[ExecutionReceipt]>) {
        let floor = height.saturating_sub(self.limits.blocks.get() - 1);
        while self
            .blocks
            .front()
            .is_some_and(|block| block.height < floor)
        {
            self.evict_oldest();
        }
        let budget = self.limits.bytes.get();
        let overhead = size_of::<ReceiptBlock>() + 2 * size_of::<usize>();
        let bytes = receipts.iter().try_fold(overhead, |bytes, receipt| {
            let bytes = bytes.saturating_add(receipt_bytes(receipt));
            (bytes <= budget).then_some(bytes)
        });
        let Some(bytes) = bytes.filter(|bytes| *bytes <= budget) else {
            return;
        };
        while self.bytes > budget - bytes {
            self.evict_oldest();
        }
        self.blocks.push_back(ReceiptBlock {
            height,
            receipts,
            bytes,
        });
        self.bytes += bytes;
    }

    fn evict_oldest(&mut self) {
        let oldest = self.blocks.pop_front().expect("cache has an oldest block");
        self.bytes -= oldest.bytes;
    }
}

fn receipt_bytes(receipt: &ExecutionReceipt) -> usize {
    let mut bytes = size_of::<ExecutionReceipt>()
        .saturating_add(receipt.error.as_ref().map_or(0, String::capacity))
        .saturating_add(size_of::<ContractEvent>().saturating_mul(receipt.events.capacity()))
        .saturating_add(
            size_of::<ContractCallTrace>().saturating_mul(receipt.call_tree.capacity()),
        );
    for event in &receipt.events {
        bytes = bytes
            .saturating_add(event.contract_address.as_str().len())
            .saturating_add(event.event_name.capacity())
            .saturating_add(json_heap_bytes(&event.data));
    }
    for call in &receipt.call_tree {
        bytes = bytes
            .saturating_add(call.caller.as_str().len())
            .saturating_add(call.callee.as_str().len())
            .saturating_add(call.method.capacity())
            .saturating_add(call.error.as_ref().map_or(0, String::capacity));
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Amount, TransactionId};
    use serde_json::Value;

    fn receipts(payload: Value) -> Arc<[ExecutionReceipt]> {
        let tx_id = TransactionId::from_bytes([2; 32]);
        vec![ExecutionReceipt {
            tx_id: tx_id.clone(),
            success: true,
            gas_used: 0,
            fee_charged: Amount::ZERO,
            gas_refund: Amount::ZERO,
            error: None,
            call_tree: Vec::new(),
            events: vec![ContractEvent {
                contract_address: Address::from_pq_contract([3; 32]),
                tx_id,
                event_name: "recorded".to_owned(),
                data: Value::Array(vec![payload]),
                block_index: 1,
                timestamp_ms: 100,
                event_index: 0,
            }],
        }]
        .into()
    }

    #[test]
    fn shares_receipts_and_expires_by_height_including_empty_blocks() {
        let mut recent = RecentReceipts::new(ReceiptCacheLimits {
            blocks: NonZeroU64::new(3).unwrap(),
            ..ReceiptCacheLimits::default()
        });
        let executed = receipts(Value::Null);
        recent.record(1, executed.clone());
        assert!(Arc::ptr_eq(&recent.get(1).unwrap(), &executed));
        recent.record(3, Arc::from([]));
        assert!(recent.get(1).is_some());
        recent.record(4, Arc::from([]));
        assert!(recent.get(1).is_none());
        assert!(recent.get(3).unwrap().is_empty());
    }

    #[test]
    fn bounds_nested_payloads_and_preserves_other_blocks_when_one_is_oversized() {
        let budget = 16 * 1024;
        let mut recent = RecentReceipts::new(ReceiptCacheLimits {
            bytes: NonZeroUsize::new(budget).unwrap(),
            ..ReceiptCacheLimits::default()
        });
        let payload = Value::String("x".repeat(budget / 2));
        recent.record(1, receipts(payload.clone()));
        recent.record(2, receipts(payload));
        assert!(recent.get(1).is_none());
        assert!(recent.get(2).is_some());

        let oversized = Value::String("x".repeat(budget));
        recent.record(3, receipts(oversized));
        assert!(recent.get(2).is_some());
        assert!(recent.get(3).is_none());
    }
}
