//! Bounded, complete recent event coverage derived from committed receipts.

use crate::executor::ExecutionReceipt;
use crate::memory::check_buffer_headroom;
use crate::state::ContractEvent;
use serde_json::Value;
use std::collections::VecDeque;
use std::mem::size_of;
use std::sync::Arc;

const RECENT_EVENT_BLOCKS: u64 = 256;
const RECENT_EVENT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Default)]
pub(super) struct RecentEvents {
    blocks: VecDeque<Arc<EventBlock>>,
    start_height: Option<u64>,
    bytes: usize,
}

struct EventBlock {
    height: u64,
    events: Box<[ContractEvent]>,
    bytes: usize,
}

impl RecentEvents {
    /// The earliest block with complete cached coverage, including empty blocks.
    pub(super) fn start_height(&self) -> Option<u64> {
        self.start_height
    }

    pub(super) fn events(&self) -> impl Iterator<Item = &ContractEvent> {
        self.blocks
            .iter()
            .rev()
            .flat_map(|block| block.events.iter().rev())
    }

    pub(super) fn record(&mut self, height: u64, receipts: &[ExecutionReceipt]) {
        let events = receipts.iter().flat_map(|receipt| &receipt.events);
        let block_overhead = size_of::<EventBlock>() + size_of::<usize>() * 3;
        let Some((bytes, event_count)) =
            events
                .clone()
                .try_fold((block_overhead, 0usize), |(bytes, count), event| {
                    let bytes = bytes.saturating_add(event_bytes(event));
                    (bytes <= RECENT_EVENT_BYTES).then_some((bytes, count + 1))
                })
        else {
            // A missing block would invalidate coverage of the earlier suffix.
            // Preserve the complete history on disk for an explicit replay.
            *self = Self::default();
            return;
        };

        let mut floor = height
            .saturating_sub(RECENT_EVENT_BLOCKS - 1)
            .max(self.start_height.unwrap_or(height));
        let incoming_bytes = if event_count == 0 { 0 } else { bytes };
        while self.blocks.front().is_some_and(|block| {
            block.height < floor || self.bytes + incoming_bytes > RECENT_EVENT_BYTES
        }) {
            if let Some(block) = self.blocks.pop_front() {
                floor = floor.max(block.height.saturating_add(1));
                self.bytes -= block.bytes;
            }
        }
        self.start_height = Some(floor);
        if event_count == 0 {
            return;
        }

        let mut cached = Vec::new();
        if check_buffer_headroom(bytes).is_err() || cached.try_reserve_exact(event_count).is_err() {
            *self = Self::default();
            return;
        }
        cached.extend(events.cloned());
        self.blocks.push_back(Arc::new(EventBlock {
            height,
            events: cached.into_boxed_slice(),
            bytes,
        }));
        self.bytes += bytes;
    }
}

fn event_bytes(event: &ContractEvent) -> usize {
    size_of::<ContractEvent>()
        .saturating_add(event.contract_address.as_str().len())
        .saturating_add(event.event_name.len())
        .saturating_add(json_heap_bytes(&event.data))
}

/// Conservatively charge nested values before cloning them. Each map entry is
/// charged for node/spare capacity, including a sparse one-entry object.
pub(super) fn json_heap_bytes(value: &Value) -> usize {
    match value {
        Value::String(value) => value.capacity(),
        Value::Array(values) => values.iter().fold(
            size_of::<Value>().saturating_mul(values.capacity()),
            |bytes, value| bytes.saturating_add(json_heap_bytes(value)),
        ),
        Value::Object(fields) => {
            const MAP_ENTRY_BYTES: usize = size_of::<(String, Value)>() * 12 + 128;
            fields.iter().fold(0usize, |bytes, (name, value)| {
                bytes
                    .saturating_add(MAP_ENTRY_BYTES)
                    .saturating_add(name.capacity())
                    .saturating_add(json_heap_bytes(value))
            })
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Amount, TransactionId};

    fn receipt(height: u64, names: &[&str], payload: Value) -> ExecutionReceipt {
        let tx_id = TransactionId::from_bytes([height as u8; 32]);
        ExecutionReceipt {
            tx_id: tx_id.clone(),
            success: true,
            gas_used: 0,
            fee_charged: Amount::ZERO,
            gas_refund: Amount::ZERO,
            error: None,
            call_tree: Vec::new(),
            events: names
                .iter()
                .enumerate()
                .map(|(index, name)| ContractEvent {
                    contract_address: Address::from_pq_contract([3; 32]),
                    tx_id: tx_id.clone(),
                    event_name: (*name).to_owned(),
                    data: payload.clone(),
                    block_index: height,
                    timestamp_ms: height * 10_000,
                    event_index: index as u32,
                })
                .collect(),
        }
    }

    #[test]
    fn keeps_newest_first_order_and_counts_empty_blocks_toward_coverage() {
        let mut recent = RecentEvents::default();
        assert_eq!(recent.start_height(), None);
        recent.record(1, &[receipt(1, &["first", "second"], Value::Null)]);
        recent.record(2, &[]);
        recent.record(3, &[receipt(3, &["third"], Value::Null)]);
        assert_eq!(
            recent
                .events()
                .map(|event| event.event_name.as_str())
                .collect::<Vec<_>>(),
            ["third", "second", "first"],
        );

        let pinned = recent.clone();
        for height in 4..=RECENT_EVENT_BLOCKS + 2 {
            recent.record(height, &[]);
        }
        assert_eq!(recent.start_height(), Some(3));
        assert_eq!(recent.events().next().unwrap().event_name, "third");
        assert_eq!(pinned.start_height(), Some(1));
        assert_eq!(pinned.events().count(), 3);
    }

    #[test]
    fn byte_eviction_and_oversized_blocks_never_report_incomplete_coverage() {
        let mut recent = RecentEvents::default();
        let payload = Value::String("x".repeat(RECENT_EVENT_BYTES / 2));
        recent.record(1, &[receipt(1, &["first"], payload.clone())]);
        recent.record(2, &[]);
        recent.record(3, &[receipt(3, &["third"], payload)]);
        assert_eq!(recent.start_height(), Some(2));
        assert_eq!(recent.events().count(), 1);

        let mut oversized = receipt(4, &["too big"], Value::Null);
        oversized.events[0].data = Value::String("x".repeat(RECENT_EVENT_BYTES));
        recent.record(4, &[oversized]);
        assert_eq!(recent.start_height(), None);
        assert_eq!(recent.events().count(), 0);

        recent.record(5, &[]);
        assert_eq!(recent.start_height(), Some(5));
    }
}
