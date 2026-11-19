//! Explicit mappings between generated RPC messages and consensus domain types.

use crate::block::{Block, BlockHeader, FileAvailability, SuccessionProof};
use crate::error::{NodeError, Result};
use crate::executor::{BlockReceipt, ExecutionReceipt};
use crate::pb;
#[cfg(not(target_arch = "wasm32"))]
use crate::state::DeviceCapability;
use crate::state::{ContractEvent, FileRecord};
use crate::transaction::{
    Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
    transaction_payload_from_wire_value,
};
use crate::types::{Address, BlockHash, ChainId, TransactionId};
use prost::Message;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn capability_to_proto(capability: &DeviceCapability) -> pb::DeviceCapability {
    pb::DeviceCapability {
        capability_id: capability.capability_id.to_string(),
        owner: capability.owner.to_string(),
        delegate: capability.delegate.to_string(),
        contract_address: capability.contract_address.to_string(),
        methods: capability.methods.clone(),
        expires_at_height: capability.expires_at_height,
        max_gas_per_call: capability.max_gas_per_call,
        max_calls_per_block: capability.max_calls_per_block,
        delegate_as_actor: capability.delegate_as_actor,
        fee_balance: capability.fee_balance_satoshis.to_string(),
        storage_remaining_bytes: capability.storage_remaining_bytes,
        next_sequence: capability.next_sequence,
        last_used_height: capability.last_used_height,
        calls_at_last_height: capability.calls_at_last_height,
        revoked: capability.revoked,
    }
}

/// Validate and decode a generated transaction into its consensus representation.
pub fn transaction_from_proto(tx: &pb::Transaction) -> Result<Transaction> {
    let tx_type = match pb::transaction::Type::try_from(tx.r#type) {
        Ok(pb::transaction::Type::File) => TransactionType::File,
        Ok(pb::transaction::Type::Contract) => TransactionType::Contract,
        Ok(pb::transaction::Type::Transfer) => TransactionType::Transfer,
        Ok(pb::transaction::Type::Coinbase) => TransactionType::Coinbase,
        Err(_) => return Err(NodeError::invalid("transaction.type", "unknown enum value")),
    };
    let payload_bytes: &[u8] = if tx.payload_json.is_empty() {
        b"null"
    } else {
        &tx.payload_json
    };
    let payload = match tx_type {
        TransactionType::Transfer | TransactionType::Coinbase => {
            // These types have no payload. Decode null directly rather than
            // allocating an arbitrary JSON tree which would then be discarded.
            serde_json::from_slice::<()>(payload_bytes)?;
            if tx_type == TransactionType::Transfer {
                TransactionPayload::Transfer
            } else {
                TransactionPayload::Coinbase
            }
        }
        TransactionType::File | TransactionType::Contract => {
            crate::wire_admission::check_payload_json(payload_bytes)?;
            transaction_payload_from_wire_value(tx_type, serde_json::from_slice(payload_bytes)?)?
        }
    };
    Ok(Transaction {
        id: TransactionId::parse(&tx.id)?,
        chain_id: ChainId::parse(&tx.chain_id)?,
        tx_type,
        inputs: tx
            .inputs
            .iter()
            .map(|input| {
                Ok(TxInput {
                    tx_id: TransactionId::parse(&input.tx_id)?,
                    output_index: input.output_index,
                    address: Address::parse(&input.address)?,
                    signature: input.signature.clone(),
                })
            })
            .collect::<Result<_>>()?,
        outputs: tx
            .outputs
            .iter()
            .map(TxOutput::try_from)
            .collect::<Result<_>>()?,
        payload,
        // Existing int64 schema fields carry the domain's unsigned bit pattern.
        timestamp_ms: tx.timestamp as u64,
        expiry_height: tx.expiry_height.map(|height| height as u64),
        gas_limit: tx.gas_limit.map(|gas| gas as u64),
    })
}

/// Encode a validated consensus transaction as a generated message.
pub fn transaction_to_proto(tx: &Transaction) -> pb::Transaction {
    pb::Transaction {
        id: tx.id.to_string(),
        chain_id: tx.chain_id.to_string(),
        r#type: match tx.tx_type {
            TransactionType::File => pb::transaction::Type::File as i32,
            TransactionType::Contract => pb::transaction::Type::Contract as i32,
            TransactionType::Transfer => pb::transaction::Type::Transfer as i32,
            TransactionType::Coinbase => pb::transaction::Type::Coinbase as i32,
        },
        inputs: tx
            .inputs
            .iter()
            .map(|input| pb::TxInput {
                tx_id: input.tx_id.to_string(),
                output_index: input.output_index,
                address: input.address.to_string(),
                signature: input.signature.clone(),
            })
            .collect(),
        outputs: tx.outputs.iter().map(pb::TxOutput::from).collect(),
        payload_json: serde_json::to_vec(
            &crate::canonical::transaction_payload_to_ts_json(&tx.payload)
                .expect("typed transaction payload is JSON serializable"),
        )
        .expect("JSON transaction payload is serializable"),
        timestamp: tx.timestamp_ms as i64,
        expiry_height: tx.expiry_height.map(|height| height as i64),
        gas_limit: tx.gas_limit.map(|gas| gas as i64),
    }
}

impl TryFrom<pb::Transaction> for Transaction {
    type Error = NodeError;
    fn try_from(tx: pb::Transaction) -> Result<Self> {
        transaction_from_proto(&tx)
    }
}
impl From<&Transaction> for pb::Transaction {
    fn from(tx: &Transaction) -> Self {
        transaction_to_proto(tx)
    }
}
impl TryFrom<&pb::TxOutput> for TxOutput {
    type Error = NodeError;
    fn try_from(output: &pb::TxOutput) -> Result<Self> {
        Ok(Self {
            address: Address::parse(&output.address)?,
            amount_satoshis: output.amount_satoshis.parse()?,
        })
    }
}
impl From<&TxOutput> for pb::TxOutput {
    fn from(output: &TxOutput) -> Self {
        Self {
            address: output.address.to_string(),
            amount_satoshis: output.amount_satoshis.to_string(),
        }
    }
}

/// Validate and decode a generated canonical block.
pub fn block_from_proto(block: &pb::Block) -> Result<Block> {
    Ok(Block {
        index: block.index as u64,
        protocol_version: block.protocol_version,
        chain_id: ChainId::parse(&block.chain_id)?,
        timestamp_ms: block.timestamp as u64,
        transactions: block
            .transactions
            .iter()
            .map(transaction_from_proto)
            .collect::<Result<_>>()?,
        file_availability: block
            .file_availability
            .iter()
            .map(|file| {
                Ok(FileAvailability {
                    tx_id: TransactionId::parse(&file.tx_id)?,
                    cid: file.cid.clone(),
                    size: file.size,
                })
            })
            .collect::<Result<_>>()?,
        previous_hash: BlockHash::parse(&block.previous_hash)?,
        state_hash: BlockHash::parse(&block.state_hash)?,
        hash: BlockHash::parse(&block.hash)?,
        validator_public_key: block.validator_public_key.clone(),
        validator_address: Address::parse(&block.validator_address)?,
        validator_signature: block.validator_signature.clone(),
        is_succession: block.is_succession,
        succession_proof: block
            .succession_proof
            .as_ref()
            .map(|proof| {
                Ok::<_, NodeError>(SuccessionProof {
                    tx_id: TransactionId::parse(&proof.tx_id)?,
                    output_index: proof.output_index,
                    amount: proof.amount.parse()?,
                })
            })
            .transpose()?,
    })
}

/// Encode a canonical block as its generated message.
pub fn block_to_proto(block: &Block) -> pb::Block {
    pb::Block {
        index: block.index as i64,
        protocol_version: block.protocol_version,
        chain_id: block.chain_id.to_string(),
        timestamp: block.timestamp_ms as i64,
        transactions: block
            .transactions
            .iter()
            .map(transaction_to_proto)
            .collect(),
        file_availability: block
            .file_availability
            .iter()
            .map(|file| pb::FileAvailability {
                tx_id: file.tx_id.to_string(),
                cid: file.cid.clone(),
                size: file.size,
            })
            .collect(),
        previous_hash: block.previous_hash.to_string(),
        state_hash: block.state_hash.to_string(),
        hash: block.hash.to_string(),
        validator_public_key: block.validator_public_key.clone(),
        validator_address: block.validator_address.to_string(),
        validator_signature: block.validator_signature.clone(),
        is_succession: block.is_succession,
        succession_proof: block
            .succession_proof
            .as_ref()
            .map(|proof| pb::SuccessionProof {
                tx_id: proof.tx_id.to_string(),
                output_index: proof.output_index,
                amount: proof.amount.to_string(),
            }),
    }
}
impl TryFrom<pb::Block> for Block {
    type Error = NodeError;
    fn try_from(block: pb::Block) -> Result<Self> {
        block_from_proto(&block)
    }
}
impl From<&Block> for pb::Block {
    fn from(block: &Block) -> Self {
        block_to_proto(block)
    }
}

/// Encode one block header without loading the complete canonical block.
pub fn header_to_proto(header: &BlockHeader) -> pb::BlockHeader {
    pb::BlockHeader {
        index: header.index as i64,
        protocol_version: header.protocol_version,
        chain_id: header.chain_id.to_string(),
        hash: header.hash.to_string(),
        previous_hash: header.previous_hash.to_string(),
        state_hash: header.state_hash.to_string(),
        timestamp: header.timestamp_ms as i64,
        validator_address: header.validator_address.to_string(),
        validator_public_key: header.validator_public_key.clone(),
        tx_count: header.tx_count as i32,
        is_succession: header.is_succession,
    }
}
impl From<&BlockHeader> for pb::BlockHeader {
    fn from(header: &BlockHeader) -> Self {
        header_to_proto(header)
    }
}
impl From<&BlockHeader> for pb::PeerBlockSummary {
    fn from(header: &BlockHeader) -> Self {
        Self {
            index: header.index as i64,
            protocol_version: header.protocol_version,
            chain_id: header.chain_id.to_string(),
            timestamp: header.timestamp_ms as i64,
            hash: header.hash.to_string(),
            previous_hash: header.previous_hash.to_string(),
            tx_count: header.tx_count as i32,
            validator_public_key: header.validator_public_key.clone(),
            validator_address: header.validator_address.to_string(),
            is_succession: header.is_succession,
        }
    }
}

fn event_data(event: &ContractEvent) -> Vec<u8> {
    serde_json::to_vec(&crate::wire::contract_value_for_rpc(&event.data))
        .expect("contract JSON value is serializable")
}

/// Encode one emitted contract event.
pub fn contract_event_to_proto(event: &ContractEvent) -> pb::ContractIndexedEvent {
    pb::ContractIndexedEvent {
        contract_address: event.contract_address.to_string(),
        tx_id: event.tx_id.to_string(),
        event_name: event.event_name.clone(),
        data_json: event_data(event),
        block_index: event.block_index as i64,
        timestamp: event.timestamp_ms as i64,
        event_index: event.event_index as i32,
        ..Default::default()
    }
}
impl From<&ContractEvent> for pb::ContractIndexedEvent {
    fn from(event: &ContractEvent) -> Self {
        contract_event_to_proto(event)
    }
}
impl From<&crate::vm::ContractCallTrace> for pb::ContractCallTrace {
    fn from(call: &crate::vm::ContractCallTrace) -> Self {
        Self {
            call_index: call.call_index,
            parent_call_index: call.parent_call_index,
            depth: call.depth,
            caller: call.caller.to_string(),
            callee: call.callee.to_string(),
            method: call.method.clone(),
            value_satoshis: call.value_satoshis.to_string(),
            succeeded: call.succeeded,
            error: call.error.clone(),
            gas_used: call.gas_used.to_string(),
        }
    }
}

/// Encode a receipt with its canonical block coordinates, when known.
pub fn receipt_to_proto(
    receipt: &ExecutionReceipt,
    block_index: u64,
    block_hash: Option<&BlockHash>,
) -> pb::TransactionReceipt {
    pb::TransactionReceipt {
        tx_id: receipt.tx_id.to_string(),
        block_index: block_index as i64,
        block_hash: block_hash.map(ToString::to_string),
        success: receipt.success,
        execution_status: if receipt.success {
            "succeeded"
        } else {
            "failed"
        }
        .to_owned(),
        gas_used: receipt.gas_used.to_string(),
        fee_charged: receipt.fee_charged.to_string(),
        gas_refund: receipt.gas_refund.to_string(),
        event_count: receipt.events.len() as i32,
        error: receipt.error.clone(),
        events: receipt
            .events
            .iter()
            .map(|event| pb::TxReceiptEvent {
                contract_address: event.contract_address.to_string(),
                tx_id: event.tx_id.to_string(),
                event_name: event.event_name.clone(),
                data_json: event_data(event),
                block_index: event.block_index as i64,
                timestamp: event.timestamp_ms as i64,
            })
            .collect(),
        call_tree: receipt
            .call_tree
            .iter()
            .map(pb::ContractCallTrace::from)
            .collect(),
    }
}
impl From<&ExecutionReceipt> for pb::TransactionReceipt {
    fn from(receipt: &ExecutionReceipt) -> Self {
        receipt_to_proto(receipt, 0, None)
    }
}

/// Encode the lightweight per-transaction receipt list for a canonical block.
pub fn block_receipt_to_proto(block: &BlockReceipt) -> pb::GetBlockReceiptsResponse {
    pb::GetBlockReceiptsResponse {
        block_index: block.block_index as i64,
        receipts: block
            .receipts
            .iter()
            .map(|receipt| pb::BlockReceipt {
                tx_id: receipt.tx_id.to_string(),
                block_index: block.block_index as i64,
                success: receipt.success,
                execution_status: if receipt.success {
                    "succeeded"
                } else {
                    "failed"
                }
                .to_owned(),
                gas_used: receipt.gas_used.to_string(),
                fee_charged: receipt.fee_charged.to_string(),
                event_count: receipt.events.len() as i32,
                error: receipt.error.clone(),
                gas_refund: receipt.gas_refund.to_string(),
            })
            .collect(),
    }
}
impl From<&BlockReceipt> for pb::GetBlockReceiptsResponse {
    fn from(block: &BlockReceipt) -> Self {
        block_receipt_to_proto(block)
    }
}

/// Encode canonical FILE provenance and observed local availability.
pub fn file_record_to_info(
    file: &FileRecord,
    first: Option<&pb::file_reference_lookup_response::FileReference>,
    reference_count: i32,
    present: bool,
    attested_by: &Address,
) -> pb::get_by_cid_response::FileInfo {
    pb::get_by_cid_response::FileInfo {
        cid: file.cid.clone(),
        size: file.size,
        first_seen_tx_id: first.map_or_else(|| file.tx_id.to_string(), |first| first.tx_id.clone()),
        first_seen_block_index: first.map_or(file.block_index as i32, |first| first.block_index),
        first_seen_by: first.map_or_else(
            || Some(file.owner.to_string()),
            |first| first.address.clone(),
        ),
        first_filename: first.map_or_else(|| file.filename.clone(), |first| first.filename.clone()),
        latest_filename: file.filename.clone(),
        mime_type: file.mime_type.clone(),
        reference_count,
        content_status: if present { "available" } else { "missing" }.to_owned(),
        hydration_priority: if present { "complete" } else { "normal" }.to_owned(),
        attested_by: Some(attested_by.to_string()),
        attested_at_block_index: Some(file.block_index as i32),
        ..Default::default()
    }
}
impl From<&crate::audit::AuditHistoryEntry> for pb::AuditHistoryEntry {
    fn from(entry: &crate::audit::AuditHistoryEntry) -> Self {
        Self {
            cursor: entry.cursor.clone(),
            block_index: entry.block_index,
            item_index: entry.item_index,
            tx_index: entry.tx_index,
            transaction_id: entry.transaction_id.to_string(),
            canonical_transaction: entry.canonical_transaction,
            timestamp_ms: entry.timestamp_ms,
            kind: entry.kind.clone(),
            summary: entry.summary.clone(),
            actor: entry.actor.as_ref().map(ToString::to_string),
            actor_label: entry.actor_label.clone(),
            target: entry.target.as_ref().map(ToString::to_string),
            target_label: entry.target_label.clone(),
            amount_satoshis: entry.amount_satoshis.clone(),
            status: entry.status.clone(),
            contract_address: entry.contract_address.as_ref().map(ToString::to_string),
            method: entry.method.clone(),
            file_cid: entry.file_cid.clone(),
            schedule_id: entry.schedule_id.as_ref().map(ToString::to_string),
            events: entry
                .events
                .iter()
                .map(|event| pb::AuditEventSummary {
                    contract_address: event.contract_address.to_string(),
                    name: event.name.clone(),
                })
                .collect(),
        }
    }
}

/// Encode a transaction through its generated protobuf codec.
pub fn encode_transaction(tx: &Transaction) -> Result<Vec<u8>> {
    Ok(transaction_to_proto(tx).encode_to_vec())
}
/// Decode protobuf bytes and validate the transaction domain fields.
pub fn decode_transaction(bytes: &[u8]) -> Result<Transaction> {
    crate::wire_admission::check_transaction(bytes)?;
    transaction_from_proto(
        &pb::Transaction::decode(bytes).map_err(|error| NodeError::Encoding(error.to_string()))?,
    )
}
/// Decode protobuf bytes and validate the block domain fields.
pub fn decode_block(bytes: &[u8]) -> Result<Block> {
    crate::wire_admission::check_block(bytes)?;
    block_from_proto(
        &pb::Block::decode(bytes).map_err(|error| NodeError::Encoding(error.to_string()))?,
    )
}
/// Decode a bounded peer block page.
pub fn decode_blocks_after_response(bytes: &[u8]) -> Result<Vec<Block>> {
    crate::wire_admission::check_block_page(bytes)?;
    pb::GetBlocksAfterResponse::decode(bytes)
        .map_err(|error| NodeError::Encoding(error.to_string()))?
        .blocks
        .iter()
        .map(block_from_proto)
        .collect()
}
/// Decode a peer's pending transaction inventory.
pub fn decode_tx_ids_response(bytes: &[u8]) -> Result<Vec<TransactionId>> {
    crate::wire_admission::check_identifiers(bytes)?;
    pb::TxIdsResponse::decode(bytes)
        .map_err(|error| NodeError::Encoding(error.to_string()))?
        .tx_ids
        .into_iter()
        .map(TransactionId::parse)
        .collect()
}
/// Decode peer transaction gossip into validated domain transactions.
pub fn decode_transaction_list_response(bytes: &[u8]) -> Result<Vec<Transaction>> {
    crate::wire_admission::check_pending_transactions(bytes)?;
    pb::TransactionList::decode(bytes)
        .map_err(|error| NodeError::Encoding(error.to_string()))?
        .transactions
        .iter()
        .map(transaction_from_proto)
        .collect()
}
/// Decode the minimal tip coordinates used by peer sync.
pub fn decode_tip_response(bytes: &[u8]) -> Result<(u64, BlockHash)> {
    let tip = pb::GetTipResponse::decode(bytes)
        .map_err(|error| NodeError::Encoding(error.to_string()))?
        .latest_block
        .ok_or_else(|| NodeError::Encoding("tip response is missing latest block".to_owned()))?;
    Ok((tip.index as u64, BlockHash::parse(tip.hash)?))
}

#[cfg(test)]
mod payload_tests;
