//! Human-oriented, replay-derived audit history records.

use crate::block::Block;
use crate::executor::{BlockReceipt, ExecutionReceipt};
use crate::state::ChainState;
use crate::transaction::{ContractPayload, Transaction, TransactionPayload};
use crate::types::{Address, Amount, BlockHash, Height, TransactionId};
use crate::{NodeError, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum event names sampled into one audit entry.
pub const MAX_AUDIT_EVENT_SUMMARIES: usize = 16;
/// Maximum number of audit entries returned by one request.
pub const MAX_AUDIT_PAGE_SIZE: usize = 50;

/// Validated transport-independent audit history request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditHistoryQuery {
    /// Exclusive canonical cursor.
    pub cursor: Option<AuditCursor>,
    /// Bounded page size.
    pub limit: usize,
    /// Explicit identity registry used only for display labels.
    pub identity_registry: Option<Address>,
}

/// Validate the native typed RPC audit pagination and identity-label selection.
pub fn audit_history_query_typed(
    cursor: &str,
    limit: u32,
    identity_registry_address: Option<&str>,
) -> Result<AuditHistoryQuery> {
    let cursor = (!cursor.is_empty())
        .then(|| AuditCursor::parse(cursor))
        .transpose()?;
    let limit = if limit == 0 { 25 } else { limit }.min(MAX_AUDIT_PAGE_SIZE as u32) as usize;
    let identity_registry = identity_registry_address
        .filter(|address| !address.is_empty())
        .map(Address::parse)
        .transpose()?;
    if identity_registry
        .as_ref()
        .is_some_and(|address| !address.is_contract())
    {
        return Err(NodeError::invalid(
            "identity_registry_address",
            "must be a contract address",
        ));
    }
    Ok(AuditHistoryQuery {
        cursor,
        limit,
        identity_registry,
    })
}

/// Stable exclusive cursor over canonical audit-item coordinates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditCursor {
    /// Canonical block height.
    pub height: Height,
    /// Audit-item index within the canonical block.
    pub item_index: u32,
    /// Canonical block hash, preventing accidental cross-chain cursor reuse.
    pub block_hash: BlockHash,
}

impl AuditCursor {
    /// Parse the canonical `height:item-index:block-hash` cursor form.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > 96 {
            return Err(NodeError::invalid("cursor", "audit cursor is malformed"));
        }
        let mut fields = raw.split(':');
        let height = parse_cursor_integer(fields.next(), "height")?;
        let item_index = u32::try_from(parse_cursor_integer(fields.next(), "item index")?)
            .map_err(|_| NodeError::invalid("cursor", "item index exceeds u32"))?;
        let block_hash = BlockHash::parse(
            fields
                .next()
                .ok_or_else(|| NodeError::invalid("cursor", "block hash is missing"))?,
        )?;
        if fields.next().is_some() {
            return Err(NodeError::invalid("cursor", "audit cursor is malformed"));
        }
        Ok(Self {
            height,
            item_index,
            block_hash,
        })
    }

    /// Encode the stable cursor form.
    pub fn encode(&self) -> String {
        format!("{}:{}:{}", self.height, self.item_index, self.block_hash)
    }
}

fn parse_cursor_integer(raw: Option<&str>, name: &str) -> Result<u64> {
    let raw = raw.ok_or_else(|| NodeError::invalid("cursor", format!("{name} is missing")))?;
    if raw.is_empty()
        || (raw.len() > 1 && raw.starts_with('0'))
        || !raw.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(NodeError::invalid(
            "cursor",
            format!("{name} is not canonical"),
        ));
    }
    raw.parse()
        .map_err(|_| NodeError::invalid("cursor", format!("{name} exceeds u64")))
}

/// Compact contract-event context attached to an audit entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventSummary {
    /// Emitting contract address.
    pub contract_address: Address,
    /// Event name.
    pub name: String,
}

/// Human-oriented view of one canonical transaction and its receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditHistoryEntry {
    /// Stable coordinate suitable as the next page cursor.
    pub cursor: String,
    /// Canonical block height.
    #[serde(serialize_with = "serialize_u64_string")]
    pub block_index: Height,
    /// Stable audit-item index in the block.
    pub item_index: u32,
    /// Transaction index in the block, absent for scheduled executions.
    pub tx_index: Option<u32>,
    /// Canonical transaction id.
    pub transaction_id: TransactionId,
    /// Whether the id names a canonical transaction rather than a scheduled execution.
    pub canonical_transaction: bool,
    /// Canonical block timestamp in milliseconds.
    #[serde(serialize_with = "serialize_u64_string")]
    pub timestamp_ms: u64,
    /// Household-oriented entry category.
    pub kind: String,
    /// Concise human-readable action summary.
    pub summary: String,
    /// Submitting or controlling address, when identifiable.
    pub actor: Option<Address>,
    /// Current identity-registry label for the actor, when requested and available.
    pub actor_label: Option<String>,
    /// Principal recipient/device/contract address, when identifiable.
    pub target: Option<Address>,
    /// Current identity-registry label for the target, when requested and available.
    pub target_label: Option<String>,
    /// Native value most relevant to this action, as an exact decimal string.
    pub amount_satoshis: Option<String>,
    /// Receipt outcome: `succeeded` or `failed`.
    pub status: String,
    /// Contract directly targeted by the transaction, when applicable.
    pub contract_address: Option<Address>,
    /// Contract method or scheduled method, when applicable.
    pub method: Option<String>,
    /// Canonical FILE CID, when applicable.
    pub file_cid: Option<String>,
    /// Scheduling transaction id for a deterministic scheduled execution.
    pub schedule_id: Option<TransactionId>,
    /// Bounded ordered event-name sample from the execution receipt.
    pub events: Vec<AuditEventSummary>,
}

/// Resolve current identity labels from an explicitly selected household registry.
///
/// This is a derived display aid. It never changes authorization or consensus.
pub fn identity_labels(
    state: &ChainState,
    registry: Option<&Address>,
) -> Result<BTreeMap<Address, String>> {
    let Some(registry) = registry else {
        return Ok(BTreeMap::new());
    };
    let mut labels = BTreeMap::new();
    let records = state
        .contract_storage()
        .page(registry, "identity:", None, 513)?;
    if records.len() > 512 {
        return Ok(labels);
    }
    for (_, value) in records {
        let Some(record) = value.as_object() else {
            continue;
        };
        let label = record
            .get("label")
            .and_then(crate::state::ContractValue::as_str)
            .filter(|label| !label.is_empty() && label.len() <= 80)
            .or_else(|| {
                record
                    .get("name")
                    .and_then(crate::state::ContractValue::as_str)
                    .filter(|name| !name.is_empty() && name.len() <= 48)
            });
        let Some(label) = label else {
            continue;
        };
        for field in ["controller", "signingAddress"] {
            if let Some(address) = record
                .get(field)
                .and_then(crate::state::ContractValue::as_str)
                .and_then(|address| Address::parse(address).ok())
            {
                labels.entry(address).or_insert_with(|| label.to_owned());
            }
        }
    }
    Ok(labels)
}

/// Build one bounded audit entry from canonical transaction and receipt data.
fn audit_history_entry(
    transaction: &Transaction,
    block: &Block,
    item_index: u32,
    tx_index: u32,
    receipt: Option<&ExecutionReceipt>,
    labels: &BTreeMap<Address, String>,
) -> AuditHistoryEntry {
    let actor = transaction
        .inputs
        .first()
        .map(|input| input.address.clone());
    let mut target = None;
    let mut amount = None;
    let mut contract_address = None;
    let mut method = None;
    let mut file_cid = None;
    let (mut kind, mut summary) = match &transaction.payload {
        TransactionPayload::Transfer => {
            let (recipient, transferred) =
                transfer_recipient_and_amount(transaction, actor.as_ref());
            target = recipient;
            amount = transferred;
            ("transfer", "Transferred household funds".to_owned())
        }
        TransactionPayload::Coinbase => {
            target = transaction
                .outputs
                .first()
                .map(|output| output.address.clone());
            amount = checked_output_total(&transaction.outputs);
            ("block_reward", "Validator reward accrued".to_owned())
        }
        TransactionPayload::File(payload) => {
            file_cid = Some(payload.cid.clone());
            (
                "file",
                format!("Archived FILE {}", short_value(&payload.cid)),
            )
        }
        TransactionPayload::Contract(payload) => match payload {
            ContractPayload::Deploy { .. } => {
                ("contract", "Deployed a Charlie contract".to_owned())
            }
            ContractPayload::Upgrade {
                contract_address: address,
                ..
            } => {
                contract_address = Some(address.clone());
                target = Some(address.clone());
                ("contract", "Upgraded a Charlie contract".to_owned())
            }
            ContractPayload::Call {
                contract_address: address,
                method: called_method,
                value_satoshis,
                ..
            } => {
                contract_address = Some(address.clone());
                target = Some(address.clone());
                method = Some(called_method.clone());
                if !value_satoshis.is_zero() {
                    amount = Some(*value_satoshis);
                }
                ("contract", format!("Called {}", short_value(called_method)))
            }
            ContractPayload::GrantCapability {
                delegate,
                contract_address: address,
                fee_budget_satoshis,
                ..
            } => {
                target = Some(delegate.clone());
                contract_address = Some(address.clone());
                amount = Some(*fee_budget_satoshis);
                (
                    "guest_access",
                    "Issued temporary household access".to_owned(),
                )
            }
            ContractPayload::RevokeCapability { .. } => {
                ("guest_access", "Revoked household access".to_owned())
            }
            ContractPayload::TopUpCapability {
                amount_satoshis, ..
            } => {
                amount = Some(*amount_satoshis);
                ("guest_access", "Added guest-access fee budget".to_owned())
            }
            ContractPayload::ScheduleCall {
                contract_address: address,
                method: scheduled_method,
                ..
            } => {
                contract_address = Some(address.clone());
                target = Some(address.clone());
                method = Some(scheduled_method.clone());
                (
                    "automation",
                    format!("Scheduled {}", short_value(scheduled_method)),
                )
            }
            ContractPayload::CancelScheduledCall { .. } => {
                ("automation", "Cancelled scheduled automation".to_owned())
            }
        },
    };

    let events = receipt
        .into_iter()
        .flat_map(|receipt| receipt.events.iter())
        .take(MAX_AUDIT_EVENT_SUMMARIES)
        .map(|event| AuditEventSummary {
            contract_address: event.contract_address.clone(),
            name: event.event_name.clone(),
        })
        .collect::<Vec<_>>();
    if let Some(event) = receipt.and_then(|receipt| receipt.events.first()) {
        kind = household_event_kind(&event.event_name);
        summary = human_event_summary(&event.event_name, &event.data);
    }

    AuditHistoryEntry {
        cursor: AuditCursor {
            height: block.index,
            item_index,
            block_hash: block.hash.clone(),
        }
        .encode(),
        block_index: block.index,
        item_index,
        tx_index: Some(tx_index),
        transaction_id: transaction.id.clone(),
        canonical_transaction: true,
        timestamp_ms: block.timestamp_ms,
        kind: kind.to_owned(),
        summary,
        actor_label: actor
            .as_ref()
            .and_then(|address| labels.get(address))
            .cloned(),
        target_label: target
            .as_ref()
            .and_then(|address| labels.get(address))
            .cloned(),
        actor,
        target,
        amount_satoshis: amount.map(|amount| amount.to_string()),
        status: if receipt.is_none_or(|receipt| receipt.success) {
            "succeeded"
        } else {
            "failed"
        }
        .to_owned(),
        contract_address,
        method,
        file_cid,
        schedule_id: None,
        events,
    }
}

/// Build newest-first audit items for one canonical block.
pub fn audit_entries_for_block(
    block: &Block,
    receipt: Option<&BlockReceipt>,
    labels: &BTreeMap<Address, String>,
) -> Result<Vec<AuditHistoryEntry>> {
    let Some(receipt) = receipt else {
        return block
            .transactions
            .iter()
            .enumerate()
            .rev()
            .map(|(index, transaction)| {
                let index = u32::try_from(index).map_err(|_| {
                    NodeError::Storage("audit transaction index exceeds u32".to_owned())
                })?;
                Ok(audit_history_entry(
                    transaction,
                    block,
                    index,
                    index,
                    None,
                    labels,
                ))
            })
            .collect();
    };

    let transaction_indexes = block
        .transactions
        .iter()
        .enumerate()
        .map(|(index, transaction)| (transaction.id.clone(), index))
        .collect::<BTreeMap<_, _>>();
    let mut canonical_receipts = BTreeSet::new();
    for execution in &receipt.receipts {
        if transaction_indexes.contains_key(&execution.tx_id) {
            if !canonical_receipts.insert(execution.tx_id.clone()) {
                return Err(NodeError::Storage(
                    "audit receipt repeats a canonical transaction".to_owned(),
                ));
            }
        } else if !execution
            .events
            .iter()
            .any(|event| event.event_name == "ScheduledCallExecuted")
        {
            return Err(NodeError::Storage(
                "audit receipt does not identify a canonical or scheduled execution".to_owned(),
            ));
        }
    }
    if canonical_receipts.len() != block.transactions.len() {
        return Err(NodeError::Storage(
            "audit receipt is missing a canonical transaction".to_owned(),
        ));
    }

    receipt
        .receipts
        .iter()
        .enumerate()
        .rev()
        .map(|(item_index, execution)| {
            let item_index = u32::try_from(item_index)
                .map_err(|_| NodeError::Storage("audit item index exceeds u32".to_owned()))?;
            if let Some(transaction_index) = transaction_indexes.get(&execution.tx_id) {
                let transaction = &block.transactions[*transaction_index];
                let transaction_index = u32::try_from(*transaction_index).map_err(|_| {
                    NodeError::Storage("audit transaction index exceeds u32".to_owned())
                })?;
                Ok(audit_history_entry(
                    transaction,
                    block,
                    item_index,
                    transaction_index,
                    Some(execution),
                    labels,
                ))
            } else {
                Ok(scheduled_audit_history_entry(
                    execution, block, item_index, labels,
                ))
            }
        })
        .collect()
}

fn scheduled_audit_history_entry(
    receipt: &ExecutionReceipt,
    block: &Block,
    item_index: u32,
    labels: &BTreeMap<Address, String>,
) -> AuditHistoryEntry {
    let call = receipt.call_tree.first();
    let actor = call.map(|call| call.caller.clone());
    let target = call.map(|call| call.callee.clone()).or_else(|| {
        receipt
            .events
            .first()
            .map(|event| event.contract_address.clone())
    });
    let primary_event = receipt
        .events
        .iter()
        .find(|event| event.event_name != "ScheduledCallExecuted")
        .or_else(|| receipt.events.first());
    let summary = primary_event.map_or_else(
        || "Scheduled contract execution".to_owned(),
        |event| {
            format!(
                "Scheduled: {}",
                human_event_summary(&event.event_name, &event.data)
            )
        },
    );
    let schedule_id = receipt
        .events
        .iter()
        .find(|event| event.event_name == "ScheduledCallExecuted")
        .and_then(|event| event.data.get("scheduleId"))
        .and_then(serde_json::Value::as_str)
        .and_then(|schedule_id| TransactionId::parse(schedule_id).ok());
    let events = receipt
        .events
        .iter()
        .take(MAX_AUDIT_EVENT_SUMMARIES)
        .map(|event| AuditEventSummary {
            contract_address: event.contract_address.clone(),
            name: event.event_name.clone(),
        })
        .collect();
    AuditHistoryEntry {
        cursor: AuditCursor {
            height: block.index,
            item_index,
            block_hash: block.hash.clone(),
        }
        .encode(),
        block_index: block.index,
        item_index,
        tx_index: None,
        transaction_id: receipt.tx_id.clone(),
        canonical_transaction: false,
        timestamp_ms: block.timestamp_ms,
        kind: "scheduled_execution".to_owned(),
        summary,
        actor_label: actor
            .as_ref()
            .and_then(|address| labels.get(address))
            .cloned(),
        target_label: target
            .as_ref()
            .and_then(|address| labels.get(address))
            .cloned(),
        actor,
        target: target.clone(),
        amount_satoshis: call
            .filter(|call| !call.value_satoshis.is_zero())
            .map(|call| call.value_satoshis.to_string()),
        status: if receipt.success {
            "succeeded"
        } else {
            "failed"
        }
        .to_owned(),
        contract_address: target,
        method: call.map(|call| call.method.clone()),
        file_cid: None,
        schedule_id,
        events,
    }
}

fn checked_output_total(outputs: &[crate::transaction::TxOutput]) -> Option<Amount> {
    outputs
        .iter()
        .try_fold(Amount::ZERO, |total, output| {
            total.checked_add(output.amount_satoshis)
        })
        .ok()
}

fn serialize_u64_string<S>(value: &u64, serializer: S) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&value.to_string())
}

fn transfer_recipient_and_amount(
    transaction: &Transaction,
    actor: Option<&Address>,
) -> (Option<Address>, Option<Amount>) {
    let recipient = transaction
        .outputs
        .iter()
        .find(|output| actor != Some(&output.address))
        .or_else(|| transaction.outputs.first());
    let Some(recipient) = recipient else {
        return (None, None);
    };
    let total = transaction
        .outputs
        .iter()
        .filter(|output| output.address == recipient.address)
        .try_fold(Amount::ZERO, |total, output| {
            total.checked_add(output.amount_satoshis)
        })
        .ok();
    (Some(recipient.address.clone()), total)
}

fn household_event_kind(name: &str) -> &'static str {
    if name.starts_with("Identity") {
        "identity"
    } else if name.starts_with("Name") || name.starts_with("Service") {
        "naming"
    } else if name.contains("Capability") || name.contains("Guest") {
        "guest_access"
    } else if name.contains("Approval") || name.contains("Multisig") {
        "approval"
    } else if name.contains("Treasury") || name.contains("Budget") || name.contains("Allowance") {
        "treasury"
    } else if name.contains("Recurring")
        || name.contains("Payment")
        || name.contains("Subscription")
    {
        "recurring_payment"
    } else if name.contains("Escrow") {
        "escrow"
    } else if name.starts_with("File") || name.starts_with("FILE") || name.contains("Retention") {
        "file"
    } else if name.contains("Package") {
        "package"
    } else if name.contains("Vault") {
        "vault"
    } else {
        "contract"
    }
}

fn human_event_summary(name: &str, data: &serde_json::Value) -> String {
    let mut words = String::new();
    for (index, character) in name.chars().take(96).enumerate() {
        if index > 0 && character.is_ascii_uppercase() {
            words.push(' ');
        }
        if index == 0 {
            words.push(character);
        } else {
            words.push(character.to_ascii_lowercase());
        }
    }
    if let Some(subject) = event_subject(data) {
        format!("{words}: {subject}")
    } else {
        words
    }
}

fn event_subject(data: &serde_json::Value) -> Option<String> {
    let object = data.as_object()?;
    for field in [
        "name",
        "label",
        "objectId",
        "escrowId",
        "packageName",
        "cid",
    ] {
        if let Some(value) = object.get(field).and_then(serde_json::Value::as_str) {
            return Some(short_value(value));
        }
    }
    None
}

fn short_value(value: &str) -> String {
    let mut shortened = value.chars().take(80).collect::<String>();
    if value.chars().nth(80).is_some() {
        shortened.push('…');
    }
    shortened
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ContractEvent;
    use crate::transaction::{TransactionType, TxInput, TxOutput};
    use crate::types::ChainId;
    use crate::vm::ContractCallTrace;

    #[test]
    fn cursor_is_canonical_and_chain_bound() {
        let cursor = AuditCursor {
            height: 12,
            item_index: 3,
            block_hash: BlockHash::parse("ab".repeat(32)).unwrap(),
        };
        assert_eq!(AuditCursor::parse(&cursor.encode()).unwrap(), cursor);
        assert!(AuditCursor::parse(&format!("012:3:{}", "ab".repeat(32))).is_err());
        assert!(AuditCursor::parse("12:3:wrong-chain").is_err());
    }

    #[test]
    fn transfer_history_is_human_oriented_and_exact() {
        let alice = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let bob = Address::parse("0x2222222222222222222222222222222222222222").unwrap();
        let transaction = Transaction {
            id: TransactionId::parse("11".repeat(32)).unwrap(),
            chain_id: ChainId::parse("audit-test").unwrap(),
            tx_type: TransactionType::Transfer,
            inputs: vec![TxInput {
                tx_id: TransactionId::parse("22".repeat(32)).unwrap(),
                output_index: 0,
                address: alice.clone(),
                signature: "signature".to_owned(),
            }],
            outputs: vec![
                TxOutput {
                    address: bob.clone(),
                    amount_satoshis: Amount::from_satoshis(25),
                },
                TxOutput {
                    address: alice.clone(),
                    amount_satoshis: Amount::from_satoshis(5),
                },
            ],
            payload: TransactionPayload::Transfer,
            timestamp_ms: 1,
            expiry_height: None,
            gas_limit: None,
        };
        let labels = BTreeMap::from([
            (alice.clone(), "Alice".to_owned()),
            (bob.clone(), "Bob".to_owned()),
        ]);
        let block_hash = BlockHash::parse("33".repeat(32)).unwrap();
        let block = Block {
            index: 7,
            protocol_version: crate::protocol_version::INITIAL_PROTOCOL_VERSION,
            chain_id: ChainId::parse("audit-test").unwrap(),
            timestamp_ms: 2,
            transactions: vec![transaction.clone()],
            file_availability: Vec::new(),
            previous_hash: BlockHash::parse("00").unwrap(),
            state_hash: BlockHash::parse("00").unwrap(),
            hash: block_hash.clone(),
            validator_public_key: None,
            validator_address: alice.clone(),
            validator_signature: "signature".to_owned(),
            is_succession: false,
            succession_proof: None,
        };
        let entry = audit_history_entry(&transaction, &block, 1, 1, None, &labels);
        assert_eq!(entry.kind, "transfer");
        assert_eq!(entry.item_index, 1);
        assert_eq!(entry.tx_index, Some(1));
        assert!(entry.canonical_transaction);
        assert_eq!(entry.actor_label.as_deref(), Some("Alice"));
        assert_eq!(entry.target_label.as_deref(), Some("Bob"));
        assert_eq!(entry.amount_satoshis.as_deref(), Some("25"));
        assert_eq!(entry.status, "succeeded");

        let contract = Address::parse("0xc033333333333333333333333333333333333333").unwrap();
        let execution_id = TransactionId::parse("44".repeat(32)).unwrap();
        let schedule_id = TransactionId::parse("55".repeat(32)).unwrap();
        let scheduled = ExecutionReceipt {
            tx_id: execution_id.clone(),
            success: true,
            gas_used: 10,
            fee_charged: Amount::ZERO,
            gas_refund: Amount::ZERO,
            error: None,
            events: vec![ContractEvent {
                contract_address: contract.clone(),
                tx_id: execution_id,
                event_name: "ScheduledCallExecuted".to_owned(),
                data: serde_json::json!({ "scheduleId": schedule_id }),
                block_index: 7,
                timestamp_ms: 2,
                event_index: 0,
            }],
            call_tree: vec![ContractCallTrace {
                call_index: 0,
                parent_call_index: -1,
                depth: 0,
                caller: alice.clone(),
                callee: contract.clone(),
                method: "payAllowance".to_owned(),
                value_satoshis: Amount::ZERO,
                succeeded: true,
                error: None,
                gas_used: 10,
            }],
        };
        let canonical = ExecutionReceipt {
            tx_id: transaction.id.clone(),
            success: true,
            gas_used: 0,
            fee_charged: Amount::ZERO,
            gas_refund: Amount::ZERO,
            error: None,
            events: Vec::new(),
            call_tree: Vec::new(),
        };
        let mut receipt = BlockReceipt {
            block_index: 7,
            block_hash,
            receipts: vec![canonical, scheduled],
            total_fees: Amount::ZERO,
        };
        let entries = audit_entries_for_block(&block, Some(&receipt), &labels).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].kind, "scheduled_execution");
        assert_eq!(entries[0].schedule_id, Some(schedule_id));
        assert!(!entries[0].canonical_transaction);
        assert_eq!(entries[1].tx_index, Some(0));

        receipt.receipts[1].events[0].event_name = "UnexpectedReceipt".to_owned();
        assert!(audit_entries_for_block(&block, Some(&receipt), &labels).is_err());
    }

    #[test]
    fn household_events_produce_specific_bounded_summaries() {
        assert_eq!(household_event_kind("AllowanceClaimed"), "treasury");
        assert_eq!(
            human_event_summary(
                "AllowanceClaimed",
                &serde_json::json!({ "name": "child-weekly" }),
            ),
            "Allowance claimed: child-weekly"
        );
        assert_eq!(short_value(&"x".repeat(120)).chars().count(), 81);
    }
}
