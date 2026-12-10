use crate::error::{NodeError, Result};
use crate::json_size::serialized_len;
use crate::protocol::{MAX_CONTRACT_VALUE_BYTES, VmLimits};
use crate::protocol_version::ProtocolRules;
use crate::state::{
    ContractCode, ContractEvent, ContractRecord, ContractStorage, ContractValue, TokenRecord,
    TokenState,
};
use crate::state_table::StateTable;
use crate::types::{
    Address, Amount, BlockHash, ChainId, Height, PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS, TransactionId,
    pq_internal_contract_address,
};
use riadchain_core::charlie::{
    CharlieHost, CharlieHostOutcome, CharlieHostRequest, CharlieLimits, CharlieRunConfig,
    CharlieValue, CompiledProgram, execute_compiled,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::sync::Arc;

mod program_cache;
pub(crate) use program_cache::ProgramCache;

#[cfg(test)]
mod storage_scan_tests;

const MAX_HOST_CALLS: usize = 512;
const MAX_CALL_DEPTH: usize = 8;
const MAX_EFFECT_BYTES: usize = 4 * 1024 * 1024;
const MAX_STORAGE_WRITES: usize = 1_024;
const MAX_EVENTS: usize = 512;
const MAX_NATIVE_TRANSFERS: usize = 256;
const MAX_INTERNAL_DEPLOYMENTS: usize = 64;
const MAX_TOKEN_CHANGES: usize = 1_536;
const MAX_CONTRACT_SCHEDULES_PER_EXECUTION: usize = 16;
const MAX_CONTRACT_SCHEDULE_DELAY_BLOCKS: u64 = 31_536_000;

/// Staged contract storage mutation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StorageWrite {
    /// Contract whose storage is mutated.
    pub account: Address,
    /// Storage slot.
    pub slot: String,
    /// New value, or `None` for deletion.
    pub value: Option<ContractValue>,
}

/// One typed native-token mutation staged by Charlie.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TokenChange {
    /// Advance the token registry identifier.
    NextTokenId {
        /// New identifier to allocate after this execution.
        value: u128,
    },
    /// Replace one token metadata/supply record.
    Record {
        /// Token identifier.
        token_id: u128,
        /// New record value.
        value: TokenRecord,
    },
    /// Replace one token owner balance.
    Balance {
        /// Token identifier.
        token_id: u128,
        /// Balance owner.
        owner: Address,
        /// New balance.
        value: u128,
    },
}

/// One typed contract-registry mutation staged by Charlie.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContractChange {
    /// Newly deployed contract address.
    pub address: Address,
    /// New contract record.
    pub value: ContractRecord,
}

/// Charlie execution output staged for atomic commit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmExecution {
    /// Gas consumed.
    pub gas_used: u64,
    /// Final top-of-stack value.
    pub return_value: Option<ContractValue>,
    /// Deterministic ordered commit plan. The VM never mutates `ChainState`.
    pub effects: Vec<VmEffect>,
    /// Staged events.
    pub events: Vec<ContractEvent>,
    /// Ordered contract call trace for the top-level execution.
    pub call_trace: Vec<ContractCallTrace>,
}

/// One authoritative mutation requested by Charlie or the native token system.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum VmEffect {
    /// Set or delete one contract storage slot.
    Storage(StorageWrite),
    /// Mutate native-token registry or balance state.
    Token(TokenChange),
    /// Add one newly deployed contract.
    Contract(ContractChange),
    /// Transfer native value from the executing contract.
    NativeTransfer(NativeTransfer),
    /// Create or cancel one scheduled contract call.
    ScheduledCall(ScheduledCallEffect),
}

/// One atomic mutation of the consensus scheduled-call queue.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ScheduledCallEffect {
    /// Create a contract-owned future call.
    Create {
        /// Deterministic schedule identifier returned to Charlie.
        schedule_id: TransactionId,
        /// Contract that created and controls the schedule.
        creator: Address,
        /// Future contract target.
        contract_address: Address,
        /// Future method name.
        method: String,
        /// Canonical future call data.
        data: Value,
        /// First height at which the call is due.
        execute_at_height: Height,
        /// Gas reserved by the enclosing execution.
        gas_limit: u64,
    },
    /// Cancel a contract-owned pending call.
    Cancel {
        /// Pending schedule identifier.
        schedule_id: TransactionId,
        /// Contract requesting cancellation.
        requester: Address,
    },
}

/// One deterministic entry in a contract execution call tree.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContractCallTrace {
    /// Stable zero-based index within this transaction.
    pub call_index: u32,
    /// Parent index, or `-1` for the top-level call.
    pub parent_call_index: i32,
    /// Zero-based nesting depth.
    pub depth: u32,
    /// Immediate caller.
    pub caller: Address,
    /// Called contract.
    pub callee: Address,
    /// Requested method.
    pub method: String,
    /// Native value attached to this call.
    pub value_satoshis: Amount,
    /// Whether this frame completed successfully.
    pub succeeded: bool,
    /// Controlled execution error, if any.
    pub error: Option<String>,
    /// Gas consumed by this frame, including nested work.
    pub gas_used: u64,
}

/// Native value movement staged during Charlie execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeTransfer {
    /// Contract sending value.
    pub from: Address,
    /// Recipient address.
    pub to: Address,
    /// Positive amount in base units.
    pub amount: Amount,
}

/// Immutable network identity reconstructed from the trusted genesis artifact.
/// It is execution context, never mutable contract state or transaction input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmChainContext {
    /// Chain namespace committed by the trusted genesis body.
    pub chain_id: ChainId,
    /// Canonical hash of the trusted genesis block.
    pub genesis_hash: BlockHash,
}

/// Immutable host context supplied to one contract call.
pub struct VmContext<'a> {
    /// Authenticated network identity; standalone legacy VM tests may omit it.
    pub chain_context: Option<&'a VmChainContext>,
    /// Executing contract.
    pub contract_address: &'a Address,
    /// Immediate caller.
    pub sender: &'a Address,
    /// Top-level transaction id.
    pub tx_id: &'a TransactionId,
    /// Requested method.
    pub method: &'a str,
    /// Message payload.
    pub data: &'a Value,
    /// Attached native value.
    pub value: Amount,
    /// Pre-call storage snapshot.
    pub storage: &'a ContractStorage,
    /// Pre-call native token state.
    pub token_state: &'a TokenState,
    /// Pre-call native coin balances.
    pub native_balances: &'a StateTable<Address, Amount>,
    /// Contracts visible to nested calls.
    pub contracts: &'a StateTable<Address, ContractRecord>,
    /// Capability-bounded token spend intents from the top-level transaction.
    pub token_spend: Option<&'a Value>,
    /// Current block height.
    pub block_index: u64,
    /// Current block timestamp.
    pub timestamp_ms: u64,
}

/// Node adapter over the canonical `riadchain-core` Charlie runtime.
#[derive(Clone, Debug)]
pub struct CharlieVm {
    rules: ProtocolRules,
    limits: VmLimits,
    programs: ProgramCache,
}

struct ExecutionFrame<'a> {
    contract_address: Address,
    sender: Address,
    method: &'a str,
    data: &'a ContractValue,
    value: Amount,
}

#[derive(Default)]
struct TokenChanges {
    next_token_id: Option<u128>,
    records: BTreeMap<u128, TokenRecord>,
    balances: BTreeMap<(u128, Address), u128>,
}

impl TokenChanges {
    fn next_token_id(&self, base: &TokenState) -> u128 {
        self.next_token_id.unwrap_or(base.next_token_id())
    }

    fn record(&self, base: &TokenState, token_id: u128) -> Result<Option<TokenRecord>> {
        match self.records.get(&token_id) {
            Some(record) => Ok(Some(record.clone())),
            None => base.records().get(&token_id),
        }
    }

    fn balance(&self, base: &TokenState, token_id: u128, owner: &Address) -> Result<u128> {
        match self.balances.get(&(token_id, owner.clone())) {
            Some(balance) => Ok(*balance),
            None => base.balance_of(token_id, owner),
        }
    }

    fn len(&self) -> usize {
        usize::from(self.next_token_id.is_some()) + self.records.len() + self.balances.len()
    }

    fn into_changes(self) -> Vec<TokenChange> {
        let mut changes = Vec::with_capacity(self.len());
        if let Some(value) = self.next_token_id {
            changes.push(TokenChange::NextTokenId { value });
        }
        changes.extend(
            self.records
                .into_iter()
                .map(|(token_id, value)| TokenChange::Record { token_id, value }),
        );
        changes.extend(self.balances.into_iter().map(|((token_id, owner), value)| {
            TokenChange::Balance {
                token_id,
                owner,
                value,
            }
        }));
        changes
    }
}

#[derive(Default)]
struct ExecutionWorld {
    writes: Vec<StorageWrite>,
    // Stable first-write position for each slot; repeated writes replace its value.
    write_index: BTreeMap<Address, BTreeMap<String, usize>>,
    storage_operations: usize,
    events: Vec<ContractEvent>,
    token_changes: TokenChanges,
    contract_changes: BTreeMap<Address, ContractRecord>,
    native_transfers: Vec<NativeTransfer>,
    native_balances: BTreeMap<Address, Amount>,
    token_spend: Vec<TokenSpendIntent>,
    host_calls: usize,
    effect_bytes: usize,
    internal_deployments: usize,
    call_stack: Vec<Address>,
    call_trace: Vec<ContractCallTrace>,
    trace_stack: Vec<u32>,
    scheduled_call_effects: Vec<ScheduledCallEffect>,
}

impl ExecutionWorld {
    fn stage_storage_write(
        &mut self,
        account: &Address,
        slot: String,
        value: Option<ContractValue>,
    ) {
        if let Some(position) = self
            .write_index
            .get(account)
            .and_then(|slots| slots.get(&slot))
        {
            self.writes[*position].value = value;
            return;
        }
        let position = self.writes.len();
        if let Some(slots) = self.write_index.get_mut(account) {
            slots.insert(slot.clone(), position);
        } else {
            self.write_index
                .insert(account.clone(), BTreeMap::from([(slot.clone(), position)]));
        }
        self.writes.push(StorageWrite {
            account: account.clone(),
            slot,
            value,
        });
    }
}

struct TokenSpendIntent {
    operation: String,
    token_id: u128,
    remaining: u128,
    allowed_contract: Address,
    allowed_method: String,
    to: Option<Address>,
}

struct NodeCharlieHost<'vm, 'frame, 'context, 'state> {
    vm: &'vm CharlieVm,
    frame: &'frame ExecutionFrame<'frame>,
    context: &'context VmContext<'state>,
    world: &'context mut ExecutionWorld,
    depth: usize,
    failure: Option<NodeError>,
}

impl CharlieHost for NodeCharlieHost<'_, '_, '_, '_> {
    fn uses_post_quantum_addresses(&self) -> bool {
        self.context.contract_address.is_pq_contract()
    }

    fn call(
        &mut self,
        request: CharlieHostRequest,
        gas_remaining: u64,
    ) -> std::result::Result<CharlieHostOutcome, String> {
        self.world.host_calls += 1;
        if self.world.host_calls > MAX_HOST_CALLS {
            self.failure = Some(NodeError::consensus("Charlie host call limit exceeded"));
            return Err("Charlie host call limit exceeded".to_owned());
        }
        match self.handle(request, gas_remaining) {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                let message = error.to_string();
                self.failure = Some(error);
                Err(message)
            }
        }
    }
}

impl NodeCharlieHost<'_, '_, '_, '_> {
    fn handle(
        &mut self,
        request: CharlieHostRequest,
        gas_remaining: u64,
    ) -> Result<CharlieHostOutcome> {
        let value = |value: CharlieValue, gas_used| Ok(CharlieHostOutcome::value(value, gas_used));
        let empty = |gas_used| Ok(CharlieHostOutcome::empty(gas_used));
        match request {
            CharlieHostRequest::VerifySignature {
                claimed_address,
                signature,
                message,
            } => value(
                CharlieValue::bool(
                    Address::parse_classic(&claimed_address).is_ok()
                        && riadchain_core::crypto::recover_address(&message, &signature)
                            .is_some_and(|recovered| {
                                recovered.eq_ignore_ascii_case(&claimed_address)
                            }),
                ),
                0,
            ),
            CharlieHostRequest::NativeBalance { address } => {
                let address = self
                    .context
                    .contract_address
                    .parse_same_namespace(address)?;
                value(
                    CharlieValue::int(
                        current_native_balance(self.context, self.world, &address)?.as_u128(),
                    )
                    .map_err(NodeError::consensus)?,
                    0,
                )
            }
            CharlieHostRequest::MessageSender => value(
                CharlieValue::string(self.frame.sender.to_string())
                    .map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::TransactionOrigin => value(
                CharlieValue::string(self.context.sender.to_string())
                    .map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::TopLevelCaller => value(
                CharlieValue::string(self.context.contract_address.to_string())
                    .map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::MessageValue => value(
                CharlieValue::int(self.frame.value.as_u128()).map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::MessageData => {
                typed_value(&merge_message(self.frame.method, self.frame.data)?, 0)
            }
            CharlieHostRequest::MessageField { key } => {
                if key == "method" {
                    value(
                        CharlieValue::string(self.frame.method).map_err(NodeError::consensus)?,
                        0,
                    )
                } else {
                    typed_value(self.frame.data.get(&key).unwrap_or(&ContractValue::Null), 0)
                }
            }
            CharlieHostRequest::ContractAddress => value(
                CharlieValue::string(self.frame.contract_address.to_string())
                    .map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::TransactionId => value(
                CharlieValue::string(self.context.tx_id.to_string())
                    .map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::ChainId => value(
                CharlieValue::string(
                    self.context
                        .chain_context
                        .ok_or_else(|| {
                            NodeError::consensus("authenticated chain context unavailable")
                        })?
                        .chain_id
                        .to_string(),
                )
                .map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::GenesisHash => value(
                CharlieValue::string(
                    self.context
                        .chain_context
                        .ok_or_else(|| {
                            NodeError::consensus("authenticated chain context unavailable")
                        })?
                        .genesis_hash
                        .to_string(),
                )
                .map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::BlockIndex => value(
                CharlieValue::int(self.context.block_index).map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::TimestampMillis => value(
                CharlieValue::int(self.context.timestamp_ms).map_err(NodeError::consensus)?,
                0,
            ),
            CharlieHostRequest::StorageGet { account, slot } => {
                let account = account
                    .map(Address::parse)
                    .transpose()?
                    .unwrap_or_else(|| self.frame.contract_address.clone());
                CharlieValue::from_contract_value(
                    &read_storage(self.context, self.world, &account, &slot)?
                        .unwrap_or(ContractValue::Null),
                )
                .map(|value| CharlieHostOutcome::value(value, 0))
                .map_err(NodeError::consensus)
            }
            CharlieHostRequest::StorageScan {
                prefix,
                after,
                limit,
            } => {
                let page = scan_storage(
                    self.context,
                    self.world,
                    &self.frame.contract_address,
                    &prefix,
                    after.as_deref(),
                    limit,
                    self.vm.limits.max_array_length as usize,
                    gas_remaining,
                )?;
                typed_value(&page.value, page.gas_used)
            }
            CharlieHostRequest::StorageSet {
                slot,
                value: stored,
            } => {
                let stored = stored.to_contract_value().map_err(NodeError::consensus)?;
                let stored_bytes = ensure_storage_value_size(&stored)?;
                if self.world.storage_operations >= MAX_STORAGE_WRITES {
                    return Err(NodeError::consensus(
                        "contract storage write count exceeds limit",
                    ));
                }
                charge_effect_bytes(
                    self.world,
                    self.frame.contract_address.as_str().len() + slot.len() + stored_bytes,
                )?;
                self.world.storage_operations += 1;
                self.world
                    .stage_storage_write(&self.frame.contract_address, slot, Some(stored));
                empty(0)
            }
            CharlieHostRequest::StorageDelete { slot } => {
                if self.world.storage_operations >= MAX_STORAGE_WRITES {
                    return Err(NodeError::consensus(
                        "contract storage write count exceeds limit",
                    ));
                }
                charge_effect_bytes(
                    self.world,
                    self.frame.contract_address.as_str().len() + slot.len(),
                )?;
                self.world.storage_operations += 1;
                self.world
                    .stage_storage_write(&self.frame.contract_address, slot, None);
                empty(0)
            }
            CharlieHostRequest::Throw { message } => Err(NodeError::consensus(message)),
            CharlieHostRequest::EmitEvent { name, data } => {
                if !valid_event_name(&name) {
                    return Err(NodeError::consensus("invalid event name"));
                }
                let data = data.to_json().map_err(NodeError::consensus)?;
                let data_bytes = ensure_contract_value_size(&data, "Contract event data")?;
                if self.world.events.len() >= MAX_EVENTS {
                    return Err(NodeError::consensus("contract event count exceeds limit"));
                }
                charge_effect_bytes(
                    self.world,
                    self.frame.contract_address.as_str().len() + name.len() + data_bytes,
                )?;
                let event_index = self.world.events.len() as u32;
                self.world.events.push(ContractEvent {
                    contract_address: self.frame.contract_address.clone(),
                    tx_id: self.context.tx_id.clone(),
                    event_name: name,
                    data,
                    block_index: self.context.block_index,
                    timestamp_ms: self.context.timestamp_ms,
                    event_index,
                });
                empty(0)
            }
            CharlieHostRequest::NativeTransfer { to, amount } => {
                let to = self.context.contract_address.parse_same_namespace(to)?;
                let amount = charlie_u128(&amount, "transfer amount")?
                    .filter(|amount| *amount > 0)
                    .ok_or_else(|| NodeError::consensus("transfer amount must be positive"))?;
                if to == self.frame.contract_address {
                    return Err(NodeError::consensus("cannot transfer to self"));
                }
                stage_native_transfer(
                    self.context,
                    self.world,
                    &self.frame.contract_address,
                    &to,
                    Amount::from_satoshis(amount),
                )?;
                empty(0)
            }
            CharlieHostRequest::ContractCall {
                address,
                method,
                data,
                value: attached,
            } => {
                let data = data.to_contract_value().map_err(NodeError::consensus)?;
                let attached = match attached.as_ref() {
                    Some(value) => {
                        charlie_u128(value, "nested contract call value")?.ok_or_else(|| {
                            NodeError::consensus(
                                "nested contract call value must be an unsigned integer",
                            )
                        })?
                    }
                    None => 0,
                };
                let attached = Amount::from_satoshis(attached);
                let target = self
                    .context
                    .contract_address
                    .parse_same_namespace(&address)?;
                if !attached.is_zero() {
                    stage_native_transfer(
                        self.context,
                        self.world,
                        &self.frame.contract_address,
                        &target,
                        attached,
                    )?;
                }
                if target.as_str() == token_system_address(self.context.contract_address) {
                    let token_gas = token_method_gas(&method);
                    if token_gas > gas_remaining {
                        return Err(NodeError::contract_execution("Out of gas", gas_remaining));
                    }
                    let result = execute_token_call(
                        self.context.token_state,
                        &mut self.world.token_changes,
                        &mut self.world.token_spend,
                        &mut self.world.events,
                        self.context,
                        &self.frame.contract_address,
                        &method,
                        &data.to_json().map_err(NodeError::consensus)?,
                    )?;
                    borrowed_value(&result, token_gas)
                } else {
                    enter_contract_call(self.world, &target)?;
                    let compiled = self
                        .vm
                        .compiled_contract(self.context, self.world, &target)?;
                    let nested_frame = ExecutionFrame {
                        contract_address: target,
                        sender: self.frame.contract_address.clone(),
                        method: &method,
                        data: &data,
                        value: attached,
                    };
                    let nested = self.vm.execute_frame(
                        compiled,
                        &nested_frame,
                        self.context,
                        self.world,
                        self.depth + 1,
                        gas_remaining,
                    );
                    self.world.call_stack.pop();
                    let (result, nested_gas) = nested?;
                    CharlieValue::from_contract_value(&result.unwrap_or(ContractValue::Null))
                        .map(|value| CharlieHostOutcome::value(value, nested_gas))
                        .map_err(NodeError::consensus)
                }
            }
            CharlieHostRequest::ContractDeploy {
                init_data,
                code,
                salt,
            } => {
                if salt.is_empty() {
                    return Err(NodeError::consensus("invalid deploy salt"));
                }
                let child_address = if self.frame.contract_address.is_pq_contract() {
                    pq_internal_contract_address(&self.frame.contract_address, &code, &salt)?
                } else {
                    let code_hash = crate::canonical::keccak256_hex(code.as_bytes());
                    let seed = format!(
                        "riadchain:internal-deploy:v1:{}:{}:{}",
                        self.frame.contract_address.as_str(),
                        salt,
                        code_hash
                    );
                    let hash = crate::canonical::keccak256_hex(seed.as_bytes());
                    Address::parse_classic(format!("0xc1{}", &hash[26..64]))?
                };
                let code = ContractCode::from(code);
                let compiled = self.vm.compiled_program(&code)?;
                if visible_contract(self.context, self.world, &child_address)?.is_some() {
                    return Err(NodeError::consensus("Contract address already deployed"));
                }
                if self.world.internal_deployments >= MAX_INTERNAL_DEPLOYMENTS {
                    return Err(NodeError::consensus(
                        "internal contract deployment count exceeds limit",
                    ));
                }
                charge_effect_bytes(
                    self.world,
                    child_address.as_str().len() + code.len() + salt.len(),
                )?;
                self.world.internal_deployments += 1;
                self.world.contract_changes.insert(
                    child_address.clone(),
                    ContractRecord {
                        address: child_address.clone(),
                        code,
                        deployed_tx_id: self.context.tx_id.clone(),
                        upgrade_authority: None,
                    },
                );
                let data = init_data
                    .to_contract_value()
                    .map_err(NodeError::consensus)?;
                let child_frame = ExecutionFrame {
                    contract_address: child_address.clone(),
                    sender: self.frame.contract_address.clone(),
                    method: "init",
                    data: &data,
                    value: Amount::ZERO,
                };
                enter_contract_call(self.world, &child_address)?;
                let child = self.vm.execute_frame(
                    compiled,
                    &child_frame,
                    self.context,
                    self.world,
                    self.depth + 1,
                    gas_remaining,
                );
                self.world.call_stack.pop();
                let (_, nested_gas) = child?;
                value(
                    CharlieValue::string(child_address.to_string())
                        .map_err(NodeError::consensus)?,
                    nested_gas,
                )
            }
            CharlieHostRequest::ScheduleCall {
                address,
                method,
                data,
                delay_blocks,
                gas_limit,
            } => {
                let target = self
                    .context
                    .contract_address
                    .parse_same_namespace(address)?;
                let data = data.to_json().map_err(NodeError::consensus)?;
                let delay = charlie_u64(&delay_blocks, "schedule delay")?;
                let scheduled_gas = charlie_u64(&gas_limit, "scheduled gas")?;
                if method.is_empty() || method.len() > 128 {
                    return Err(NodeError::consensus("invalid scheduled method"));
                }
                let data_bytes = ensure_contract_value_size(&data, "Scheduled call data")?;
                if delay == 0 || delay > MAX_CONTRACT_SCHEDULE_DELAY_BLOCKS {
                    return Err(NodeError::consensus(
                        "contract schedule delay is outside protocol bounds",
                    ));
                }
                if scheduled_gas == 0 || scheduled_gas > u64::from(self.vm.limits.max_instructions)
                {
                    return Err(NodeError::consensus(
                        "contract scheduled gas is outside VM limits",
                    ));
                }
                let creates = self
                    .world
                    .scheduled_call_effects
                    .iter()
                    .filter(|effect| matches!(effect, ScheduledCallEffect::Create { .. }))
                    .count();
                if creates >= MAX_CONTRACT_SCHEDULES_PER_EXECUTION {
                    return Err(NodeError::consensus(
                        "contract scheduled call creation count exceeds limit",
                    ));
                }
                if target.as_str() != token_system_address(self.context.contract_address)
                    && visible_contract(self.context, self.world, &target)?.is_none()
                {
                    return Err(NodeError::consensus("unknown scheduled contract"));
                }
                let execute_at_height = self
                    .context
                    .block_index
                    .checked_add(delay)
                    .ok_or_else(|| NodeError::consensus("scheduled height overflow"))?;
                let effect_index = self.world.scheduled_call_effects.len();
                let schedule_id = TransactionId::parse(crate::canonical::keccak256_hex(
                    format!(
                        "riadchain:contract-schedule:v1:{}:{effect_index}",
                        self.context.tx_id
                    )
                    .as_bytes(),
                ))?;
                charge_effect_bytes(
                    self.world,
                    target.as_str().len() + method.len() + data_bytes + 32,
                )?;
                self.world
                    .scheduled_call_effects
                    .push(ScheduledCallEffect::Create {
                        schedule_id: schedule_id.clone(),
                        creator: self.frame.contract_address.clone(),
                        contract_address: target,
                        method,
                        data,
                        execute_at_height,
                        gas_limit: scheduled_gas,
                    });
                value(
                    CharlieValue::string(schedule_id.to_string()).map_err(NodeError::consensus)?,
                    scheduled_gas,
                )
            }
            CharlieHostRequest::CancelSchedule { schedule_id } => {
                let schedule_id = TransactionId::parse(schedule_id)?;
                charge_effect_bytes(self.world, 64 + self.frame.contract_address.as_str().len())?;
                self.world
                    .scheduled_call_effects
                    .push(ScheduledCallEffect::Cancel {
                        schedule_id,
                        requester: self.frame.contract_address.clone(),
                    });
                value(CharlieValue::bool(true), 0)
            }
        }
    }
}

impl CharlieVm {
    /// Create an adapter with immutable rules and genesis-authenticated limits.
    pub fn new(limits: VmLimits, rules: ProtocolRules) -> Self {
        Self::with_cache(limits, ProgramCache::default(), rules)
    }

    pub(crate) fn with_cache(
        limits: VmLimits,
        programs: ProgramCache,
        rules: ProtocolRules,
    ) -> Self {
        Self {
            limits,
            programs,
            rules,
        }
    }

    /// Compile and validate deployable contract source.
    pub fn validate_contract(&self, source: &str) -> Result<()> {
        self.validate_code(&ContractCode::from(source))
    }

    pub(crate) fn validate_code(&self, code: &ContractCode) -> Result<()> {
        self.compiled_program(code).map(|_| ())
    }

    /// Execute the canonical `main` entrypoint through the typed synchronous host.
    pub fn execute_method(&self, source: &str, context: &VmContext<'_>) -> Result<VmExecution> {
        self.execute_method_with_gas(source, context, u64::from(self.limits.max_instructions))
    }

    /// Execute a contract with the transaction-declared gas budget.
    pub fn execute_method_with_gas(
        &self,
        source: &str,
        context: &VmContext<'_>,
        gas_limit: u64,
    ) -> Result<VmExecution> {
        self.execute_contract_with_gas(&ContractCode::from(source), context, gas_limit)
    }

    pub(crate) fn execute_contract_with_gas(
        &self,
        code: &ContractCode,
        context: &VmContext<'_>,
        gas_limit: u64,
    ) -> Result<VmExecution> {
        let data = ContractValue::from_json(context.data).map_err(NodeError::consensus)?;
        self.execute_contract_value_with_gas(code, context, &data, gas_limit)
    }

    /// Execute typed view arguments without crossing the signed JSON adapter.
    pub(crate) fn execute_contract_value(
        &self,
        code: &ContractCode,
        context: &VmContext<'_>,
        data: &ContractValue,
    ) -> Result<VmExecution> {
        self.execute_contract_value_with_gas(
            code,
            context,
            data,
            u64::from(self.limits.max_instructions),
        )
    }

    fn execute_contract_value_with_gas(
        &self,
        code: &ContractCode,
        context: &VmContext<'_>,
        data: &ContractValue,
        gas_limit: u64,
    ) -> Result<VmExecution> {
        data.validate().map_err(NodeError::consensus)?;
        let frame = ExecutionFrame {
            contract_address: context.contract_address.clone(),
            sender: context.sender.clone(),
            method: context.method,
            data,
            value: context.value,
        };
        let receiving_balance = context
            .native_balances
            .get(context.contract_address)?
            .unwrap_or(Amount::ZERO)
            .checked_add(context.value)?;
        let mut native_balances = BTreeMap::new();
        if !context.value.is_zero() {
            native_balances.insert(context.contract_address.clone(), receiving_balance);
        }
        let mut world = ExecutionWorld {
            native_balances,
            token_spend: parse_token_spend_intents(context.token_spend, context.contract_address)?,
            call_stack: vec![context.contract_address.clone()],
            ..ExecutionWorld::default()
        };
        let compiled = self.compiled_program(code)?;
        let (return_value, gas_used) =
            self.execute_frame(compiled, &frame, context, &mut world, 0, gas_limit)?;
        ensure_event_effect_limits(&world.events)?;
        if world.storage_operations > MAX_STORAGE_WRITES
            || world.native_transfers.len() > MAX_NATIVE_TRANSFERS
            || world.internal_deployments > MAX_INTERNAL_DEPLOYMENTS
            || world.token_changes.len() > MAX_TOKEN_CHANGES
        {
            return Err(NodeError::consensus(
                "contract aggregate effect count exceeds limit",
            ));
        }
        let mut effects = Vec::new();
        for write in world.writes {
            if context.storage.get(&write.account, &write.slot)? != write.value {
                effects.push(VmEffect::Storage(write));
            }
        }
        effects.extend(
            world
                .token_changes
                .into_changes()
                .into_iter()
                .map(VmEffect::Token),
        );
        effects.extend(
            world
                .contract_changes
                .into_iter()
                .map(|(address, value)| ContractChange { address, value })
                .map(VmEffect::Contract),
        );
        effects.extend(
            world
                .native_transfers
                .into_iter()
                .map(VmEffect::NativeTransfer),
        );
        effects.extend(
            world
                .scheduled_call_effects
                .into_iter()
                .map(VmEffect::ScheduledCall),
        );
        Ok(VmExecution {
            gas_used,
            return_value,
            effects,
            events: world.events,
            call_trace: world.call_trace,
        })
    }

    /// Execute a native token call with the transaction-declared gas budget.
    pub fn execute_token_method_with_gas(
        &self,
        context: &VmContext<'_>,
        gas_limit: u64,
    ) -> Result<VmExecution> {
        let required_gas = token_method_gas(context.method);
        if required_gas > gas_limit {
            return Err(NodeError::contract_execution("Out of gas", gas_limit));
        }
        let mut token_changes = TokenChanges::default();
        let mut events = Vec::new();
        let mut token_spend =
            parse_token_spend_intents(context.token_spend, context.contract_address)?;
        let return_value = execute_token_call(
            context.token_state,
            &mut token_changes,
            &mut token_spend,
            &mut events,
            context,
            context.sender,
            context.method,
            context.data,
        )?;
        ensure_event_effect_limits(&events)?;
        if token_changes.len() > MAX_TOKEN_CHANGES {
            return Err(NodeError::consensus(
                "contract aggregate token change count exceeds limit",
            ));
        }
        Ok(VmExecution {
            gas_used: required_gas,
            return_value: Some(
                ContractValue::from_json(&return_value).map_err(NodeError::consensus)?,
            ),
            effects: token_changes
                .into_changes()
                .into_iter()
                .map(VmEffect::Token)
                .collect(),
            events,
            call_trace: vec![ContractCallTrace {
                call_index: 0,
                parent_call_index: -1,
                depth: 0,
                caller: context.sender.clone(),
                callee: context.contract_address.clone(),
                method: context.method.to_owned(),
                value_satoshis: context.value,
                succeeded: true,
                error: None,
                gas_used: required_gas,
            }],
        })
    }

    fn execute_frame(
        &self,
        compiled: Arc<CompiledProgram>,
        frame: &ExecutionFrame<'_>,
        context: &VmContext<'_>,
        world: &mut ExecutionWorld,
        depth: usize,
        gas_limit: u64,
    ) -> Result<(Option<ContractValue>, u64)> {
        let call_index = u32::try_from(world.call_trace.len())
            .map_err(|_| NodeError::consensus("contract call trace exceeds u32"))?;
        let parent_call_index = world.trace_stack.last().map_or(-1, |parent| *parent as i32);
        world.call_trace.push(ContractCallTrace {
            call_index,
            parent_call_index,
            depth: u32::try_from(depth)
                .map_err(|_| NodeError::consensus("contract call depth exceeds u32"))?,
            caller: frame.sender.clone(),
            callee: frame.contract_address.clone(),
            method: frame.method.to_owned(),
            value_satoshis: frame.value,
            succeeded: false,
            error: None,
            gas_used: 0,
        });
        world.trace_stack.push(call_index);
        let result = self.execute_frame_once(compiled, frame, context, world, depth, gas_limit);
        world.trace_stack.pop();
        if let Some(trace) = world.call_trace.get_mut(call_index as usize) {
            match &result {
                Ok((_, gas_used)) => {
                    trace.succeeded = true;
                    trace.gas_used = *gas_used;
                }
                Err(error) => {
                    trace.error = Some(error.to_string());
                    trace.gas_used = error.contract_gas_used().unwrap_or(0);
                }
            }
        }
        result
    }

    fn execute_frame_once(
        &self,
        compiled: Arc<CompiledProgram>,
        frame: &ExecutionFrame<'_>,
        context: &VmContext<'_>,
        world: &mut ExecutionWorld,
        depth: usize,
        gas_limit: u64,
    ) -> Result<(Option<ContractValue>, u64)> {
        if depth >= MAX_CALL_DEPTH {
            return Err(NodeError::consensus("nested contract call depth exceeded"));
        }
        let mut host = NodeCharlieHost {
            vm: self,
            frame,
            context,
            world,
            depth,
            failure: None,
        };
        let execution = execute_compiled(
            &compiled,
            CharlieRunConfig {
                entry: Some("main".to_owned()),
                stack: Vec::new(),
                gas_limit,
                limits: self.charlie_limits(),
                gas_costs: self.rules.charlie_gas_costs(),
                rules: self.rules.charlie_rules(),
            },
            &mut host,
        );
        if let Some(error) = host.failure {
            // Local state-table failures cannot become deterministic contract
            // failures: replay on healthy storage would execute their effects.
            match &error {
                NodeError::Storage(_)
                | NodeError::Io(_)
                | NodeError::UnsupportedProtocolVersion { .. } => return Err(error),
                #[cfg(not(target_arch = "wasm32"))]
                NodeError::QueryIndex(_) | NodeError::ResourceExhausted(_) => return Err(error),
                _ => {}
            }
            if matches!(self.rules, ProtocolRules::V2 | ProtocolRules::V3) {
                let interpreter_gas = match &execution {
                    Ok(result) => result.gas_used,
                    Err(error) => error.gas_used,
                };
                let gas_used = interpreter_gas
                    .saturating_add(error.contract_gas_used().unwrap_or(0))
                    .min(gas_limit);
                let reason = match error {
                    NodeError::ContractExecution { reason, .. } => reason,
                    error => error.to_string(),
                };
                return Err(NodeError::contract_execution(reason, gas_used));
            }
            return Err(error);
        }
        match execution {
            Ok(execution) => {
                let return_value = (|| {
                    let return_value = execution
                        .stack
                        .last()
                        .map(CharlieValue::to_contract_value)
                        .transpose()
                        .map_err(NodeError::consensus)?;
                    if let Some(value) = &return_value {
                        ensure_typed_value_size(value, "Contract return value")?;
                    }
                    Ok(return_value)
                })()
                .map_err(|error: NodeError| {
                    if matches!(self.rules, ProtocolRules::V2 | ProtocolRules::V3) {
                        NodeError::contract_execution(error.to_string(), execution.gas_used)
                    } else {
                        error
                    }
                })?;
                Ok((return_value, execution.gas_used))
            }
            Err(error) => Err(NodeError::contract_execution(error.error, error.gas_used)),
        }
    }

    fn compiled_program(&self, code: &ContractCode) -> Result<Arc<CompiledProgram>> {
        self.programs
            .get_or_compile(code, self.limits.max_instructions as usize, self.rules)
            .map_err(NodeError::consensus)
    }

    fn compiled_contract(
        &self,
        context: &VmContext<'_>,
        world: &ExecutionWorld,
        address: &Address,
    ) -> Result<Arc<CompiledProgram>> {
        let contract = visible_contract(context, world, address)?
            .ok_or_else(|| NodeError::consensus("unknown nested contract"))?;
        self.compiled_program(&contract.code)
    }

    fn charlie_limits(&self) -> CharlieLimits {
        CharlieLimits {
            max_stack_depth: self.limits.max_stack_depth as usize,
            max_return_stack_depth: self.limits.max_return_stack_depth as usize,
            max_memory_cells: self.limits.max_memory_cells as usize,
            max_instructions: self.limits.max_instructions as u64,
            max_string_chars: self.limits.max_string_chars as usize,
            max_array_length: self.limits.max_array_length as usize,
            max_big_int_bits: self.limits.max_big_int_bits as usize,
            max_pow_exponent: self.limits.max_pow_exponent as u64,
        }
    }
}

fn charlie_u128(value: &CharlieValue, name: &str) -> Result<Option<u128>> {
    value
        .as_int()
        .map(|value| {
            u128::try_from(value)
                .map(Some)
                .map_err(|_| NodeError::consensus(format!("{name} must be an unsigned integer")))
        })
        .unwrap_or(Ok(None))
}

fn charlie_u64(value: &CharlieValue, name: &str) -> Result<u64> {
    charlie_u128(value, name)?
        .and_then(|value| u64::try_from(value).ok())
        .ok_or_else(|| NodeError::consensus(format!("{name} must be an unsigned u64")))
}

fn stage_native_transfer(
    context: &VmContext<'_>,
    world: &mut ExecutionWorld,
    from: &Address,
    to: &Address,
    amount: Amount,
) -> Result<()> {
    if world.native_transfers.len() >= MAX_NATIVE_TRANSFERS {
        return Err(NodeError::consensus(
            "contract native transfer count exceeds limit",
        ));
    }
    charge_effect_bytes(world, from.as_str().len() + to.as_str().len() + 16)?;
    let available = current_native_balance(context, world, from)?;
    if available < amount {
        return Err(NodeError::consensus(
            "contract native balance is insufficient",
        ));
    }
    let recipient = current_native_balance(context, world, to)?;
    world
        .native_balances
        .insert(from.clone(), available.checked_sub(amount)?);
    world
        .native_balances
        .insert(to.clone(), recipient.checked_add(amount)?);
    world.native_transfers.push(NativeTransfer {
        from: from.clone(),
        to: to.clone(),
        amount,
    });
    Ok(())
}

fn charge_effect_bytes(world: &mut ExecutionWorld, bytes: usize) -> Result<()> {
    world.effect_bytes = world
        .effect_bytes
        .checked_add(bytes)
        .ok_or_else(|| NodeError::consensus("contract effect size overflow"))?;
    if world.effect_bytes > MAX_EFFECT_BYTES {
        return Err(NodeError::consensus(
            "contract aggregate effects exceed byte limit",
        ));
    }
    Ok(())
}

fn ensure_event_effect_limits(events: &[ContractEvent]) -> Result<()> {
    if events.len() > MAX_EVENTS {
        return Err(NodeError::consensus("contract event count exceeds limit"));
    }
    let bytes = events.iter().try_fold(0usize, |total, event| {
        let event_bytes = event
            .contract_address
            .as_str()
            .len()
            .checked_add(event.event_name.len())
            .and_then(|value| {
                serialized_len(&event.data)
                    .ok()
                    .and_then(|data_bytes| value.checked_add(data_bytes))
            })
            .ok_or_else(|| NodeError::consensus("contract effect size overflow"))?;
        total
            .checked_add(event_bytes)
            .ok_or_else(|| NodeError::consensus("contract effect size overflow"))
    })?;
    if bytes > MAX_EFFECT_BYTES {
        return Err(NodeError::consensus(
            "contract aggregate effects exceed byte limit",
        ));
    }
    Ok(())
}

fn current_native_balance(
    context: &VmContext<'_>,
    world: &ExecutionWorld,
    address: &Address,
) -> Result<Amount> {
    match world.native_balances.get(address) {
        Some(balance) => Ok(*balance),
        None => Ok(context
            .native_balances
            .get(address)?
            .unwrap_or(Amount::ZERO)),
    }
}

const TOKEN_SYSTEM_ADDRESS: &str = "0x0000000000000000000000000000000000001000";

pub(crate) fn token_system_address(namespace: &Address) -> &'static str {
    if namespace.is_pq() {
        PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS
    } else {
        TOKEN_SYSTEM_ADDRESS
    }
}

fn token_method_gas(method: &str) -> u64 {
    match method {
        "create" | "token-create" => 5_000,
        "mint" | "token-mint" | "burn" | "token-burn" => 500,
        "transfer" | "token-transfer" => 100,
        "balance" | "token-balance" | "supply" | "token-supply" | "metadata" | "token-metadata" => {
            50
        }
        _ => 100,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_token_call(
    token_state: &TokenState,
    changes: &mut TokenChanges,
    token_spend: &mut [TokenSpendIntent],
    events: &mut Vec<ContractEvent>,
    context: &VmContext<'_>,
    caller: &Address,
    method: &str,
    data: &Value,
) -> Result<Value> {
    let data = data
        .as_object()
        .ok_or_else(|| NodeError::consensus("token system call data must be an object"))?;
    match method {
        "create" | "token-create" => {
            let name = required_text(data, "name", 64)?;
            let symbol = required_text(data, "symbol", 16)?;
            let token_type = required_u128(data, &["type"])?;
            if token_type > 1 {
                return Err(NodeError::consensus("type must be 0 or 1"));
            }
            let max_supply = required_u128(data, &["maxSupply", "max-supply"])?;
            if max_supply == 0 || (token_type == 1 && max_supply != 1) {
                return Err(NodeError::consensus("invalid token max supply"));
            }
            let uri = data
                .get("uri")
                .filter(|value| !value.is_null())
                .map(|value| {
                    value
                        .as_str()
                        .filter(|text| !text.is_empty() && text.len() <= 512)
                        .map(str::to_owned)
                        .ok_or_else(|| NodeError::consensus("invalid token uri"))
                })
                .transpose()?;
            let token_id = changes.next_token_id(token_state);
            changes.next_token_id = Some(
                token_id
                    .checked_add(1)
                    .ok_or_else(|| NodeError::consensus("token id overflow"))?,
            );
            changes.records.insert(
                token_id,
                TokenRecord {
                    name: name.clone(),
                    symbol: symbol.clone(),
                    token_type: token_type as u8,
                    creator: caller.clone(),
                    supply: 0,
                    max_supply,
                    uri,
                },
            );
            push_token_event(
                events,
                context,
                caller,
                "TokenCreated",
                json_object([
                    ("token-id", bigint_json(token_id.to_string())),
                    ("name", Value::String(name)),
                    ("symbol", Value::String(symbol)),
                    ("type", bigint_json(token_type.to_string())),
                    ("creator", Value::String(caller.to_string())),
                    ("max-supply", bigint_json(max_supply.to_string())),
                ]),
            )?;
            Ok(bigint_json(token_id.to_string()))
        }
        "mint" | "token-mint" => {
            let token_id = required_u128(data, &["tokenId", "token-id"])?;
            let to = required_address(data, "to", context.contract_address)?;
            let amount = positive_amount(data, "amount")?;
            let mut record = changes
                .record(token_state, token_id)?
                .ok_or_else(|| NodeError::consensus("token not found"))?;
            if record.creator != *caller {
                return Err(NodeError::consensus("not authorized to mint"));
            }
            if record.token_type == 1 && amount != 1 {
                return Err(NodeError::consensus("NFT mint must use amount=1"));
            }
            let next_supply = record
                .supply
                .checked_add(amount)
                .ok_or_else(|| NodeError::consensus("token supply overflow"))?;
            if next_supply > record.max_supply {
                return Err(NodeError::consensus("max supply exceeded"));
            }
            let balance = changes.balance(token_state, token_id, &to)?;
            let balance = balance
                .checked_add(amount)
                .ok_or_else(|| NodeError::consensus("token balance overflow"))?;
            record.supply = next_supply;
            changes.records.insert(token_id, record);
            changes.balances.insert((token_id, to.clone()), balance);
            push_token_event(
                events,
                context,
                caller,
                "Mint",
                json_object([
                    ("token-id", bigint_json(token_id.to_string())),
                    ("to", Value::String(to.to_string())),
                    ("amount", bigint_json(amount.to_string())),
                ]),
            )?;
            Ok(Value::Bool(true))
        }
        "balance" | "token-balance" => {
            let token_id = required_u128(data, &["tokenId", "token-id"])?;
            let owner = required_address(data, "owner", context.contract_address)?;
            Ok(bigint_json(
                changes.balance(token_state, token_id, &owner)?.to_string(),
            ))
        }
        "supply" | "token-supply" => {
            let token_id = required_u128(data, &["tokenId", "token-id"])?;
            let record = changes
                .record(token_state, token_id)?
                .ok_or_else(|| NodeError::consensus("token not found"))?;
            Ok(bigint_json(record.supply.to_string()))
        }
        "transfer" | "token-transfer" => {
            let token_id = required_u128(data, &["tokenId", "token-id"])?;
            let from = required_address(data, "from", context.contract_address)?;
            let to = required_address(data, "to", context.contract_address)?;
            let amount = positive_amount(data, "amount")?;
            if from == to {
                return Err(NodeError::consensus("cannot transfer to self"));
            }
            authorize_token_spend(
                token_spend,
                context,
                caller,
                "transfer",
                token_id,
                amount,
                &from,
                Some(&to),
            )?;
            let record = changes
                .record(token_state, token_id)?
                .ok_or_else(|| NodeError::consensus("token not found"))?;
            if record.token_type == 1 && amount != 1 {
                return Err(NodeError::consensus("NFT transfer must use amount=1"));
            }
            let from_key = (token_id, from.clone());
            let from_balance = changes.balance(token_state, token_id, &from)?;
            if from_balance < amount {
                return Err(NodeError::consensus("insufficient balance"));
            }
            let to_key = (token_id, to.clone());
            let to_balance = changes.balance(token_state, token_id, &to)?;
            if record.token_type == 1 && to_balance != 0 {
                return Err(NodeError::consensus("NFT recipient already owns token"));
            }
            changes.balances.insert(from_key, from_balance - amount);
            changes.balances.insert(
                to_key,
                to_balance
                    .checked_add(amount)
                    .ok_or_else(|| NodeError::consensus("token balance overflow"))?,
            );
            push_token_event(
                events,
                context,
                caller,
                "Transfer",
                json_object([
                    ("from", Value::String(from.to_string())),
                    ("to", Value::String(to.to_string())),
                    ("token-id", bigint_json(token_id.to_string())),
                    ("amount", bigint_json(amount.to_string())),
                ]),
            )?;
            Ok(Value::Bool(true))
        }
        "burn" | "token-burn" => {
            let token_id = required_u128(data, &["tokenId", "token-id"])?;
            let from = required_address(data, "from", context.contract_address)?;
            let amount = positive_amount(data, "amount")?;
            authorize_token_spend(
                token_spend,
                context,
                caller,
                "burn",
                token_id,
                amount,
                &from,
                None,
            )?;
            let mut record = changes
                .record(token_state, token_id)?
                .ok_or_else(|| NodeError::consensus("token not found"))?;
            if record.token_type == 1 && amount != 1 {
                return Err(NodeError::consensus("NFT burn must use amount=1"));
            }
            let key = (token_id, from.clone());
            let balance = changes.balance(token_state, token_id, &from)?;
            if balance < amount {
                return Err(NodeError::consensus("insufficient balance to burn"));
            }
            changes.balances.insert(key, balance - amount);
            record.supply -= amount;
            changes.records.insert(token_id, record);
            push_token_event(
                events,
                context,
                caller,
                "Burn",
                json_object([
                    ("token-id", bigint_json(token_id.to_string())),
                    ("from", Value::String(from.to_string())),
                    ("amount", bigint_json(amount.to_string())),
                ]),
            )?;
            Ok(Value::Bool(true))
        }
        unsupported => Err(NodeError::consensus(format!(
            "Unsupported token method: {unsupported}"
        ))),
    }
}

fn required_text(data: &Map<String, Value>, key: &str, max: usize) -> Result<String> {
    data.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= max)
        .map(str::to_owned)
        .ok_or_else(|| NodeError::consensus(format!("{key} is required")))
}

fn parse_token_spend_intents(
    value: Option<&Value>,
    namespace: &Address,
) -> Result<Vec<TokenSpendIntent>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let entries = value
        .as_array()
        .ok_or_else(|| NodeError::consensus("tokenSpend must be an array"))?;
    if entries.len() > 32 {
        return Err(NodeError::consensus("tokenSpend has too many entries"));
    }
    entries
        .iter()
        .map(|entry| {
            let data = entry
                .as_object()
                .ok_or_else(|| NodeError::consensus("tokenSpend entry must be an object"))?;
            let operation = required_text(data, "operation", 16)?;
            if operation != "transfer" && operation != "burn" {
                return Err(NodeError::consensus(
                    "tokenSpend operation must be transfer or burn",
                ));
            }
            let token_id = required_u128(data, &["tokenId", "token-id"])?;
            let remaining = required_u128(data, &["maxAmount", "max-amount"])?;
            if token_id == 0 || remaining == 0 {
                return Err(NodeError::consensus(
                    "tokenSpend token and amount must be positive",
                ));
            }
            Ok(TokenSpendIntent {
                operation,
                token_id,
                remaining,
                allowed_contract: required_address_alias(
                    data,
                    &["allowedContract", "allowed-contract"],
                    namespace,
                )?,
                allowed_method: required_text_alias(
                    data,
                    &["allowedMethod", "allowed-method"],
                    64,
                )?,
                to: data
                    .get("to")
                    .filter(|value| !value.is_null())
                    .map(|value| {
                        namespace.parse_same_namespace(
                            value
                                .as_str()
                                .ok_or_else(|| NodeError::consensus("tokenSpend.to is invalid"))?,
                        )
                    })
                    .transpose()?,
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn authorize_token_spend(
    intents: &mut [TokenSpendIntent],
    context: &VmContext<'_>,
    caller: &Address,
    operation: &str,
    token_id: u128,
    amount: u128,
    from: &Address,
    to: Option<&Address>,
) -> Result<()> {
    if caller == from {
        return Ok(());
    }
    if caller != context.contract_address || from != context.sender {
        return Err(NodeError::consensus("not authorized"));
    }
    let intent = intents.iter_mut().find(|intent| {
        intent.operation == operation
            && intent.token_id == token_id
            && intent.remaining >= amount
            && intent.allowed_contract == *caller
            && intent.allowed_method == context.method
            && (operation != "transfer" || intent.to.as_ref() == to)
    });
    let Some(intent) = intent else {
        return Err(NodeError::consensus("not authorized"));
    };
    intent.remaining -= amount;
    Ok(())
}

fn required_text_alias(data: &Map<String, Value>, keys: &[&str], max: usize) -> Result<String> {
    keys.iter()
        .find_map(|key| data.get(*key))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= max)
        .map(str::to_owned)
        .ok_or_else(|| NodeError::consensus(format!("{} is required", keys[0])))
}

fn required_address_alias(
    data: &Map<String, Value>,
    keys: &[&str],
    namespace: &Address,
) -> Result<Address> {
    namespace.parse_same_namespace(required_text_alias(
        data,
        keys,
        address_text_limit(namespace),
    )?)
}

fn required_u128(data: &Map<String, Value>, keys: &[&str]) -> Result<u128> {
    let value = keys
        .iter()
        .find_map(|key| data.get(*key))
        .ok_or_else(|| NodeError::consensus(format!("{} is required", keys[0])))?;
    value_u128(value).ok_or_else(|| NodeError::consensus(format!("{} must be an integer", keys[0])))
}

fn positive_amount(data: &Map<String, Value>, key: &str) -> Result<u128> {
    let amount = required_u128(data, &[key])?;
    if amount == 0 {
        return Err(NodeError::consensus(format!("invalid {key}")));
    }
    Ok(amount)
}

fn value_u128(value: &Value) -> Option<u128> {
    value
        .as_u64()
        .map(u128::from)
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
        .or_else(|| {
            value
                .as_object()
                .filter(|value| value.len() == 1)
                .and_then(|value| value.get("__riadchainCanonicalBigInt"))
                .and_then(Value::as_str)
                .and_then(|value| value.parse().ok())
        })
}

fn required_address(data: &Map<String, Value>, key: &str, namespace: &Address) -> Result<Address> {
    namespace.parse_same_namespace(required_text(data, key, address_text_limit(namespace))?)
}

fn address_text_limit(namespace: &Address) -> usize {
    if namespace.is_pq() {
        riadchain_core::address::PQ_ACCOUNT_ADDRESS_LEN
    } else {
        42
    }
}

fn json_object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn push_token_event(
    events: &mut Vec<ContractEvent>,
    context: &VmContext<'_>,
    _caller: &Address,
    name: &str,
    data: Value,
) -> Result<()> {
    events.push(ContractEvent {
        contract_address: Address::parse(token_system_address(context.contract_address))?,
        tx_id: context.tx_id.clone(),
        event_name: name.to_owned(),
        data,
        block_index: context.block_index,
        timestamp_ms: context.timestamp_ms,
        event_index: events.len() as u32,
    });
    Ok(())
}

fn merge_message(method: &str, data: &ContractValue) -> Result<ContractValue> {
    let mut message = data.as_object().cloned().unwrap_or_default();
    message.insert("method".to_owned(), ContractValue::String(method.into()));
    ContractValue::record(message).map_err(NodeError::consensus)
}

fn typed_value(value: &ContractValue, gas_used: u64) -> Result<CharlieHostOutcome> {
    CharlieValue::from_contract_value(value)
        .map(|value| CharlieHostOutcome::value(value, gas_used))
        .map_err(NodeError::consensus)
}

fn borrowed_value(value: &Value, gas_used: u64) -> Result<CharlieHostOutcome> {
    CharlieValue::from_json(value)
        .map(|value| CharlieHostOutcome::value(value, gas_used))
        .map_err(NodeError::consensus)
}

fn read_storage(
    context: &VmContext<'_>,
    world: &ExecutionWorld,
    account: &Address,
    slot: &str,
) -> Result<Option<ContractValue>> {
    if let Some(index) = world
        .write_index
        .get(account)
        .and_then(|slots| slots.get(slot))
    {
        return Ok(world.writes[*index].value.clone());
    }
    context.storage.get(account, slot)
}

#[allow(clippy::too_many_arguments)]
fn scan_storage(
    context: &VmContext<'_>,
    world: &ExecutionWorld,
    account: &Address,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
    max_array_length: usize,
    gas_remaining: u64,
) -> Result<riadchain_core::storage_scan::StorageScanPage> {
    let lower = after.map(Excluded).unwrap_or(Included(prefix));
    let mut base = context.storage.range(account, prefix, after).peekable();
    let mut staged = world
        .write_index
        .get(account)
        .into_iter()
        .flat_map(|slots| slots.range::<str, _>((lower, Unbounded)))
        .peekable();
    let mut storage_error = None;
    let slots = std::iter::from_fn(|| {
        if base.peek().is_some_and(Result::is_err) {
            storage_error = base.next().and_then(Result::err);
            return None;
        }
        let base_key = base
            .peek()
            .and_then(|entry| entry.as_ref().ok())
            .map(|(key, _)| key.as_str());
        match (base_key, staged.peek()) {
            (Some(base_key), Some((staged_key, _))) if base_key < staged_key.as_str() => {
                let (key, value) = base
                    .next()
                    .expect("peeked base slot")
                    .expect("checked storage read");
                Some((key, Some(value)))
            }
            (Some(base_key), Some((staged_key, _))) => {
                if base_key == staged_key.as_str() {
                    base.next();
                }
                let (key, position) = staged.next().expect("peeked staged slot");
                Some((key.clone(), world.writes[*position].value.clone()))
            }
            (Some(_), None) => {
                let (key, value) = base
                    .next()
                    .expect("peeked base slot")
                    .expect("checked storage read");
                Some((key, Some(value)))
            }
            (None, Some(_)) => {
                let (key, position) = staged.next().expect("peeked staged slot");
                Some((key.clone(), world.writes[*position].value.clone()))
            }
            (None, None) => None,
        }
    });
    let result = riadchain_core::storage_scan::storage_scan_page_values(
        slots,
        prefix,
        after,
        limit,
        max_array_length,
        gas_remaining,
    );
    if let Some(error) = storage_error {
        return Err(error);
    }
    result.map_err(|error| NodeError::contract_execution(error.reason, error.gas_used))
}

fn visible_contract(
    context: &VmContext<'_>,
    world: &ExecutionWorld,
    address: &Address,
) -> Result<Option<ContractRecord>> {
    match world.contract_changes.get(address) {
        Some(record) => Ok(Some(record.clone())),
        None => context.contracts.get(address),
    }
}

fn enter_contract_call(world: &mut ExecutionWorld, target: &Address) -> Result<()> {
    if world.call_stack.iter().any(|address| address == target) {
        return Err(NodeError::consensus(
            "Reentrant or cyclic contract call is not allowed",
        ));
    }
    world.call_stack.push(target.clone());
    Ok(())
}

fn ensure_contract_value_size(value: &Value, label: &str) -> Result<usize> {
    let encoded_bytes = serialized_len(value)
        .map_err(|error| NodeError::consensus(format!("{label} cannot be encoded: {error}")))?;
    if encoded_bytes > MAX_CONTRACT_VALUE_BYTES {
        return Err(NodeError::consensus(format!(
            "{label} exceeds maximum size"
        )));
    }
    Ok(encoded_bytes)
}

fn ensure_storage_value_size(value: &ContractValue) -> Result<usize> {
    ensure_typed_value_size(value, "Contract storage value")
}

fn ensure_typed_value_size(value: &ContractValue, label: &str) -> Result<usize> {
    let bytes = value.encoded_len().map_err(NodeError::consensus)?;
    if bytes > MAX_CONTRACT_VALUE_BYTES {
        return Err(NodeError::consensus(format!(
            "{label} exceeds maximum size"
        )));
    }
    Ok(bytes)
}

fn valid_event_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn bigint_json(value: impl Into<String>) -> Value {
    let mut marker = Map::new();
    marker.insert(
        "__riadchainCanonicalBigInt".to_owned(),
        Value::String(value.into()),
    );
    Value::Object(marker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ProtocolParams;

    fn address(suffix: &str) -> Address {
        Address::parse(format!("0x{suffix:0>40}")).expect("test address")
    }

    fn tx_id() -> TransactionId {
        TransactionId::parse("01".repeat(32)).expect("test transaction id")
    }

    #[test]
    fn post_quantum_address_namespace_reaches_nested_and_token_execution() {
        let owner = Address::from_pq_account([3; 32]);
        let parent = Address::from_pq_contract([7; 32]);
        let asset_system = Address::parse_pq_contract(PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS).unwrap();
        let id = tx_id();
        let native_balances = StateTable::new();
        let contracts = StateTable::new();
        let storage = ContractStorage::default();
        let token_state = TokenState::default();
        let context = VmContext {
            chain_context: None,
            contract_address: &parent,
            sender: &owner,
            tx_id: &id,
            method: "run",
            data: &Value::Null,
            value: Amount::ZERO,
            storage: &storage,
            token_state: &token_state,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: 1,
            timestamp_ms: 1,
        };
        let vm = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V3);
        let child = ": init true ; : main init ;";
        let text = format!(
            r#": main "{owner}" account-address? if value-record {child:?} "child" contract-deploy! then ;"#,
        );
        let result = vm.execute_method(&text, &context).unwrap();
        let expected = pq_internal_contract_address(&parent, child, "child").unwrap();
        assert_eq!(
            result.return_value,
            Some(ContractValue::String(expected.to_string().into()))
        );
        assert!(result.effects.iter().any(
            |effect| matches!(effect, VmEffect::Contract(change) if change.address == expected)
        ));

        let classic = address("1234");
        let result = vm
            .execute_method(&format!(r#": main "{classic}" address-valid? ;"#), &context)
            .unwrap();
        assert_eq!(result.return_value, Some(ContractValue::Bool(false)));
        let data = serde_json::json!({"name":"Token", "symbol":"TOK", "type":0, "maxSupply": 10});
        let token_call = VmContext {
            contract_address: &asset_system,
            method: "create",
            data: &data,
            ..context
        };
        let result = vm
            .execute_token_method_with_gas(&token_call, 100_000)
            .unwrap();
        assert_eq!(result.events[0].contract_address, asset_system);
    }

    #[test]
    fn forwards_governed_memory_cells_to_charlie_core() {
        let mut limits = ProtocolParams::default().vm_limits;
        limits.max_memory_cells = 12_345;
        let core_limits = CharlieVm::new(limits, ProtocolRules::V1).charlie_limits();
        assert_eq!(core_limits.max_memory_cells, 12_345);
    }

    #[test]
    fn native_scalar_amount_checks_preserve_unsigned_failure_distinctions() {
        assert_eq!(
            charlie_u128(&CharlieValue::int(u128::MAX).unwrap(), "amount").unwrap(),
            Some(u128::MAX)
        );
        assert_eq!(
            charlie_u64(&CharlieValue::int(u64::MAX).unwrap(), "delay").unwrap(),
            u64::MAX
        );
        for value in [
            CharlieValue::int(-1).unwrap(),
            CharlieValue::int_decimal("340282366920938463463374607431768211456").unwrap(),
        ] {
            assert!(
                charlie_u128(&value, "amount")
                    .unwrap_err()
                    .to_string()
                    .contains("amount must be an unsigned integer")
            );
        }
        for value in [
            CharlieValue::string("7").unwrap(),
            CharlieValue::bool(true),
            CharlieValue::null(),
        ] {
            assert_eq!(charlie_u128(&value, "amount").unwrap(), None);
            assert!(
                charlie_u64(&value, "delay")
                    .unwrap_err()
                    .to_string()
                    .contains("delay must be an unsigned u64")
            );
        }
        assert!(
            charlie_u64(
                &CharlieValue::int(u128::from(u64::MAX) + 1).unwrap(),
                "delay"
            )
            .unwrap_err()
            .to_string()
            .contains("delay must be an unsigned u64")
        );
    }

    #[test]
    fn native_scalar_hosts_preserve_metadata_maximum_transfers_and_vm_limits() {
        let contract = address("c1");
        let sender = address("a1");
        let recipient = address("a2");
        let id = tx_id();
        let storage = ContractStorage::default();
        let tokens = TokenState::default();
        let native_balances = StateTable::new();
        let contracts = StateTable::new();
        let data = Value::Null;
        let context = VmContext {
            chain_context: None,
            contract_address: &contract,
            sender: &sender,
            tx_id: &id,
            method: "deposit",
            data: &data,
            value: Amount::from_satoshis(u128::MAX),
            storage: &storage,
            token_state: &tokens,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: u64::MAX,
            timestamp_ms: u64::MAX,
        };
        let code = format!(
            r#": main
            msg-value@ {maximum} =
            contract-address@ get-balance {maximum} = and
            msg-sender@ "{sender}" = and tx-origin@ "{sender}" = and
            top-level-caller@ "{contract}" = and contract-address@ "{contract}" = and
            tx-id@ "{id}" = and "method" msg@ "deposit" = and
            block-index@ {height} = and timestamp-ms@ {height} = and
            "message" "invalid-signature" "invalid-address" verify-sig not and
            msg-value@ "{recipient}" transfer!
            contract-address@ get-balance 0 = and ;"#,
            maximum = u128::MAX,
            height = u64::MAX,
        );
        let vm = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1);
        let execution = vm.execute_method(&code, &context).unwrap();
        assert_eq!(execution.return_value, Some(ContractValue::Bool(true)));
        assert_eq!(
            execution.effects,
            vec![VmEffect::NativeTransfer(NativeTransfer {
                from: contract.clone(),
                to: recipient,
                amount: Amount::from_satoshis(u128::MAX),
            })]
        );

        let mut limits = ProtocolParams::default().vm_limits;
        limits.max_big_int_bits = 32;
        let restricted = CharlieVm::new(limits, ProtocolRules::V1);
        for word in [
            "msg-value@",
            "contract-address@ get-balance",
            "block-index@",
            "timestamp-ms@",
        ] {
            let error = restricted
                .execute_method(&format!(": main {word} ;"), &context)
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("BigInt exceeds maximum bit length"),
                "{word}: {error}"
            );
        }
    }

    #[test]
    fn repeated_storage_writes_read_latest_value_and_emit_only_final_effects() {
        let contract = address("c1");
        let sender = address("a1");
        let id = tx_id();
        let mut storage = ContractStorage::default();
        storage.insert(&contract, "slot", Value::String("original".into()));
        let tokens = TokenState::default();
        let native_balances = StateTable::new();
        let contracts = StateTable::new();
        let data = Value::Null;
        let context = VmContext {
            chain_context: None,
            contract_address: &contract,
            sender: &sender,
            tx_id: &id,
            method: "main",
            data: &data,
            value: Amount::ZERO,
            storage: &storage,
            token_state: &tokens,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: 0,
            timestamp_ms: 0,
        };
        let execution = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1)
            .execute_method(
                r#": main
                "first" "slot" store-storage
                "other" "other-slot" store-storage
                "slot" storage@ "first" = if else "stale set" contract-throw then
                "slot" delete-storage
                "slot" storage@ null = if else "stale delete" contract-throw then
                "second" "slot" store-storage
                "slot" storage@ ;"#,
                &context,
            )
            .unwrap();
        assert_eq!(
            execution.return_value,
            Some(ContractValue::String("second".into()))
        );
        let values = execution
            .effects
            .iter()
            .filter_map(|effect| match effect {
                VmEffect::Storage(write) => Some(write.value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            values,
            vec![
                Some(ContractValue::String("second".into())),
                Some(ContractValue::String("other".into()))
            ]
        );
        assert_eq!(
            storage.get(&contract, "slot").unwrap(),
            Some(ContractValue::String("original".into()))
        );
    }

    #[test]
    fn contract_effect_values_and_event_names_are_bounded() {
        assert!(valid_event_name("Pool.Swap:AToB_1"));
        assert!(!valid_event_name(""));
        assert!(!valid_event_name("contains whitespace"));
        assert!(!valid_event_name(&"x".repeat(65)));

        let oversized = Value::Array(vec![
            Value::String("a".repeat(32 * 1024)),
            Value::String("b".repeat(32 * 1024)),
        ]);
        assert!(
            ensure_contract_value_size(&oversized, "Contract event data")
                .expect_err("aggregate value must be bounded")
                .to_string()
                .contains("Contract event data exceeds maximum size")
        );
    }

    #[test]
    fn storage_coalescing_omits_unchanged_values_and_distinguishes_null_from_absence() {
        let contract = address("c1");
        let mut storage = ContractStorage::default();
        storage.insert(&contract, "stable", Value::String("original".to_owned()));
        storage.insert(&contract, "deleted-null", Value::Null);
        storage.insert(&contract, "stable-null", Value::Null);
        let source = r#": main
            "temporary" "stable" store-storage
            "original" "stable" store-storage
            null "new-null" store-storage
            null "stable-null" store-storage
            "deleted-null" delete-storage
            "absent" delete-storage
            true "temporary" store-storage
            "temporary" delete-storage true ;"#;
        let execution = execute_with_test_storage(source, &Value::Null, &storage, 100_000)
            .expect("final storage journal");
        assert_eq!(
            execution.effects,
            vec![
                VmEffect::Storage(StorageWrite {
                    account: contract.clone(),
                    slot: "new-null".to_owned(),
                    value: Some(ContractValue::Null),
                }),
                VmEffect::Storage(StorageWrite {
                    account: contract,
                    slot: "deleted-null".to_owned(),
                    value: None,
                }),
            ]
        );
        assert_eq!(
            storage.len().unwrap(),
            3,
            "VM must not mutate pre-call storage"
        );
    }

    #[test]
    fn repeated_and_unchanged_storage_operations_keep_gas_and_host_limits() {
        let storage = ContractStorage::default();
        let data = Value::Null;
        let same_slot =
            ": main 0 begin dup 8 < while true \"slot\" store-storage 1 + repeat drop true ;";
        let coalesced = execute_with_test_storage(same_slot, &data, &storage, 100_000)
            .expect("coalesced execution");
        // Every host write is charged even though only one final effect remains.
        let once = execute_with_test_storage(
            ": main true \"slot\" store-storage true ;",
            &data,
            &storage,
            100_000,
        )
        .unwrap();
        assert_eq!(coalesced.effects.len(), 1);
        assert!(coalesced.gas_used >= once.gas_used + 7_000);
        let error = execute_with_test_storage(same_slot, &data, &storage, coalesced.gas_used - 1)
            .expect_err("coalescing must not bypass the gas budget");
        assert!(error.to_string().contains("Out of gas"), "{error}");
        let mut unchanged_storage = ContractStorage::default();
        unchanged_storage.insert(&address("c1"), "slot", Value::Bool(true));
        let unchanged = execute_with_test_storage(same_slot, &data, &unchanged_storage, 100_000)
            .expect("unchanged final effect");
        assert!(unchanged.effects.is_empty());
        assert_eq!(unchanged.gas_used, coalesced.gas_used);
        let too_many =
            ": main 0 begin dup 513 < while true \"slot\" store-storage 1 + repeat drop ;";
        let error = execute_with_test_storage(too_many, &data, &storage, 1_000_000)
            .expect_err("repeated writes must retain the host-call limit");
        assert!(
            error
                .to_string()
                .contains("Charlie host call limit exceeded"),
            "{error}"
        );
    }

    #[test]
    fn borrowed_message_and_storage_values_have_fresh_mutable_containers() {
        let payload = serde_json::json!({ "nested": [1, 2], "padding": "x".repeat(24_000) });
        let data = serde_json::json!({ "payload": payload, "method": "wrong" });
        let mut storage = ContractStorage::default();
        storage.insert(&address("c1"), "slot", data["payload"].clone());
        let source = r#": main
            "payload" msg@ dup "nested" value@ 99 swap 0 value! drop
            "payload" msg@ "nested" value@ 0 value-index@ 1 =
            msg-data@ dup "payload" value@ "nested" value@ 99 swap 0 value! drop
            msg-data@ "payload" value@ "nested" value@ 0 value-index@ 1 = and
            "method" msg@ "write" = and
            msg-data@ "method" value@ "write" = and
            "slot" storage@ dup "nested" value@ 99 swap 0 value! drop
            "slot" storage@ "nested" value@ 0 value-index@ 1 = and ;"#;
        let execution = execute_with_test_storage(source, &data, &storage, 100_000)
            .expect("borrowed inputs are converted to isolated runtime containers");
        assert_eq!(execution.return_value, Some(ContractValue::Bool(true)));
        assert_eq!(data["payload"]["nested"][0], 1);
        assert_eq!(
            storage.get(&address("c1"), "slot").unwrap(),
            Some(ContractValue::from_json(&data["payload"]).unwrap())
        );
        let fields = r#": main "payload" msg@ null = msg-data@ "payload" value@ null = and
            "method" msg@ "write" = and msg-data@ "method" value@ "write" = and ;"#;
        for non_object in [Value::Null, serde_json::json!([1, 2]), Value::Bool(true)] {
            assert_eq!(
                execute_with_test_storage(fields, &non_object, &storage, 100_000)
                    .unwrap()
                    .return_value,
                Some(ContractValue::Bool(true)),
            );
        }
    }

    #[test]
    fn nested_calls_preserve_records_that_resemble_json_integer_markers() {
        let child_source = r#": main "method" msg@ "init" = if true else
            value-record dup "__riadchainCanonicalBigInt" msg@ swap
            "__riadchainCanonicalBigInt" value! then ;"#;
        let encoded_source = serde_json::to_string(child_source).unwrap();
        let source = format!(
            r#": main value-record {encoded_source} "child" contract-deploy! >r
            value-record dup "7" swap "__riadchainCanonicalBigInt" value!
            "echo" r@ contract-call! rdrop dup "slot" store-storage ;"#
        );
        let execution =
            execute_with_test_storage(&source, &Value::Null, &ContractStorage::default(), 100_000)
                .unwrap();
        let expected = ContractValue::record(BTreeMap::from([(
            "__riadchainCanonicalBigInt".into(),
            ContractValue::string("7").unwrap(),
        )]))
        .unwrap();
        assert_eq!(execution.return_value, Some(expected.clone()));
        assert!(execution.effects.iter().any(|effect| matches!(effect,
            VmEffect::Storage(write) if write.slot == "slot" && write.value.as_ref() == Some(&expected))));
    }

    #[test]
    fn newly_deployed_contract_can_be_called_and_reads_its_coalesced_init_storage() {
        let child_source = r#": main "method" msg@ "init" = if
            "first" "slot" store-storage
            else "slot" storage@ "first" = if else "missing init value" contract-throw then
            "second" "slot" store-storage "slot" storage@ then ;"#;
        let encoded_source = serde_json::to_string(child_source).unwrap();
        let source = format!(
            ": main value-record {encoded_source} \"child\" contract-deploy! >r
            value-record \"update\" r@ contract-call! rdrop ;"
        );
        let execution =
            execute_with_test_storage(&source, &Value::Null, &ContractStorage::default(), 100_000)
                .expect("newly deployed code and storage remain visible during execution");
        assert_eq!(
            execution.return_value,
            Some(ContractValue::String("second".into()))
        );
        let child = execution
            .effects
            .iter()
            .find_map(|effect| match effect {
                VmEffect::Contract(change) => Some(&change.address),
                _ => None,
            })
            .expect("internal deployment effect");
        let writes = execution
            .effects
            .iter()
            .filter_map(|effect| match effect {
                VmEffect::Storage(write) => Some(write),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 1);
        assert_eq!(&writes[0].account, child);
        assert_eq!(
            writes[0].value,
            Some(ContractValue::String("second".into()))
        );
        assert_eq!(execution.call_trace.len(), 3);
        assert_eq!(execution.call_trace[1].method, "init");
        assert_eq!(execution.call_trace[2].method, "update");
        assert_eq!(execution.call_trace[1].parent_call_index, 0);
        assert_eq!(execution.call_trace[2].parent_call_index, 0);
        assert!(execution.call_trace.iter().all(|trace| trace.succeeded));
    }

    fn execute_with_test_storage(
        code: &str,
        data: &Value,
        storage: &ContractStorage,
        gas_limit: u64,
    ) -> Result<VmExecution> {
        execute_with_test_vm(
            &CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1),
            &ContractCode::from(code),
            data,
            storage,
            gas_limit,
        )
    }

    fn execute_with_test_vm(
        vm: &CharlieVm,
        code: &ContractCode,
        data: &Value,
        storage: &ContractStorage,
        gas_limit: u64,
    ) -> Result<VmExecution> {
        let contract = address("c1");
        let sender = address("a1");
        let target = address("c2");
        let id = tx_id();
        let tokens = TokenState::default();
        let native_balances = StateTable::new();
        let mut contracts = StateTable::new();
        contracts
            .insert(
                target.clone(),
                ContractRecord {
                    address: target,
                    code: ": main true ;".into(),
                    deployed_tx_id: id.clone(),
                    upgrade_authority: None,
                },
            )
            .unwrap();
        let context = VmContext {
            chain_context: None,
            contract_address: &contract,
            sender: &sender,
            tx_id: &id,
            method: "write",
            data,
            value: Amount::ZERO,
            storage,
            token_state: &tokens,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: 3,
            timestamp_ms: 42,
        };
        vm.execute_contract_with_gas(code, &context, gas_limit)
    }

    #[test]
    fn cached_program_execution_preserves_receipts_and_isolates_runtime_values_and_journals() {
        let vm = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1);
        let clone = vm.clone();
        let code = ContractCode::from(
            r#": main
            "payload" msg@ dup "nested" value@ 99 swap 0 value!
            "slot" store-storage
            "payload" msg@ "nested" value@ 0 value-index@ 1 =
            "slot" storage@ "nested" value@ 0 value-index@ 99 = and
            "payload" msg@ "Result" emit-event ;"#,
        );
        let data = serde_json::json!({ "payload": { "nested": [1, 2] } });
        let storage = ContractStorage::default();
        let cold = execute_with_test_vm(&vm, &code, &data, &storage, 100_000)
            .expect("cold compiled execution");
        assert_eq!(cold.return_value, Some(ContractValue::Bool(true)));
        for _ in 0..3 {
            let warm = execute_with_test_vm(&clone, &code, &data, &storage, 100_000)
                .expect("reused program execution");
            assert_eq!(warm, cold, "cache cannot retain mutable execution state");
        }
        assert!(Arc::ptr_eq(
            &vm.compiled_program(&code).unwrap(),
            &clone.compiled_program(&code).unwrap(),
        ));
        let mut limits = ProtocolParams::default().vm_limits;
        limits.max_instructions = 1;
        let restricted = CharlieVm::with_cache(limits, vm.programs.clone(), vm.rules);
        let error = execute_with_test_vm(&restricted, &code, &data, &storage, 100_000)
            .expect_err("warm program still follows current protocol limits");
        assert!(
            error
                .to_string()
                .contains("contract static instruction count exceeds VM limit")
        );
    }

    fn execute_size_limited_payload(code: &str, payload: &Value) -> Result<VmExecution> {
        execute_with_test_storage(
            code,
            &serde_json::json!({ "payload": payload }),
            &ContractStorage::default(),
            100_000,
        )
    }

    fn full_size_payload(binary: bool) -> Value {
        // Typed strings have a tuple/tag plus a three-byte CBOR text header.
        // JSON strings include quotes and encode each newline as two bytes.
        Value::String("\n".repeat(if binary {
            MAX_CONTRACT_VALUE_BYTES - 5
        } else {
            (MAX_CONTRACT_VALUE_BYTES - 2) / 2
        }))
    }

    #[test]
    fn contract_value_limits_follow_the_persisted_encoding() {
        let target = address("c2");
        let sources = [
            (
                ": main \"payload\" msg@ \"slot\" store-storage true ;".to_owned(),
                "Contract storage value",
                true,
            ),
            (
                ": main \"payload\" msg@ \"Size\" emit-event true ;".to_owned(),
                "Contract event data",
                false,
            ),
            (
                format!(": main \"payload\" msg@ \"tick\" \"{target}\" 3 25000 schedule-call! ;"),
                "Scheduled call data",
                false,
            ),
            (
                ": main \"payload\" msg@ ;".to_owned(),
                "Contract return value",
                true,
            ),
        ];
        for (source, label, binary) in sources {
            let boundary = full_size_payload(binary);
            let typed = ContractValue::from_json(&boundary).unwrap();
            if binary {
                assert_eq!(typed.encoded_len().unwrap(), MAX_CONTRACT_VALUE_BYTES);
            } else {
                assert_eq!(serialized_len(&boundary).unwrap(), MAX_CONTRACT_VALUE_BYTES);
            }
            let execution = execute_size_limited_payload(&source, &boundary)
                .expect("exact encoded limit is allowed");
            if label == "Contract storage value" {
                assert!(matches!(execution.effects.as_slice(),
                    [VmEffect::Storage(write)] if write.value.as_ref() == Some(&typed)));
            } else if label == "Contract event data" {
                assert_eq!(execution.events[0].data, boundary);
            } else if label == "Scheduled call data" {
                assert!(matches!(execution.effects.as_slice(),
                    [VmEffect::ScheduledCall(ScheduledCallEffect::Create { data, .. })]
                        if data == &boundary));
            } else {
                assert_eq!(execution.return_value, Some(typed));
            }
            let oversized = Value::String(format!("{}\n", boundary.as_str().unwrap()));
            let error = execute_size_limited_payload(&source, &oversized)
                .expect_err("encoded bytes above the limit must fail");
            assert!(
                error
                    .to_string()
                    .contains(&format!("{label} exceeds maximum size")),
                "{error}"
            );
        }
    }

    #[test]
    fn contract_effect_byte_limit_counts_encoded_payloads_and_metadata() {
        for (host_effect, binary) in [
            ("\"slot\" store-storage", true),
            ("\"Size\" emit-event", false),
        ] {
            let boundary = full_size_payload(binary);
            let source = |count| {
                format!(
                    ": main 0 begin dup {count} < while \
                 \"payload\" msg@ {host_effect} 1 + repeat drop true ;"
                )
            };
            let execution = execute_size_limited_payload(&source(63), &boundary)
                .expect("63 effects stay below four MiB");
            if binary {
                assert_eq!(execution.effects.len(), 1);
                assert!(execution.events.is_empty());
            } else {
                assert_eq!(execution.events.len(), 63);
            }
            let error = execute_size_limited_payload(&source(64), &boundary)
                .expect_err("64 full-sized payloads plus metadata exceed four MiB");
            assert!(
                error
                    .to_string()
                    .contains("contract aggregate effects exceed byte limit"),
                "{error}"
            );
        }
    }

    #[test]
    fn contract_schedule_effect_is_deterministic_and_reserves_gas() {
        let creator = address("c1");
        let target = address("c2");
        let origin = address("a1");
        let id = tx_id();
        let storage = ContractStorage::default();
        let tokens = TokenState::default();
        let native_balances = StateTable::new();
        let mut contracts = StateTable::new();
        contracts
            .insert(
                target.clone(),
                ContractRecord {
                    address: target.clone(),
                    code: ": main true ;".into(),
                    deployed_tx_id: id.clone(),
                    upgrade_authority: None,
                },
            )
            .unwrap();
        let data = Value::Null;
        let context = VmContext {
            chain_context: None,
            contract_address: &creator,
            sender: &origin,
            tx_id: &id,
            method: "arm",
            data: &data,
            value: Amount::ZERO,
            storage: &storage,
            token_state: &tokens,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: 40,
            timestamp_ms: 42,
        };
        let code = format!(": main value-record \"tick\" \"{target}\" 3 25000 schedule-call! ;");

        let execution = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1)
            .execute_method_with_gas(&code, &context, 100_000)
            .expect("contract schedule");
        let expected_id = TransactionId::parse(crate::canonical::keccak256_hex(
            format!("riadchain:contract-schedule:v1:{id}:0").as_bytes(),
        ))
        .unwrap();
        assert!(execution.gas_used >= 25_000);
        assert_eq!(
            execution.return_value,
            Some(ContractValue::String(expected_id.to_string().into()))
        );
        assert_eq!(
            execution.effects,
            vec![VmEffect::ScheduledCall(ScheduledCallEffect::Create {
                schedule_id: expected_id,
                creator,
                contract_address: target,
                method: "tick".to_owned(),
                data: serde_json::json!({}),
                execute_at_height: 43,
                gas_limit: 25_000,
            })]
        );
    }

    #[test]
    fn household_package_registry_validates_and_records_internal_deployment() {
        let registry = address("c011111111111111111111111111111111111111");
        let owner = address("7e5f4552091a69125d5dfcb7b8c2659029395bdf");
        let id = tx_id();
        let code = include_str!("../../../examples/household/contracts/package-registry.charlie");
        let child_code = ": init true ; : main init ;\n";
        let source_hash = crate::canonical::keccak256_hex(child_code.as_bytes());
        let package = serde_json::json!({
            "name": "home.lighting",
            "version": "1.0.0",
            "owner": owner.as_str(),
            "description": "Household lighting controller",
            "sourceHash": source_hash,
            "sourceCid": null,
            "hostCapabilities": [],
            "compileStatus": "pending",
            "status": "active",
            "deployments": [],
            "index": bigint_json("1"),
            "revision": bigint_json("1"),
            "createdAtHeight": bigint_json("1"),
            "updatedAtHeight": bigint_json("1"),
        });
        let mut storage = ContractStorage::default();
        storage.insert(&registry, "package:home.lighting:1.0.0", package);
        let tokens = TokenState::default();
        let native_balances = StateTable::new();
        let contracts = StateTable::new();
        let data = serde_json::json!({
            "name": "home.lighting",
            "version": "1.0.0",
            "source": child_code,
            "salt": "primary",
            "initData": {},
        });
        let context = VmContext {
            chain_context: None,
            contract_address: &registry,
            sender: &owner,
            tx_id: &id,
            method: "deployPackage",
            data: &data,
            value: Amount::ZERO,
            storage: &storage,
            token_state: &tokens,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: 9,
            timestamp_ms: 42,
        };

        let execution = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1)
            .execute_method(code, &context)
            .expect("registered package deployment");
        let child = match execution.return_value.as_ref() {
            Some(ContractValue::String(address)) => {
                Address::parse(address.as_ref()).expect("child address")
            }
            value => panic!("unexpected package deployment result: {value:?}"),
        };
        assert!(child.as_str().starts_with("0xc1"));
        assert!(execution.effects.iter().any(|effect| matches!(
            effect,
            VmEffect::Contract(change)
                if change.address == child && change.value.code.as_str() == child_code
        )));
        let package_write = execution
            .effects
            .iter()
            .find_map(|effect| match effect {
                VmEffect::Storage(write) if write.slot == "package:home.lighting:1.0.0" => {
                    write.value.as_ref()
                }
                _ => None,
            })
            .expect("updated package record");
        assert_eq!(
            package_write
                .get("compileStatus")
                .and_then(ContractValue::as_str),
            Some("validated")
        );
        assert_eq!(
            package_write.get("deployments").unwrap().to_json().unwrap(),
            serde_json::json!([child])
        );
        assert_eq!(execution.events[0].event_name, "PackageDeployed");
    }

    #[test]
    fn value_call_forwards_value_and_preserves_call_identities() {
        let caller = address("c1");
        let callee = address("c2");
        let recipient = address("c3");
        let origin = address("a1");
        let callee_code = format!(
            ": main msg-value@ 25 = msg-sender@ \"{caller}\" = and \
             tx-origin@ \"{origin}\" = and top-level-caller@ \"{caller}\" = and \
             contract-address@ get-balance 25 = and \
             \"{caller}\" get-balance 85 = and \
             25 \"{recipient}\" transfer! ;"
        );
        let caller_code =
            format!(": main value-record \"deposit\" \"{callee}\" 25 contract-call-value! ;");
        let id = tx_id();
        let storage = ContractStorage::default();
        let tokens = TokenState::default();
        let mut native_balances = StateTable::new();
        native_balances
            .insert(caller.clone(), Amount::from_satoshis(10))
            .unwrap();
        let mut contracts = StateTable::new();
        contracts
            .insert(
                callee.clone(),
                ContractRecord {
                    address: callee.clone(),
                    code: callee_code.into(),
                    deployed_tx_id: id.clone(),
                    upgrade_authority: None,
                },
            )
            .unwrap();
        let data = Value::Null;
        let context = VmContext {
            chain_context: None,
            contract_address: &caller,
            sender: &origin,
            tx_id: &id,
            method: "route",
            data: &data,
            value: Amount::from_satoshis(100),
            storage: &storage,
            token_state: &tokens,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: 7,
            timestamp_ms: 42,
        };

        let execution = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1)
            .execute_method(&caller_code, &context)
            .expect("value-carrying nested call");

        assert_eq!(execution.return_value, Some(ContractValue::Bool(true)));
        assert_eq!(execution.call_trace.len(), 2);
        assert_eq!(execution.call_trace[0].call_index, 0);
        assert_eq!(execution.call_trace[0].parent_call_index, -1);
        assert_eq!(execution.call_trace[0].caller, origin);
        assert_eq!(execution.call_trace[0].callee, caller);
        assert_eq!(execution.call_trace[0].method, "route");
        assert!(execution.call_trace[0].succeeded);
        assert_eq!(execution.call_trace[1].call_index, 1);
        assert_eq!(execution.call_trace[1].parent_call_index, 0);
        assert_eq!(execution.call_trace[1].depth, 1);
        assert_eq!(execution.call_trace[1].callee, callee);
        assert_eq!(
            execution.call_trace[1].value_satoshis,
            Amount::from_satoshis(25)
        );
        assert!(execution.call_trace[1].succeeded);
        let native_transfers = execution
            .effects
            .into_iter()
            .filter_map(|effect| match effect {
                VmEffect::NativeTransfer(transfer) => Some(transfer),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            native_transfers,
            vec![
                NativeTransfer {
                    from: caller,
                    to: callee.clone(),
                    amount: Amount::from_satoshis(25),
                },
                NativeTransfer {
                    from: callee,
                    to: recipient,
                    amount: Amount::from_satoshis(25),
                },
            ]
        );
    }

    #[test]
    fn value_call_rejects_negative_amounts() {
        let caller = address("c1");
        let callee = address("c2");
        let origin = address("a1");
        let caller_code =
            format!(": main value-record \"deposit\" \"{callee}\" -1 contract-call-value! ;");
        let id = tx_id();
        let storage = ContractStorage::default();
        let tokens = TokenState::default();
        let native_balances = StateTable::new();
        let mut contracts = StateTable::new();
        contracts
            .insert(
                callee.clone(),
                ContractRecord {
                    address: callee,
                    code: ": main msg-value@ ;".into(),
                    deployed_tx_id: id.clone(),
                    upgrade_authority: None,
                },
            )
            .unwrap();
        let data = Value::Null;
        let context = VmContext {
            chain_context: None,
            contract_address: &caller,
            sender: &origin,
            tx_id: &id,
            method: "route",
            data: &data,
            value: Amount::ZERO,
            storage: &storage,
            token_state: &tokens,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: 0,
            timestamp_ms: 0,
        };

        let error = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1)
            .execute_method(&caller_code, &context)
            .expect_err("negative value must fail");
        assert!(
            error
                .to_string()
                .contains("nested contract call value must be an unsigned integer")
        );
    }

    #[test]
    fn cyclic_contract_calls_are_rejected() {
        let contract = address("c1");
        let origin = address("a1");
        let code = ": main value-record \"inner\" contract-address@ contract-call! ;";
        let id = tx_id();
        let storage = ContractStorage::default();
        let tokens = TokenState::default();
        let native_balances = StateTable::new();
        let mut contracts = StateTable::new();
        contracts
            .insert(
                contract.clone(),
                ContractRecord {
                    address: contract.clone(),
                    code: code.into(),
                    deployed_tx_id: id.clone(),
                    upgrade_authority: None,
                },
            )
            .unwrap();
        let data = Value::Null;
        let context = VmContext {
            chain_context: None,
            contract_address: &contract,
            sender: &origin,
            tx_id: &id,
            method: "outer",
            data: &data,
            value: Amount::ZERO,
            storage: &storage,
            token_state: &tokens,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: 0,
            timestamp_ms: 0,
        };

        let error = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1)
            .execute_method(code, &context)
            .expect_err("self-call must fail");
        assert!(
            error
                .to_string()
                .contains("Reentrant or cyclic contract call is not allowed")
        );
    }

    #[test]
    fn signature_verification_hash_and_recovery_are_consistent() {
        let message = "riadchain-consensus-compatibility-vector-v1";
        let signer_address = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
        let signature = "65e33db8a2ac525f1db1eda9720110293139e416241f56828c213c16388c519f30c4cdc57929c0b8d5f17dd437fbe5a85eac83aa798370732e32bc448f77577900";
        let contract = address("c1");
        let origin = address("a1");
        let id = tx_id();
        let storage = ContractStorage::default();
        let tokens = TokenState::default();
        let native_balances = StateTable::new();
        let contracts = StateTable::new();
        let data = Value::Null;
        let context = VmContext {
            chain_context: None,
            contract_address: &contract,
            sender: &origin,
            tx_id: &id,
            method: "verify",
            data: &data,
            value: Amount::ZERO,
            storage: &storage,
            token_state: &tokens,
            native_balances: &native_balances,
            contracts: &contracts,
            token_spend: None,
            block_index: 0,
            timestamp_ms: 0,
        };
        let vm = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V3);

        let verify_code = format!(
            ": main \"{}\" \"{signature}\" \"{message}\" verify-sig ;",
            signer_address
        );
        assert_eq!(
            vm.execute_method(&verify_code, &context)
                .expect("valid signature")
                .return_value,
            Some(ContractValue::Bool(true))
        );

        let invalid_code = format!(
            ": main \"{}\" \"{signature}\" \"tampered\" verify-sig ;",
            signer_address
        );
        assert_eq!(
            vm.execute_method(&invalid_code, &context)
                .expect("invalid signature returns false")
                .return_value,
            Some(ContractValue::Bool(false))
        );

        let malformed_address_code =
            format!(": main \"not-an-address\" \"{signature}\" \"{message}\" verify-sig ;");
        assert_eq!(
            vm.execute_method(&malformed_address_code, &context)
                .expect("malformed claimed address returns false")
                .return_value,
            Some(ContractValue::Bool(false))
        );

        let recover_code = format!(": main \"{message}\" \"{signature}\" ecrecover ;");
        assert_eq!(
            vm.execute_method(&recover_code, &context)
                .expect("signature recovery")
                .return_value,
            Some(ContractValue::String(signer_address.to_string().into()))
        );

        let hash_code = ": main \"hello\" keccak256 ;";
        assert_eq!(
            vm.execute_method(hash_code, &context)
                .expect("deterministic hash")
                .return_value,
            Some(ContractValue::String(
                crate::canonical::keccak256_hex(b"hello").into()
            ))
        );
    }
}
