use crate::confirmed_transactions::ConfirmedTransactions;
use crate::error::{NodeError, Result};
use crate::protocol::{MAX_CONTRACT_VALUE_BYTES, ProtocolParams};
use crate::protocol_version::{INITIAL_PROTOCOL_VERSION, ProtocolVersion};
use crate::state_table::StateTable;
use crate::transaction::{FilePayload, TxOutput};
use crate::transition::{StateEffect, TransitionAuthority};
use crate::types::{Address, Amount, BlockHash, Height, TransactionId};
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{ProjectivePoint, PublicKey as Secp256k1PublicKey};
pub use riadchain_core::contract_value::ContractValue;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::BTreeSet;

mod contract_registry;
#[cfg(not(target_arch = "wasm32"))]
mod disk;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use disk::{
    read_record as read_checkpoint_record, write_record as write_checkpoint_record,
};
#[cfg(not(target_arch = "wasm32"))]
#[path = "private_chain/state_rows.rs"]
pub(crate) mod pq_rows;
pub use contract_registry::ContractCode;
#[cfg(not(target_arch = "wasm32"))]
use disk::DERIVED_TABLE_IDS;
type ContractRegistry = StateTable<Address, ContractRecord>;

/// UTXO key.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct UtxoKey {
    /// Transaction id.
    pub tx_id: TransactionId,
    /// Output index.
    pub output_index: u32,
}

/// UTXO record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Utxo {
    /// Key.
    pub key: UtxoKey,
    /// Owner.
    pub address: Address,
    /// Amount.
    pub amount: Amount,
    /// Height where this output was created.
    pub created_at_height: Height,
}

/// Stored contract descriptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContractRecord {
    /// Contract address.
    pub address: Address,
    /// Code.
    pub code: ContractCode,
    /// Deploy transaction.
    pub deployed_tx_id: TransactionId,
    /// Upgrade authority.
    pub upgrade_authority: Option<Address>,
}

/// Ordered contract slots, read on demand by native nodes.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContractStorage {
    entries: StateTable<(Address, String), ContractValue>,
}

impl ContractStorage {
    /// Read one slot. Storage failures are distinct from absence.
    pub fn get(&self, address: &Address, slot: &str) -> Result<Option<ContractValue>> {
        self.entries.get(&(address.clone(), slot.to_owned()))
    }

    /// Read a bounded ordered page with an optional slot prefix.
    pub fn page(
        &self,
        address: &Address,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, ContractValue)>> {
        let start = (address.clone(), prefix.to_owned());
        let after = after.map(|slot| (address.clone(), slot.to_owned()));
        let mut page = Vec::new();
        for ((owner, slot), value) in self.entries.page_from(&start, after.as_ref(), limit)? {
            if &owner != address || !slot.starts_with(prefix) {
                break;
            }
            page.push((slot, value));
        }
        Ok(page)
    }

    /// Stream a slot range in fixed-size pages for bounded VM reads.
    pub fn range<'a>(
        &'a self,
        address: &Address,
        prefix: &str,
        after: Option<&str>,
    ) -> impl Iterator<Item = Result<(String, ContractValue)>> + 'a {
        let owner = address.clone();
        let prefix = prefix.to_owned();
        let start = (owner.clone(), prefix.clone());
        let mut cursor = after.map(|slot| (owner.clone(), slot.to_owned()));
        let mut batch: std::vec::IntoIter<((Address, String), ContractValue)> =
            Vec::new().into_iter();
        let mut finished = false;
        std::iter::from_fn(move || {
            loop {
                if let Some(((address, slot), value)) = batch.next() {
                    if address != owner || !slot.starts_with(&prefix) {
                        finished = true;
                        return None;
                    }
                    return Some(Ok((slot, value)));
                }
                if finished {
                    return None;
                }
                match self.entries.page_from(&start, cursor.as_ref(), 8) {
                    Ok(page) => {
                        finished = page.len() < 8;
                        cursor = page.last().map(|(key, _)| key.clone());
                        batch = page.into_iter();
                    }
                    Err(error) => {
                        finished = true;
                        return Some(Err(error));
                    }
                }
            }
        })
    }

    /// Stream slots without retaining the complete collection.
    pub fn visit(
        &self,
        mut visit: impl FnMut(&Address, &str, &ContractValue) -> Result<()>,
    ) -> Result<()> {
        self.entries
            .visit(|(address, slot), value| visit(&address, &slot, &value))
    }

    /// Iterate owned slots in address-then-slot order.
    pub fn iter(&self) -> impl Iterator<Item = Result<((Address, String), ContractValue)>> + '_ {
        self.entries.iter()
    }

    /// Number of occupied slots.
    pub fn len(&self) -> Result<usize> {
        self.entries.len()
    }

    /// Whether there are no occupied slots.
    pub fn is_empty(&self) -> Result<bool> {
        self.entries.is_empty()
    }

    fn validate_nonempty_groups(&self) -> Result<()> {
        self.validate_nonempty_groups_with(&|| Ok(()))
    }

    fn validate_nonempty_groups_with(&self, check: &impl Fn() -> Result<()>) -> Result<()> {
        self.entries.visit(|_, value| {
            check()?;
            if value.encoded_len().map_err(NodeError::consensus)? > MAX_CONTRACT_VALUE_BYTES {
                return Err(NodeError::consensus(
                    "Contract storage value exceeds maximum size",
                ));
            }
            Ok(())
        })
    }

    fn replace(
        &mut self,
        address: &Address,
        slot: &str,
        value: Option<ContractValue>,
    ) -> Result<()> {
        self.entries.set((address.clone(), slot.to_owned()), value)
    }

    #[cfg(test)]
    pub(crate) fn insert(&mut self, address: &Address, slot: &str, value: serde_json::Value) {
        self.replace(
            address,
            slot,
            Some(ContractValue::from_json(&value).expect("test contract value")),
        )
        .unwrap();
    }

    #[cfg(test)]
    fn remove(&mut self, address: &Address, slot: &str) {
        self.replace(address, slot, None).unwrap();
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn debug_fail_reads(&self) -> Result<()> {
        self.entries.debug_fail_snapshot_reads()
    }
}

/// Confirmed file reference.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileRecord {
    /// Transaction id that introduced the file.
    pub tx_id: TransactionId,
    /// Content id.
    pub cid: String,
    /// Byte size.
    pub size: u64,
    /// Storage backend.
    pub storage: String,
    /// Optional filename.
    pub filename: Option<String>,
    /// Optional MIME type.
    pub mime_type: Option<String>,
    /// Owner inferred from the first signer.
    pub owner: Address,
    /// Confirming block height.
    pub block_index: Height,
}

impl FileRecord {
    /// Build a file record from a transaction payload.
    pub fn from_payload(
        tx_id: TransactionId,
        payload: &FilePayload,
        owner: Address,
        block_index: Height,
    ) -> Self {
        Self {
            tx_id,
            cid: payload.cid.clone(),
            size: payload.size,
            storage: payload.storage.clone(),
            filename: payload.filename.clone(),
            mime_type: payload.mime_type.clone(),
            owner,
            block_index,
        }
    }
}

/// Contract event emitted during execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContractEvent {
    /// Contract address.
    pub contract_address: Address,
    /// Transaction id.
    pub tx_id: TransactionId,
    /// Event name.
    pub event_name: String,
    /// JSON event payload.
    #[serde(default)]
    pub data: serde_json::Value,
    /// Block height.
    pub block_index: Height,
    /// Block timestamp.
    pub timestamp_ms: u64,
    /// Event index within the transaction.
    pub event_index: u32,
}

/// A prepaid one-shot contract call awaiting deterministic execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScheduledCall {
    /// Transaction that created the schedule and its stable public identifier.
    pub schedule_id: TransactionId,
    /// Address that authorized the call.
    pub caller: Address,
    /// Contract that created and controls this schedule, if created during execution.
    #[serde(default)]
    pub creator_contract: Option<Address>,
    /// Contract to call.
    pub contract_address: Address,
    /// Method name.
    pub method: String,
    /// Canonical JSON call data.
    pub data: serde_json::Value,
    /// First height at which execution is due.
    pub execute_at_height: Height,
    /// Height at which the schedule was confirmed.
    pub scheduled_at_height: Height,
    /// Gas prepaid by the scheduling transaction.
    pub gas_limit: u64,
    /// Target code hash captured when the schedule was confirmed.
    pub code_hash: Option<String>,
}

/// Consensus-committed permission for a device key to spend household funds
/// only while calling an allowlisted contract method.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceCapability {
    /// Grant transaction and stable public capability identifier.
    pub capability_id: TransactionId,
    /// Household account that owns funds and the capability.
    pub owner: Address,
    /// Delegated device or gateway signing key.
    pub delegate: Address,
    /// Only contract the delegate may call.
    pub contract_address: Address,
    /// Sorted explicit method allowlist.
    pub methods: Vec<String>,
    /// Inclusive capability expiry height.
    pub expires_at_height: Height,
    /// Per-call gas ceiling.
    pub max_gas_per_call: u64,
    /// Maximum accepted calls in a block.
    pub max_calls_per_block: u32,
    /// Logical contract/file actor is the delegate instead of the owner.
    pub delegate_as_actor: bool,
    /// Remaining prepaid fee escrow.
    pub fee_balance_satoshis: Amount,
    /// Remaining FILE byte allowance.
    pub storage_remaining_bytes: u64,
    /// Next replay-resistant sequence number.
    pub next_sequence: u64,
    /// Most recent block in which this capability was consumed.
    pub last_used_height: Option<Height>,
    /// Calls consumed at `last_used_height`.
    pub calls_at_last_height: u32,
    /// Revocation is permanent and consensus committed.
    pub revoked: bool,
}

/// Consensus token metadata managed by the native token system contract.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TokenRecord {
    /// Display name.
    pub name: String,
    /// Short symbol.
    pub symbol: String,
    /// Fungible (0) or non-fungible (1).
    pub token_type: u8,
    /// Contract authorized to mint.
    pub creator: Address,
    /// Current issued supply.
    pub supply: u128,
    /// Immutable supply ceiling.
    pub max_supply: u128,
    /// Optional metadata URI.
    pub uri: Option<String>,
}

/// Native token registry and balance ledger.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TokenState {
    /// Next registry identifier.
    next_token_id: u128,
    /// Metadata keyed by token identifier.
    records: StateTable<u128, TokenRecord>,
    /// Balances keyed by token identifier and owner.
    balances: StateTable<(u128, Address), u128>,
}

impl TokenState {
    /// Return the next registry identifier.
    pub fn next_token_id(&self) -> u128 {
        self.next_token_id
    }

    /// Return the immutable token registry.
    pub fn records(&self) -> &StateTable<u128, TokenRecord> {
        &self.records
    }

    /// Return the immutable token balance ledger.
    pub fn balances(&self) -> &StateTable<(u128, Address), u128> {
        &self.balances
    }

    /// Return one token balance, treating an absent entry as zero.
    pub fn balance_of(&self, token_id: u128, owner: &Address) -> Result<u128> {
        Ok(self.balances.get(&(token_id, owner.clone()))?.unwrap_or(0))
    }
}

impl Default for TokenState {
    fn default() -> Self {
        Self {
            next_token_id: 1,
            records: StateTable::default(),
            balances: StateTable::default(),
        }
    }
}

/// Replay-validated indexes deterministically rebuilt from authoritative consensus state.
///
/// These materializations are deliberately excluded from checkpoint serialization
/// and the state hash. They may accelerate consensus reads only while `complete`
/// is true; checkpoint/recovery paths deterministically rebuild them first.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DerivedStateViews {
    /// Address index over active UTXOs.
    utxos_by_address: StateTable<(Address, UtxoKey), bool>,
    /// Native balance index over active UTXOs.
    balances_by_address: StateTable<Address, Amount>,
    /// Ordered scheduled-call keys and per-creator pending counts.
    scheduled_calls: ScheduledCallViews,
    /// Whether the indexes cover their complete authoritative domains.
    files_by_height: StateTable<(Height, String), bool>,
    /// Active token positions keyed by owner for bounded account queries.
    token_balances_by_owner: StateTable<(Address, u128), bool>,
    complete: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ScheduledCallViews {
    by_height: StateTable<(Height, TransactionId), bool>,
    by_creator: StateTable<Address, usize>,
}

/// Maximum independently authorized operational producer keys.
pub const MAX_PRODUCTION_SIGNERS: usize = 4096;

/// Validate account identities after decoding transparent address newtypes.
pub(crate) fn is_canonical_production_account(address: &Address) -> bool {
    Address::parse(address.as_str()).is_ok_and(|parsed| parsed == *address && !parsed.is_contract())
}

/// Authoritative replay state plus deterministic derived materializations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChainState {
    #[cfg(not(target_arch = "wasm32"))]
    #[serde(skip)]
    pq_state_tree: bool,
    /// Active UTXO set.
    utxos: StateTable<UtxoKey, Utxo>,
    /// Incremental curve sum for the canonical UTXO entries.
    #[serde(default)]
    utxo_accumulator: Option<String>,
    /// Replay-validated execution/query views; never serialized or state-hash committed.
    #[serde(skip)]
    derived_views: DerivedStateViews,
    /// Unclaimed validator subsidy and fee rewards.
    #[serde(default)]
    validator_rewards: StateTable<Address, Amount>,
    /// Account-owned block-signing delegations; these never authorize transactions.
    #[serde(default)]
    production_signers: StateTable<Address, Address>,
    /// Exact confirmed transaction membership used for consensus replay protection.
    ///
    /// This consensus-required materialization is reconstructed from canonical
    /// history during checkpoint recovery. It is not serialized, while its
    /// accumulator remains checkpointed and committed by `state_hash`.
    #[serde(skip)]
    confirmed_transactions: ConfirmedTransactions,
    /// Consensus commitment for exact confirmed transaction membership.
    #[serde(default)]
    confirmed_transactions_accumulator: Option<String>,
    /// Contract registry.
    contracts: ContractRegistry,
    /// Contract storage slots grouped by contract address.
    contract_storage: ContractStorage,
    /// Pending scheduled calls keyed by their scheduling transaction id.
    #[serde(default)]
    scheduled_calls: StateTable<TransactionId, ScheduledCall>,
    /// Native account-abstraction device capabilities keyed by grant tx id.
    #[serde(default)]
    device_capabilities: StateTable<TransactionId, DeviceCapability>,
    /// Native token registry and ledger.
    #[serde(default)]
    tokens: TokenState,
    /// Confirmed file references by cid.
    files: StateTable<String, FileRecord>,
    /// Active protocol params for the current block.
    protocol_params: ProtocolParams,
    /// Consensus rule set active at the last applied height.
    active_protocol_version: ProtocolVersion,
    /// Last applied height.
    height: Height,
}

/// Minimal immutable projection for contract reads. Deliberately not ChainState:
/// it cannot be hashed, simulated, checkpointed or published as replay state.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct ContractReadState {
    contracts: ContractRegistry,
    contract_storage: ContractStorage,
    tokens: TokenState,
    native_balances: StateTable<Address, Amount>,
}

#[cfg(not(target_arch = "wasm32"))]
impl ContractReadState {
    pub(crate) fn contracts(&self) -> &ContractRegistry {
        &self.contracts
    }
    pub(crate) fn contract_storage(&self) -> &ContractStorage {
        &self.contract_storage
    }
    pub(crate) fn tokens(&self) -> &TokenState {
        &self.tokens
    }
    pub(crate) fn execution_native_balances(&self) -> Result<&StateTable<Address, Amount>> {
        Ok(&self.native_balances)
    }
}

struct PreparedUtxoEffect {
    replacement: Option<Utxo>,
    accumulator: Option<String>,
    derived: Vec<PreparedDerivedAddress>,
}

struct PreparedDerivedAddress {
    address: Address,
    key_change: DerivedUtxoKeyChange,
    balance: Option<Amount>,
}

enum DerivedUtxoKeyChange {
    Insert,
    Remove,
    Retain,
}

struct PreparedScheduledCallEffect {
    before_key: Option<(Height, TransactionId)>,
    after_key: Option<(Height, TransactionId)>,
    creator_counts: Vec<(Address, Option<usize>)>,
}

/// Bounded native membership state captured while its journal is validated.
impl ChainState {
    /// Pin only contract-observable tables, retaining the validated balance view.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn contract_read_snapshot(&self) -> Result<ContractReadState> {
        Ok(ContractReadState {
            contracts: self.contracts.clone(),
            contract_storage: self.contract_storage.clone(),
            tokens: self.tokens.clone(),
            native_balances: self.execution_native_balances()?.clone(),
        })
    }

    /// Whether execution tables use an immutable native disk snapshot.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn is_disk_backed(&self) -> bool {
        self.utxos.database().is_some()
    }

    /// Create empty state with protocol params.
    pub fn new(protocol_params: ProtocolParams) -> Result<Self> {
        protocol_params.validate()?;
        Ok(Self {
            #[cfg(not(target_arch = "wasm32"))]
            pq_state_tree: false,
            utxos: StateTable::default(),
            utxo_accumulator: None,
            derived_views: DerivedStateViews {
                complete: true,
                ..DerivedStateViews::default()
            },
            validator_rewards: StateTable::default(),
            production_signers: StateTable::default(),
            confirmed_transactions: ConfirmedTransactions::default(),
            confirmed_transactions_accumulator: None,
            contracts: ContractRegistry::default(),
            contract_storage: ContractStorage::default(),
            scheduled_calls: StateTable::default(),
            device_capabilities: StateTable::default(),
            tokens: TokenState::default(),
            files: StateTable::default(),
            protocol_params,
            active_protocol_version: INITIAL_PROTOCOL_VERSION,
            height: 0,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn new_private_chain(protocol_params: ProtocolParams) -> Result<Self> {
        let mut state = Self::new(protocol_params)?;
        state.pq_state_tree = true;
        Ok(state)
    }

    pub(crate) fn uses_post_quantum_addresses(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.pq_state_tree
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    }

    fn uses_curve_commitment(&self) -> bool {
        !self.uses_post_quantum_addresses()
    }

    /// Populate the trusted genesis-only domains of a newly created state.
    /// All fallible work is completed in local structures before publication.
    pub(crate) fn initialize_genesis(
        &mut self,
        tx_id: &TransactionId,
        outputs: &[TxOutput],
    ) -> Result<()> {
        if !self.utxos.is_empty()?
            || self.height != 0
            || !self.contracts.is_empty()?
            || !self.contract_storage.is_empty()?
            || !self.validator_rewards.is_empty()?
            || !self.production_signers.is_empty()?
            || !self.scheduled_calls.is_empty()?
            || !self.device_capabilities.is_empty()?
            || !self.files.is_empty()?
            || !self.confirmed_transactions.is_empty()
            || self.utxo_accumulator.is_some()
            || self.confirmed_transactions_accumulator.is_some()
            || self.tokens != TokenState::default()
            || self.active_protocol_version != INITIAL_PROTOCOL_VERSION
        {
            return Err(NodeError::consensus(
                "genesis initialization requires a fresh ChainState",
            ));
        }
        let mut next = Self::new(self.protocol_params.clone())?;
        #[cfg(not(target_arch = "wasm32"))]
        {
            next.pq_state_tree = self.pq_state_tree;
        }
        let post_quantum = self.uses_post_quantum_addresses();
        for (index, output) in outputs.iter().enumerate() {
            if output.address.is_pq() != post_quantum {
                return Err(NodeError::consensus(
                    "genesis allocation uses another chain's address namespace",
                ));
            }
            if output.amount_satoshis.is_zero() {
                return Err(NodeError::consensus(
                    "transaction output amount must be positive",
                ));
            }
            let key = UtxoKey {
                tx_id: tx_id.clone(),
                output_index: u32::try_from(index)
                    .map_err(|_| NodeError::consensus("too many transaction outputs"))?,
            };
            next.utxos.set(
                key.clone(),
                Some(Utxo {
                    key,
                    address: output.address.clone(),
                    amount: output.amount_satoshis,
                    created_at_height: 0,
                }),
            )?;
        }
        next.confirmed_transactions = ConfirmedTransactions::from(BTreeSet::from([tx_id.clone()]));
        if next.uses_curve_commitment() {
            next.utxo_accumulator = rebuild_utxo_accumulator(&next.utxos)?;
            next.confirmed_transactions_accumulator =
                rebuild_confirmed_accumulator(&next.confirmed_transactions)?;
        }
        next.rebuild_derived_views()?;
        *self = next;
        Ok(())
    }

    /// Apply one typed state effect, or its inverse during payload rollback.
    pub(crate) fn apply_state_effect(
        &mut self,
        _authority: &TransitionAuthority,
        effect: &StateEffect,
        reverse: bool,
    ) -> Result<()> {
        match effect {
            StateEffect::Utxo { key, before, after } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.utxos.get(key)?;
                ensure_effect_precondition(effect, &current, expected)?;
                if let Some(utxo) = replacement
                    && &utxo.key != key
                {
                    return Err(NodeError::consensus("UTXO effect key mismatch"));
                }
                let prepared =
                    self.prepare_utxo_effect(key, current.as_ref(), replacement.as_ref())?;
                self.commit_prepared_utxo_effect(key, prepared)?;
            }
            StateEffect::ConfirmedTransaction {
                tx_id,
                before,
                after,
            } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.confirmed_transactions.contains(tx_id)?;
                ensure_effect_precondition(effect, &current, expected)?;
                let mut accumulator = None;
                if self.uses_curve_commitment() {
                    accumulator = if self.confirmed_transactions_accumulator.is_none()
                        && !self.confirmed_transactions.is_empty()
                    {
                        rebuild_confirmed_accumulator(&self.confirmed_transactions)?
                    } else {
                        self.confirmed_transactions_accumulator.clone()
                    };
                    if current && !*replacement {
                        remove_cached_accumulator_entry(
                            &mut accumulator,
                            &confirmed_transaction_accumulator_entry(tx_id)?,
                        )?;
                    } else if !current && *replacement {
                        add_cached_accumulator_entry(
                            &mut accumulator,
                            &confirmed_transaction_accumulator_entry(tx_id)?,
                        )?;
                    }
                }
                if current && !*replacement {
                    self.confirmed_transactions.remove(tx_id)?;
                } else if !current && *replacement {
                    self.confirmed_transactions.insert(tx_id.clone())?;
                }
                self.confirmed_transactions_accumulator = accumulator;
            }
            StateEffect::ValidatorReward {
                address,
                before,
                after,
            } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.validator_rewards.get(address)?;
                ensure_effect_precondition(effect, &current, expected)?;
                replace_map_entry(&mut self.validator_rewards, address.clone(), replacement)?;
            }
            StateEffect::ProductionSigner {
                owner,
                before,
                after,
            } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.production_signers.get(owner)?;
                ensure_effect_precondition(effect, &current, expected)?;
                if !is_canonical_production_account(owner)
                    || replacement.as_ref().is_some_and(|signer| {
                        !is_canonical_production_account(signer) || signer == owner
                    })
                {
                    return Err(NodeError::consensus(
                        "production signer requires distinct canonical account identities",
                    ));
                }
                if replacement.is_some()
                    && current.is_none()
                    && self.production_signers.len()? >= MAX_PRODUCTION_SIGNERS
                {
                    return Err(NodeError::consensus("production signer limit exceeded"));
                }
                replace_map_entry(&mut self.production_signers, owner.clone(), replacement)?;
            }
            StateEffect::Contract {
                address,
                before,
                after,
            } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.contracts.get(address)?;
                ensure_effect_precondition(effect, &current, expected)?;
                self.contracts.set(address.clone(), replacement.clone())?;
            }
            StateEffect::ContractStorage {
                address,
                slot,
                before,
                after,
            } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.contract_storage.get(address, slot)?;
                ensure_effect_precondition(effect, &current, expected)?;
                self.contract_storage
                    .replace(address, slot, replacement.clone())?;
            }
            StateEffect::ScheduledCall { id, before, after } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.scheduled_calls.get(id)?;
                ensure_effect_precondition(effect, &current, expected)?;
                let prepared =
                    self.prepare_scheduled_call_effect(id, current.as_ref(), replacement.as_ref())?;
                self.commit_scheduled_call_views(prepared)?;
                replace_map_entry(&mut self.scheduled_calls, id.clone(), replacement)?;
            }
            StateEffect::DeviceCapability { id, before, after } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.device_capabilities.get(id)?;
                ensure_effect_precondition(effect, &current, expected)?;
                replace_map_entry(&mut self.device_capabilities, id.clone(), replacement)?;
            }
            StateEffect::TokenNextId { before, after } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                ensure_effect_precondition(effect, &self.tokens.next_token_id, expected)?;
                self.tokens.next_token_id = *replacement;
            }
            StateEffect::TokenRecord { id, before, after } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.tokens.records.get(id)?;
                ensure_effect_precondition(effect, &current, expected)?;
                replace_map_entry(&mut self.tokens.records, *id, replacement)?;
            }
            StateEffect::TokenBalance {
                token_id,
                owner,
                before,
                after,
            } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let key = (*token_id, owner.clone());
                let current = self.tokens.balances.get(&key)?;
                ensure_effect_precondition(effect, &current, expected)?;
                if replacement == &Some(0) {
                    return Err(NodeError::consensus("zero token balance must be omitted"));
                }
                self.derived_views
                    .token_balances_by_owner
                    .set((owner.clone(), *token_id), replacement.map(|_| true))?;
                replace_map_entry(&mut self.tokens.balances, key, replacement)?;
            }
            StateEffect::File { cid, before, after } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                let current = self.files.get(cid)?;
                ensure_effect_precondition(effect, &current, expected)?;
                if let Some(record) = &current {
                    self.derived_views
                        .files_by_height
                        .set((record.block_index, cid.clone()), None)?;
                }
                if let Some(record) = replacement {
                    self.derived_views
                        .files_by_height
                        .set((record.block_index, cid.clone()), Some(true))?;
                }
                replace_map_entry(&mut self.files, cid.clone(), replacement)?;
            }
            StateEffect::ActiveProtocolVersion { before, after } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                ensure_effect_precondition(effect, &self.active_protocol_version, expected)?;
                self.active_protocol_version = *replacement;
            }
            StateEffect::Height { before, after } => {
                let (expected, replacement) = effect_direction(before, after, reverse);
                ensure_effect_precondition(effect, &self.height, expected)?;
                self.height = *replacement;
            }
        }
        Ok(())
    }

    /// Return immutable authoritative domain views. Mutating consensus code
    /// receives no map references and must use a typed transition instead.
    pub fn validator_rewards(&self) -> &StateTable<Address, Amount> {
        &self.validator_rewards
    }

    /// Operational block signer for this account, if delegated.
    pub fn production_signer(&self, owner: &Address) -> Result<Option<Address>> {
        self.production_signers.get(owner)
    }

    /// Immutable account-owned production signing delegations.
    pub fn production_signers(&self) -> &StateTable<Address, Address> {
        &self.production_signers
    }

    /// Return the immutable contract registry.
    pub fn contracts(&self) -> &StateTable<Address, ContractRecord> {
        &self.contracts
    }

    /// Reuse an active immutable source or prepare a new one without mutating state.
    pub(crate) fn contract_code(&self, source: &str) -> Result<ContractCode> {
        Ok(ContractCode::new(source))
    }

    /// Return the immutable contract storage map.
    pub fn contract_storage(&self) -> &ContractStorage {
        &self.contract_storage
    }

    /// Return immutable pending scheduled calls.
    pub fn scheduled_calls(&self) -> &StateTable<TransactionId, ScheduledCall> {
        &self.scheduled_calls
    }

    /// Borrow due calls in their deterministic height-then-id execution order.
    pub(crate) fn due_scheduled_calls(
        &self,
        block_height: Height,
    ) -> Result<impl Iterator<Item = Result<ScheduledCall>> + '_> {
        self.require_execution_materialization()?;
        Ok(self
            .derived_views
            .scheduled_calls
            .by_height
            .iter()
            .map(move |entry| {
                let ((height, id), _) = entry?;
                if height > block_height {
                    return Ok(None);
                }
                let call = self.scheduled_calls.get(&id)?.ok_or_else(|| {
                    NodeError::Storage(
                        "scheduled-call height index is missing its record".to_owned(),
                    )
                })?;
                if call.execute_at_height != height || call.schedule_id != id {
                    return Err(NodeError::Storage(
                        "scheduled-call index does not match its record".to_owned(),
                    ));
                }
                Ok(Some(call))
            })
            .take_while(|item| !matches!(item, Ok(None)))
            .filter_map(|item| item.transpose()))
    }

    /// Pending calls created by one contract, without scanning the global queue.
    pub(crate) fn scheduled_count_for_creator(&self, creator: &Address) -> Result<usize> {
        self.require_execution_materialization()?;
        Ok(self
            .derived_views
            .scheduled_calls
            .by_creator
            .get(creator)?
            .unwrap_or(0))
    }

    /// Return immutable device capabilities.
    pub fn device_capabilities(&self) -> &StateTable<TransactionId, DeviceCapability> {
        &self.device_capabilities
    }

    /// Return the immutable native token state.
    pub fn tokens(&self) -> &TokenState {
        &self.tokens
    }

    /// Read up to `limit` owned tokens in increasing token ID order.
    pub(crate) fn account_token_page(
        &self,
        address: &Address,
        after: u128,
        limit: usize,
    ) -> Result<Vec<(u128, u128)>> {
        self.require_execution_materialization()?;
        let start = (address.clone(), 0);
        let after = (address.clone(), after);
        self.derived_views
            .token_balances_by_owner
            .page_from(&start, Some(&after), limit)?
            .into_iter()
            .take_while(|((owner, _), _)| owner == address)
            .map(|((owner, id), _)| {
                let balance = self.tokens.balance_of(id, &owner)?;
                if balance == 0 {
                    return Err(NodeError::Storage(
                        "token owner index has no active balance".to_owned(),
                    ));
                }
                Ok((id, balance))
            })
            .collect()
    }

    /// Return immutable confirmed FILE metadata.
    pub fn files(&self) -> &StateTable<String, FileRecord> {
        &self.files
    }

    /// Stream FILE records newest first without sorting the full catalogue.
    pub fn files_ordered(&self) -> impl Iterator<Item = Result<FileRecord>> + '_ {
        self.derived_views.files_by_height.rev_iter().map(|entry| {
            let ((height, cid), _) = entry?;
            let file = self
                .files
                .get(&cid)?
                .ok_or_else(|| NodeError::Storage("FILE height index is incomplete".to_owned()))?;
            if file.block_index != height {
                return Err(NodeError::Storage(
                    "FILE height index is inconsistent".to_owned(),
                ));
            }
            Ok(file)
        })
    }

    /// Stream scheduled calls in execution-height and transaction-ID order.
    pub fn scheduled_calls_ordered(&self) -> impl Iterator<Item = Result<ScheduledCall>> + '_ {
        self.derived_views
            .scheduled_calls
            .by_height
            .iter()
            .map(|entry| {
                let ((height, id), _) = entry?;
                let call = self.scheduled_calls.get(&id)?.ok_or_else(|| {
                    NodeError::Storage("scheduled-call height index is incomplete".to_owned())
                })?;
                if call.execute_at_height != height {
                    return Err(NodeError::Storage(
                        "scheduled-call height index is inconsistent".to_owned(),
                    ));
                }
                Ok(call)
            })
    }

    /// Return active protocol parameters.
    pub fn protocol_params(&self) -> &ProtocolParams {
        &self.protocol_params
    }

    /// Return the consensus rule set active at the last applied height.
    pub fn active_protocol_version(&self) -> ProtocolVersion {
        self.active_protocol_version
    }

    /// Return the last applied height.
    pub fn height(&self) -> Height {
        self.height
    }

    #[cfg(test)]
    pub(crate) fn test_contracts_mut(&mut self) -> &mut StateTable<Address, ContractRecord> {
        &mut self.contracts
    }

    #[cfg(test)]
    pub(crate) fn test_contract_storage_mut(&mut self) -> &mut ContractStorage {
        &mut self.contract_storage
    }

    #[cfg(test)]
    pub(crate) fn test_device_capabilities_mut(
        &mut self,
    ) -> &mut StateTable<TransactionId, DeviceCapability> {
        &mut self.device_capabilities
    }

    fn prepare_scheduled_call_effect(
        &self,
        id: &TransactionId,
        current: Option<&ScheduledCall>,
        replacement: Option<&ScheduledCall>,
    ) -> Result<PreparedScheduledCallEffect> {
        self.require_execution_materialization()?;
        if current
            .into_iter()
            .chain(replacement)
            .any(|call| &call.schedule_id != id)
        {
            return Err(NodeError::consensus("scheduled-call effect id mismatch"));
        }
        let before_key = current.map(|call| (call.execute_at_height, id.clone()));
        let after_key = replacement.map(|call| (call.execute_at_height, id.clone()));
        let keys = &self.derived_views.scheduled_calls.by_height;
        if let Some(key) = &before_key
            && !keys.contains_key(key)?
        {
            return Err(NodeError::Storage(
                "scheduled-call height index is incomplete".to_owned(),
            ));
        }
        if after_key != before_key
            && let Some(key) = &after_key
            && keys.contains_key(key)?
        {
            return Err(NodeError::Storage(
                "scheduled-call replacement already exists".to_owned(),
            ));
        }
        let before_creator = current.and_then(|call| call.creator_contract.as_ref());
        let after_creator = replacement.and_then(|call| call.creator_contract.as_ref());
        let creators = before_creator
            .into_iter()
            .chain(after_creator)
            .collect::<BTreeSet<_>>();
        let mut creator_counts = Vec::new();
        for creator in creators {
            let count = self
                .derived_views
                .scheduled_calls
                .by_creator
                .get(creator)?
                .unwrap_or(0);
            let next = match (
                before_creator == Some(creator),
                after_creator == Some(creator),
            ) {
                (true, true) if count > 0 => count,
                (true, _) => count.checked_sub(1).ok_or_else(|| {
                    NodeError::Storage("scheduled-call creator index is incomplete".to_owned())
                })?,
                (false, true) => count.checked_add(1).ok_or_else(|| {
                    NodeError::Storage("scheduled-call creator count overflow".to_owned())
                })?,
                _ => unreachable!(),
            };
            creator_counts.push((creator.clone(), (next != 0).then_some(next)));
        }
        Ok(PreparedScheduledCallEffect {
            before_key,
            after_key,
            creator_counts,
        })
    }

    fn commit_scheduled_call_views(&mut self, prepared: PreparedScheduledCallEffect) -> Result<()> {
        let views = &mut self.derived_views.scheduled_calls;
        if prepared.before_key != prepared.after_key {
            if let Some(key) = prepared.before_key {
                views.by_height.set(key, None)?;
            }
            if let Some(key) = prepared.after_key {
                views.by_height.set(key, Some(true))?;
            }
        }
        for (creator, count) in prepared.creator_counts {
            views.by_creator.set(creator, count)?;
        }
        Ok(())
    }

    fn prepare_utxo_effect(
        &self,
        key: &UtxoKey,
        current: Option<&Utxo>,
        replacement: Option<&Utxo>,
    ) -> Result<PreparedUtxoEffect> {
        self.require_execution_materialization()?;
        let mut accumulator = None;
        if self.uses_curve_commitment() {
            accumulator = if self.utxo_accumulator.is_none() && !self.utxos.is_empty()? {
                rebuild_utxo_accumulator(&self.utxos)?
            } else {
                self.utxo_accumulator.clone()
            };
            if let Some(utxo) = current {
                remove_cached_accumulator_entry(
                    &mut accumulator,
                    &utxo_accumulator_entry(key, utxo)?,
                )?;
            }
            if let Some(utxo) = replacement {
                add_cached_accumulator_entry(
                    &mut accumulator,
                    &utxo_accumulator_entry(key, utxo)?,
                )?;
            }
        }
        let addresses = current
            .into_iter()
            .chain(replacement)
            .map(|u| u.address.clone())
            .collect::<BTreeSet<_>>();
        let mut derived = Vec::new();
        for address in addresses {
            let contains_key = self
                .derived_views
                .utxos_by_address
                .contains_key(&(address.clone(), key.clone()))?;
            let removes_key = current.is_some_and(|u| u.address == address);
            let inserts_key = replacement.is_some_and(|u| u.address == address);
            let mut balance = self
                .derived_views
                .balances_by_address
                .get(&address)?
                .unwrap_or(Amount::ZERO);
            if let Some(utxo) = current.filter(|u| u.address == address) {
                if !contains_key {
                    return Err(NodeError::Storage(
                        "UTXO address materialization is inconsistent".to_owned(),
                    ));
                }
                balance = balance.checked_sub(utxo.amount)?;
            }
            if let Some(utxo) = replacement.filter(|u| u.address == address) {
                if contains_key && !removes_key {
                    return Err(NodeError::Storage(
                        "replacement UTXO already exists in address materialization".to_owned(),
                    ));
                }
                balance = balance.checked_add(utxo.amount)?;
            }
            derived.push(PreparedDerivedAddress {
                address,
                key_change: match (removes_key, inserts_key) {
                    (true, false) => DerivedUtxoKeyChange::Remove,
                    (false, true) => DerivedUtxoKeyChange::Insert,
                    _ => DerivedUtxoKeyChange::Retain,
                },
                balance: (!balance.is_zero()).then_some(balance),
            });
        }
        Ok(PreparedUtxoEffect {
            replacement: replacement.cloned(),
            accumulator,
            derived,
        })
    }

    fn commit_prepared_utxo_effect(
        &mut self,
        key: &UtxoKey,
        prepared: PreparedUtxoEffect,
    ) -> Result<()> {
        self.utxos.set(key.clone(), prepared.replacement)?;
        self.utxo_accumulator = prepared.accumulator;
        for entry in prepared.derived {
            match entry.key_change {
                DerivedUtxoKeyChange::Insert => self
                    .derived_views
                    .utxos_by_address
                    .set((entry.address.clone(), key.clone()), Some(true))?,
                DerivedUtxoKeyChange::Remove => self
                    .derived_views
                    .utxos_by_address
                    .set((entry.address.clone(), key.clone()), None)?,
                DerivedUtxoKeyChange::Retain => {}
            }
            self.derived_views
                .balances_by_address
                .set(entry.address, entry.balance)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn insert_derived_utxo(&mut self, utxo: &Utxo) -> Result<()> {
        let current = self
            .derived_views
            .balances_by_address
            .get(&utxo.address)?
            .unwrap_or(Amount::ZERO);
        self.derived_views
            .utxos_by_address
            .set((utxo.address.clone(), utxo.key.clone()), Some(true))?;
        self.derived_views.balances_by_address.set(
            utxo.address.clone(),
            Some(current.checked_add(utxo.amount)?),
        )
    }

    #[cfg(test)]
    fn remove_derived_utxo(&mut self, utxo: &Utxo) -> Result<()> {
        if !self
            .derived_views
            .utxos_by_address
            .contains_key(&(utxo.address.clone(), utxo.key.clone()))?
        {
            return Err(NodeError::Storage(
                "UTXO address materialization is inconsistent".to_owned(),
            ));
        }
        let current = self
            .derived_views
            .balances_by_address
            .get(&utxo.address)?
            .ok_or_else(|| {
                NodeError::Storage("native balance materialization is incomplete".to_owned())
            })?;
        let next = current.checked_sub(utxo.amount)?;
        self.derived_views
            .utxos_by_address
            .set((utxo.address.clone(), utxo.key.clone()), None)?;
        self.derived_views
            .balances_by_address
            .set(utxo.address.clone(), (!next.is_zero()).then_some(next))
    }

    /// Apply block-start capability pruning in unit fixtures.
    #[cfg(test)]
    pub(crate) fn begin_block(&mut self, height: Height) {
        let retired = self
            .device_capabilities
            .iter()
            .map(|entry| entry.unwrap())
            .filter(|(_, capability)| {
                (capability.revoked && capability.fee_balance_satoshis.is_zero())
                    || (capability.expires_at_height < height
                        && capability.fee_balance_satoshis.is_zero())
            })
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        for id in retired {
            self.device_capabilities.remove(&id).unwrap();
        }
    }

    /// Insert all outputs created by a transaction.
    #[cfg(test)]
    pub(crate) fn create_outputs(
        &mut self,
        tx_id: &TransactionId,
        outputs: &[TxOutput],
        height: Height,
    ) -> Result<()> {
        self.ensure_utxo_accumulator()?;
        for (index, output) in outputs.iter().enumerate() {
            if output.amount_satoshis.is_zero() {
                return Err(NodeError::consensus(
                    "transaction output amount must be positive",
                ));
            }
            let output_index = u32::try_from(index)
                .map_err(|_| NodeError::consensus("too many transaction outputs"))?;
            let key = UtxoKey {
                tx_id: tx_id.clone(),
                output_index,
            };
            if self.utxos.contains_key(&key)? {
                return Err(NodeError::consensus("duplicate UTXO key"));
            }
            let utxo = Utxo {
                key: key.clone(),
                address: output.address.clone(),
                amount: output.amount_satoshis,
                created_at_height: height,
            };
            add_cached_accumulator_entry(
                &mut self.utxo_accumulator,
                &utxo_accumulator_entry(&key, &utxo)?,
            )?;
            self.utxos.insert(key.clone(), utxo.clone())?;
            self.insert_derived_utxo(&utxo)?;
        }
        Ok(())
    }

    /// Spend a UTXO, returning the removed record.
    #[cfg(test)]
    pub(crate) fn spend(&mut self, key: &UtxoKey) -> Result<Utxo> {
        self.ensure_utxo_accumulator()?;
        let utxo = self.utxos.get(key)?.ok_or_else(|| {
            NodeError::consensus(format!("missing UTXO {}:{}", key.tx_id, key.output_index))
        })?;
        remove_cached_accumulator_entry(
            &mut self.utxo_accumulator,
            &utxo_accumulator_entry(key, &utxo)?,
        )?;
        self.remove_derived_utxo(&utxo)?;
        self.utxos.remove(key)?;
        Ok(utxo)
    }

    /// Return active UTXOs for an address from the query view.
    pub fn utxos_for_address(&self, address: &Address) -> Result<Vec<Utxo>> {
        let mut page = Vec::new();
        let mut after = None;
        loop {
            let (batch, more) = self.utxos_page_after_address(address, after.as_ref(), 128)?;
            after = batch.last().map(|u| u.key.clone());
            page.extend(batch);
            if !more {
                break;
            }
        }
        Ok(page)
    }

    /// Return active UTXOs for consensus execution from authoritative state.
    #[cfg(test)]
    pub(crate) fn authoritative_utxos_for_address(&self, address: &Address) -> Vec<Utxo> {
        self.utxos
            .values()
            .map(|record| record.expect("fixture UTXO record"))
            .filter(|utxo| &utxo.address == address)
            .collect()
    }

    /// Return one address-indexed UTXO page without cloning the entire wallet.
    pub fn utxos_page_for_address(
        &self,
        address: &Address,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<Utxo>, usize)> {
        let mut page = Vec::new();
        let mut total = 0usize;
        let mut after = None;
        loop {
            let (batch, more) = self.utxos_page_after_address(address, after.as_ref(), 128)?;
            after = batch.last().map(|u| u.key.clone());
            for utxo in batch {
                if total >= offset && page.len() < limit {
                    page.push(utxo);
                }
                total = total
                    .checked_add(1)
                    .ok_or_else(|| NodeError::Storage("UTXO count overflow".to_owned()))?;
            }
            if !more {
                break;
            }
        }
        Ok((page, total))
    }

    /// Return a stable keyset page that is unaffected by newly inserted UTXOs.
    pub fn utxos_page_after_address(
        &self,
        address: &Address,
        after: Option<&UtxoKey>,
        limit: usize,
    ) -> Result<(Vec<Utxo>, bool)> {
        let start = (
            address.clone(),
            UtxoKey {
                tx_id: TransactionId::from_bytes([0; 32]),
                output_index: 0,
            },
        );
        let after = after.map(|key| (address.clone(), key.clone()));
        let mut page = Vec::new();
        for ((owner, key), _) in self.derived_views.utxos_by_address.page_from(
            &start,
            after.as_ref(),
            limit.saturating_add(1),
        )? {
            if &owner != address {
                break;
            }
            let utxo = self.utxos.get(&key)?.ok_or_else(|| {
                NodeError::Storage("UTXO address materialization is incomplete".to_owned())
            })?;
            if utxo.address != owner || utxo.key != key {
                return Err(NodeError::Storage(
                    "UTXO address materialization does not match its record".to_owned(),
                ));
            }
            page.push(utxo);
        }
        let more = page.len() > limit;
        page.truncate(limit);
        Ok((page, more))
    }

    /// Return an address balance from the query view.
    pub fn balance_of(&self, address: &Address) -> Result<Amount> {
        Ok(self
            .derived_views
            .balances_by_address
            .get(address)?
            .unwrap_or(Amount::ZERO))
    }

    /// Return an address balance for consensus execution from authoritative UTXOs.
    #[cfg(test)]
    pub(crate) fn authoritative_balance_of(&self, address: &Address) -> Result<Amount> {
        self.utxos.values().try_fold(Amount::ZERO, |sum, utxo| {
            let utxo = utxo?;
            if &utxo.address == address {
                sum.checked_add(utxo.amount)
            } else {
                Ok(sum)
            }
        })
    }

    /// Return unclaimed validator rewards.
    pub fn validator_reward_balance(&self, address: &Address) -> Result<Amount> {
        Ok(self.validator_rewards.get(address)?.unwrap_or(Amount::ZERO))
    }

    /// Credit a block reward without creating a UTXO.
    #[cfg(test)]
    pub(crate) fn credit_validator_reward(
        &mut self,
        address: &Address,
        amount: Amount,
    ) -> Result<()> {
        if amount.is_zero() {
            return Ok(());
        }
        let next = self
            .validator_reward_balance(address)?
            .checked_add(amount)?;
        self.validator_rewards.insert(address.clone(), next)?;
        Ok(())
    }

    /// Debit a signed reward claim.
    #[cfg(test)]
    pub(crate) fn claim_validator_reward(
        &mut self,
        address: &Address,
        amount: Amount,
    ) -> Result<()> {
        if amount.is_zero() {
            return Err(NodeError::consensus("reward claim amount must be positive"));
        }
        let next = self
            .validator_reward_balance(address)?
            .checked_sub(amount)
            .map_err(|_| NodeError::consensus("reward claim exceeds available balance"))?;
        if next.is_zero() {
            self.validator_rewards.remove(address)?;
        } else {
            self.validator_rewards.insert(address.clone(), next)?;
        }
        Ok(())
    }

    /// Return the replay-validated native-balance materialization for execution.
    pub(crate) fn execution_native_balances(&self) -> Result<&StateTable<Address, Amount>> {
        if !self.derived_views.complete {
            return Err(NodeError::Storage(
                "native balance execution materialization is not initialized".to_owned(),
            ));
        }
        Ok(&self.derived_views.balances_by_address)
    }

    /// Return one execution balance without scanning the complete UTXO set.
    pub(crate) fn execution_balance_of(&self, address: &Address) -> Result<Amount> {
        Ok(self
            .execution_native_balances()?
            .get(address)?
            .unwrap_or(Amount::ZERO))
    }

    /// Borrow the lowest-key active output without copying the address's UTXOs.
    pub(crate) fn execution_representative_utxo(&self, address: &Address) -> Result<Option<Utxo>> {
        self.require_execution_materialization()?;
        let (mut page, _) = self.utxos_page_after_address(address, None, 1)?;
        if page.is_empty() && !self.execution_balance_of(address)?.is_zero() {
            return Err(NodeError::Storage(
                "funded address has no UTXO materialization".to_owned(),
            ));
        }
        Ok(page.pop())
    }

    #[cfg(test)]
    pub(crate) fn checkpoint_snapshot(&self) -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            pq_state_tree: self.pq_state_tree,
            utxos: self.utxos.clone(),
            utxo_accumulator: self.utxo_accumulator.clone(),
            derived_views: DerivedStateViews::default(),
            validator_rewards: self.validator_rewards.clone(),
            production_signers: self.production_signers.clone(),
            confirmed_transactions: ConfirmedTransactions::default(),
            confirmed_transactions_accumulator: self.confirmed_transactions_accumulator.clone(),
            contracts: self.contracts.clone(),
            contract_storage: self.contract_storage.clone(),
            scheduled_calls: self.scheduled_calls.clone(),
            device_capabilities: self.device_capabilities.clone(),
            tokens: self.tokens.clone(),
            files: self.files.clone(),
            protocol_params: self.protocol_params.clone(),
            active_protocol_version: self.active_protocol_version,
            height: self.height,
        }
    }

    #[cfg(test)]
    pub(crate) fn active_utxo_count(&self) -> Result<usize> {
        self.utxos.len()
    }

    #[cfg(test)]
    pub(crate) fn confirmed_transaction_count(&self) -> usize {
        self.confirmed_transactions.len()
    }

    /// Return true when a transaction id is already confirmed.
    pub fn is_transaction_confirmed(&self, tx_id: &TransactionId) -> Result<bool> {
        self.confirmed_transactions.contains(tx_id)
    }

    /// Return one active UTXO by key.
    pub(crate) fn utxo(&self, key: &UtxoKey) -> Result<Option<Utxo>> {
        self.utxos.get(key)
    }

    /// Validate derived execution/query views against authoritative UTXOs.
    pub fn validate_derived_views(&self) -> Result<()> {
        self.require_execution_materialization()?;
        if self.utxos.len()? != self.derived_views.utxos_by_address.len()? {
            return Err(NodeError::Storage(
                "UTXO address index does not match canonical state".to_owned(),
            ));
        }
        self.utxos.visit(|key, utxo| {
            if !self
                .derived_views
                .utxos_by_address
                .contains_key(&(utxo.address.clone(), key))?
            {
                return Err(NodeError::Storage(
                    "UTXO address index does not match canonical state".to_owned(),
                ));
            }
            Ok(())
        })?;
        let mut current: Option<Address> = None;
        let mut total = Amount::ZERO;
        let mut address_count = 0usize;
        let check = |address: &Address, total: Amount| -> Result<()> {
            if self.derived_views.balances_by_address.get(address)? != Some(total) {
                return Err(NodeError::Storage(
                    "native balance index does not match canonical state".to_owned(),
                ));
            }
            Ok(())
        };
        for entry in self.derived_views.utxos_by_address.iter() {
            let ((address, key), _) = entry?;
            if current.as_ref() != Some(&address) {
                if let Some(previous) = &current {
                    check(previous, total)?;
                }
                current = Some(address.clone());
                total = Amount::ZERO;
                address_count += 1;
            }
            let utxo = self.utxos.get(&key)?.ok_or_else(|| {
                NodeError::Storage("UTXO address index has missing record".to_owned())
            })?;
            if utxo.address != address {
                return Err(NodeError::Storage(
                    "UTXO address index has wrong owner".to_owned(),
                ));
            }
            total = total.checked_add(utxo.amount)?;
        }
        if let Some(previous) = &current {
            check(previous, total)?;
        }
        if address_count != self.derived_views.balances_by_address.len()? {
            return Err(NodeError::Storage(
                "native balance index contains extra entries".to_owned(),
            ));
        }
        if self.scheduled_calls.len()? != self.derived_views.scheduled_calls.by_height.len()? {
            return Err(NodeError::Storage(
                "scheduled-call indexes do not match canonical state".to_owned(),
            ));
        }
        self.scheduled_calls.visit(|id, call| {
            if !self
                .derived_views
                .scheduled_calls
                .by_height
                .contains_key(&(call.execute_at_height, id))?
            {
                return Err(NodeError::Storage(
                    "scheduled-call indexes do not match canonical state".to_owned(),
                ));
            }
            Ok(())
        })?;
        if self.files.len()? != self.derived_views.files_by_height.len()? {
            return Err(NodeError::Storage(
                "FILE height index does not match canonical state".to_owned(),
            ));
        }
        self.files.visit(|cid, file| {
            if !self
                .derived_views
                .files_by_height
                .contains_key(&(file.block_index, cid))?
            {
                return Err(NodeError::Storage(
                    "FILE height index does not match canonical state".to_owned(),
                ));
            }
            Ok(())
        })?;
        if self.tokens.balances.len()? != self.derived_views.token_balances_by_owner.len()? {
            return Err(NodeError::Storage(
                "token owner index does not match canonical balances".to_owned(),
            ));
        }
        self.tokens.balances.visit(|(id, owner), _| {
            if !self
                .derived_views
                .token_balances_by_owner
                .contains_key(&(owner, id))?
            {
                return Err(NodeError::Storage(
                    "token owner index does not match canonical balances".to_owned(),
                ));
            }
            Ok(())
        })?;
        #[cfg(not(target_arch = "wasm32"))]
        if self.is_disk_backed() {
            self.validate_native_scheduled_creator_counts()?;
        }
        #[cfg(not(target_arch = "wasm32"))]
        let portable = !self.is_disk_backed();
        #[cfg(target_arch = "wasm32")]
        let portable = true;
        if portable
            && rebuild_scheduled_call_views(&self.scheduled_calls)?.by_creator
                != self.derived_views.scheduled_calls.by_creator
        {
            return Err(NodeError::Storage(
                "scheduled-call indexes do not match canonical state".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validate incremental consensus commitments against authoritative fields.
    pub fn validate_consensus_commitments(&self) -> Result<()> {
        self.validate_production_signers()?;
        self.validate_token_balances()?;
        self.contract_storage.validate_nonempty_groups()?;
        self.validate_utxo_accumulator()?;
        self.validate_confirmed_transactions_accumulator()
    }

    /// Validate redundant semantic invariants in authoritative checkpoint records.
    ///
    /// Typed execution constructs these records with matching map and value
    /// identities. Deserialization does not provide that guarantee, so a
    /// checkpoint must establish it before any decoded state can be trusted.
    #[cfg(not(target_arch = "wasm32"))]
    #[cfg(test)]
    pub(crate) fn validate_authoritative_internal_consistency(&self) -> Result<()> {
        self.validate_authoritative_internal_consistency_with(&|| Ok(()))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn validate_authoritative_internal_consistency_with(
        &self,
        check: &impl Fn() -> Result<()>,
    ) -> Result<()> {
        self.validate_production_signers()?;
        self.validate_token_balances_with(check)?;
        self.contract_storage.validate_nonempty_groups_with(check)?;
        for entry in self.utxos.iter() {
            check()?;
            let (key, utxo) = entry?;
            if utxo.key != key {
                return Err(NodeError::Storage(
                    "checkpoint UTXO map key does not match record key".to_owned(),
                ));
            }
        }
        for entry in self.contracts.iter() {
            check()?;
            let (address, contract) = entry?;
            if contract.address != address {
                return Err(NodeError::Storage(
                    "checkpoint contract map key does not match record address".to_owned(),
                ));
            }
        }
        for entry in self.scheduled_calls.iter() {
            check()?;
            let (schedule_id, call) = entry?;
            if call.schedule_id != schedule_id {
                return Err(NodeError::Storage(
                    "checkpoint scheduled-call map key does not match record id".to_owned(),
                ));
            }
        }
        for entry in self.device_capabilities.iter() {
            check()?;
            let (capability_id, capability) = entry?;
            if capability.capability_id != capability_id {
                return Err(NodeError::Storage(
                    "checkpoint capability map key does not match record id".to_owned(),
                ));
            }
        }
        for entry in self.files.iter() {
            check()?;
            let (cid, file) = entry?;
            if file.cid != cid {
                return Err(NodeError::Storage(
                    "checkpoint FILE map key does not match record CID".to_owned(),
                ));
            }
        }
        for record in self.tokens.records.values() {
            check()?;
            let record = record?;
            if record.uri.as_deref() == Some("") {
                return Err(NodeError::Storage(
                    "checkpoint token URI must not be empty".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn validate_token_balances(&self) -> Result<()> {
        self.validate_token_balances_with(&|| Ok(()))
    }

    fn validate_token_balances_with(&self, check: &impl Fn() -> Result<()>) -> Result<()> {
        self.tokens.balances.visit(|_, balance| {
            check()?;
            if balance == 0 {
                return Err(NodeError::Storage(
                    "zero token balance must be omitted".to_owned(),
                ));
            }
            Ok(())
        })
    }

    fn validate_production_signers(&self) -> Result<()> {
        if self.production_signers.len()? > MAX_PRODUCTION_SIGNERS {
            return Err(NodeError::Storage(
                "invalid account-owned production signers".to_owned(),
            ));
        }
        self.production_signers.visit(|owner, signer| {
            if !is_canonical_production_account(&owner)
                || !is_canonical_production_account(&signer)
                || owner == signer
            {
                return Err(NodeError::Storage(
                    "invalid account-owned production signers".to_owned(),
                ));
            }
            Ok(())
        })
    }

    fn validate_utxo_accumulator(&self) -> Result<()> {
        if rebuild_utxo_accumulator(&self.utxos)? != self.utxo_accumulator {
            return Err(NodeError::Storage(
                "UTXO accumulator does not match canonical state".to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_confirmed_transactions_accumulator(&self) -> Result<()> {
        if rebuild_confirmed_accumulator(&self.confirmed_transactions)?
            != self.confirmed_transactions_accumulator
        {
            return Err(NodeError::Storage(
                "confirmed transaction accumulator does not match canonical state".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validate the full authoritative materialization and its query views.
    pub fn validate_materialization(&self) -> Result<()> {
        self.validate_consensus_commitments()?;
        self.validate_derived_views()
    }

    /// Remove derived views that are deterministically rebuilt from authoritative fields.
    #[cfg(test)]
    pub(crate) fn clear_derived_views(&mut self) {
        self.derived_views = DerivedStateViews::default();
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn test_corrupt_first_utxo_embedded_key(&mut self) -> (UtxoKey, UtxoKey) {
        let (outer, mut utxo) = self.utxos.iter().next().expect("test UTXO exists").unwrap();
        let mut replacement = outer.clone();
        replacement.output_index = replacement.output_index.wrapping_add(1);
        assert_ne!(replacement, outer);
        utxo.key = replacement.clone();
        self.utxos.set(outer.clone(), Some(utxo)).unwrap();
        (outer, replacement)
    }

    /// Rebuild derived execution/query views from authoritative fields.
    pub(crate) fn rebuild_derived_views(&mut self) -> Result<()> {
        self.rebuild_derived_views_with(&|| Ok(()))
    }

    pub(crate) fn rebuild_derived_views_with(
        &mut self,
        check: &impl Fn() -> Result<()>,
    ) -> Result<()> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(database) = self.utxos.database() {
            self.flush_disk_state()?;
            let mut writer = database.begin_import()?;
            for namespace in DERIVED_TABLE_IDS {
                writer.clear(namespace)?;
            }
            self.utxos.visit(|key, utxo| {
                check()?;
                writer.insert(11, &(utxo.address.clone(), key), &true)?;
                let balance: Amount = writer.get(12, &utxo.address)?.unwrap_or(Amount::ZERO);
                writer.insert(12, &utxo.address, &balance.checked_add(utxo.amount)?)
            })?;
            self.scheduled_calls.visit(|id, call| {
                check()?;
                writer.insert(13, &(call.execute_at_height, id), &true)?;
                if let Some(creator) = call.creator_contract {
                    let count: usize = writer.get(14, &creator)?.unwrap_or(0);
                    writer.insert(
                        14,
                        &creator,
                        &count.checked_add(1).ok_or_else(|| {
                            NodeError::Storage("scheduled-call count overflow".to_owned())
                        })?,
                    )?;
                }
                Ok(())
            })?;
            self.files.visit(|cid, file| {
                check()?;
                writer.insert(15, &(file.block_index, cid), &true)
            })?;
            self.tokens.balances.visit(|(id, owner), _| {
                check()?;
                writer.insert(16, &(owner, id), &true)
            })?;
            let snapshot = writer.finish()?;
            self.rebase_tables(snapshot);
            self.derived_views.complete = true;
            return Ok(());
        }
        let mut views = DerivedStateViews::default();
        self.utxos.visit(|key, utxo| {
            check()?;
            views
                .utxos_by_address
                .set((utxo.address.clone(), key), Some(true))?;
            let balance = views
                .balances_by_address
                .get(&utxo.address)?
                .unwrap_or(Amount::ZERO);
            views
                .balances_by_address
                .set(utxo.address, Some(balance.checked_add(utxo.amount)?))
        })?;
        views.scheduled_calls = rebuild_scheduled_call_views(&self.scheduled_calls)?;
        self.files.visit(|cid, file| {
            check()?;
            views
                .files_by_height
                .set((file.block_index, cid), Some(true))
        })?;
        self.tokens.balances.visit(|(id, owner), _| {
            check()?;
            views.token_balances_by_owner.set((owner, id), Some(true))
        })?;
        views.complete = true;
        self.derived_views = views;
        Ok(())
    }

    /// Rebuild an absent execution materialization after checkpoint/recovery.
    /// Normal block execution keeps it complete incrementally and does not scan.
    pub(crate) fn ensure_execution_materialization(&mut self) -> Result<()> {
        if !self.derived_views.complete {
            self.rebuild_derived_views()?;
        }
        Ok(())
    }

    /// Require the live consensus materialization without mutating it. Recovery
    /// and clone-based compatibility paths rebuild before reaching this gate.
    pub(crate) fn require_execution_materialization(&self) -> Result<()> {
        if !self.derived_views.complete {
            return Err(NodeError::Storage(
                "UTXO execution materialization is not initialized".to_owned(),
            ));
        }
        Ok(())
    }

    /// Hydrate exact confirmed membership from canonical history and verify its commitment.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn hydrate_confirmed_transactions<F>(&mut self, visit: F) -> Result<()>
    where
        F: FnOnce(&mut dyn FnMut(TransactionId) -> Result<()>) -> Result<()>,
    {
        let mut confirmed_transactions = BTreeSet::new();
        visit(&mut |tx_id| {
            if !confirmed_transactions.insert(tx_id) {
                return Err(NodeError::Storage(
                    "canonical history contains a duplicate transaction id".to_owned(),
                ));
            }
            Ok(())
        })?;
        let confirmed_transactions = ConfirmedTransactions::from(confirmed_transactions);
        if rebuild_confirmed_accumulator(&confirmed_transactions)?
            != self.confirmed_transactions_accumulator
        {
            return Err(NodeError::Storage(
                "checkpoint confirmed transaction accumulator mismatch".to_owned(),
            ));
        }
        self.confirmed_transactions = confirmed_transactions;
        Ok(())
    }

    /// Mark a transaction as confirmed.
    #[cfg(test)]
    pub(crate) fn mark_confirmed(&mut self, tx_id: TransactionId) -> Result<()> {
        if self.confirmed_transactions.contains(&tx_id)? {
            return Err(NodeError::consensus("duplicate confirmed transaction"));
        }
        self.ensure_confirmed_transactions_accumulator()?;
        let mut accumulator = self.confirmed_transactions_accumulator.clone();
        add_cached_accumulator_entry(
            &mut accumulator,
            &confirmed_transaction_accumulator_entry(&tx_id)?,
        )?;
        self.confirmed_transactions.insert(tx_id)?;
        self.confirmed_transactions_accumulator = accumulator;
        Ok(())
    }

    /// Return the deterministic state hash.
    pub fn state_hash(&self) -> Result<BlockHash> {
        if !self.uses_curve_commitment() {
            return Err(NodeError::consensus(
                "prototype state requires its SHA-384 tree",
            ));
        }
        let mut accumulator: Option<Secp256k1PublicKey> = None;
        if let Some(point) = decode_cached_accumulator(&self.utxo_accumulator)? {
            add_accumulator_point(&mut accumulator, point)?;
        } else {
            for entry in self.utxos.iter() {
                let (key, utxo) = entry?;
                add_accumulator_entry(&mut accumulator, &utxo_accumulator_entry(&key, &utxo)?)?;
            }
        }
        for entry in self.contract_storage.iter() {
            let ((address, slot), value) = entry?;
            add_accumulator_entry(
                &mut accumulator,
                &contract_storage_accumulator_entry(&address, &slot, &value)?,
            )?;
        }
        for entry in self.validator_rewards.iter() {
            let (validator, balance) = entry?;
            add_accumulator_entry(
                &mut accumulator,
                &validator_reward_accumulator_entry(&validator, balance)?,
            )?;
        }
        for entry in self.production_signers.iter() {
            let (owner, signer) = entry?;
            add_accumulator_entry(
                &mut accumulator,
                &production_signer_accumulator_entry(&owner, &signer)?,
            )?;
        }
        for entry in self.contracts.iter() {
            let (address, contract) = entry?;
            add_accumulator_entry(
                &mut accumulator,
                &contract_accumulator_entry(&address, &contract)?,
            )?;
        }
        for entry in self.scheduled_calls.iter() {
            let (schedule_id, call) = entry?;
            add_accumulator_entry(
                &mut accumulator,
                &scheduled_call_accumulator_entry(&schedule_id, &call)?,
            )?;
        }
        for entry in self.device_capabilities.iter() {
            let (capability_id, capability) = entry?;
            add_accumulator_entry(
                &mut accumulator,
                &device_capability_accumulator_entry(&capability_id, &capability)?,
            )?;
        }
        add_accumulator_entry(
            &mut accumulator,
            &token_next_id_accumulator_entry(self.tokens.next_token_id)?,
        )?;
        for entry in self.tokens.records.iter() {
            let (token_id, record) = entry?;
            add_accumulator_entry(
                &mut accumulator,
                &token_record_accumulator_entry(token_id, &record)?,
            )?;
        }
        for entry in self.tokens.balances.iter() {
            let ((token_id, owner), balance) = entry?;
            add_accumulator_entry(
                &mut accumulator,
                &token_balance_accumulator_entry(token_id, &owner, balance)?,
            )?;
        }
        if let Some(point) = decode_cached_accumulator(&self.confirmed_transactions_accumulator)? {
            add_accumulator_point(&mut accumulator, point)?;
        } else {
            self.confirmed_transactions.visit(|tx_id| {
                add_accumulator_entry(
                    &mut accumulator,
                    &confirmed_transaction_accumulator_entry(&tx_id)?,
                )
            })?;
        }
        for entry in self.files.iter() {
            let (cid, file) = entry?;
            add_accumulator_entry(&mut accumulator, &file_accumulator_entry(&cid, &file)?)?;
        }
        add_accumulator_entry(
            &mut accumulator,
            &protocol_params_accumulator_entry(&self.protocol_params)?,
        )?;
        add_accumulator_entry(
            &mut accumulator,
            &active_protocol_version_accumulator_entry(self.active_protocol_version)?,
        )?;
        add_accumulator_entry(&mut accumulator, &height_accumulator_entry(self.height)?)?;
        match accumulator {
            Some(point) => BlockHash::parse(hex::encode(point.to_sec1_point(true).as_bytes())),
            None => BlockHash::parse("00"),
        }
    }

    /// Apply a typed transition to an existing canonical state commitment.
    ///
    /// This preserves the existing additive accumulator and canonical entry
    /// encodings; full `state_hash` remains the integrity/reconstruction path.
    pub(crate) fn state_hash_after_effects(
        previous: &BlockHash,
        effects: &[StateEffect],
    ) -> Result<BlockHash> {
        let mut accumulator = decode_state_hash(previous)?;
        for effect in effects {
            let (before, after) = state_effect_accumulator_entries(effect)?;
            if let Some(entry) = before {
                remove_accumulator_entry(&mut accumulator, &entry)?;
            }
            if let Some(entry) = after {
                add_accumulator_entry(&mut accumulator, &entry)?;
            }
        }
        match accumulator {
            Some(point) => BlockHash::parse(hex::encode(point.to_sec1_point(true).as_bytes())),
            None => BlockHash::parse("00"),
        }
    }

    #[cfg(test)]
    fn ensure_utxo_accumulator(&mut self) -> Result<()> {
        if self.utxo_accumulator.is_none() && !self.utxos.is_empty()? {
            self.utxo_accumulator = rebuild_utxo_accumulator(&self.utxos)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn ensure_confirmed_transactions_accumulator(&mut self) -> Result<()> {
        if self.confirmed_transactions_accumulator.is_none()
            && !self.confirmed_transactions.is_empty()
        {
            self.confirmed_transactions_accumulator =
                rebuild_confirmed_accumulator(&self.confirmed_transactions)?;
        }
        Ok(())
    }
}

fn rebuild_scheduled_call_views(
    calls: &StateTable<TransactionId, ScheduledCall>,
) -> Result<ScheduledCallViews> {
    let mut views = ScheduledCallViews::default();
    calls.visit(|id, call| {
        if call.schedule_id != id {
            return Err(NodeError::Storage(
                "scheduled-call map key does not match record id".to_owned(),
            ));
        }
        views
            .by_height
            .set((call.execute_at_height, id), Some(true))?;
        if let Some(creator) = call.creator_contract {
            let count = views.by_creator.get(&creator)?.unwrap_or(0usize);
            views.by_creator.set(
                creator,
                Some(count.checked_add(1).ok_or_else(|| {
                    NodeError::Storage("scheduled-call creator count overflow".to_owned())
                })?),
            )?;
        }
        Ok(())
    })?;
    Ok(views)
}

fn effect_direction<'a, T>(before: &'a T, after: &'a T, reverse: bool) -> (&'a T, &'a T) {
    if reverse {
        (after, before)
    } else {
        (before, after)
    }
}

fn ensure_effect_precondition<T: PartialEq>(
    effect: &StateEffect,
    current: &T,
    expected: &T,
) -> Result<()> {
    if current != expected {
        return Err(NodeError::consensus(format!(
            "state effect precondition failed for {:?}",
            effect.key()
        )));
    }
    Ok(())
}

fn replace_map_entry<
    K: crate::state_table::TableKey,
    V: Clone + Serialize + serde::de::DeserializeOwned,
>(
    map: &mut StateTable<K, V>,
    key: K,
    replacement: &Option<V>,
) -> Result<()> {
    map.set(key, replacement.clone())
}

fn domain_commitment_entry(tag: u8, domain: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    pack_accumulator_entry(tag, &[domain, payload])
}

fn contract_storage_accumulator_entry(
    address: &Address,
    slot: &str,
    value: &ContractValue,
) -> Result<Vec<u8>> {
    let mut encoder = ConsensusEncoder::versioned();
    encoder.push_string(address.as_str())?;
    encoder.push_string(slot)?;
    let bytes = value.canonical_bytes().map_err(NodeError::consensus)?;
    if bytes.len() > MAX_CONTRACT_VALUE_BYTES {
        return Err(NodeError::consensus(
            "Contract storage value exceeds maximum size",
        ));
    }
    encoder.push_bytes(&bytes)?;
    domain_commitment_entry(0x02, b"contract-storage-v3", &encoder.finish())
}

fn validator_reward_accumulator_entry(address: &Address, balance: Amount) -> Result<Vec<u8>> {
    let balance = balance.to_string();
    domain_commitment_entry(
        0x12,
        b"validator-reward-v1",
        &pack_accumulator_entry(0x12, &[address.as_str().as_bytes(), balance.as_bytes()])?,
    )
}

fn production_signer_accumulator_entry(owner: &Address, signer: &Address) -> Result<Vec<u8>> {
    domain_commitment_entry(
        0x14,
        b"production-signer-v1",
        &pack_accumulator_entry(
            0x14,
            &[owner.as_str().as_bytes(), signer.as_str().as_bytes()],
        )?,
    )
}

fn contract_accumulator_entry(address: &Address, contract: &ContractRecord) -> Result<Vec<u8>> {
    let key = format!("contract:{}", address.as_str().to_ascii_lowercase());
    let authority_present = [u8::from(contract.upgrade_authority.is_some())];
    pack_accumulator_entry(
        0x03,
        &[
            key.as_bytes(),
            contract.address.as_str().as_bytes(),
            contract.code.as_bytes(),
            contract.deployed_tx_id.to_string().as_bytes(),
            &authority_present,
            contract
                .upgrade_authority
                .as_ref()
                .map(Address::as_str)
                .unwrap_or_default()
                .as_bytes(),
        ],
    )
}

fn scheduled_call_accumulator_entry(id: &TransactionId, call: &ScheduledCall) -> Result<Vec<u8>> {
    domain_commitment_entry(
        0x10,
        b"scheduled-call-v2",
        &encode_scheduled_call(id, call)?,
    )
}

fn device_capability_accumulator_entry(
    id: &TransactionId,
    capability: &DeviceCapability,
) -> Result<Vec<u8>> {
    domain_commitment_entry(
        0x11,
        b"device-capability-v1",
        &encode_device_capability(id, capability)?,
    )
}

fn token_next_id_accumulator_entry(next_token_id: u128) -> Result<Vec<u8>> {
    let next_token_id = next_token_id.to_string();
    pack_accumulator_entry(0x04, &[b"token:next-id", next_token_id.as_bytes()])
}

fn token_record_accumulator_entry(id: u128, record: &TokenRecord) -> Result<Vec<u8>> {
    let mut encoder = ConsensusEncoder::versioned();
    encoder.push_u128(id);
    encoder.push_string(&record.name)?;
    encoder.push_string(&record.symbol)?;
    encoder.push_u8(record.token_type);
    encoder.push_string(record.creator.as_str())?;
    encoder.push_u128(record.supply);
    encoder.push_u128(record.max_supply);
    encoder.push_optional_string(record.uri.as_deref())?;
    domain_commitment_entry(0x05, b"token-record-v2", &encoder.finish())
}

fn token_balance_accumulator_entry(
    token_id: u128,
    owner: &Address,
    balance: u128,
) -> Result<Vec<u8>> {
    let key = format!("token:{token_id}:balance:{}", owner.as_str());
    let balance = balance.to_string();
    pack_accumulator_entry(0x06, &[key.as_bytes(), balance.as_bytes()])
}

fn file_accumulator_entry(cid: &str, file: &FileRecord) -> Result<Vec<u8>> {
    domain_commitment_entry(0x08, b"file-record-v1", &encode_file_record(cid, file)?)
}

fn protocol_params_accumulator_entry(params: &ProtocolParams) -> Result<Vec<u8>> {
    domain_commitment_entry(
        0x09,
        b"active-protocol-params-v1",
        &encode_protocol_params(params)?,
    )
}

fn active_protocol_version_accumulator_entry(version: ProtocolVersion) -> Result<Vec<u8>> {
    domain_commitment_entry(0x13, b"active-protocol-version-v1", &version.to_be_bytes())
}

fn height_accumulator_entry(height: Height) -> Result<Vec<u8>> {
    domain_commitment_entry(0x0e, b"chain-height-v1", &height.to_be_bytes())
}

type AccumulatorEntryDelta = (Option<Vec<u8>>, Option<Vec<u8>>);

fn state_effect_accumulator_entries(effect: &StateEffect) -> Result<AccumulatorEntryDelta> {
    match effect {
        StateEffect::Utxo { key, before, after } => Ok((
            before
                .as_ref()
                .map(|value| utxo_accumulator_entry(key, value))
                .transpose()?,
            after
                .as_ref()
                .map(|value| utxo_accumulator_entry(key, value))
                .transpose()?,
        )),
        StateEffect::ConfirmedTransaction {
            tx_id,
            before,
            after,
        } => Ok((
            before
                .then(|| confirmed_transaction_accumulator_entry(tx_id))
                .transpose()?,
            after
                .then(|| confirmed_transaction_accumulator_entry(tx_id))
                .transpose()?,
        )),
        StateEffect::ValidatorReward {
            address,
            before,
            after,
        } => Ok((
            before
                .map(|value| validator_reward_accumulator_entry(address, value))
                .transpose()?,
            after
                .map(|value| validator_reward_accumulator_entry(address, value))
                .transpose()?,
        )),
        StateEffect::ProductionSigner {
            owner,
            before,
            after,
        } => Ok((
            before
                .as_ref()
                .map(|signer| production_signer_accumulator_entry(owner, signer))
                .transpose()?,
            after
                .as_ref()
                .map(|signer| production_signer_accumulator_entry(owner, signer))
                .transpose()?,
        )),
        StateEffect::Contract {
            address,
            before,
            after,
        } => Ok((
            before
                .as_ref()
                .map(|value| contract_accumulator_entry(address, value))
                .transpose()?,
            after
                .as_ref()
                .map(|value| contract_accumulator_entry(address, value))
                .transpose()?,
        )),
        StateEffect::ContractStorage {
            address,
            slot,
            before,
            after,
        } => Ok((
            before
                .as_ref()
                .map(|value| contract_storage_accumulator_entry(address, slot, value))
                .transpose()?,
            after
                .as_ref()
                .map(|value| contract_storage_accumulator_entry(address, slot, value))
                .transpose()?,
        )),
        StateEffect::ScheduledCall { id, before, after } => Ok((
            before
                .as_ref()
                .map(|value| scheduled_call_accumulator_entry(id, value))
                .transpose()?,
            after
                .as_ref()
                .map(|value| scheduled_call_accumulator_entry(id, value))
                .transpose()?,
        )),
        StateEffect::DeviceCapability { id, before, after } => Ok((
            before
                .as_ref()
                .map(|value| device_capability_accumulator_entry(id, value))
                .transpose()?,
            after
                .as_ref()
                .map(|value| device_capability_accumulator_entry(id, value))
                .transpose()?,
        )),
        StateEffect::TokenNextId { before, after } => Ok((
            Some(token_next_id_accumulator_entry(*before)?),
            Some(token_next_id_accumulator_entry(*after)?),
        )),
        StateEffect::TokenRecord { id, before, after } => Ok((
            before
                .as_ref()
                .map(|value| token_record_accumulator_entry(*id, value))
                .transpose()?,
            after
                .as_ref()
                .map(|value| token_record_accumulator_entry(*id, value))
                .transpose()?,
        )),
        StateEffect::TokenBalance {
            token_id,
            owner,
            before,
            after,
        } => Ok((
            before
                .map(|value| token_balance_accumulator_entry(*token_id, owner, value))
                .transpose()?,
            after
                .map(|value| token_balance_accumulator_entry(*token_id, owner, value))
                .transpose()?,
        )),
        StateEffect::File { cid, before, after } => Ok((
            before
                .as_ref()
                .map(|value| file_accumulator_entry(cid, value))
                .transpose()?,
            after
                .as_ref()
                .map(|value| file_accumulator_entry(cid, value))
                .transpose()?,
        )),
        StateEffect::ActiveProtocolVersion { before, after } => Ok((
            Some(active_protocol_version_accumulator_entry(*before)?),
            Some(active_protocol_version_accumulator_entry(*after)?),
        )),
        StateEffect::Height { before, after } => Ok((
            Some(height_accumulator_entry(*before)?),
            Some(height_accumulator_entry(*after)?),
        )),
    }
}

fn confirmed_transaction_accumulator_entry(tx_id: &TransactionId) -> Result<Vec<u8>> {
    pack_accumulator_entry(
        0x07,
        &[b"confirmed-transaction-v1", tx_id.to_string().as_bytes()],
    )
}

fn rebuild_utxo_accumulator(utxos: &StateTable<UtxoKey, Utxo>) -> Result<Option<String>> {
    let mut accumulator = None;
    utxos.visit(|key, utxo| {
        add_accumulator_entry(&mut accumulator, &utxo_accumulator_entry(&key, &utxo)?)
    })?;
    Ok(encode_cached_accumulator(accumulator))
}

fn rebuild_confirmed_accumulator(transactions: &ConfirmedTransactions) -> Result<Option<String>> {
    let mut accumulator = None;
    transactions.visit(|tx_id| {
        add_accumulator_entry(
            &mut accumulator,
            &confirmed_transaction_accumulator_entry(&tx_id)?,
        )
    })?;
    Ok(encode_cached_accumulator(accumulator))
}

fn add_cached_accumulator_entry(cache: &mut Option<String>, entry: &[u8]) -> Result<()> {
    let mut accumulator = decode_cached_accumulator(cache)?;
    add_accumulator_entry(&mut accumulator, entry)?;
    *cache = encode_cached_accumulator(accumulator);
    Ok(())
}

fn remove_cached_accumulator_entry(cache: &mut Option<String>, entry: &[u8]) -> Result<()> {
    let mut accumulator = decode_cached_accumulator(cache)?;
    remove_accumulator_entry(&mut accumulator, entry)?;
    *cache = encode_cached_accumulator(accumulator);
    Ok(())
}

fn remove_accumulator_entry(
    accumulator: &mut Option<Secp256k1PublicKey>,
    entry: &[u8],
) -> Result<()> {
    let existing = accumulator.take().ok_or_else(|| {
        NodeError::Storage("cannot remove an entry from an empty state accumulator".to_owned())
    })?;
    let point = map_to_curve(entry)?;
    if existing == point {
        return Ok(());
    }
    let next =
        ProjectivePoint::from(*existing.as_affine()) - ProjectivePoint::from(*point.as_affine());
    let next = Secp256k1PublicKey::from_affine(next.to_affine()).map_err(|error| {
        NodeError::consensus(format!("state accumulator subtraction failed: {error}"))
    })?;
    *accumulator = Some(next);
    Ok(())
}

fn decode_state_hash(hash: &BlockHash) -> Result<Option<Secp256k1PublicKey>> {
    if hash.as_str() == "00" {
        return Ok(None);
    }
    let bytes = hex::decode(hash.as_str())
        .map_err(|_| NodeError::Storage("state hash is not valid hex".to_owned()))?;
    Secp256k1PublicKey::from_sec1_bytes(&bytes)
        .map(Some)
        .map_err(|error| NodeError::Storage(format!("state hash is invalid: {error}")))
}

fn decode_cached_accumulator(cache: &Option<String>) -> Result<Option<Secp256k1PublicKey>> {
    cache
        .as_ref()
        .map(|encoded| {
            let bytes = hex::decode(encoded).map_err(|_| {
                NodeError::Storage("state accumulator cache is not valid hex".to_owned())
            })?;
            Secp256k1PublicKey::from_sec1_bytes(&bytes).map_err(|error| {
                NodeError::Storage(format!("state accumulator cache is invalid: {error}"))
            })
        })
        .transpose()
}

fn encode_cached_accumulator(point: Option<Secp256k1PublicKey>) -> Option<String> {
    point.map(|point| hex::encode(point.to_sec1_point(true).as_bytes()))
}

struct ConsensusEncoder {
    bytes: Vec<u8>,
}

const MAX_STATE_JSON_DEPTH: usize = 256;

impl ConsensusEncoder {
    fn versioned() -> Self {
        Self { bytes: vec![1] }
    }

    fn push_u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn push_u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn push_u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn push_u128(&mut self, value: u128) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn push_bytes(&mut self, value: &[u8]) -> Result<()> {
        let len = u32::try_from(value.len())
            .map_err(|_| NodeError::consensus("state commitment value too large"))?;
        self.push_u32(len);
        self.bytes.extend_from_slice(value);
        Ok(())
    }

    fn push_string(&mut self, value: &str) -> Result<()> {
        self.push_bytes(value.as_bytes())
    }

    fn push_amount(&mut self, value: Amount) {
        self.push_u128(value.as_u128());
    }

    fn push_optional_string(&mut self, value: Option<&str>) -> Result<()> {
        match value {
            Some(value) => {
                self.push_u8(1);
                self.push_string(value)?;
            }
            None => self.push_u8(0),
        }
        Ok(())
    }

    fn push_optional_u64(&mut self, value: Option<u64>) {
        match value {
            Some(value) => {
                self.push_u8(1);
                self.push_u64(value);
            }
            None => self.push_u8(0),
        }
    }

    fn push_json_value(&mut self, value: &serde_json::Value, depth: usize) -> Result<()> {
        if depth > MAX_STATE_JSON_DEPTH {
            return Err(NodeError::consensus(
                "state commitment JSON nesting limit exceeded",
            ));
        }
        match value {
            serde_json::Value::Null => self.push_u8(0),
            serde_json::Value::Bool(false) => self.push_u8(1),
            serde_json::Value::Bool(true) => self.push_u8(2),
            serde_json::Value::Number(number) => {
                self.push_u8(3);
                if let Some(value) = number.as_u64().filter(|_| number.is_u64()) {
                    self.push_u8(0);
                    self.push_u64(value);
                } else if let Some(value) = number.as_i64().filter(|_| number.is_i64()) {
                    self.push_u8(1);
                    self.bytes.extend_from_slice(&value.to_be_bytes());
                } else if let Some(value) = number.as_f64().filter(|_| number.is_f64()) {
                    self.push_u8(2);
                    let bits = if value == 0.0 { 0 } else { value.to_bits() };
                    self.push_u64(bits);
                } else {
                    return Err(NodeError::consensus(
                        "unsupported JSON number in state commitment",
                    ));
                }
            }
            serde_json::Value::String(value) => {
                self.push_u8(4);
                self.push_string(value)?;
            }
            serde_json::Value::Array(values) => {
                self.push_u8(5);
                self.push_u32(u32::try_from(values.len()).map_err(|_| {
                    NodeError::consensus("state commitment JSON array is too large")
                })?);
                for value in values {
                    self.push_json_value(value, depth + 1)?;
                }
            }
            serde_json::Value::Object(values) => {
                self.push_u8(6);
                self.push_u32(u32::try_from(values.len()).map_err(|_| {
                    NodeError::consensus("state commitment JSON object is too large")
                })?);
                let mut entries = values.iter().collect::<Vec<_>>();
                entries.sort_unstable_by_key(|(key, _)| *key);
                for (key, value) in entries {
                    self.push_string(key)?;
                    self.push_json_value(value, depth + 1)?;
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

fn encode_file_record(cid_key: &str, file: &FileRecord) -> Result<Vec<u8>> {
    let mut encoder = ConsensusEncoder::versioned();
    encoder.push_string(cid_key)?;
    encoder.push_string(&file.tx_id.to_string())?;
    encoder.push_string(&file.cid)?;
    encoder.push_u64(file.size);
    encoder.push_string(&file.storage)?;
    encoder.push_optional_string(file.filename.as_deref())?;
    encoder.push_optional_string(file.mime_type.as_deref())?;
    encoder.push_string(file.owner.as_str())?;
    encoder.push_u64(file.block_index);
    Ok(encoder.finish())
}

fn encode_scheduled_call(schedule_id: &TransactionId, call: &ScheduledCall) -> Result<Vec<u8>> {
    let mut encoder = ConsensusEncoder::versioned();
    encoder.push_string(&schedule_id.to_string())?;
    encoder.push_string(&call.schedule_id.to_string())?;
    encoder.push_string(call.caller.as_str())?;
    encoder.push_optional_string(call.creator_contract.as_ref().map(Address::as_str))?;
    encoder.push_string(call.contract_address.as_str())?;
    encoder.push_string(&call.method)?;
    encoder.push_bytes(&canonical_json_value_bytes(&call.data)?)?;
    encoder.push_u64(call.execute_at_height);
    encoder.push_u64(call.scheduled_at_height);
    encoder.push_u64(call.gas_limit);
    encoder.push_optional_string(call.code_hash.as_deref())?;
    Ok(encoder.finish())
}

fn encode_device_capability(
    capability_id: &TransactionId,
    capability: &DeviceCapability,
) -> Result<Vec<u8>> {
    let mut encoder = ConsensusEncoder::versioned();
    encoder.push_string(&capability_id.to_string())?;
    encoder.push_string(&capability.capability_id.to_string())?;
    encoder.push_string(capability.owner.as_str())?;
    encoder.push_string(capability.delegate.as_str())?;
    encoder.push_string(capability.contract_address.as_str())?;
    encoder.push_u32(
        u32::try_from(capability.methods.len()).map_err(|_| {
            NodeError::consensus("capability method count exceeds commitment limit")
        })?,
    );
    for method in &capability.methods {
        encoder.push_string(method)?;
    }
    encoder.push_u64(capability.expires_at_height);
    encoder.push_u64(capability.max_gas_per_call);
    encoder.push_u32(capability.max_calls_per_block);
    encoder.push_u8(u8::from(capability.delegate_as_actor));
    encoder.push_amount(capability.fee_balance_satoshis);
    encoder.push_u64(capability.storage_remaining_bytes);
    encoder.push_u64(capability.next_sequence);
    encoder.push_optional_u64(capability.last_used_height);
    encoder.push_u32(capability.calls_at_last_height);
    encoder.push_u8(u8::from(capability.revoked));
    Ok(encoder.finish())
}

fn encode_protocol_params(params: &ProtocolParams) -> Result<Vec<u8>> {
    let mut encoder = ConsensusEncoder::versioned();
    encoder.push_u8(match params.network_mode {
        crate::protocol::NetworkMode::Private => 0,
        crate::protocol::NetworkMode::Regtest => 1,
    });
    encoder.push_u64(params.block_interval_ms);
    encoder.push_amount(params.block_subsidy_satoshis);
    encoder.push_amount(params.min_stake_satoshis);
    encoder.push_u64(params.succession_timeout_ms);
    encoder.push_u64(params.max_tx_bytes);
    encoder.push_u64(params.max_file_bytes);
    encoder.push_u64(params.max_block_bytes);
    encoder.push_u64(params.max_transactions_per_block);
    encoder.push_u64(params.max_outputs_per_transaction);
    encoder.push_u64(params.mempool_max_age_ms);
    encoder.push_u64(params.file_min_peer_acks_for_mining);
    encoder.push_u64(params.file_peer_ack_ttl_ms);
    encoder.push_amount(params.fee_schedule.base_fee_satoshis);
    encoder.push_amount(params.fee_schedule.byte_rate_satoshis);
    encoder.push_amount(params.fee_schedule.gas_rate_satoshis);
    encoder.push_amount(params.fee_schedule.gas_units_per_satoshi);
    encoder.push_amount(params.fee_schedule.storage_rate_satoshis);
    encoder.push_u64(params.gas_schedule.max_gas_per_tx);
    encoder.push_u64(params.gas_schedule.block_gas_limit);
    encoder.push_u32(params.vm_limits.max_stack_depth);
    encoder.push_u32(params.vm_limits.max_return_stack_depth);
    encoder.push_u32(params.vm_limits.max_memory_cells);
    encoder.push_u32(params.vm_limits.max_instructions);
    encoder.push_u32(params.vm_limits.max_string_chars);
    encoder.push_u32(params.vm_limits.max_array_length);
    encoder.push_u32(params.vm_limits.max_big_int_bits);
    encoder.push_u32(params.vm_limits.max_pow_exponent);
    Ok(encoder.finish())
}

fn add_accumulator_entry(accumulator: &mut Option<Secp256k1PublicKey>, entry: &[u8]) -> Result<()> {
    let point = map_to_curve(entry)?;
    add_accumulator_point(accumulator, point)
}

fn add_accumulator_point(
    accumulator: &mut Option<Secp256k1PublicKey>,
    point: Secp256k1PublicKey,
) -> Result<()> {
    *accumulator = Some(match accumulator.take() {
        Some(existing) => {
            let combined = ProjectivePoint::from(*existing.as_affine())
                + ProjectivePoint::from(*point.as_affine());
            Secp256k1PublicKey::from_affine(combined.to_affine()).map_err(|error| {
                NodeError::consensus(format!("state accumulator combine failed: {error}"))
            })?
        }
        None => point,
    });
    Ok(())
}

fn map_to_curve(data: &[u8]) -> Result<Secp256k1PublicKey> {
    let mut hash = Keccak256::digest(data).to_vec();
    for _ in 0..256 {
        let mut compressed = Vec::with_capacity(33);
        compressed.push(0x02);
        compressed.extend_from_slice(&hash);
        if let Ok(point) = Secp256k1PublicKey::from_sec1_bytes(&compressed) {
            return Ok(point);
        }
        hash = Keccak256::digest(&hash).to_vec();
    }
    Err(NodeError::consensus(
        "failed to map state accumulator entry to curve",
    ))
}

fn utxo_accumulator_entry(key: &UtxoKey, utxo: &Utxo) -> Result<Vec<u8>> {
    let utxo_key = format!("utxo:{}:{}", key.tx_id, key.output_index);
    let parsed_key = parse_utxo_key(&utxo_key)?;
    pack_accumulator_entry(
        0x01,
        &[
            parsed_key.0.as_slice(),
            &parsed_key.1,
            &utxo.address.canonical_key_bytes()?,
            &bigint_bytes(utxo.amount.as_u128()),
            &utxo.created_at_height.to_be_bytes(),
        ],
    )
}

fn parse_utxo_key(key: &str) -> Result<(Vec<u8>, [u8; 4])> {
    let Some(rest) = key.strip_prefix("utxo:") else {
        return Err(NodeError::consensus("invalid UTXO accumulator key"));
    };
    let Some((tx_id, output_index)) = rest.rsplit_once(':') else {
        return Err(NodeError::consensus("invalid UTXO accumulator key"));
    };
    let tx_id_bytes = if tx_id.len() == 64 && tx_id.chars().all(|ch| ch.is_ascii_hexdigit()) {
        hex::decode(tx_id).map_err(|_| NodeError::consensus("invalid UTXO tx id hex"))?
    } else {
        tx_id.as_bytes().to_vec()
    };
    let output_index = output_index
        .parse::<u32>()
        .map_err(|_| NodeError::consensus("invalid UTXO output index"))?
        .to_be_bytes();
    Ok((tx_id_bytes, output_index))
}

fn pack_accumulator_entry(tag: u8, parts: &[&[u8]]) -> Result<Vec<u8>> {
    let total_len = 1usize
        .checked_add(parts.iter().map(|part| 4 + part.len()).sum::<usize>())
        .ok_or_else(|| NodeError::consensus("state accumulator entry too large"))?;
    let mut packed = Vec::with_capacity(total_len);
    packed.push(tag);
    for part in parts {
        let len = u32::try_from(part.len())
            .map_err(|_| NodeError::consensus("state accumulator part too large"))?;
        packed.extend_from_slice(&len.to_be_bytes());
        packed.extend_from_slice(part);
    }
    Ok(packed)
}

fn bigint_bytes(value: u128) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let bytes = value.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    bytes[first..].to_vec()
}

fn canonical_json_value_bytes(value: &serde_json::Value) -> Result<Vec<u8>> {
    let mut encoder = ConsensusEncoder::versioned();
    encoder.push_json_value(value, 0)?;
    Ok(encoder.finish())
}

#[cfg(test)]
mod utxo_effect_tests;

#[cfg(test)]
mod schedule_index_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod disk_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn address(digit: char) -> Address {
        Address::parse(format!("0x{}", digit.to_string().repeat(40))).unwrap()
    }

    fn transaction_id(digit: char) -> TransactionId {
        TransactionId::parse(digit.to_string().repeat(64)).unwrap()
    }

    fn state() -> ChainState {
        ChainState::new(ProtocolParams::default()).unwrap()
    }

    fn mutate_entry<
        K: crate::state_table::TableKey,
        V: Clone + Serialize + serde::de::DeserializeOwned,
    >(
        table: &mut StateTable<K, V>,
        key: &K,
        mutate: impl FnOnce(&mut V),
    ) {
        let mut value = table.get(key).unwrap().expect("fixture record");
        mutate(&mut value);
        table.set(key.clone(), Some(value)).unwrap();
    }

    #[test]
    fn ordered_contract_storage_preserves_commitments_and_failed_child_rollback() {
        use crate::transition::StateTransition;

        let mut current = state();
        let owner = address('1');
        let other = address('2');
        let flat = BTreeMap::from([
            (
                (owner.clone(), "slot".to_owned()),
                serde_json::json!({"value": [1, true]}),
            ),
            ((other.clone(), "".to_owned()), serde_json::Value::Null),
            (
                (other.clone(), "é".to_owned()),
                serde_json::json!("retained"),
            ),
        ])
        .into_iter()
        .map(|(key, value)| (key, ContractValue::from_json(&value).unwrap()))
        .collect::<BTreeMap<_, _>>();
        let effects = flat
            .iter()
            .map(|((address, slot), value)| StateEffect::ContractStorage {
                address: address.clone(),
                slot: slot.clone(),
                before: None,
                after: Some(value.clone()),
            })
            .collect::<Vec<_>>();
        let expected_root =
            ChainState::state_hash_after_effects(&current.state_hash().unwrap(), &effects).unwrap();
        let mut transition = StateTransition::default();
        for effect in effects {
            transition.apply(&mut current, effect).unwrap();
        }
        assert_eq!(current.contract_storage.len().unwrap(), 3);
        assert_eq!(current.state_hash().unwrap(), expected_root);
        assert_eq!(
            current.contract_storage.get(&other, "").unwrap(),
            Some(ContractValue::Null)
        );
        let flattened = current
            .contract_storage
            .iter()
            .map(|record| record.unwrap())
            .collect::<BTreeMap<_, _>>();
        assert_eq!(flattened, flat);

        let before = current.clone();
        let mut child = StateTransition::default();
        let error = child
            .execute_atomically_with_rollback(&mut current, |state, journal| {
                journal.apply(
                    state,
                    StateEffect::ContractStorage {
                        address: owner.clone(),
                        slot: "slot".to_owned(),
                        before: flat.get(&(owner.clone(), "slot".to_owned())).cloned(),
                        after: None,
                    },
                )?;
                assert!(state.contract_storage.page(&owner, "", None, 1)?.is_empty());
                journal.apply(
                    state,
                    StateEffect::ContractStorage {
                        address: owner.clone(),
                        slot: "new".to_owned(),
                        before: None,
                        after: Some(ContractValue::Null),
                    },
                )?;
                Err::<(), _>(NodeError::consensus("later effect failed"))
            })
            .unwrap_err();
        assert!(error.to_string().contains("later effect failed"));
        assert_eq!(current, before);
        assert_eq!(current.state_hash().unwrap(), expected_root);
        assert!(
            current
                .contract_storage
                .get(&owner, "new")
                .unwrap()
                .is_none()
        );

        let mut empty = state();
        let mut child = StateTransition::default();
        child
            .execute_atomically_with_rollback(&mut empty, |state, journal| {
                journal.apply(
                    state,
                    StateEffect::ContractStorage {
                        address: owner.clone(),
                        slot: "temporary".to_owned(),
                        before: None,
                        after: Some(ContractValue::String("temporary".into())),
                    },
                )?;
                Err::<(), _>(NodeError::consensus("rollback new owner"))
            })
            .unwrap_err();
        assert!(empty.contract_storage.is_empty().unwrap());
        assert!(
            empty
                .contract_storage
                .page(&owner, "", None, 1)
                .unwrap()
                .is_empty()
        );
    }

    fn assert_hash_changed(before: &ChainState, after: &ChainState) {
        assert_ne!(before.state_hash().unwrap(), after.state_hash().unwrap());
    }

    fn scheduled_call_with_data(id: TransactionId, data: serde_json::Value) -> ScheduledCall {
        ScheduledCall {
            schedule_id: id,
            caller: address('1'),
            creator_contract: Some(address('2')),
            contract_address: address('3'),
            method: "run".to_owned(),
            data,
            execute_at_height: 2,
            scheduled_at_height: 1,
            gas_limit: 100,
            code_hash: Some("code".to_owned()),
        }
    }

    fn assert_json_entry_pair_distinct(left: serde_json::Value, right: serde_json::Value) {
        assert_ne!(left, right);
        assert_ne!(
            canonical_json_value_bytes(&left).unwrap(),
            canonical_json_value_bytes(&right).unwrap()
        );
        let address = address('1');
        let left_entry = contract_storage_accumulator_entry(
            &address,
            "slot",
            &ContractValue::from_json(&left).unwrap(),
        )
        .unwrap();
        let right_entry = contract_storage_accumulator_entry(
            &address,
            "slot",
            &ContractValue::from_json(&right).unwrap(),
        )
        .unwrap();
        assert_ne!(left_entry, right_entry);
        assert_ne!(
            map_to_curve(&left_entry).unwrap(),
            map_to_curve(&right_entry).unwrap()
        );

        let schedule_id = transaction_id('1');
        let left_entry = scheduled_call_accumulator_entry(
            &schedule_id,
            &scheduled_call_with_data(schedule_id.clone(), left),
        )
        .unwrap();
        let right_entry = scheduled_call_accumulator_entry(
            &schedule_id,
            &scheduled_call_with_data(schedule_id.clone(), right),
        )
        .unwrap();
        assert_ne!(left_entry, right_entry);
        assert_ne!(
            map_to_curve(&left_entry).unwrap(),
            map_to_curve(&right_entry).unwrap()
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn assert_internal_identity_error(state: &ChainState, expected: &str) {
        let error = state
            .validate_authoritative_internal_consistency()
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn checkpoint_internal_consistency_covers_serialized_redundancies() {
        let mut storage_state = state();
        storage_state
            .contract_storage
            .entries
            .insert(
                (address('1'), "oversized".to_owned()),
                ContractValue::String("x".repeat(MAX_CONTRACT_VALUE_BYTES).into()),
            )
            .unwrap();
        assert_internal_identity_error(&storage_state, "storage value exceeds maximum size");
        assert!(
            storage_state
                .validate_consensus_commitments()
                .unwrap_err()
                .to_string()
                .contains("storage value exceeds maximum size")
        );

        let mut utxo_state = state();
        utxo_state
            .create_outputs(
                &transaction_id('1'),
                &[TxOutput {
                    address: address('1'),
                    amount_satoshis: Amount::from_satoshis(1),
                }],
                1,
            )
            .unwrap();
        utxo_state.test_corrupt_first_utxo_embedded_key();
        assert_internal_identity_error(&utxo_state, "UTXO map key");

        let mut contract_state = state();
        contract_state
            .contracts
            .insert(
                address('1'),
                ContractRecord {
                    address: address('2'),
                    code: ": main ;".into(),
                    deployed_tx_id: transaction_id('1'),
                    upgrade_authority: None,
                },
            )
            .unwrap();
        assert_internal_identity_error(&contract_state, "contract map key");

        let mut scheduled_state = state();
        scheduled_state
            .scheduled_calls
            .insert(
                transaction_id('1'),
                ScheduledCall {
                    schedule_id: transaction_id('2'),
                    caller: address('1'),
                    creator_contract: None,
                    contract_address: address('2'),
                    method: "run".to_owned(),
                    data: serde_json::Value::Null,
                    execute_at_height: 2,
                    scheduled_at_height: 1,
                    gas_limit: 1,
                    code_hash: None,
                },
            )
            .unwrap();
        assert_internal_identity_error(&scheduled_state, "scheduled-call map key");

        let mut capability_state = state();
        capability_state
            .device_capabilities
            .insert(
                transaction_id('1'),
                DeviceCapability {
                    capability_id: transaction_id('2'),
                    owner: address('1'),
                    delegate: address('2'),
                    contract_address: address('3'),
                    methods: vec!["run".to_owned()],
                    expires_at_height: 2,
                    max_gas_per_call: 1,
                    max_calls_per_block: 1,
                    delegate_as_actor: false,
                    fee_balance_satoshis: Amount::ZERO,
                    storage_remaining_bytes: 0,
                    next_sequence: 0,
                    last_used_height: None,
                    calls_at_last_height: 0,
                    revoked: false,
                },
            )
            .unwrap();
        assert_internal_identity_error(&capability_state, "capability map key");

        let mut file_state = state();
        file_state
            .files
            .insert(
                "outer-cid".to_owned(),
                FileRecord {
                    tx_id: transaction_id('1'),
                    cid: "inner-cid".to_owned(),
                    size: 1,
                    storage: "local".to_owned(),
                    filename: None,
                    mime_type: None,
                    owner: address('1'),
                    block_index: 1,
                },
            )
            .unwrap();
        assert_internal_identity_error(&file_state, "FILE map key");

        let mut token_state = state();
        token_state
            .tokens
            .records
            .insert(
                1,
                TokenRecord {
                    name: "token".to_owned(),
                    symbol: "TOK".to_owned(),
                    token_type: 0,
                    creator: address('1'),
                    supply: 0,
                    max_supply: 1,
                    uri: Some(String::new()),
                },
            )
            .unwrap();
        assert_internal_identity_error(&token_state, "token URI");
    }

    #[test]
    fn canonical_json_encoding_is_typed_bounded_and_order_independent() {
        assert_eq!(
            canonical_json_value_bytes(&serde_json::Value::Null).unwrap(),
            vec![1, 0]
        );
        assert_eq!(
            canonical_json_value_bytes(&serde_json::Value::Bool(false)).unwrap(),
            vec![1, 1]
        );
        assert_eq!(
            canonical_json_value_bytes(&serde_json::Value::Bool(true)).unwrap(),
            vec![1, 2]
        );
        assert_eq!(
            canonical_json_value_bytes(&serde_json::Value::String(String::new())).unwrap(),
            vec![1, 4, 0, 0, 0, 0]
        );
        assert_eq!(
            canonical_json_value_bytes(&serde_json::json!([])).unwrap(),
            vec![1, 5, 0, 0, 0, 0]
        );
        assert_eq!(
            canonical_json_value_bytes(&serde_json::json!({})).unwrap(),
            vec![1, 6, 0, 0, 0, 0]
        );

        for (left, right) in [
            (serde_json::json!("true"), serde_json::json!(true)),
            (serde_json::json!("false"), serde_json::json!(false)),
            (serde_json::json!("null"), serde_json::Value::Null),
            (serde_json::json!("0"), serde_json::json!(0)),
            (serde_json::json!("-7"), serde_json::json!(-7)),
            (serde_json::json!("[1]"), serde_json::json!([1])),
            (
                serde_json::json!("{\"x\":true}"),
                serde_json::json!({"x": true}),
            ),
            (serde_json::json!(["true"]), serde_json::json!([true])),
            (
                serde_json::json!({"x": "true"}),
                serde_json::json!({"x": true}),
            ),
            (serde_json::json!(""), serde_json::json!([])),
            (serde_json::json!([]), serde_json::json!({})),
        ] {
            assert_json_entry_pair_distinct(left, right);
        }

        let mut first = serde_json::Map::new();
        first.insert("z".to_owned(), serde_json::json!([true, {"n": 1}]));
        first.insert("a".to_owned(), serde_json::json!("value"));
        let mut second = serde_json::Map::new();
        second.insert("a".to_owned(), serde_json::json!("value"));
        second.insert("z".to_owned(), serde_json::json!([true, {"n": 1}]));
        assert_eq!(
            canonical_json_value_bytes(&serde_json::Value::Object(first)).unwrap(),
            canonical_json_value_bytes(&serde_json::Value::Object(second)).unwrap()
        );

        let positive_zero = serde_json::Value::Number(serde_json::Number::from_f64(0.0).unwrap());
        let negative_zero = serde_json::Value::Number(serde_json::Number::from_f64(-0.0).unwrap());
        assert_eq!(positive_zero, negative_zero);
        assert_eq!(
            canonical_json_value_bytes(&positive_zero).unwrap(),
            canonical_json_value_bytes(&negative_zero).unwrap()
        );

        let mut too_deep = serde_json::Value::Null;
        for _ in 0..=MAX_STATE_JSON_DEPTH {
            too_deep = serde_json::Value::Array(vec![too_deep]);
        }
        assert!(canonical_json_value_bytes(&too_deep).is_err());
    }

    #[test]
    fn bounded_json_corpus_has_injective_canonical_encodings() {
        let primitives = vec![
            serde_json::Value::Null,
            serde_json::json!(false),
            serde_json::json!(true),
            serde_json::json!(0),
            serde_json::json!(1),
            serde_json::json!(-1),
            serde_json::Value::Number(serde_json::Number::from_f64(1.5).unwrap()),
            serde_json::json!(""),
            serde_json::json!("null"),
            serde_json::json!("1"),
            serde_json::json!([]),
            serde_json::json!({}),
        ];
        let mut values = primitives.clone();
        for value in &primitives {
            values.push(serde_json::Value::Array(vec![value.clone()]));
            let mut object = serde_json::Map::new();
            object.insert("x".to_owned(), value.clone());
            values.push(serde_json::Value::Object(object));
        }
        for left in 0..values.len() {
            let left_encoding = canonical_json_value_bytes(&values[left]).unwrap();
            assert_eq!(
                left_encoding,
                canonical_json_value_bytes(&values[left]).unwrap()
            );
            for right in left + 1..values.len() {
                if values[left] != values[right] {
                    assert_ne!(
                        left_encoding,
                        canonical_json_value_bytes(&values[right]).unwrap(),
                        "distinct values encoded identically: {:?} and {:?}",
                        values[left],
                        values[right]
                    );
                }
            }
        }
    }

    #[test]
    fn json_values_and_optional_token_uri_change_full_state_roots() {
        let value_pairs = [
            (serde_json::json!("true"), serde_json::json!(true)),
            (serde_json::json!("null"), serde_json::Value::Null),
            (serde_json::json!("-1"), serde_json::json!(-1)),
            (serde_json::json!(["true"]), serde_json::json!([true])),
            (
                serde_json::json!({"x": "true"}),
                serde_json::json!({"x": true}),
            ),
        ];
        for (left, right) in value_pairs {
            let mut left_storage = state();
            left_storage
                .contract_storage
                .insert(&address('1'), "slot", left.clone());
            let mut right_storage = state();
            right_storage
                .contract_storage
                .insert(&address('1'), "slot", right.clone());
            assert_hash_changed(&left_storage, &right_storage);

            let schedule_id = transaction_id('1');
            let mut left_schedule = state();
            left_schedule
                .scheduled_calls
                .insert(
                    schedule_id.clone(),
                    scheduled_call_with_data(schedule_id.clone(), left),
                )
                .unwrap();
            let mut right_schedule = state();
            right_schedule
                .scheduled_calls
                .insert(
                    schedule_id.clone(),
                    scheduled_call_with_data(schedule_id.clone(), right),
                )
                .unwrap();
            assert_hash_changed(&left_schedule, &right_schedule);
        }

        let record = |uri| TokenRecord {
            name: "token".to_owned(),
            symbol: "TOK".to_owned(),
            token_type: 0,
            creator: address('1'),
            supply: 0,
            max_supply: 1,
            uri,
        };
        let none_entry = token_record_accumulator_entry(1, &record(None)).unwrap();
        let empty_entry = token_record_accumulator_entry(1, &record(Some(String::new()))).unwrap();
        let present_entry =
            token_record_accumulator_entry(1, &record(Some("uri".to_owned()))).unwrap();
        assert_ne!(none_entry, empty_entry);
        assert_ne!(none_entry, present_entry);
        assert_ne!(empty_entry, present_entry);
        assert_ne!(
            map_to_curve(&none_entry).unwrap(),
            map_to_curve(&empty_entry).unwrap()
        );

        let mut none_state = state();
        none_state.tokens.records.insert(1, record(None)).unwrap();
        let mut empty_state = state();
        empty_state
            .tokens
            .records
            .insert(1, record(Some(String::new())))
            .unwrap();
        assert_hash_changed(&none_state, &empty_state);
    }

    #[test]
    fn nested_json_incremental_roots_match_full_recomputation_and_inverse() {
        let owner = address('1');
        let slot = "slot".to_owned();
        let mut full = state();
        let mut incremental = full.state_hash().unwrap();
        let sequence = [
            Some(serde_json::json!({"nested": ["true", {"x": 1}]})),
            Some(serde_json::json!({"nested": [true, {"x": 1}]})),
            Some(serde_json::json!({"nested": [true, {"x": 2}]})),
            None,
            Some(serde_json::json!({"nested": []})),
        ];
        let mut before = None;
        for after in sequence {
            let after = after.map(|value| ContractValue::from_json(&value).unwrap());
            let effect = StateEffect::ContractStorage {
                address: owner.clone(),
                slot: slot.clone(),
                before: before.clone(),
                after: after.clone(),
            };
            incremental = ChainState::state_hash_after_effects(&incremental, &[effect]).unwrap();
            match &after {
                Some(value) => {
                    full.contract_storage
                        .replace(&owner, &slot, Some(value.clone()))
                        .unwrap();
                }
                None => {
                    full.contract_storage.remove(&owner, &slot);
                }
            }
            assert_eq!(incremental, full.state_hash().unwrap());
            before = after;
        }

        let schedule_id = transaction_id('1');
        let first_call =
            scheduled_call_with_data(schedule_id.clone(), serde_json::json!({"x": ["true"]}));
        let second_call =
            scheduled_call_with_data(schedule_id.clone(), serde_json::json!({"x": [true]}));
        let insert_schedule = StateEffect::ScheduledCall {
            id: schedule_id.clone(),
            before: None,
            after: Some(first_call.clone()),
        };
        incremental =
            ChainState::state_hash_after_effects(&incremental, &[insert_schedule]).unwrap();
        full.scheduled_calls
            .insert(schedule_id.clone(), first_call.clone())
            .unwrap();
        assert_eq!(incremental, full.state_hash().unwrap());

        let prior_root = incremental.clone();
        let prior_storage = before.unwrap();
        let next_storage =
            ContractValue::from_json(&serde_json::json!({"nested": {"x": true}})).unwrap();
        let combined = [
            StateEffect::ContractStorage {
                address: owner.clone(),
                slot: slot.clone(),
                before: Some(prior_storage.clone()),
                after: Some(next_storage.clone()),
            },
            StateEffect::ScheduledCall {
                id: schedule_id.clone(),
                before: Some(first_call.clone()),
                after: Some(second_call.clone()),
            },
        ];
        incremental = ChainState::state_hash_after_effects(&incremental, &combined).unwrap();
        full.contract_storage
            .replace(&owner, &slot, Some(next_storage.clone()))
            .unwrap();
        full.scheduled_calls
            .insert(schedule_id.clone(), second_call.clone())
            .unwrap();
        assert_eq!(incremental, full.state_hash().unwrap());

        let inverse = [
            StateEffect::ScheduledCall {
                id: schedule_id.clone(),
                before: Some(second_call),
                after: Some(first_call.clone()),
            },
            StateEffect::ContractStorage {
                address: owner.clone(),
                slot: slot.clone(),
                before: Some(next_storage),
                after: Some(prior_storage.clone()),
            },
        ];
        incremental = ChainState::state_hash_after_effects(&incremental, &inverse).unwrap();
        full.contract_storage
            .replace(&owner, &slot, Some(prior_storage))
            .unwrap();
        full.scheduled_calls
            .insert(schedule_id, first_call)
            .unwrap();
        assert_eq!(incremental, prior_root);
        assert_eq!(incremental, full.state_hash().unwrap());
    }

    #[test]
    fn confirmed_transactions_change_state_hash() {
        let before = state();
        let mut after = before.clone();
        after.mark_confirmed(transaction_id('1')).unwrap();

        assert_hash_changed(&before, &after);
    }

    #[test]
    fn validator_reward_balances_change_state_hash_and_claim_exactly() {
        let validator = address('1');
        let before = state();
        let mut credited = before.clone();
        credited
            .credit_validator_reward(&validator, Amount::from_satoshis(42))
            .unwrap();

        assert_hash_changed(&before, &credited);
        assert_eq!(
            credited.validator_reward_balance(&validator).unwrap(),
            Amount::from_satoshis(42)
        );

        credited
            .claim_validator_reward(&validator, Amount::from_satoshis(17))
            .unwrap();
        assert_eq!(
            credited.validator_reward_balance(&validator).unwrap(),
            Amount::from_satoshis(25)
        );
        assert!(
            credited
                .claim_validator_reward(&validator, Amount::from_satoshis(26))
                .is_err()
        );
    }

    #[test]
    fn incremental_accumulators_match_full_recomputation() {
        let mut cached = state();
        cached
            .create_outputs(
                &transaction_id('1'),
                &[TxOutput {
                    address: address('1'),
                    amount_satoshis: Amount::from_satoshis(42),
                }],
                1,
            )
            .unwrap();
        cached.mark_confirmed(transaction_id('1')).unwrap();
        cached.rebuild_derived_views().unwrap();
        let expected = cached.state_hash().unwrap();
        assert_eq!(
            expected.as_str(),
            "020a5c73f908a4cbf7e0821f6e32659c6e6b5b8da7c7baa750168ae7e0f15e0f09"
        );

        let mut recomputed = cached.clone();
        recomputed.utxo_accumulator = None;
        recomputed.confirmed_transactions_accumulator = None;
        assert_eq!(recomputed.state_hash().unwrap(), expected);
        assert!(recomputed.validate_materialization().is_err());
        assert!(cached.validate_materialization().is_ok());
    }

    #[test]
    fn cached_accumulator_points_require_valid_canonical_sec1_and_exact_content() {
        let mut canonical = state();
        canonical
            .create_outputs(
                &transaction_id('1'),
                &[TxOutput {
                    address: address('1'),
                    amount_satoshis: Amount::from_satoshis(42),
                }],
                1,
            )
            .unwrap();
        let expected_hash = canonical.state_hash().unwrap();

        for malformed in [
            "not-hex".to_owned(),
            "02".to_owned(),
            format!("04{}", "11".repeat(32)),
            format!("02{}", "ff".repeat(32)),
        ] {
            let mut state = canonical.clone();
            state.utxo_accumulator = Some(malformed);
            assert!(state.state_hash().is_err());
            assert!(state.validate_utxo_accumulator().is_err());
        }

        let canonical_point = decode_cached_accumulator(&canonical.utxo_accumulator)
            .unwrap()
            .unwrap();
        let mut uncompressed = canonical.clone();
        uncompressed.utxo_accumulator =
            Some(hex::encode(canonical_point.to_sec1_point(false).as_bytes()));
        assert_eq!(uncompressed.state_hash().unwrap(), expected_hash);
        assert!(uncompressed.validate_utxo_accumulator().is_err());

        let mut wrong_valid_point = canonical.clone();
        wrong_valid_point.utxo_accumulator = Some(hex::encode(
            map_to_curve(b"different valid cache point")
                .unwrap()
                .to_sec1_point(true)
                .as_bytes(),
        ));
        assert_ne!(wrong_valid_point.state_hash().unwrap(), expected_hash);
        assert!(wrong_valid_point.validate_utxo_accumulator().is_err());
    }

    #[test]
    fn accumulator_subtraction_matches_fixed_post_spend_vectors() {
        let tx_id = transaction_id('1');
        let mut cached = state();
        cached
            .create_outputs(
                &tx_id,
                &[
                    TxOutput {
                        address: address('1'),
                        amount_satoshis: Amount::from_satoshis(42),
                    },
                    TxOutput {
                        address: address('2'),
                        amount_satoshis: Amount::from_satoshis(7),
                    },
                ],
                1,
            )
            .unwrap();
        cached.mark_confirmed(tx_id.clone()).unwrap();

        cached
            .spend(&UtxoKey {
                tx_id: tx_id.clone(),
                output_index: 0,
            })
            .unwrap();
        let after_partial_spend = cached.state_hash().unwrap();
        assert_eq!(
            after_partial_spend.as_str(),
            "02691e99d468f77450f056b3d46dd23f9c128d037475f757ca4c704ce042007f31"
        );
        let mut recomputed = cached.clone();
        recomputed.utxo_accumulator = None;
        assert_eq!(recomputed.state_hash().unwrap(), after_partial_spend);

        cached
            .spend(&UtxoKey {
                tx_id,
                output_index: 1,
            })
            .unwrap();
        assert!(cached.utxo_accumulator.is_none());
        let after_final_spend = cached.state_hash().unwrap();
        assert_eq!(
            after_final_spend.as_str(),
            "0262d06a4092366b527bbae3fd6dd173e4beda5b40618a676cf4250d2edbc141cf"
        );
        let mut recomputed = cached.clone();
        recomputed.utxo_accumulator = None;
        assert_eq!(recomputed.state_hash().unwrap(), after_final_spend);
    }

    #[test]
    fn every_utxo_field_changes_state_hash() {
        let mut before = state();
        before
            .create_outputs(
                &transaction_id('1'),
                &[TxOutput {
                    address: address('1'),
                    amount_satoshis: Amount::from_satoshis(42),
                }],
                7,
            )
            .unwrap();

        let mut after = before.clone();
        mutate_entry(
            &mut after.utxos,
            &UtxoKey {
                tx_id: transaction_id('1'),
                output_index: 0,
            },
            |utxo| utxo.created_at_height = 8,
        );
        after.utxo_accumulator = None;
        assert_hash_changed(&before, &after);
    }

    #[test]
    fn derived_views_do_not_affect_consensus_and_rebuild_deterministically() {
        let mut canonical = state();
        canonical
            .create_outputs(
                &transaction_id('1'),
                &[TxOutput {
                    address: address('1'),
                    amount_satoshis: Amount::from_satoshis(42),
                }],
                7,
            )
            .unwrap();
        canonical.rebuild_derived_views().unwrap();
        canonical.validate_materialization().unwrap();
        let expected_hash = canonical.state_hash().unwrap();
        let expected_balance = canonical.balance_of(&address('1')).unwrap();
        let expected_utxos = canonical.utxos_for_address(&address('1')).unwrap();

        let mut corrupt_address_index = canonical.clone();
        corrupt_address_index.derived_views.utxos_by_address = StateTable::new();
        assert_eq!(expected_hash, corrupt_address_index.state_hash().unwrap());
        assert_eq!(
            expected_balance,
            corrupt_address_index
                .authoritative_balance_of(&address('1'))
                .unwrap()
        );
        assert_eq!(
            expected_utxos,
            corrupt_address_index.authoritative_utxos_for_address(&address('1'))
        );
        assert!(corrupt_address_index.validate_derived_views().is_err());
        assert!(
            corrupt_address_index
                .validate_consensus_commitments()
                .is_ok()
        );
        corrupt_address_index.rebuild_derived_views().unwrap();
        assert_eq!(corrupt_address_index, canonical);

        let mut corrupt_balance_index = canonical.clone();
        corrupt_balance_index.derived_views.balances_by_address = StateTable::new();
        assert_eq!(expected_hash, corrupt_balance_index.state_hash().unwrap());
        assert_eq!(
            expected_balance,
            corrupt_balance_index
                .authoritative_balance_of(&address('1'))
                .unwrap()
        );
        assert!(corrupt_balance_index.validate_derived_views().is_err());
    }

    #[test]
    fn empty_token_registry_next_id_changes_state_hash() {
        let before = state();
        let mut after = before.clone();
        after.tokens.next_token_id += 1;

        assert_hash_changed(&before, &after);
    }

    #[test]
    fn every_file_record_field_changes_state_hash() {
        let file = FileRecord {
            tx_id: transaction_id('1'),
            cid: "bafy-file".to_owned(),
            size: 42,
            storage: "local".to_owned(),
            filename: None,
            mime_type: None,
            owner: address('1'),
            block_index: 7,
        };
        let mut before = state();
        before.files.insert(file.cid.clone(), file).unwrap();

        let mutations: [fn(&mut FileRecord); 8] = [
            |file| file.tx_id = transaction_id('2'),
            |file| file.cid = "bafy-other".to_owned(),
            |file| file.size += 1,
            |file| file.storage = "archive".to_owned(),
            |file| file.filename = Some(String::new()),
            |file| file.mime_type = Some(String::new()),
            |file| file.owner = address('2'),
            |file| file.block_index += 1,
        ];
        for mutate in mutations {
            let mut after = before.clone();
            mutate_entry(&mut after.files, &"bafy-file".to_owned(), mutate);
            assert_hash_changed(&before, &after);
        }

        let mut rekeyed = before.clone();
        let record = rekeyed.files.remove("bafy-file").unwrap().unwrap();
        rekeyed
            .files
            .insert("bafy-map-key".to_owned(), record)
            .unwrap();
        assert_hash_changed(&before, &rekeyed);
    }

    #[test]
    fn protocol_version_and_height_change_state_hash() {
        let before = state();

        let mut with_version = before.clone();
        with_version.active_protocol_version = 2;
        assert_hash_changed(&before, &with_version);

        let mut with_height = before.clone();
        with_height.height = 1;
        assert_hash_changed(&before, &with_height);
    }

    #[test]
    fn contract_deployment_metadata_changes_state_hash() {
        let contract_address = address('4');
        let mut before = state();
        before
            .contracts
            .insert(
                contract_address.clone(),
                ContractRecord {
                    address: contract_address,
                    code: ": main 1 ;".into(),
                    deployed_tx_id: transaction_id('4'),
                    upgrade_authority: None,
                },
            )
            .unwrap();

        let mut different_deploy_tx = before.clone();
        mutate_entry(
            &mut different_deploy_tx.contracts,
            &address('4'),
            |record| record.deployed_tx_id = transaction_id('5'),
        );
        assert_hash_changed(&before, &different_deploy_tx);

        let mut with_authority = before.clone();
        mutate_entry(&mut with_authority.contracts, &address('4'), |record| {
            record.upgrade_authority = Some(address('5'))
        });
        assert_hash_changed(&before, &with_authority);
    }

    #[test]
    fn every_scheduled_call_field_changes_state_hash() {
        let schedule_id = transaction_id('7');
        let scheduled = ScheduledCall {
            schedule_id: schedule_id.clone(),
            caller: address('1'),
            creator_contract: None,
            contract_address: address('2'),
            method: "run".to_owned(),
            data: serde_json::json!({ "enabled": true }),
            execute_at_height: 20,
            scheduled_at_height: 10,
            gas_limit: 50_000,
            code_hash: Some("abc".to_owned()),
        };
        let mut before = state();
        before
            .scheduled_calls
            .insert(schedule_id.clone(), scheduled)
            .unwrap();

        let mutations: [fn(&mut ScheduledCall); 10] = [
            |call| call.schedule_id = transaction_id('8'),
            |call| call.caller = address('3'),
            |call| call.creator_contract = Some(address('6')),
            |call| call.contract_address = address('4'),
            |call| call.method.push('x'),
            |call| call.data = serde_json::json!({ "enabled": false }),
            |call| call.execute_at_height += 1,
            |call| call.scheduled_at_height += 1,
            |call| call.gas_limit += 1,
            |call| call.code_hash = None,
        ];
        for mutate in mutations {
            let mut after = before.clone();
            mutate_entry(&mut after.scheduled_calls, &schedule_id, mutate);
            assert_hash_changed(&before, &after);
        }

        let mut rekeyed = before.clone();
        let call = rekeyed
            .scheduled_calls
            .remove(&schedule_id)
            .unwrap()
            .unwrap();
        rekeyed
            .scheduled_calls
            .insert(transaction_id('9'), call)
            .unwrap();
        assert_hash_changed(&before, &rekeyed);
    }

    #[test]
    fn every_device_capability_field_changes_state_hash() {
        let capability_id = transaction_id('a');
        let capability = DeviceCapability {
            capability_id: capability_id.clone(),
            owner: address('1'),
            delegate: address('2'),
            contract_address: address('3'),
            methods: vec!["submitClimate".to_owned()],
            expires_at_height: 100,
            max_gas_per_call: 300_000,
            max_calls_per_block: 1,
            delegate_as_actor: false,
            fee_balance_satoshis: Amount::from_satoshis(100),
            storage_remaining_bytes: 1_024,
            next_sequence: 0,
            last_used_height: None,
            calls_at_last_height: 0,
            revoked: false,
        };
        let mut before = state();
        before
            .device_capabilities
            .insert(capability_id.clone(), capability)
            .unwrap();

        let mutations: [fn(&mut DeviceCapability); 15] = [
            |value| value.capability_id = transaction_id('b'),
            |value| value.owner = address('4'),
            |value| value.delegate = address('5'),
            |value| value.contract_address = address('6'),
            |value| value.methods.push("submitPresence".to_owned()),
            |value| value.expires_at_height += 1,
            |value| value.max_gas_per_call += 1,
            |value| value.max_calls_per_block += 1,
            |value| value.delegate_as_actor = true,
            |value| value.fee_balance_satoshis = Amount::from_satoshis(99),
            |value| value.storage_remaining_bytes -= 1,
            |value| value.next_sequence += 1,
            |value| value.last_used_height = Some(9),
            |value| value.calls_at_last_height += 1,
            |value| value.revoked = true,
        ];
        for mutate in mutations {
            let mut after = before.clone();
            mutate_entry(&mut after.device_capabilities, &capability_id, mutate);
            assert_hash_changed(&before, &after);
        }

        let mut rekeyed = before.clone();
        let value = rekeyed
            .device_capabilities
            .remove(&capability_id)
            .unwrap()
            .unwrap();
        rekeyed
            .device_capabilities
            .insert(transaction_id('c'), value)
            .unwrap();
        assert_hash_changed(&before, &rekeyed);
    }

    #[test]
    fn block_transition_prunes_inactive_device_capabilities() {
        let active_id = transaction_id('d');
        let revoked_id = transaction_id('e');
        let expired_id = transaction_id('f');
        let capability =
            |capability_id: TransactionId, expires_at_height, revoked| DeviceCapability {
                capability_id,
                owner: address('1'),
                delegate: address('2'),
                contract_address: address('3'),
                methods: vec!["submitClimate".to_owned()],
                expires_at_height,
                max_gas_per_call: 300_000,
                max_calls_per_block: 1,
                delegate_as_actor: false,
                fee_balance_satoshis: Amount::ZERO,
                storage_remaining_bytes: 0,
                next_sequence: 0,
                last_used_height: None,
                calls_at_last_height: 0,
                revoked,
            };
        let mut state = state();
        state
            .device_capabilities
            .insert(active_id.clone(), capability(active_id.clone(), 11, false))
            .unwrap();
        state
            .device_capabilities
            .insert(revoked_id.clone(), capability(revoked_id.clone(), 20, true))
            .unwrap();
        state
            .device_capabilities
            .insert(
                expired_id.clone(),
                capability(expired_id.clone(), 10, false),
            )
            .unwrap();

        state.begin_block(11);
        assert!(state.device_capabilities.contains_key(&active_id).unwrap());
        assert!(!state.device_capabilities.contains_key(&revoked_id).unwrap());
        assert!(!state.device_capabilities.contains_key(&expired_id).unwrap());

        state.begin_block(12);
        assert!(state.device_capabilities.is_empty().unwrap());
    }
}
