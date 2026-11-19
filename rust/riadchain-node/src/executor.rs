use crate::block::{Block, FileAvailability, SuccessionProof};
use crate::canonical::{
    calculate_block_hash, calculate_transaction_id, keccak256_hex, verify_block_hash,
    verify_transaction_id,
};
use crate::consensus;
use crate::error::{NodeError, Result};
use crate::protocol::ProtocolParams;
use crate::protocol_version::{INITIAL_PROTOCOL_VERSION, ProtocolRules, ProtocolUpgradeSchedule};
use crate::state::{
    ChainState, ContractEvent, ContractRecord, DeviceCapability, FileRecord,
    MAX_PRODUCTION_SIGNERS, ScheduledCall, UtxoKey, is_canonical_production_account,
};
use crate::transaction::{
    ContractAuthorityUpdate, ContractPayload, Transaction, TransactionPayload, TransactionType,
    TxInput, TxOutput,
};
use crate::transition::{BlockTransition, StateEffect, StateTransition};
use crate::types::{
    Address, Amount, BlockHash, ChainId, Height, PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
    PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS, TransactionId, pq_contract_address,
};
use crate::vm::{
    CharlieVm, ContractCallTrace, ContractChange, NativeTransfer, ProgramCache,
    ScheduledCallEffect, TokenChange, VmChainContext, VmContext, VmEffect, token_system_address,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(not(target_arch = "wasm32"))]
#[path = "private_chain/execution.rs"]
mod pq_execution;

/// Verifies transaction and block signatures.
pub trait SignatureVerifier: Clone + Send + Sync + 'static {
    /// Verify a transaction input signature.
    fn verify_transaction_input(
        &self,
        tx: &Transaction,
        input_index: usize,
        signing_payload: &[u8],
    ) -> Result<()>;

    /// Verify an input signature against an explicitly delegated address.
    fn verify_transaction_input_as(
        &self,
        tx: &Transaction,
        input_index: usize,
        signing_payload: &[u8],
        expected_signer: &Address,
    ) -> Result<()> {
        let input = tx
            .inputs
            .get(input_index)
            .ok_or_else(|| NodeError::Signature("missing transaction input".to_owned()))?;
        if &input.address != expected_signer {
            return Err(NodeError::Signature(
                "signature verifier does not support delegated signers".to_owned(),
            ));
        }
        self.verify_transaction_input(tx, input_index, signing_payload)
    }

    /// Verify the signature carried by a zero-input capability-vault transaction.
    fn verify_capability_signature(
        &self,
        _tx: &Transaction,
        _signing_payload: &[u8],
        _expected_signer: &Address,
    ) -> Result<()> {
        Err(NodeError::Signature(
            "signature verifier does not support capability signatures".to_owned(),
        ))
    }

    /// Whether the caller verifies the fresh PQ account authority envelope.
    fn supports_pq_account_authority(&self) -> bool {
        false
    }

    /// Verify a block validator signature.
    fn verify_block(&self, block: &Block, signing_payload: &[u8]) -> Result<()>;

    /// Verify block signing authority without changing the signed owner payload.
    fn verify_block_as(
        &self,
        block: &Block,
        signing_payload: &[u8],
        expected_signer: &Address,
    ) -> Result<()> {
        let mut attestation = block.clone();
        attestation.validator_address = expected_signer.clone();
        self.verify_block(&attestation, signing_payload)
    }
}

/// Production-safe default verifier that rejects all signatures until a real
/// cryptographic verifier is wired in by the binary or embedding application.
#[derive(Clone, Debug, Default)]
pub struct RejectAllSignatureVerifier;

impl SignatureVerifier for RejectAllSignatureVerifier {
    fn verify_transaction_input(
        &self,
        _tx: &Transaction,
        _input_index: usize,
        _signing_payload: &[u8],
    ) -> Result<()> {
        Err(NodeError::Signature(
            "no transaction signature verifier configured".to_owned(),
        ))
    }

    fn verify_block(&self, _block: &Block, _signing_payload: &[u8]) -> Result<()> {
        Err(NodeError::Signature(
            "no block signature verifier configured".to_owned(),
        ))
    }
}

/// Test-only verifier that accepts every non-empty signature.
#[derive(Clone, Debug, Default)]
pub struct NonEmptySignatureVerifier;

impl SignatureVerifier for NonEmptySignatureVerifier {
    fn verify_transaction_input(
        &self,
        tx: &Transaction,
        input_index: usize,
        _signing_payload: &[u8],
    ) -> Result<()> {
        let signature = tx
            .inputs
            .get(input_index)
            .map(|input| input.signature.as_str())
            .unwrap_or_default();
        if signature.is_empty() {
            return Err(NodeError::Signature(
                "empty transaction signature".to_owned(),
            ));
        }
        Ok(())
    }

    fn verify_block(&self, block: &Block, _signing_payload: &[u8]) -> Result<()> {
        if block.validator_signature.is_empty() {
            return Err(NodeError::Signature("empty block signature".to_owned()));
        }
        Ok(())
    }

    fn verify_transaction_input_as(
        &self,
        tx: &Transaction,
        input_index: usize,
        signing_payload: &[u8],
        _expected_signer: &Address,
    ) -> Result<()> {
        self.verify_transaction_input(tx, input_index, signing_payload)
    }

    fn verify_capability_signature(
        &self,
        tx: &Transaction,
        _signing_payload: &[u8],
        _expected_signer: &Address,
    ) -> Result<()> {
        if tx
            .capability_authorization()
            .is_none_or(|authorization| authorization.signature.is_empty())
        {
            return Err(NodeError::Signature(
                "empty capability signature".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Per-transaction execution receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    /// Transaction id.
    pub tx_id: TransactionId,
    /// Whether execution succeeded.
    pub success: bool,
    /// Gas used.
    pub gas_used: u64,
    /// Fee charged.
    pub fee_charged: Amount,
    /// Unused execution-fee reservation returned to the sender or capability vault.
    #[serde(default)]
    pub gas_refund: Amount,
    /// Error message.
    pub error: Option<String>,
    /// Events emitted by contract execution.
    pub events: Vec<ContractEvent>,
    /// Ordered contract call tree; empty for non-contract transactions.
    #[serde(default)]
    pub call_tree: Vec<ContractCallTrace>,
}

/// Block execution receipts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlockReceipt {
    /// Block height.
    pub block_index: Height,
    /// Block hash.
    pub block_hash: BlockHash,
    /// Per-transaction receipts.
    pub receipts: Vec<ExecutionReceipt>,
    /// Total non-coinbase fees.
    pub total_fees: Amount,
}

#[derive(Clone, Debug, Default)]
struct PayloadExecution {
    gas_used: u64,
    events: Vec<ContractEvent>,
    native_transfers: Vec<NativeTransfer>,
    call_tree: Vec<ContractCallTrace>,
}

const MAX_PENDING_SCHEDULED_CALLS: usize = 100_000;
const MAX_PENDING_CONTRACT_SCHEDULES_PER_CREATOR: usize = 256;
const MAX_ACTIVE_DEVICE_CAPABILITIES: usize = 100_000;
const MAX_ACTIVE_DEVICE_CAPABILITIES_PER_OWNER: usize = 256;

/// Reserved address of the native validator reward vault.
pub const REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS: &str = "0x0000000000000000000000000000000000001001";

/// Reserved account-owned operational block-signing interface.
pub const PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS: &str =
    "0x0000000000000000000000000000000000001002";

fn reward_claim_amount(tx: &Transaction) -> Result<Option<Amount>> {
    let TransactionPayload::Contract(ContractPayload::Call {
        contract_address,
        method,
        data,
        ..
    }) = &tx.payload
    else {
        return Ok(None);
    };
    if !matches!(
        contract_address.as_str(),
        REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS | PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS
    ) {
        return Ok(None);
    }
    if method != "claim" {
        return Err(NodeError::consensus("unknown reward vault method"));
    }
    let raw = data
        .get("amount")
        .and_then(|value| match value {
            serde_json::Value::String(value) => Some(value.as_str()),
            _ => None,
        })
        .ok_or_else(|| NodeError::consensus("reward claim amount must be a decimal string"))?;
    let amount = raw
        .parse::<Amount>()
        .map_err(|_| NodeError::consensus("invalid reward claim amount"))?;
    if amount.is_zero() {
        return Err(NodeError::consensus("reward claim amount must be positive"));
    }
    Ok(Some(amount))
}

pub(crate) fn validate_capability_authorization(
    state: &ChainState,
    tx: &Transaction,
    block_height: Height,
) -> Result<Option<Address>> {
    let Some(authorization) = tx.capability_authorization() else {
        return Ok(None);
    };
    let capability = state
        .device_capabilities()
        .get(&authorization.capability_id)?
        .ok_or_else(|| NodeError::consensus("unknown device capability"))?;
    if capability.revoked {
        return Err(NodeError::consensus("device capability is revoked"));
    }
    if block_height > capability.expires_at_height {
        return Err(NodeError::consensus("device capability is expired"));
    }
    if authorization.sequence != capability.next_sequence {
        return Err(NodeError::consensus("device capability sequence mismatch"));
    }
    if !tx.inputs.is_empty() || !tx.outputs.is_empty() {
        return Err(NodeError::consensus(
            "capability-vault transaction cannot contain UTXO inputs or outputs",
        ));
    }
    match &tx.payload {
        TransactionPayload::Contract(ContractPayload::Call {
            contract_address,
            method,
            value_satoshis,
            token_spend,
            ..
        }) => {
            // The FILE sentinel grants storage permission only.
            if method == "FILE"
                || contract_address != &capability.contract_address
                || !capability.methods.iter().any(|allowed| allowed == method)
            {
                return Err(NodeError::consensus(
                    "contract call exceeds device capability scope",
                ));
            }
            if !value_satoshis.is_zero() || token_spend.is_some() {
                return Err(NodeError::consensus(
                    "device capability cannot transfer native or token value",
                ));
            }
            if tx.gas_limit.unwrap_or(0) > capability.max_gas_per_call {
                return Err(NodeError::consensus(
                    "device call exceeds capability gas ceiling",
                ));
            }
        }
        TransactionPayload::File(file) => {
            if !capability.methods.iter().any(|allowed| allowed == "FILE") {
                return Err(NodeError::consensus(
                    "capability does not allow FILE storage",
                ));
            }
            if file.size > capability.storage_remaining_bytes {
                return Err(NodeError::consensus("capability storage budget exceeded"));
            }
        }
        _ => return Err(NodeError::consensus("unsupported capability transaction")),
    }
    let calls_at_height = if capability.last_used_height == Some(block_height) {
        capability.calls_at_last_height
    } else {
        0
    };
    if calls_at_height >= capability.max_calls_per_block {
        return Err(NodeError::consensus(
            "device capability block rate exceeded",
        ));
    }
    Ok(Some(capability.delegate.clone()))
}

fn consume_capability_authorization(
    state: &mut ChainState,
    transition: &mut StateTransition,
    tx: &Transaction,
    block_height: Height,
    fee: Amount,
) -> Result<()> {
    let Some(authorization) = tx.capability_authorization() else {
        return Ok(());
    };
    let before = state
        .device_capabilities()
        .get(&authorization.capability_id)?
        .ok_or_else(|| NodeError::consensus("unknown device capability"))?;
    let mut capability = before.clone();
    capability.fee_balance_satoshis = capability.fee_balance_satoshis.checked_sub(fee)?;
    if let TransactionPayload::File(file) = &tx.payload {
        capability.storage_remaining_bytes = capability
            .storage_remaining_bytes
            .checked_sub(file.size)
            .ok_or_else(|| NodeError::consensus("capability storage budget exceeded"))?;
    }
    capability.next_sequence = capability
        .next_sequence
        .checked_add(1)
        .ok_or_else(|| NodeError::consensus("device capability sequence exhausted"))?;
    if capability.last_used_height == Some(block_height) {
        capability.calls_at_last_height = capability
            .calls_at_last_height
            .checked_add(1)
            .ok_or_else(|| NodeError::consensus("device capability rate overflow"))?;
    } else {
        capability.last_used_height = Some(block_height);
        capability.calls_at_last_height = 1;
    }
    transition.apply(
        state,
        StateEffect::DeviceCapability {
            id: authorization.capability_id.clone(),
            before: Some(before),
            after: Some(capability),
        },
    )
}

/// Options used when assembling a candidate block.
#[derive(Clone, Debug, Default)]
pub struct BlockBuildOptions {
    /// Optional public key to include in the block header.
    pub validator_public_key: Option<String>,
    /// Whether the block replaces the previous validator.
    pub is_succession: bool,
    /// Optional stake proof for validator succession.
    pub succession_proof: Option<SuccessionProof>,
}

/// Typed rollback restores values. Native previews also restore the original
/// small overlays, so inverse effects cannot leave accumulating tombstones.
fn restore_preview_overlay<T>(
    state: &mut ChainState,
    operation: impl FnOnce(&mut ChainState) -> Result<T>,
) -> Result<T> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        struct Restore<'a> {
            state: &'a mut ChainState,
            snapshot: Option<ChainState>,
        }
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                if let Some(snapshot) = self.snapshot.take() {
                    *self.state = snapshot;
                }
            }
        }
        let snapshot = state.is_disk_backed().then(|| state.clone());
        let restore = Restore { state, snapshot };
        operation(&mut *restore.state)
    }
    #[cfg(target_arch = "wasm32")]
    operation(state)
}

/// Deterministic transaction and block state-transition engine.
#[derive(Clone)]
pub struct TransactionExecutor<V> {
    verifier: V,
    protocol_schedule: ProtocolUpgradeSchedule,
    program_cache: ProgramCache,
    chain_context: Option<VmChainContext>,
}

/// Derive the deterministic address for a top-level contract deployment.
pub fn derive_contract_deployment_address(
    deployer: &Address,
    code: &str,
    salt: &str,
    upgradeable: bool,
) -> Result<Address> {
    if deployer.is_pq() {
        return pq_contract_address(deployer, code, salt, upgradeable);
    }
    if salt.is_empty() {
        return Err(NodeError::consensus("invalid deploy salt"));
    }
    let address_seed = if upgradeable {
        format!(
            "riadchain:deploy-upgradeable:v1:{}:{}",
            deployer.as_str().to_lowercase(),
            salt
        )
    } else {
        let code_hash = crate::canonical::keccak256_hex(code.as_bytes());
        format!(
            "riadchain:deploy:v1:{}:{}:{}",
            deployer.as_str().to_lowercase(),
            salt,
            code_hash
        )
    };
    let hash = crate::canonical::keccak256_hex(address_seed.as_bytes());
    Address::parse(format!("0xc0{}", &hash[26..64]))
}

impl<V: SignatureVerifier> TransactionExecutor<V> {
    /// Create an executor.
    pub fn new(verifier: V) -> Self {
        Self {
            verifier,
            protocol_schedule: ProtocolUpgradeSchedule::default(),
            program_cache: ProgramCache::default(),
            chain_context: None,
        }
    }

    /// Create an executor with a validated participant-agreed activation schedule.
    pub fn with_protocol_schedule(
        verifier: V,
        protocol_schedule: ProtocolUpgradeSchedule,
    ) -> Result<Self> {
        protocol_schedule.validate()?;
        Ok(Self {
            verifier,
            protocol_schedule,
            program_cache: ProgramCache::default(),
            chain_context: None,
        })
    }

    /// Return the locally configured consensus activation schedule.
    pub fn protocol_schedule(&self) -> &ProtocolUpgradeSchedule {
        &self.protocol_schedule
    }

    pub(crate) fn bind_chain_context(&mut self, chain_id: ChainId, genesis_hash: BlockHash) {
        self.chain_context = Some(VmChainContext {
            chain_id,
            genesis_hash,
        });
    }

    pub(crate) fn chain_context(&self) -> Option<&VmChainContext> {
        self.chain_context.as_ref()
    }

    pub(crate) fn vm(&self, limits: crate::protocol::VmLimits, rules: ProtocolRules) -> CharlieVm {
        CharlieVm::with_cache(limits, self.program_cache.clone(), rules)
    }

    /// Resolve rules before creating an operation; installing software is not activation.
    pub(crate) fn rules_at(&self, height: Height) -> Result<ProtocolRules> {
        self.protocol_schedule.ensure_supported_at(height)
    }

    fn validate_protocol_state(&self, state: &ChainState) -> Result<()> {
        let expected = self.protocol_schedule.version_at(state.height());
        if state.active_protocol_version() != expected {
            return Err(NodeError::consensus(format!(
                "state protocol version mismatch at height {}: expected {}, got {}",
                state.height(),
                expected,
                state.active_protocol_version()
            )));
        }
        self.protocol_schedule.ensure_supported_at(state.height())?;
        Ok(())
    }

    fn validate_block_protocol(
        &self,
        state: &ChainState,
        previous: &Block,
        block: &Block,
    ) -> Result<ProtocolRules> {
        self.protocol_schedule
            .validate_block_version(block.index, block.protocol_version)?;
        self.validate_previous_protocol(state, previous)?;
        self.rules_at(block.index)
    }

    fn validate_previous_protocol(&self, state: &ChainState, previous: &Block) -> Result<()> {
        self.validate_protocol_state(state)?;
        if state.height() != previous.index {
            return Err(NodeError::consensus(
                "previous block height disagrees with execution state",
            ));
        }
        if previous.protocol_version != self.protocol_schedule.version_at(previous.index)
            || previous.protocol_version != state.active_protocol_version()
        {
            return Err(NodeError::consensus(
                "previous block protocol version disagrees with state and local schedule",
            ));
        }
        Ok(())
    }

    fn begin_block_transition(
        &self,
        state: &mut ChainState,
        transition: &mut StateTransition,
        height: Height,
        rules: ProtocolRules,
    ) -> Result<()> {
        self.validate_protocol_state(state)?;
        let protocol_version = rules.version();
        if state.active_protocol_version() != protocol_version {
            transition.apply(
                state,
                StateEffect::ActiveProtocolVersion {
                    before: state.active_protocol_version(),
                    after: protocol_version,
                },
            )?;
        }
        Self::prune_expired_capabilities(state, transition, height)
    }

    fn prune_expired_capabilities(
        state: &mut ChainState,
        transition: &mut StateTransition,
        height: Height,
    ) -> Result<()> {
        let mut inactive_capabilities = Vec::new();
        for entry in state.device_capabilities().iter() {
            let (id, capability) = entry?;
            if capability.fee_balance_satoshis.is_zero()
                && (capability.revoked || capability.expires_at_height < height)
            {
                inactive_capabilities.push((id, capability));
            }
        }
        for (id, capability) in inactive_capabilities {
            transition.apply(
                state,
                StateEffect::DeviceCapability {
                    id,
                    before: Some(capability),
                    after: None,
                },
            )?;
        }
        Ok(())
    }

    /// Verify only the canonical hash and validator signature of a block.
    ///
    /// This narrow check is used to authenticate same-parent conflict evidence
    /// without replaying a block against the current canonical state.
    pub(crate) fn verify_block_attestation(&self, block: &Block) -> Result<()> {
        self.verify_block_attestation_as(block, &block.validator_address)
    }

    /// Authenticate historical block evidence against its resolved pre-block signer.
    pub(crate) fn verify_block_attestation_as(
        &self,
        block: &Block,
        expected_signer: &Address,
    ) -> Result<()> {
        verify_block_hash(block)?;
        self.verifier
            .verify_block_as(block, block.hash.as_str().as_bytes(), expected_signer)
    }

    fn verify_production_signature(
        &self,
        block: &Block,
        production_signer: Option<Address>,
    ) -> Result<()> {
        let owner_result = self.verifier.verify_block_as(
            block,
            block.hash.as_str().as_bytes(),
            &block.validator_address,
        );
        if owner_result.is_ok() {
            return owner_result;
        }
        match production_signer {
            Some(signer) => {
                self.verifier
                    .verify_block_as(block, block.hash.as_str().as_bytes(), &signer)
            }
            None => owner_result,
        }
    }

    /// Gas reserved for the deterministic scheduled-call prefix of a block.
    pub(crate) fn next_block_gas_allocation(
        &self,
        state: &ChainState,
        block_height: Height,
    ) -> Result<(u64, u64)> {
        self.validate_protocol_state(state)?;
        self.protocol_schedule.ensure_supported_at(block_height)?;
        let params = state.protocol_params();
        let block_gas_limit = params.gas_schedule.block_gas_limit;
        let scheduled = scheduled_declared_gas_at_height(state, block_height, block_gas_limit)?;
        Ok((scheduled, block_gas_limit))
    }

    /// Validate stateful transaction admission without mutating live state.
    pub fn validate_for_mempool(
        &self,
        state: &ChainState,
        tx: &Transaction,
        block_height: Height,
        chain_id: &ChainId,
    ) -> Result<()> {
        self.validate_protocol_state(state)?;
        let rules = self.rules_at(block_height)?;
        let params = state.protocol_params();
        if tx.chain_id != *chain_id {
            return Err(NodeError::Mempool(
                "transaction chain id mismatch".to_owned(),
            ));
        }
        if tx.tx_type == TransactionType::Coinbase {
            return Err(NodeError::Mempool(
                "coinbase cannot enter the mempool".to_owned(),
            ));
        }
        if state.is_transaction_confirmed(&tx.id)? {
            return Err(NodeError::Mempool(
                "transaction already confirmed".to_owned(),
            ));
        }
        if tx.expiry_height.is_some_and(|expiry| block_height > expiry) {
            return Err(NodeError::Mempool("transaction expired".to_owned()));
        }
        tx.validate_address_namespace(state.uses_post_quantum_addresses())?;
        rules.validate_transaction_shape(tx, params)?;
        if let TransactionPayload::File(file) = &tx.payload {
            rules.validate_file_payload(file, params)?;
        }
        let delegated_signer = validate_capability_authorization(state, tx, block_height)?;
        if tx.tx_type == TransactionType::Contract
            && delegated_signer.is_none()
            && tx.single_signer().is_none()
        {
            return Err(NodeError::Mempool(
                "contract transaction requires exactly one authenticated sender".to_owned(),
            ));
        }
        let signing_id = tx.id.to_string();
        let signing_payload = signing_id.as_bytes();
        if let Some(delegate) = delegated_signer.as_ref() {
            self.verifier
                .verify_capability_signature(tx, signing_payload, delegate)?;
        }

        let mut seen_inputs = BTreeSet::new();
        let mut input_sum = Amount::ZERO;
        for (index, input) in tx.inputs.iter().enumerate() {
            if !seen_inputs.insert((input.tx_id.clone(), input.output_index)) {
                return Err(NodeError::Mempool(
                    "duplicate input in transaction".to_owned(),
                ));
            }
            if input.address.is_contract() {
                return Err(NodeError::Mempool(
                    "reserved contract address cannot sign transactions".to_owned(),
                ));
            }
            if let Some(delegate) = delegated_signer.as_ref() {
                self.verifier
                    .verify_transaction_input_as(tx, index, signing_payload, delegate)?;
            } else {
                self.verifier
                    .verify_transaction_input(tx, index, signing_payload)?;
            }
            let key = UtxoKey {
                tx_id: input.tx_id.clone(),
                output_index: input.output_index,
            };
            let utxo = state
                .utxo(&key)?
                .ok_or_else(|| NodeError::Mempool(format!("missing UTXO {key:?}")))?;
            if utxo.address != input.address {
                return Err(NodeError::Mempool(
                    "input address does not own UTXO".to_owned(),
                ));
            }
            input_sum = input_sum.checked_add(utxo.amount)?;
        }
        let output_sum = tx.outputs.iter().try_fold(Amount::ZERO, |sum, output| {
            sum.checked_add(output.amount_satoshis)
        })?;
        let fee = consensus::calculate_required_fee(tx, params)?;
        let attached_value = match &tx.payload {
            TransactionPayload::Contract(ContractPayload::Call { value_satoshis, .. }) => {
                *value_satoshis
            }
            TransactionPayload::Contract(ContractPayload::GrantCapability {
                fee_budget_satoshis,
                ..
            }) => *fee_budget_satoshis,
            TransactionPayload::Contract(ContractPayload::TopUpCapability {
                amount_satoshis,
                ..
            }) => *amount_satoshis,
            _ => Amount::ZERO,
        };
        let required = output_sum.checked_add(fee)?.checked_add(attached_value)?;
        if delegated_signer.is_some() {
            let authorization = tx
                .capability_authorization()
                .expect("validated authorization");
            let capability = state
                .device_capabilities()
                .get(&authorization.capability_id)?
                .expect("validated capability");
            if capability.fee_balance_satoshis < fee {
                return Err(NodeError::Mempool(
                    "capability fee vault exhausted".to_owned(),
                ));
            }
        } else if input_sum < required {
            return Err(NodeError::Mempool(
                "input amount below outputs, attached value, and required fee".to_owned(),
            ));
        }
        if let TransactionPayload::Contract(ContractPayload::TopUpCapability {
            capability_id,
            amount_satoshis,
        }) = &tx.payload
        {
            let owner = tx.single_signer().ok_or_else(|| {
                NodeError::Mempool("capability top-up requires one household owner".to_owned())
            })?;
            let capability = state
                .device_capabilities()
                .get(capability_id)?
                .ok_or_else(|| NodeError::Mempool("unknown device capability".to_owned()))?;
            if amount_satoshis.is_zero() {
                return Err(NodeError::Mempool(
                    "capability top-up must be positive".to_owned(),
                ));
            }
            if &capability.owner != owner {
                return Err(NodeError::Mempool(
                    "unauthorized capability top-up".to_owned(),
                ));
            }
            if capability.revoked || capability.expires_at_height <= block_height {
                return Err(NodeError::Mempool("capability is not active".to_owned()));
            }
            capability
                .fee_balance_satoshis
                .checked_add(*amount_satoshis)
                .map_err(|error| NodeError::Mempool(error.to_string()))?;
        }
        Ok(())
    }

    /// Construct the trusted genesis allocation outside normal block execution.
    pub(crate) fn apply_genesis_allocations(
        &self,
        state: &mut ChainState,
        chain_id: &ChainId,
        allocations: Vec<TxOutput>,
        timestamp_ms: u64,
        validator: &Address,
        production_signers: &BTreeMap<Address, Address>,
    ) -> Result<Block> {
        if validator.is_contract() || validator.is_pq() {
            return Err(NodeError::consensus(
                "classical genesis validator must use a classical account address",
            ));
        }
        if production_signers.len() > MAX_PRODUCTION_SIGNERS
            || production_signers.iter().any(|(owner, signer)| {
                !is_canonical_production_account(owner)
                    || !is_canonical_production_account(signer)
                    || owner.is_pq()
                    || signer.is_pq()
                    || owner == signer
            })
        {
            return Err(NodeError::consensus("invalid genesis production signers"));
        }
        let mut tx = Transaction {
            id: TransactionId::parse("0".repeat(64))?,
            chain_id: chain_id.clone(),
            tx_type: TransactionType::Coinbase,
            inputs: Vec::new(),
            outputs: allocations,
            payload: TransactionPayload::Coinbase,
            timestamp_ms,
            expiry_height: None,
            gas_limit: None,
        };
        tx.id = TransactionId::parse(calculate_transaction_id(&tx)?)?;
        state.initialize_genesis(&tx.id, &tx.outputs)?;
        let mut transition = StateTransition::default();
        for (owner, signer) in production_signers {
            transition.apply(
                state,
                StateEffect::ProductionSigner {
                    owner: owner.clone(),
                    before: None,
                    after: Some(signer.clone()),
                },
            )?;
        }
        let state_hash = state.state_hash()?;
        let zero_hash = BlockHash::parse("0".repeat(64))?;
        let mut block = Block {
            index: 0,
            protocol_version: INITIAL_PROTOCOL_VERSION,
            chain_id: chain_id.clone(),
            timestamp_ms,
            transactions: vec![tx],
            file_availability: Vec::new(),
            previous_hash: zero_hash.clone(),
            state_hash,
            hash: zero_hash,
            validator_public_key: None,
            validator_address: validator.clone(),
            validator_signature: "genesis".to_owned(),
            is_succession: false,
            succession_proof: None,
        };
        block.hash = BlockHash::parse(calculate_block_hash(&block)?)?;
        Ok(block)
    }

    /// Apply a fully formed block to state after validating continuity.
    pub fn validate_and_apply_block(
        &self,
        state: &ChainState,
        previous: &Block,
        block: &Block,
    ) -> Result<(ChainState, BlockReceipt)> {
        self.validate_block_protocol(state, previous, block)?;
        let mut next = state.clone();
        next.ensure_execution_materialization()?;
        let mut transition = StateTransition::default();
        let receipt =
            self.validate_and_apply_block_in_place(&mut next, previous, block, &mut transition)?;
        Ok((next, receipt))
    }

    /// Validate a block against live state, then restore the base and return its small delta.
    pub(crate) fn validate_block_transition(
        &self,
        state: &mut ChainState,
        previous: &Block,
        block: &Block,
    ) -> Result<(BlockTransition, BlockReceipt)> {
        self.validate_block_protocol(state, previous, block)?;
        state.require_execution_materialization()?;
        let mut transition = StateTransition::default();
        let receipt = restore_preview_overlay(state, |state| {
            transition.preview(state, |state, transition| {
                let receipt =
                    self.validate_and_apply_block_in_place(state, previous, block, transition)?;
                Ok(receipt)
            })
        })?;
        let block_transition = BlockTransition::new(transition, block.state_hash.clone());
        Ok((block_transition, receipt))
    }

    fn validate_and_apply_block_in_place(
        &self,
        next: &mut ChainState,
        previous: &Block,
        block: &Block,
        transition: &mut StateTransition,
    ) -> Result<BlockReceipt> {
        let rules = self.validate_block_protocol(next, previous, block)?;
        if block.validator_address.is_contract() || block.validator_address.is_pq() {
            return Err(NodeError::consensus(
                "classical block validator must use a classical account address",
            ));
        }
        #[cfg(test)]
        let verify_incremental_commitment = next.state_hash()? == previous.state_hash;
        let effective_params = next.protocol_params().clone();
        consensus::validate_validator_succession(next, previous, block, &effective_params)?;
        self.begin_block_transition(next, transition, block.index, rules)?;
        let params = next.protocol_params().clone();
        consensus::validate_block_shell(previous, block, &params)?;
        verify_block_hash(block)?;
        self.verify_production_signature(block, next.production_signer(&block.validator_address)?)?;
        consensus::validate_block_limits(block, &params)?;

        let mut seen_tx_ids = BTreeSet::new();
        for tx in &block.transactions {
            if tx.chain_id != block.chain_id {
                return Err(NodeError::consensus("transaction chain id mismatch"));
            }
            verify_transaction_id(tx)?;
            if !seen_tx_ids.insert(tx.id.clone()) {
                return Err(NodeError::consensus("duplicate transaction id in block"));
            }
        }

        let coinbase = block
            .transactions
            .first()
            .ok_or_else(|| NodeError::consensus("non-genesis block must contain coinbase"))?;
        if coinbase.tx_type != TransactionType::Coinbase {
            return Err(NodeError::consensus("coinbase transaction must be first"));
        }
        if block
            .transactions
            .iter()
            .skip(1)
            .any(|tx| tx.tx_type == TransactionType::Coinbase)
        {
            return Err(NodeError::consensus(
                "block contains multiple coinbase transactions",
            ));
        }

        let mut receipts = Vec::new();
        let mut total_fees = Amount::ZERO;
        let (scheduled_receipts, scheduled_declared_gas) = self.execute_due_scheduled_calls(
            next,
            transition,
            block.index,
            block.timestamp_ms,
            params.gas_schedule.block_gas_limit,
            rules,
        )?;
        let mut block_gas = scheduled_receipts.iter().try_fold(0_u64, |sum, receipt| {
            sum.checked_add(receipt.gas_used)
                .ok_or_else(|| NodeError::consensus("block gas overflow"))
        })?;
        receipts.extend(scheduled_receipts);
        let file_tx_count = block
            .transactions
            .iter()
            .filter(|tx| tx.tx_type == TransactionType::File)
            .count();
        consensus::validate_file_availability(block, file_tx_count, &params)?;
        validate_declared_block_gas_with_reserved(
            block.transactions.iter().skip(1),
            &params,
            scheduled_declared_gas,
        )?;

        for tx in block.transactions.iter().skip(1) {
            let receipt =
                self.apply_non_coinbase(next, transition, tx, block.index, &block.chain_id, rules)?;
            block_gas = block_gas
                .checked_add(receipt.gas_used)
                .ok_or_else(|| NodeError::consensus("block gas overflow"))?;
            if block_gas > params.gas_schedule.block_gas_limit {
                return Err(NodeError::consensus("block gas limit exceeded"));
            }
            total_fees = total_fees.checked_add(receipt.fee_charged)?;
            receipts.push(receipt);
        }

        self.apply_and_validate_coinbase(next, transition, coinbase, block, total_fees, &params)?;
        receipts.insert(
            0,
            ExecutionReceipt {
                tx_id: coinbase.id.clone(),
                success: true,
                gas_used: 0,
                fee_charged: Amount::ZERO,
                gas_refund: Amount::ZERO,
                error: None,
                events: Vec::new(),
                call_tree: Vec::new(),
            },
        );
        let previous_height = next.height();
        transition.apply(
            next,
            StateEffect::Height {
                before: previous_height,
                after: block.index,
            },
        )?;
        let computed_state_hash = transition.state_hash_after(&previous.state_hash)?;
        #[cfg(test)]
        if verify_incremental_commitment && next.state_hash()? != computed_state_hash {
            return Err(NodeError::consensus(
                "incremental state commitment diverged from full recomputation",
            ));
        }
        if computed_state_hash != block.state_hash {
            return Err(NodeError::consensus(format!(
                "state hash mismatch: expected {}, got {}",
                computed_state_hash, block.state_hash
            )));
        }

        Ok(BlockReceipt {
            block_index: block.index,
            block_hash: block.hash.clone(),
            receipts,
            total_fees,
        })
    }

    /// Validate a locally executed block without replaying its transactions.
    pub(crate) fn validate_built_block(
        &self,
        state: &ChainState,
        previous: &Block,
        block: &Block,
    ) -> Result<()> {
        self.validate_block_protocol(state, previous, block)?;
        if block.validator_address.is_contract() || block.validator_address.is_pq() {
            return Err(NodeError::consensus(
                "classical block validator must use a classical account address",
            ));
        }
        let params = state.protocol_params().clone();
        consensus::validate_block_shell(previous, block, &params)?;
        consensus::validate_validator_succession(state, previous, block, &params)?;
        verify_block_hash(block)?;
        self.verify_production_signature(
            block,
            state.production_signer(&block.validator_address)?,
        )?;
        consensus::validate_block_limits(block, &params)?;
        let scheduled_declared_gas = scheduled_declared_gas_at_height(
            state,
            block.index,
            params.gas_schedule.block_gas_limit,
        )?;
        validate_declared_block_gas_with_reserved(
            block.transactions.iter().skip(1),
            &params,
            scheduled_declared_gas,
        )?;
        Ok(())
    }

    /// Execute non-coinbase transactions against a temporary state and build a block.
    pub fn build_block(
        &self,
        state: &ChainState,
        previous: &Block,
        chain_id: &ChainId,
        validator_address: &Address,
        timestamp_ms: u64,
        transactions: Vec<Transaction>,
    ) -> Result<(Block, ChainState, BlockReceipt)> {
        self.build_block_with_options(
            state,
            previous,
            chain_id,
            validator_address,
            timestamp_ms,
            transactions,
            BlockBuildOptions::default(),
        )
    }

    /// Execute non-coinbase transactions and build a block with explicit header options.
    #[allow(clippy::too_many_arguments)]
    pub fn build_block_with_options(
        &self,
        state: &ChainState,
        previous: &Block,
        chain_id: &ChainId,
        validator_address: &Address,
        timestamp_ms: u64,
        transactions: Vec<Transaction>,
        options: BlockBuildOptions,
    ) -> Result<(Block, ChainState, BlockReceipt)> {
        self.validate_previous_protocol(state, previous)?;
        let height = previous
            .index
            .checked_add(1)
            .ok_or_else(|| NodeError::consensus("block height overflow"))?;
        self.protocol_schedule.ensure_supported_at(height)?;
        let mut next = state.clone();
        next.ensure_execution_materialization()?;
        let mut transition = StateTransition::default();
        let (block, receipt) = self.build_block_in_place(
            &mut next,
            previous,
            chain_id,
            validator_address,
            timestamp_ms,
            transactions,
            options,
            &mut transition,
        )?;
        Ok((block, next, receipt))
    }

    /// Build against live state, restore it, and return the validated block delta.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_block_transition_with_options(
        &self,
        state: &mut ChainState,
        previous: &Block,
        chain_id: &ChainId,
        validator_address: &Address,
        timestamp_ms: u64,
        transactions: Vec<Transaction>,
        options: BlockBuildOptions,
    ) -> Result<(Block, BlockTransition, BlockReceipt)> {
        self.validate_previous_protocol(state, previous)?;
        let height = previous
            .index
            .checked_add(1)
            .ok_or_else(|| NodeError::consensus("block height overflow"))?;
        self.protocol_schedule.ensure_supported_at(height)?;
        state.require_execution_materialization()?;
        let mut transition = StateTransition::default();
        let (block, receipt) = restore_preview_overlay(state, |state| {
            transition.preview(state, |state, transition| {
                let result = self.build_block_in_place(
                    state,
                    previous,
                    chain_id,
                    validator_address,
                    timestamp_ms,
                    transactions,
                    options,
                    transition,
                )?;
                Ok(result)
            })
        })?;
        let block_transition = BlockTransition::new(transition, block.state_hash.clone());
        Ok((block, block_transition, receipt))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_block_in_place(
        &self,
        next: &mut ChainState,
        previous: &Block,
        chain_id: &ChainId,
        validator_address: &Address,
        timestamp_ms: u64,
        transactions: Vec<Transaction>,
        options: BlockBuildOptions,
        transition: &mut StateTransition,
    ) -> Result<(Block, BlockReceipt)> {
        self.validate_previous_protocol(next, previous)?;
        if validator_address.is_contract() || validator_address.is_pq() {
            return Err(NodeError::consensus(
                "classical block validator must use a classical account address",
            ));
        }
        let index = previous
            .index
            .checked_add(1)
            .ok_or_else(|| NodeError::consensus("block height overflow"))?;
        #[cfg(test)]
        let verify_incremental_commitment = next.state_hash()? == previous.state_hash;
        let rules = self.rules_at(index)?;
        self.begin_block_transition(next, transition, index, rules)?;
        let protocol_version = rules.version();
        let params = next.protocol_params().clone();
        consensus::validate_block_timestamp(
            timestamp_ms,
            previous.timestamp_ms,
            options.is_succession,
            &params,
        )?;

        let mut receipts = Vec::new();
        let mut total_fees = Amount::ZERO;
        let (scheduled_receipts, scheduled_declared_gas) = self.execute_due_scheduled_calls(
            next,
            transition,
            index,
            timestamp_ms,
            params.gas_schedule.block_gas_limit,
            rules,
        )?;
        let mut block_gas = scheduled_receipts.iter().try_fold(0_u64, |sum, receipt| {
            sum.checked_add(receipt.gas_used)
                .ok_or_else(|| NodeError::consensus("block gas overflow"))
        })?;
        receipts.extend(scheduled_receipts);
        validate_declared_block_gas_with_reserved(
            transactions.iter(),
            &params,
            scheduled_declared_gas,
        )?;
        for tx in &transactions {
            if tx.chain_id != *chain_id {
                return Err(NodeError::consensus("transaction chain id mismatch"));
            }
            if tx.tx_type == TransactionType::Coinbase {
                return Err(NodeError::consensus(
                    "caller-supplied coinbase is forbidden",
                ));
            }
            let receipt = self.apply_non_coinbase(next, transition, tx, index, chain_id, rules)?;
            block_gas = block_gas
                .checked_add(receipt.gas_used)
                .ok_or_else(|| NodeError::consensus("block gas overflow"))?;
            if block_gas > params.gas_schedule.block_gas_limit {
                return Err(NodeError::consensus("block gas limit exceeded"));
            }
            total_fees = total_fees.checked_add(receipt.fee_charged)?;
            receipts.push(receipt);
        }

        let mut coinbase = Transaction {
            id: TransactionId::parse("0".repeat(64))?,
            chain_id: chain_id.clone(),
            tx_type: TransactionType::Coinbase,
            inputs: Vec::new(),
            outputs: Vec::new(),
            payload: TransactionPayload::Coinbase,
            timestamp_ms,
            expiry_height: None,
            gas_limit: None,
        };
        coinbase.id = TransactionId::parse(calculate_transaction_id(&coinbase)?)?;
        self.apply_and_validate_coinbase(
            next,
            transition,
            &coinbase,
            &Block {
                index,
                protocol_version,
                chain_id: chain_id.clone(),
                timestamp_ms,
                transactions: Vec::new(),
                file_availability: Vec::new(),
                previous_hash: previous.hash.clone(),
                state_hash: BlockHash::parse("0".repeat(64))?,
                hash: BlockHash::parse("0".repeat(64))?,
                validator_public_key: None,
                validator_address: validator_address.clone(),
                validator_signature: "unsigned".to_owned(),
                is_succession: options.is_succession,
                succession_proof: options.succession_proof.clone(),
            },
            total_fees,
            &params,
        )?;
        let previous_height = next.height();
        transition.apply(
            next,
            StateEffect::Height {
                before: previous_height,
                after: index,
            },
        )?;
        let state_hash = transition.state_hash_after(&previous.state_hash)?;
        #[cfg(test)]
        if verify_incremental_commitment && next.state_hash()? != state_hash {
            return Err(NodeError::consensus(
                "incremental state commitment diverged from full recomputation",
            ));
        }

        let mut block_transactions = Vec::with_capacity(transactions.len() + 1);
        block_transactions.push(coinbase.clone());
        block_transactions.extend(transactions);
        let file_availability = block_transactions
            .iter()
            .filter_map(|tx| match &tx.payload {
                TransactionPayload::File(file) => Some(FileAvailability {
                    tx_id: tx.id.clone(),
                    cid: file.cid.clone(),
                    size: file.size,
                }),
                _ => None,
            })
            .collect::<Vec<_>>();
        let mut block = Block {
            index,
            protocol_version,
            chain_id: chain_id.clone(),
            timestamp_ms,
            transactions: block_transactions,
            file_availability,
            previous_hash: previous.hash.clone(),
            state_hash,
            hash: BlockHash::parse("0".repeat(64))?,
            validator_public_key: options.validator_public_key,
            validator_address: validator_address.clone(),
            validator_signature: "unsigned".to_owned(),
            is_succession: options.is_succession,
            succession_proof: options.succession_proof,
        };
        block.hash = BlockHash::parse(calculate_block_hash(&block)?)?;
        receipts.insert(
            0,
            ExecutionReceipt {
                tx_id: coinbase.id,
                success: true,
                gas_used: 0,
                fee_charged: Amount::ZERO,
                gas_refund: Amount::ZERO,
                error: None,
                events: Vec::new(),
                call_tree: Vec::new(),
            },
        );
        let receipt = BlockReceipt {
            block_index: block.index,
            block_hash: block.hash.clone(),
            receipts,
            total_fees,
        };
        Ok((block, receipt))
    }

    fn apply_non_coinbase(
        &self,
        state: &mut ChainState,
        transition: &mut StateTransition,
        tx: &Transaction,
        block_height: Height,
        chain_id: &ChainId,
        rules: ProtocolRules,
    ) -> Result<ExecutionReceipt> {
        if tx.chain_id != *chain_id {
            return Err(NodeError::consensus("transaction chain id mismatch"));
        }
        if tx.tx_type == TransactionType::Coinbase {
            return Err(NodeError::consensus(
                "coinbase cannot execute as normal transaction",
            ));
        }
        if state.is_transaction_confirmed(&tx.id)? {
            return Err(NodeError::consensus("transaction already confirmed"));
        }
        if let Some(expiry) = tx.expiry_height
            && block_height > expiry
        {
            return Err(NodeError::consensus("transaction expired"));
        }
        tx.validate_address_namespace(state.uses_post_quantum_addresses())?;
        rules.validate_transaction_shape(tx, state.protocol_params())?;
        let delegated_signer = validate_capability_authorization(state, tx, block_height)?;
        let capability_fee = delegated_signer.is_some();
        let refund_recipient = if tx.tx_type == TransactionType::Contract && !capability_fee {
            Some(
                tx.single_signer()
                    .ok_or_else(|| {
                        NodeError::consensus(
                            "contract transaction requires exactly one authenticated sender",
                        )
                    })?
                    .clone(),
            )
        } else {
            None
        };
        let signing_id = tx.id.to_string();
        let signing_payload = signing_id.as_bytes();
        if let Some(delegate) = delegated_signer.as_ref() {
            self.verifier
                .verify_capability_signature(tx, signing_payload, delegate)?;
        }
        let mut seen_inputs = BTreeSet::new();
        let mut input_sum = Amount::ZERO;
        for (index, input) in tx.inputs.iter().enumerate() {
            if !seen_inputs.insert((input.tx_id.clone(), input.output_index)) {
                return Err(NodeError::consensus("duplicate input in transaction"));
            }
            if input.address.is_contract() {
                return Err(NodeError::consensus(
                    "reserved contract address cannot sign transactions",
                ));
            }
            if let Some(delegate) = delegated_signer.as_ref() {
                self.verifier
                    .verify_transaction_input_as(tx, index, signing_payload, delegate)?;
            } else {
                self.verifier
                    .verify_transaction_input(tx, index, signing_payload)?;
            }
            let key = UtxoKey {
                tx_id: input.tx_id.clone(),
                output_index: input.output_index,
            };
            let utxo = transition.spend_utxo(state, &key)?;
            if utxo.address != input.address {
                return Err(NodeError::consensus("input address does not own UTXO"));
            }
            if utxo.created_at_height == block_height {
                return Err(NodeError::consensus("same-block UTXO spends are forbidden"));
            }
            input_sum = input_sum.checked_add(utxo.amount)?;
        }

        let output_sum = tx.outputs.iter().try_fold(Amount::ZERO, |sum, output| {
            sum.checked_add(output.amount_satoshis)
        })?;
        let fee = consensus::calculate_required_fee(tx, state.protocol_params())?;
        let attached_value = match &tx.payload {
            TransactionPayload::Contract(ContractPayload::Call { value_satoshis, .. }) => {
                *value_satoshis
            }
            TransactionPayload::Contract(ContractPayload::GrantCapability {
                fee_budget_satoshis,
                ..
            }) => *fee_budget_satoshis,
            TransactionPayload::Contract(ContractPayload::TopUpCapability {
                amount_satoshis,
                ..
            }) => *amount_satoshis,
            _ => Amount::ZERO,
        };
        let required = output_sum.checked_add(fee)?.checked_add(attached_value)?;
        if capability_fee {
            let authorization = tx
                .capability_authorization()
                .expect("validated authorization");
            if state
                .device_capabilities()
                .get(&authorization.capability_id)?
                .ok_or_else(|| NodeError::consensus("unknown device capability"))?
                .fee_balance_satoshis
                < fee
            {
                return Err(NodeError::consensus("capability fee vault exhausted"));
            }
        } else if input_sum < required {
            return Err(NodeError::consensus(
                "input amount below outputs, attached value, and required fee",
            ));
        }
        let reserved_fee_budget = if capability_fee {
            fee
        } else {
            input_sum
                .checked_sub(output_sum)?
                .checked_sub(attached_value)?
        };

        consume_capability_authorization(state, transition, tx, block_height, fee)?;

        let capability_refund = match &tx.payload {
            TransactionPayload::Contract(ContractPayload::RevokeCapability { capability_id }) => {
                state
                    .device_capabilities()
                    .get(capability_id)?
                    .map(|capability| (capability.owner.clone(), capability.fee_balance_satoshis))
            }
            _ => None,
        };
        let mut payload_transition = StateTransition::default();
        let payload_execution = match payload_transition.execute_atomically_with_rollback(
            state,
            |state, payload_transition| {
                self.apply_payload(state, payload_transition, tx, block_height, rules)
            },
        ) {
            Ok(execution) => execution,
            Err(error) => {
                let error = deterministic_payload_error(error)?;
                let gas_used = error.contract_gas_used().unwrap_or(0);
                let error_message = execution_error_message(&error);
                let mut settled_outputs = tx.outputs.clone();
                let (fee_charged, gas_refund) = settle_transaction_fee(
                    state,
                    transition,
                    tx,
                    gas_used,
                    reserved_fee_budget,
                    attached_value,
                    refund_recipient.as_ref(),
                    &mut settled_outputs,
                )?;
                transition.create_outputs(state, &tx.id, &settled_outputs, block_height)?;
                transition.mark_confirmed(state, tx.id.clone())?;
                return Ok(ExecutionReceipt {
                    tx_id: tx.id.clone(),
                    success: false,
                    gas_used,
                    fee_charged,
                    gas_refund,
                    error: Some(error_message.clone()),
                    events: Vec::new(),
                    call_tree: failed_contract_call_tree(tx, &error_message, gas_used),
                });
            }
        };
        let derived_outputs = if let TransactionPayload::Contract(ContractPayload::Call {
            contract_address,
            ..
        }) = &tx.payload
        {
            match payload_transition.execute_atomically_with_rollback(
                state,
                |state, payload_transition| {
                    settle_native_value(
                        state,
                        payload_transition,
                        contract_address,
                        attached_value,
                        &payload_execution.native_transfers,
                    )
                },
            ) {
                Ok(outputs) => outputs,
                Err(error) => {
                    let error = deterministic_payload_error(error)?;
                    let error_message = execution_error_message(&error);
                    let call_tree = mark_call_tree_failed(
                        payload_execution.call_tree,
                        &error_message,
                        payload_execution.gas_used,
                    );
                    let mut settled_outputs = tx.outputs.clone();
                    let (fee_charged, gas_refund) = settle_transaction_fee(
                        state,
                        transition,
                        tx,
                        payload_execution.gas_used,
                        reserved_fee_budget,
                        attached_value,
                        refund_recipient.as_ref(),
                        &mut settled_outputs,
                    )?;
                    transition.create_outputs(state, &tx.id, &settled_outputs, block_height)?;
                    transition.mark_confirmed(state, tx.id.clone())?;
                    return Ok(ExecutionReceipt {
                        tx_id: tx.id.clone(),
                        success: false,
                        gas_used: payload_execution.gas_used,
                        fee_charged,
                        gas_refund,
                        error: Some(error_message),
                        events: Vec::new(),
                        call_tree,
                    });
                }
            }
        } else {
            Vec::new()
        };
        transition.merge(state, payload_transition)?;
        let mut settled_outputs = tx.outputs.clone();
        settled_outputs.extend(derived_outputs);
        if let Some(amount) = reward_claim_amount(tx)? {
            let owner = tx
                .single_signer()
                .ok_or_else(|| NodeError::consensus("reward claim requires one signer"))?;
            settled_outputs.push(TxOutput {
                address: owner.clone(),
                amount_satoshis: amount,
            });
        }
        if let Some((owner, amount)) = capability_refund
            && !amount.is_zero()
        {
            settled_outputs.push(TxOutput {
                address: owner,
                amount_satoshis: amount,
            });
        }
        let (fee_charged, gas_refund) = settle_transaction_fee(
            state,
            transition,
            tx,
            payload_execution.gas_used,
            reserved_fee_budget,
            Amount::ZERO,
            refund_recipient.as_ref(),
            &mut settled_outputs,
        )?;
        transition.create_outputs(state, &tx.id, &settled_outputs, block_height)?;
        transition.mark_confirmed(state, tx.id.clone())?;
        Ok(ExecutionReceipt {
            tx_id: tx.id.clone(),
            success: true,
            gas_used: payload_execution.gas_used,
            fee_charged,
            gas_refund,
            error: None,
            events: payload_execution.events,
            call_tree: payload_execution.call_tree,
        })
    }

    fn apply_payload(
        &self,
        state: &mut ChainState,
        transition: &mut StateTransition,
        tx: &Transaction,
        block_height: Height,
        rules: ProtocolRules,
    ) -> Result<PayloadExecution> {
        match (&tx.tx_type, &tx.payload) {
            (TransactionType::Transfer, TransactionPayload::Transfer) => {
                Ok(PayloadExecution::default())
            }
            (TransactionType::File, TransactionPayload::File(file)) => {
                rules.validate_file_payload(file, state.protocol_params())?;
                let owner = if let Some(authorization) = &file.authorization {
                    let capability = state
                        .device_capabilities()
                        .get(&authorization.capability_id)?
                        .ok_or_else(|| NodeError::consensus("unknown device capability"))?;
                    if capability.delegate_as_actor {
                        capability.delegate.clone()
                    } else {
                        capability.owner.clone()
                    }
                } else {
                    tx.single_signer()
                        .ok_or_else(|| {
                            NodeError::consensus("FILE transaction requires one signer")
                        })?
                        .clone()
                };
                let before = state.files().get(&file.cid)?;
                let after = FileRecord::from_payload(tx.id.clone(), file, owner, block_height);
                transition.apply(
                    state,
                    StateEffect::File {
                        cid: file.cid.clone(),
                        before,
                        after: Some(after),
                    },
                )?;
                Ok(PayloadExecution::default())
            }
            (TransactionType::Contract, TransactionPayload::Contract(payload)) => {
                self.apply_contract_payload(state, transition, tx, payload, block_height, rules)
            }
            _ => Err(NodeError::consensus(
                "transaction type and payload mismatch",
            )),
        }
    }

    fn apply_contract_payload(
        &self,
        state: &mut ChainState,
        transition: &mut StateTransition,
        tx: &Transaction,
        payload: &ContractPayload,
        block_height: Height,
        rules: ProtocolRules,
    ) -> Result<PayloadExecution> {
        let vm = self.vm(state.protocol_params().vm_limits.clone(), rules);
        match payload {
            ContractPayload::Deploy {
                code,
                salt,
                upgrade_authority,
            } => {
                require_contract_gas(tx, 1_000)?;
                if code.is_empty() || code.len() > 64 * 1024 {
                    return Err(NodeError::consensus("invalid contract code size"));
                }
                let code = state.contract_code(code)?;
                vm.validate_code(&code)?;
                let sender = tx
                    .single_signer()
                    .ok_or_else(|| NodeError::consensus("contract deploy requires one signer"))?;
                let address = derive_contract_deployment_address(
                    sender,
                    &code,
                    salt,
                    upgrade_authority.is_some(),
                )?;
                if state.contracts().contains_key(&address)? {
                    return Err(NodeError::consensus("contract address already exists"));
                }
                let record = ContractRecord {
                    address: address.clone(),
                    code,
                    deployed_tx_id: tx.id.clone(),
                    upgrade_authority: upgrade_authority.clone(),
                };
                transition.apply(
                    state,
                    StateEffect::Contract {
                        address,
                        before: None,
                        after: Some(record),
                    },
                )?;
                Ok(PayloadExecution {
                    gas_used: 1_000,
                    events: Vec::new(),
                    native_transfers: Vec::new(),
                    call_tree: Vec::new(),
                })
            }
            ContractPayload::Upgrade {
                contract_address,
                new_code,
                new_authority,
            } => {
                require_contract_gas(tx, 1_000)?;
                if new_code.is_empty() || new_code.len() > 64 * 1024 {
                    return Err(NodeError::consensus("invalid contract code size"));
                }
                let new_code = state.contract_code(new_code)?;
                vm.validate_code(&new_code)?;
                let signer = tx
                    .single_signer()
                    .ok_or_else(|| NodeError::consensus("contract upgrade requires one signer"))?;
                let before = state
                    .contracts()
                    .get(contract_address)?
                    .ok_or_else(|| NodeError::consensus("unknown contract"))?;
                if before.upgrade_authority.as_ref() != Some(signer) {
                    return Err(NodeError::consensus("unauthorized contract upgrade"));
                }
                let mut after = before.clone();
                after.code = new_code;
                match new_authority {
                    ContractAuthorityUpdate::Unchanged => {}
                    ContractAuthorityUpdate::Renounce => after.upgrade_authority = None,
                    ContractAuthorityUpdate::Set(address) => {
                        after.upgrade_authority = Some(address.clone());
                    }
                }
                transition.apply(
                    state,
                    StateEffect::Contract {
                        address: contract_address.clone(),
                        before: Some(before),
                        after: Some(after),
                    },
                )?;
                Ok(PayloadExecution {
                    gas_used: 1_000,
                    events: Vec::new(),
                    native_transfers: Vec::new(),
                    call_tree: Vec::new(),
                })
            }
            ContractPayload::Call {
                contract_address,
                method,
                data,
                value_satoshis,
                token_spend,
                authorization,
            } => {
                let is_token_system =
                    contract_address.as_str() == token_system_address(contract_address);
                let is_reward_vault = matches!(
                    contract_address.as_str(),
                    REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS | PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS
                );
                let is_production_signer = matches!(
                    contract_address.as_str(),
                    PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS
                        | PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS
                );
                let is_account_authority = self.verifier.supports_pq_account_authority()
                    && contract_address.as_str()
                        == crate::types::PQ_ACCOUNT_AUTH_SYSTEM_CONTRACT_ADDRESS;
                if !is_token_system
                    && !is_reward_vault
                    && !is_production_signer
                    && !is_account_authority
                    && !state.contracts().contains_key(contract_address)?
                {
                    return Err(NodeError::consensus("unknown contract"));
                }
                if method.is_empty() || method.len() > 128 {
                    return Err(NodeError::consensus("invalid contract method"));
                }
                let sender = if let Some(authorization) = authorization {
                    let capability = state
                        .device_capabilities()
                        .get(&authorization.capability_id)?
                        .ok_or_else(|| NodeError::consensus("unknown device capability"))?;
                    if capability.delegate_as_actor {
                        capability.delegate.clone()
                    } else {
                        capability.owner.clone()
                    }
                } else {
                    tx.single_signer()
                        .ok_or_else(|| NodeError::consensus("contract call requires one signer"))?
                        .clone()
                };
                if is_account_authority {
                    if method != "rotate"
                        || !value_satoshis.is_zero()
                        || token_spend.is_some()
                        || authorization.is_some()
                    {
                        return Err(NodeError::consensus(
                            "account rotation requires a direct zero-value owner call",
                        ));
                    }
                    require_contract_gas(tx, 1_000)?;
                    return Ok(PayloadExecution {
                        gas_used: 1_000,
                        events: vec![ContractEvent {
                            contract_address: contract_address.clone(),
                            tx_id: tx.id.clone(),
                            event_name: "AccountKeyRotated".to_owned(),
                            data: serde_json::json!({"owner": sender, "previous_epoch": data["expected_epoch"]}),
                            block_index: block_height,
                            timestamp_ms: tx.timestamp_ms,
                            event_index: 0,
                        }],
                        native_transfers: Vec::new(),
                        call_tree: Vec::new(),
                    });
                }
                if is_production_signer {
                    if !value_satoshis.is_zero() || token_spend.is_some() || authorization.is_some()
                    {
                        return Err(NodeError::consensus(
                            "production signing changes require ordinary owner authorization without attached value or tokens",
                        ));
                    }
                    require_contract_gas(tx, 1_000)?;
                    let fields = data.as_object().ok_or_else(|| {
                        NodeError::consensus("production signer arguments must be an object")
                    })?;
                    let after = match method.as_str() {
                        "setSigner" => {
                            let pq_opening = self.verifier.supports_pq_account_authority()
                                && fields.len() == 2
                                && fields.contains_key("public_key");
                            if !fields.contains_key("signer") || (fields.len() != 1 && !pq_opening)
                            {
                                return Err(NodeError::consensus("invalid setSigner arguments"));
                            }
                            let signer = sender.parse_same_namespace(
                                fields["signer"].as_str().ok_or_else(|| {
                                    NodeError::consensus("signer must be an account address")
                                })?,
                            )?;
                            if signer.is_contract() {
                                return Err(NodeError::consensus(
                                    "production signer must be an account address",
                                ));
                            }
                            (signer != sender).then_some(signer)
                        }
                        "revokeSigner" if fields.is_empty() => None,
                        "revokeSigner" => {
                            return Err(NodeError::consensus(
                                "revokeSigner requires empty arguments",
                            ));
                        }
                        _ => return Err(NodeError::consensus("unknown production signer method")),
                    };
                    let before = state.production_signer(&sender)?;
                    transition.apply(
                        state,
                        StateEffect::ProductionSigner {
                            owner: sender.clone(),
                            before,
                            after: after.clone(),
                        },
                    )?;
                    return Ok(PayloadExecution {
                        gas_used: 1_000,
                        events: vec![ContractEvent {
                            contract_address: contract_address.clone(),
                            tx_id: tx.id.clone(),
                            event_name: "ProductionSignerChanged".to_owned(),
                            data: serde_json::json!({"owner":sender,"signer":after}),
                            block_index: block_height,
                            timestamp_ms: tx.timestamp_ms,
                            event_index: 0,
                        }],
                        native_transfers: Vec::new(),
                        call_tree: Vec::new(),
                    });
                }
                if is_reward_vault {
                    if !value_satoshis.is_zero() || token_spend.is_some() || authorization.is_some()
                    {
                        return Err(NodeError::consensus(
                            "reward claim cannot attach value, tokens, or delegated authorization",
                        ));
                    }
                    require_contract_gas(tx, 1_000)?;
                    let amount = reward_claim_amount(tx)?
                        .ok_or_else(|| NodeError::consensus("invalid reward claim payload"))?;
                    let before = state.validator_rewards().get(&sender)?;
                    let after =
                        before
                            .unwrap_or(Amount::ZERO)
                            .checked_sub(amount)
                            .map_err(|_| {
                                NodeError::consensus("reward claim exceeds available balance")
                            })?;
                    transition.apply(
                        state,
                        StateEffect::ValidatorReward {
                            address: sender.clone(),
                            before,
                            after: (!after.is_zero()).then_some(after),
                        },
                    )?;
                    return Ok(PayloadExecution {
                        gas_used: 1_000,
                        events: vec![ContractEvent {
                            contract_address: contract_address.clone(),
                            tx_id: tx.id.clone(),
                            event_name: "ValidatorRewardClaimed".to_owned(),
                            data: serde_json::json!({
                                "validator": sender,
                                "amount": amount.to_string(),
                            }),
                            block_index: block_height,
                            timestamp_ms: tx.timestamp_ms,
                            event_index: 0,
                        }],
                        native_transfers: Vec::new(),
                        call_tree: Vec::new(),
                    });
                }
                let code = state
                    .contracts()
                    .get(contract_address)?
                    .map(|contract| contract.code);
                let effective_data = if let Some(authorization) = authorization {
                    let capability = state
                        .device_capabilities()
                        .get(&authorization.capability_id)?
                        .ok_or_else(|| NodeError::consensus("unknown device capability"))?;
                    let mut object = data.as_object().cloned().ok_or_else(|| {
                        NodeError::consensus("delegated contract call data must be an object")
                    })?;
                    object.insert(
                        "authorizedDelegate".to_owned(),
                        serde_json::Value::String(capability.delegate.to_string()),
                    );
                    object.insert(
                        "capabilityOwner".to_owned(),
                        serde_json::Value::String(capability.owner.to_string()),
                    );
                    object.insert(
                        "authorizedActor".to_owned(),
                        serde_json::Value::String(if capability.delegate_as_actor {
                            capability.delegate.to_string()
                        } else {
                            capability.owner.to_string()
                        }),
                    );
                    object.insert(
                        "capabilityId".to_owned(),
                        serde_json::Value::String(capability.capability_id.to_string()),
                    );
                    object.insert(
                        "capabilitySequence".to_owned(),
                        serde_json::Value::Number(authorization.sequence.into()),
                    );
                    object.insert(
                        "observedAtBlock".to_owned(),
                        serde_json::Value::Number(block_height.into()),
                    );
                    Cow::Owned(serde_json::Value::Object(object))
                } else {
                    Cow::Borrowed(data)
                };
                let native_balances = state.execution_native_balances()?;
                let context = VmContext {
                    chain_context: self.chain_context(),
                    contract_address,
                    sender: &sender,
                    tx_id: &tx.id,
                    method,
                    data: &effective_data,
                    value: *value_satoshis,
                    storage: state.contract_storage(),
                    token_state: state.tokens(),
                    native_balances,
                    contracts: state.contracts(),
                    token_spend: token_spend.as_ref(),
                    block_index: block_height,
                    timestamp_ms: tx.timestamp_ms,
                };
                let execution = if is_token_system {
                    vm.execute_token_method_with_gas(
                        &context,
                        tx.gas_limit.expect("contract gas validated"),
                    )?
                } else {
                    vm.execute_contract_with_gas(
                        &code.ok_or_else(|| NodeError::consensus("unknown contract"))?,
                        &context,
                        tx.gas_limit.expect("contract gas validated"),
                    )?
                };
                let mut events = execution.events;
                let mut native_transfers = Vec::new();
                let mut scheduled_call_effects = Vec::new();
                for effect in execution.effects {
                    match effect {
                        VmEffect::Storage(write) => {
                            let before =
                                state.contract_storage().get(&write.account, &write.slot)?;
                            transition.apply(
                                state,
                                StateEffect::ContractStorage {
                                    address: write.account,
                                    slot: write.slot,
                                    before,
                                    after: write.value,
                                },
                            )?;
                        }
                        VmEffect::Token(change) => {
                            apply_token_change(state, transition, change)?;
                        }
                        VmEffect::Contract(change) => {
                            apply_contract_change(state, transition, change)?;
                        }
                        VmEffect::NativeTransfer(transfer) => native_transfers.push(transfer),
                        VmEffect::ScheduledCall(effect) => scheduled_call_effects.push(effect),
                    }
                }
                if let Err(error) = self.apply_scheduled_call_effects(
                    state,
                    transition,
                    scheduled_call_effects,
                    &tx.id,
                    block_height,
                    tx.timestamp_ms,
                    &mut events,
                ) {
                    let error = deterministic_payload_error(error)?;
                    if matches!(rules, ProtocolRules::V2 | ProtocolRules::V3) {
                        // These host effects are validated after the interpreter
                        // finishes. Preserve its consumed gas just as an inline
                        // protocol-2 host failure does, even when effects roll back.
                        return Err(NodeError::contract_execution(
                            execution_error_message(&error),
                            execution.gas_used,
                        ));
                    }
                    return Err(error);
                }
                Ok(PayloadExecution {
                    gas_used: execution.gas_used,
                    events,
                    native_transfers,
                    call_tree: execution.call_trace,
                })
            }
            ContractPayload::GrantCapability {
                delegate,
                contract_address,
                methods,
                expires_at_height,
                max_gas_per_call,
                max_calls_per_block,
                delegate_as_actor,
                fee_budget_satoshis,
                storage_budget_bytes,
            } => {
                let owner = tx.single_signer().ok_or_else(|| {
                    NodeError::consensus("capability grant requires one household owner")
                })?;
                if delegate.is_contract() {
                    return Err(NodeError::consensus(
                        "capability delegate must be an account address",
                    ));
                }
                if !state.contracts().contains_key(contract_address)? {
                    return Err(NodeError::consensus("capability target is not a contract"));
                }
                if *expires_at_height <= block_height {
                    return Err(NodeError::consensus(
                        "capability expiry must be in the future",
                    ));
                }
                if *max_gas_per_call == 0
                    || *max_gas_per_call > state.protocol_params().gas_schedule.max_gas_per_tx
                {
                    return Err(NodeError::consensus("invalid capability gas ceiling"));
                }
                if *max_calls_per_block == 0 || *max_calls_per_block > 1_024 {
                    return Err(NodeError::consensus("invalid capability block rate"));
                }
                if fee_budget_satoshis.is_zero() {
                    return Err(NodeError::consensus(
                        "capability fee budget must be positive",
                    ));
                }
                if *storage_budget_bytes
                    > state.protocol_params().max_file_bytes.saturating_mul(1_024)
                {
                    return Err(NodeError::consensus(
                        "capability storage budget exceeds limit",
                    ));
                }
                let mut normalized_methods = methods.clone();
                normalized_methods.sort();
                normalized_methods.dedup();
                if normalized_methods.is_empty()
                    || normalized_methods.len() > 32
                    || normalized_methods
                        .iter()
                        .any(|method| method.is_empty() || method.len() > 128)
                {
                    return Err(NodeError::consensus("invalid capability method allowlist"));
                }
                let mut owner_capabilities = 0;
                for capability in state.device_capabilities().values() {
                    if &capability?.owner == owner {
                        owner_capabilities += 1;
                    }
                }
                if state.device_capabilities().len()? >= MAX_ACTIVE_DEVICE_CAPABILITIES
                    || owner_capabilities >= MAX_ACTIVE_DEVICE_CAPABILITIES_PER_OWNER
                {
                    return Err(NodeError::consensus(
                        "active device capability limit exceeded",
                    ));
                }
                let capability = DeviceCapability {
                    capability_id: tx.id.clone(),
                    owner: owner.clone(),
                    delegate: delegate.clone(),
                    contract_address: contract_address.clone(),
                    methods: normalized_methods,
                    expires_at_height: *expires_at_height,
                    max_gas_per_call: *max_gas_per_call,
                    max_calls_per_block: *max_calls_per_block,
                    delegate_as_actor: *delegate_as_actor,
                    fee_balance_satoshis: *fee_budget_satoshis,
                    storage_remaining_bytes: *storage_budget_bytes,
                    next_sequence: 0,
                    last_used_height: None,
                    calls_at_last_height: 0,
                    revoked: false,
                };
                require_contract_gas(tx, 1_000)?;
                transition.apply(
                    state,
                    StateEffect::DeviceCapability {
                        id: tx.id.clone(),
                        before: None,
                        after: Some(capability),
                    },
                )?;
                Ok(PayloadExecution {
                    gas_used: 1_000,
                    events: vec![ContractEvent {
                        contract_address: contract_address.clone(),
                        tx_id: tx.id.clone(),
                        event_name: "DeviceCapabilityGranted".to_owned(),
                        data: serde_json::json!({
                            "capabilityId": tx.id.to_string(),
                            "owner": owner,
                            "delegate": delegate,
                            "methods": methods,
                            "expiresAtHeight": expires_at_height,
                            "feeBudget": fee_budget_satoshis.to_string(),
                            "storageBudgetBytes": storage_budget_bytes,
                        }),
                        block_index: block_height,
                        timestamp_ms: tx.timestamp_ms,
                        event_index: 0,
                    }],
                    native_transfers: Vec::new(),
                    call_tree: Vec::new(),
                })
            }
            ContractPayload::RevokeCapability { capability_id } => {
                let owner = tx.single_signer().ok_or_else(|| {
                    NodeError::consensus("capability revocation requires one household owner")
                })?;
                let before = state
                    .device_capabilities()
                    .get(capability_id)?
                    .ok_or_else(|| NodeError::consensus("unknown device capability"))?;
                if &before.owner != owner {
                    return Err(NodeError::consensus("unauthorized capability revocation"));
                }
                let mut after = before.clone();
                after.revoked = true;
                after.fee_balance_satoshis = Amount::ZERO;
                after.storage_remaining_bytes = 0;
                require_contract_gas(tx, 1_000)?;
                transition.apply(
                    state,
                    StateEffect::DeviceCapability {
                        id: capability_id.clone(),
                        before: Some(before),
                        after: Some(after.clone()),
                    },
                )?;
                Ok(PayloadExecution {
                    gas_used: 1_000,
                    events: vec![ContractEvent {
                        contract_address: after.contract_address.clone(),
                        tx_id: tx.id.clone(),
                        event_name: "DeviceCapabilityRevoked".to_owned(),
                        data: serde_json::json!({
                            "capabilityId": capability_id.to_string(),
                            "owner": owner,
                            "delegate": after.delegate,
                        }),
                        block_index: block_height,
                        timestamp_ms: tx.timestamp_ms,
                        event_index: 0,
                    }],
                    native_transfers: Vec::new(),
                    call_tree: Vec::new(),
                })
            }
            ContractPayload::TopUpCapability {
                capability_id,
                amount_satoshis,
            } => {
                let owner = tx.single_signer().ok_or_else(|| {
                    NodeError::consensus("capability top-up requires one household owner")
                })?;
                if amount_satoshis.is_zero() {
                    return Err(NodeError::consensus("capability top-up must be positive"));
                }
                let before = state
                    .device_capabilities()
                    .get(capability_id)?
                    .ok_or_else(|| NodeError::consensus("unknown device capability"))?;
                if &before.owner != owner {
                    return Err(NodeError::consensus("unauthorized capability top-up"));
                }
                if before.revoked || before.expires_at_height <= block_height {
                    return Err(NodeError::consensus("capability is not active"));
                }
                let mut after = before.clone();
                after.fee_balance_satoshis =
                    after.fee_balance_satoshis.checked_add(*amount_satoshis)?;
                require_contract_gas(tx, 1_000)?;
                transition.apply(
                    state,
                    StateEffect::DeviceCapability {
                        id: capability_id.clone(),
                        before: Some(before),
                        after: Some(after.clone()),
                    },
                )?;
                Ok(PayloadExecution {
                    gas_used: 1_000,
                    events: vec![ContractEvent {
                        contract_address: after.contract_address.clone(),
                        tx_id: tx.id.clone(),
                        event_name: "DeviceCapabilityToppedUp".to_owned(),
                        data: serde_json::json!({
                            "capabilityId": capability_id.to_string(),
                            "owner": owner,
                            "delegate": after.delegate,
                            "amount": amount_satoshis.to_string(),
                            "feeBalance": after.fee_balance_satoshis.to_string(),
                        }),
                        block_index: block_height,
                        timestamp_ms: tx.timestamp_ms,
                        event_index: 0,
                    }],
                    native_transfers: Vec::new(),
                    call_tree: Vec::new(),
                })
            }
            ContractPayload::ScheduleCall {
                contract_address,
                method,
                data,
                execute_at_height,
            } => {
                if *execute_at_height <= block_height {
                    return Err(NodeError::consensus(
                        "scheduled call height must be after its confirmation block",
                    ));
                }
                if method.is_empty() || method.len() > 128 {
                    return Err(NodeError::consensus("invalid contract method"));
                }
                if state.scheduled_calls().len()? >= MAX_PENDING_SCHEDULED_CALLS {
                    return Err(NodeError::consensus("scheduled call limit reached"));
                }
                let gas_limit = tx.gas_limit.expect("contract gas validated");
                let caller = tx
                    .single_signer()
                    .ok_or_else(|| NodeError::consensus("scheduled call requires one signer"))?
                    .clone();
                let is_token_system =
                    contract_address.as_str() == token_system_address(contract_address);
                let code_hash = if is_token_system {
                    None
                } else {
                    let contract = state
                        .contracts()
                        .get(contract_address)?
                        .ok_or_else(|| NodeError::consensus("unknown contract"))?;
                    Some(contract.code.code_hash().to_owned())
                };
                let scheduled = ScheduledCall {
                    schedule_id: tx.id.clone(),
                    caller,
                    creator_contract: None,
                    contract_address: contract_address.clone(),
                    method: method.clone(),
                    data: data.clone(),
                    execute_at_height: *execute_at_height,
                    scheduled_at_height: block_height,
                    gas_limit,
                    code_hash,
                };
                if state.scheduled_calls().contains_key(&tx.id)? {
                    return Err(NodeError::consensus("scheduled call already exists"));
                }
                transition.apply(
                    state,
                    StateEffect::ScheduledCall {
                        id: tx.id.clone(),
                        before: None,
                        after: Some(scheduled),
                    },
                )?;
                Ok(PayloadExecution {
                    // The future execution budget is prepaid by the scheduling
                    // transaction and reserved again only as block capacity
                    // when the call becomes due.
                    gas_used: gas_limit,
                    events: vec![ContractEvent {
                        contract_address: contract_address.clone(),
                        tx_id: tx.id.clone(),
                        event_name: "ScheduledCallCreated".to_owned(),
                        data: serde_json::json!({
                            "scheduleId": tx.id.to_string(),
                            "executeAtHeight": execute_at_height,
                        }),
                        block_index: block_height,
                        timestamp_ms: tx.timestamp_ms,
                        event_index: 0,
                    }],
                    native_transfers: Vec::new(),
                    call_tree: Vec::new(),
                })
            }
            ContractPayload::CancelScheduledCall { schedule_id } => {
                let caller = tx.single_signer().ok_or_else(|| {
                    NodeError::consensus("scheduled call cancellation requires one signer")
                })?;
                let scheduled = state
                    .scheduled_calls()
                    .get(schedule_id)?
                    .ok_or_else(|| NodeError::consensus("unknown scheduled call"))?;
                if scheduled.creator_contract.is_some() {
                    return Err(NodeError::consensus(
                        "contract-owned schedule must be cancelled by its creator contract",
                    ));
                }
                if &scheduled.caller != caller {
                    return Err(NodeError::consensus(
                        "only the scheduled call owner may cancel it",
                    ));
                }
                let contract_address = scheduled.contract_address.clone();
                transition.apply(
                    state,
                    StateEffect::ScheduledCall {
                        id: schedule_id.clone(),
                        before: Some(scheduled),
                        after: None,
                    },
                )?;
                Ok(PayloadExecution {
                    gas_used: 0,
                    events: vec![ContractEvent {
                        contract_address,
                        tx_id: tx.id.clone(),
                        event_name: "ScheduledCallCancelled".to_owned(),
                        data: serde_json::json!({ "scheduleId": schedule_id.to_string() }),
                        block_index: block_height,
                        timestamp_ms: tx.timestamp_ms,
                        event_index: 0,
                    }],
                    native_transfers: Vec::new(),
                    call_tree: Vec::new(),
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_scheduled_call_effects(
        &self,
        state: &mut ChainState,
        transition: &mut StateTransition,
        effects: Vec<ScheduledCallEffect>,
        tx_id: &TransactionId,
        block_height: Height,
        timestamp_ms: u64,
        events: &mut Vec<ContractEvent>,
    ) -> Result<()> {
        for effect in effects {
            match effect {
                ScheduledCallEffect::Create {
                    schedule_id,
                    creator,
                    contract_address,
                    method,
                    data,
                    execute_at_height,
                    gas_limit,
                } => {
                    if state.scheduled_calls().len()? >= MAX_PENDING_SCHEDULED_CALLS {
                        return Err(NodeError::consensus("scheduled call limit reached"));
                    }
                    let creator_pending = state.scheduled_count_for_creator(&creator)?;
                    if creator_pending >= MAX_PENDING_CONTRACT_SCHEDULES_PER_CREATOR {
                        return Err(NodeError::consensus(
                            "contract pending scheduled call quota reached",
                        ));
                    }
                    if execute_at_height <= block_height {
                        return Err(NodeError::consensus(
                            "contract scheduled call must target a future height",
                        ));
                    }
                    if gas_limit == 0
                        || gas_limit > state.protocol_params().gas_schedule.max_gas_per_tx
                        || gas_limit > state.protocol_params().gas_schedule.block_gas_limit
                    {
                        return Err(NodeError::consensus(
                            "contract scheduled gas exceeds protocol limits",
                        ));
                    }
                    let is_token_system =
                        contract_address.as_str() == token_system_address(&contract_address);
                    let code_hash = if is_token_system {
                        None
                    } else {
                        let contract = state
                            .contracts()
                            .get(&contract_address)?
                            .ok_or_else(|| NodeError::consensus("unknown scheduled contract"))?;
                        Some(contract.code.code_hash().to_owned())
                    };
                    let scheduled = ScheduledCall {
                        schedule_id: schedule_id.clone(),
                        caller: creator.clone(),
                        creator_contract: Some(creator.clone()),
                        contract_address: contract_address.clone(),
                        method,
                        data,
                        execute_at_height,
                        scheduled_at_height: block_height,
                        gas_limit,
                        code_hash,
                    };
                    if state.scheduled_calls().contains_key(&schedule_id)? {
                        return Err(NodeError::consensus("scheduled call already exists"));
                    }
                    transition.apply(
                        state,
                        StateEffect::ScheduledCall {
                            id: schedule_id.clone(),
                            before: None,
                            after: Some(scheduled),
                        },
                    )?;
                    push_scheduler_event(
                        events,
                        contract_address,
                        tx_id,
                        "ScheduledCallCreated",
                        serde_json::json!({
                            "scheduleId": schedule_id.to_string(),
                            "executeAtHeight": execute_at_height,
                            "creatorContract": creator.as_str(),
                        }),
                        block_height,
                        timestamp_ms,
                    )?;
                }
                ScheduledCallEffect::Cancel {
                    schedule_id,
                    requester,
                } => {
                    let scheduled = state
                        .scheduled_calls()
                        .get(&schedule_id)?
                        .ok_or_else(|| NodeError::consensus("unknown scheduled call"))?;
                    if scheduled.creator_contract.as_ref() != Some(&requester) {
                        return Err(NodeError::consensus(
                            "only the creator contract may cancel its schedule",
                        ));
                    }
                    let contract_address = scheduled.contract_address.clone();
                    transition.apply(
                        state,
                        StateEffect::ScheduledCall {
                            id: schedule_id.clone(),
                            before: Some(scheduled),
                            after: None,
                        },
                    )?;
                    push_scheduler_event(
                        events,
                        contract_address,
                        tx_id,
                        "ScheduledCallCancelled",
                        serde_json::json!({
                            "scheduleId": schedule_id.to_string(),
                            "creatorContract": requester.as_str(),
                        }),
                        block_height,
                        timestamp_ms,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn execute_due_scheduled_calls(
        &self,
        state: &mut ChainState,
        transition: &mut StateTransition,
        block_height: Height,
        timestamp_ms: u64,
        block_gas_limit: u64,
        rules: ProtocolRules,
    ) -> Result<(Vec<ExecutionReceipt>, u64)> {
        // Freeze the initially due, gas-fitting IDs before any contract executes.
        // Payloads are cloned only as their turn arrives. A cancelled selected
        // call remains a failed precondition, rather than silently disappearing.
        let mut due = Vec::new();
        let mut declared_gas = 0_u64;
        for scheduled in state.due_scheduled_calls(block_height)? {
            let scheduled = scheduled?;
            let next_declared = declared_gas
                .checked_add(scheduled.gas_limit)
                .ok_or_else(|| NodeError::consensus("scheduled call gas overflow"))?;
            if next_declared > block_gas_limit {
                break;
            }
            declared_gas = next_declared;
            due.push(scheduled.schedule_id.clone());
        }

        let mut receipts = Vec::new();
        for id in due {
            let scheduled = state.scheduled_calls().get(&id)?.ok_or_else(|| {
                NodeError::consensus("selected scheduled call was removed before execution")
            })?;
            transition.apply(
                state,
                StateEffect::ScheduledCall {
                    id: scheduled.schedule_id.clone(),
                    before: Some(scheduled.clone()),
                    after: None,
                },
            )?;
            receipts.push(self.execute_scheduled_call(
                state,
                transition,
                &scheduled,
                block_height,
                timestamp_ms,
                rules,
            )?);
        }
        Ok((receipts, declared_gas))
    }

    fn execute_scheduled_call(
        &self,
        state: &mut ChainState,
        transition: &mut StateTransition,
        scheduled: &ScheduledCall,
        block_height: Height,
        timestamp_ms: u64,
        rules: ProtocolRules,
    ) -> Result<ExecutionReceipt> {
        let execution_id = TransactionId::parse(keccak256_hex(
            format!(
                "riadchain-scheduled-execution-v1:{}:{block_height}",
                scheduled.schedule_id
            )
            .as_bytes(),
        ))?;
        let tx = Transaction {
            id: execution_id.clone(),
            chain_id: ChainId::parse("scheduled-execution")?,
            tx_type: TransactionType::Contract,
            inputs: vec![TxInput {
                tx_id: scheduled.schedule_id.clone(),
                output_index: 0,
                address: scheduled.caller.clone(),
                signature: "consensus-scheduled".to_owned(),
            }],
            outputs: Vec::new(),
            payload: TransactionPayload::Contract(ContractPayload::Call {
                contract_address: scheduled.contract_address.clone(),
                method: scheduled.method.clone(),
                data: scheduled.data.clone(),
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: None,
            }),
            timestamp_ms,
            expiry_height: None,
            gas_limit: Some(scheduled.gas_limit),
        };
        let current_code_hash = state
            .contracts()
            .get(&scheduled.contract_address)?
            .map(|contract| contract.code.code_hash().to_owned());
        if current_code_hash.as_deref() != scheduled.code_hash.as_deref() {
            let message = "scheduled contract code changed before execution";
            return Ok(ExecutionReceipt {
                tx_id: execution_id.clone(),
                success: false,
                gas_used: 0,
                fee_charged: Amount::ZERO,
                gas_refund: Amount::ZERO,
                error: Some(message.to_owned()),
                events: vec![scheduled_execution_event(
                    scheduled,
                    &execution_id,
                    block_height,
                    timestamp_ms,
                    false,
                    Some(message),
                    0,
                )],
                call_tree: failed_contract_call_tree(&tx, message, 0),
            });
        }
        let mut payload_transition = StateTransition::default();
        let execution = match payload_transition.execute_atomically_with_rollback(
            state,
            |state, payload_transition| {
                self.apply_contract_payload(
                    state,
                    payload_transition,
                    &tx,
                    match &tx.payload {
                        TransactionPayload::Contract(payload) => payload,
                        _ => unreachable!(),
                    },
                    block_height,
                    rules,
                )
            },
        ) {
            Ok(execution) => execution,
            Err(error) => {
                let error = deterministic_payload_error(error)?;
                let gas_used = error.contract_gas_used().unwrap_or(0);
                let message = execution_error_message(&error);
                return Ok(ExecutionReceipt {
                    tx_id: execution_id.clone(),
                    success: false,
                    gas_used,
                    fee_charged: Amount::ZERO,
                    gas_refund: Amount::ZERO,
                    error: Some(message.clone()),
                    events: vec![scheduled_execution_event(
                        scheduled,
                        &execution_id,
                        block_height,
                        timestamp_ms,
                        false,
                        Some(&message),
                        0,
                    )],
                    call_tree: failed_contract_call_tree(&tx, &message, gas_used),
                });
            }
        };
        let outputs = match payload_transition.execute_atomically_with_rollback(
            state,
            |state, payload_transition| {
                settle_native_value(
                    state,
                    payload_transition,
                    &scheduled.contract_address,
                    Amount::ZERO,
                    &execution.native_transfers,
                )
            },
        ) {
            Ok(outputs) => outputs,
            Err(error) => {
                let error = deterministic_payload_error(error)?;
                let message = execution_error_message(&error);
                return Ok(ExecutionReceipt {
                    tx_id: execution_id.clone(),
                    success: false,
                    gas_used: execution.gas_used,
                    fee_charged: Amount::ZERO,
                    gas_refund: Amount::ZERO,
                    error: Some(message.clone()),
                    events: vec![scheduled_execution_event(
                        scheduled,
                        &execution_id,
                        block_height,
                        timestamp_ms,
                        false,
                        Some(&message),
                        0,
                    )],
                    call_tree: mark_call_tree_failed(
                        execution.call_tree,
                        &message,
                        execution.gas_used,
                    ),
                });
            }
        };
        payload_transition.execute_atomically_with_rollback(
            state,
            |state, payload_transition| {
                payload_transition.create_outputs(state, &execution_id, &outputs, block_height)
            },
        )?;
        transition.merge(state, payload_transition)?;
        let mut events = execution.events;
        let event_index = u32::try_from(events.len())
            .map_err(|_| NodeError::consensus("scheduled event index overflow"))?;
        events.push(scheduled_execution_event(
            scheduled,
            &execution_id,
            block_height,
            timestamp_ms,
            true,
            None,
            event_index,
        ));
        Ok(ExecutionReceipt {
            tx_id: execution_id,
            success: true,
            gas_used: execution.gas_used,
            fee_charged: Amount::ZERO,
            gas_refund: Amount::ZERO,
            error: None,
            events,
            call_tree: execution.call_tree,
        })
    }

    fn apply_and_validate_coinbase(
        &self,
        state: &mut ChainState,
        transition: &mut StateTransition,
        coinbase: &Transaction,
        block: &Block,
        total_fees: Amount,
        params: &ProtocolParams,
    ) -> Result<()> {
        if coinbase.tx_type != TransactionType::Coinbase
            || coinbase.payload != TransactionPayload::Coinbase
            || !coinbase.inputs.is_empty()
        {
            return Err(NodeError::consensus("invalid coinbase transaction"));
        }
        if !coinbase.outputs.is_empty() {
            return Err(NodeError::consensus(
                "reward-vault coinbase must have no outputs",
            ));
        }
        let expected = params.block_subsidy_satoshis.checked_add(total_fees)?;
        let before = state.validator_rewards().get(&block.validator_address)?;
        let after = before.unwrap_or(Amount::ZERO).checked_add(expected)?;
        transition.apply(
            state,
            StateEffect::ValidatorReward {
                address: block.validator_address.clone(),
                before,
                after: (!after.is_zero()).then_some(after),
            },
        )?;
        transition.mark_confirmed(state, coinbase.id.clone())?;
        Ok(())
    }
}

fn push_scheduler_event(
    events: &mut Vec<ContractEvent>,
    contract_address: Address,
    tx_id: &TransactionId,
    event_name: &str,
    data: serde_json::Value,
    block_height: Height,
    timestamp_ms: u64,
) -> Result<()> {
    let event_index = u32::try_from(events.len())
        .map_err(|_| NodeError::consensus("scheduled event index overflow"))?;
    events.push(ContractEvent {
        contract_address,
        tx_id: tx_id.clone(),
        event_name: event_name.to_owned(),
        data,
        block_index: block_height,
        timestamp_ms,
        event_index,
    });
    Ok(())
}

fn scheduled_execution_event(
    scheduled: &ScheduledCall,
    execution_id: &TransactionId,
    block_height: Height,
    timestamp_ms: u64,
    success: bool,
    error: Option<&str>,
    event_index: u32,
) -> ContractEvent {
    ContractEvent {
        contract_address: scheduled.contract_address.clone(),
        tx_id: execution_id.clone(),
        event_name: "ScheduledCallExecuted".to_owned(),
        data: serde_json::json!({
            "scheduleId": scheduled.schedule_id.to_string(),
            "executionId": execution_id.to_string(),
            "creatorContract": scheduled.creator_contract.as_ref().map(Address::as_str),
            "success": success,
            "error": error,
        }),
        block_index: block_height,
        timestamp_ms,
        event_index,
    }
}

#[allow(clippy::too_many_arguments)]
fn settle_transaction_fee(
    state: &mut ChainState,
    transition: &mut StateTransition,
    tx: &Transaction,
    gas_used: u64,
    reserved_fee_budget: Amount,
    attached_value_refund: Amount,
    refund_recipient: Option<&Address>,
    settled_outputs: &mut Vec<TxOutput>,
) -> Result<(Amount, Amount)> {
    let gas_refund = if tx.tx_type == TransactionType::Contract {
        let gas_limit = tx
            .gas_limit
            .ok_or_else(|| NodeError::consensus("CONTRACT transaction requires gas limit"))?;
        consensus::calculate_gas_refund(gas_limit, gas_used, state.protocol_params())?
    } else {
        Amount::ZERO
    };
    let fee_charged = reserved_fee_budget.checked_sub(gas_refund)?;

    if let Some(authorization) = tx.capability_authorization() {
        if !attached_value_refund.is_zero() {
            return Err(NodeError::consensus(
                "capability-vault transaction cannot refund attached value",
            ));
        }
        if !gas_refund.is_zero() {
            let before = state
                .device_capabilities()
                .get(&authorization.capability_id)?
                .ok_or_else(|| NodeError::consensus("unknown device capability"))?;
            let mut after = before.clone();
            after.fee_balance_satoshis = after.fee_balance_satoshis.checked_add(gas_refund)?;
            transition.apply(
                state,
                StateEffect::DeviceCapability {
                    id: authorization.capability_id.clone(),
                    before: Some(before),
                    after: Some(after),
                },
            )?;
        }
    } else {
        let refund = attached_value_refund.checked_add(gas_refund)?;
        if !refund.is_zero() {
            settled_outputs.push(TxOutput {
                address: refund_recipient
                    .ok_or_else(|| {
                        NodeError::consensus("contract fee refund has no authenticated recipient")
                    })?
                    .clone(),
                amount_satoshis: refund,
            });
        }
    }

    Ok((fee_charged, gas_refund))
}

fn apply_token_change(
    state: &mut ChainState,
    transition: &mut StateTransition,
    change: TokenChange,
) -> Result<()> {
    match change {
        TokenChange::NextTokenId { value } => transition.apply(
            state,
            StateEffect::TokenNextId {
                before: state.tokens().next_token_id(),
                after: value,
            },
        )?,
        TokenChange::Record { token_id, value } => transition.apply(
            state,
            StateEffect::TokenRecord {
                id: token_id,
                before: state.tokens().records().get(&token_id)?,
                after: Some(value),
            },
        )?,
        TokenChange::Balance {
            token_id,
            owner,
            value,
        } => transition.apply(
            state,
            StateEffect::TokenBalance {
                token_id,
                before: state.tokens().balances().get(&(token_id, owner.clone()))?,
                owner,
                after: (value != 0).then_some(value),
            },
        )?,
    }
    Ok(())
}

fn apply_contract_change(
    state: &mut ChainState,
    transition: &mut StateTransition,
    change: ContractChange,
) -> Result<()> {
    let ContractChange { address, value } = change;
    transition.apply(
        state,
        StateEffect::Contract {
            before: state.contracts().get(&address)?,
            address,
            after: Some(value),
        },
    )?;
    Ok(())
}

fn settle_native_value(
    state: &mut ChainState,
    transition: &mut StateTransition,
    receiving_contract: &Address,
    attached_value: Amount,
    transfers: &[NativeTransfer],
) -> Result<Vec<TxOutput>> {
    let mut balances = BTreeMap::<Address, Amount>::new();
    let mut credits = BTreeMap::<Address, Amount>::new();
    if !attached_value.is_zero() {
        balances.insert(
            receiving_contract.clone(),
            state
                .execution_balance_of(receiving_contract)?
                .checked_add(attached_value)?,
        );
        credits.insert(receiving_contract.clone(), attached_value);
    }
    let mut spent_sources = BTreeSet::new();

    for transfer in transfers {
        let available = balances
            .get(&transfer.from)
            .copied()
            .map(Ok)
            .unwrap_or_else(|| state.execution_balance_of(&transfer.from))?;
        balances.insert(
            transfer.from.clone(),
            available.checked_sub(transfer.amount)?,
        );
        let recipient_balance = balances
            .get(&transfer.to)
            .copied()
            .map(Ok)
            .unwrap_or_else(|| state.execution_balance_of(&transfer.to))?;
        balances.insert(
            transfer.to.clone(),
            recipient_balance.checked_add(transfer.amount)?,
        );
        let credited = credits.get(&transfer.to).copied().unwrap_or(Amount::ZERO);
        credits.insert(transfer.to.clone(), credited.checked_add(transfer.amount)?);
        spent_sources.insert(transfer.from.clone());
    }

    for source in &spent_sources {
        // Advance past spent keys. Restarting at the first key for every spend
        // repeatedly scans all prior native tombstones for fragmented sources.
        let mut after = None;
        loop {
            let (page, more) = state.utxos_page_after_address(source, after.as_ref(), 128)?;
            after = page.last().map(|utxo| utxo.key.clone());
            for utxo in page {
                transition.spend_utxo(state, &utxo.key)?;
            }
            if !more {
                break;
            }
        }
        if !state.execution_balance_of(source)?.is_zero() {
            return Err(NodeError::Storage(
                "funded address has no UTXO materialization".to_owned(),
            ));
        }
    }

    let output_addresses = spent_sources
        .iter()
        .cloned()
        .chain(credits.keys().cloned())
        .collect::<BTreeSet<_>>();
    Ok(output_addresses
        .into_iter()
        .filter_map(|address| {
            let amount_satoshis = if spent_sources.contains(&address) {
                balances.get(&address).copied().unwrap_or(Amount::ZERO)
            } else {
                credits.get(&address).copied().unwrap_or(Amount::ZERO)
            };
            (!amount_satoshis.is_zero()).then_some(TxOutput {
                address,
                amount_satoshis,
            })
        })
        .collect())
}

/// Only deterministic payload failures may become confirmed failed receipts.
/// A local infrastructure failure must reject the candidate so healthy replay
/// cannot execute effects that its producer omitted.
fn deterministic_payload_error(error: NodeError) -> Result<NodeError> {
    match error {
        NodeError::Storage(_) | NodeError::Io(_) | NodeError::UnsupportedProtocolVersion { .. } => {
            Err(error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        NodeError::QueryIndex(_) | NodeError::ResourceExhausted(_) => Err(error),
        _ => Ok(error),
    }
}

fn require_contract_gas(tx: &Transaction, cost: u64) -> Result<()> {
    let gas_limit = tx.gas_limit.expect("contract gas validated");
    if gas_limit < cost {
        return Err(NodeError::contract_execution("Out of gas", gas_limit));
    }
    Ok(())
}

fn execution_error_message(error: &NodeError) -> String {
    match error {
        NodeError::Consensus(reason) => reason.clone(),
        NodeError::ContractExecution { reason, .. } => reason.clone(),
        _ => error.to_string(),
    }
}

fn failed_contract_call_tree(
    tx: &Transaction,
    error: &str,
    gas_used: u64,
) -> Vec<ContractCallTrace> {
    let TransactionPayload::Contract(ContractPayload::Call {
        contract_address,
        method,
        value_satoshis,
        ..
    }) = &tx.payload
    else {
        return Vec::new();
    };
    let Some(caller) = tx.single_signer() else {
        return Vec::new();
    };
    vec![ContractCallTrace {
        call_index: 0,
        parent_call_index: -1,
        depth: 0,
        caller: caller.clone(),
        callee: contract_address.clone(),
        method: method.clone(),
        value_satoshis: *value_satoshis,
        succeeded: false,
        error: Some(error.to_owned()),
        gas_used,
    }]
}

fn mark_call_tree_failed(
    mut call_tree: Vec<ContractCallTrace>,
    error: &str,
    gas_used: u64,
) -> Vec<ContractCallTrace> {
    if let Some(root) = call_tree.first_mut() {
        root.succeeded = false;
        root.error = Some(error.to_owned());
        root.gas_used = gas_used;
    }
    call_tree
}

fn validate_declared_block_gas_with_reserved<'a>(
    transactions: impl Iterator<Item = &'a Transaction>,
    params: &ProtocolParams,
    reserved_gas: u64,
) -> Result<()> {
    let declared = declared_block_gas(transactions)?;
    if reserved_gas
        .checked_add(declared)
        .is_none_or(|total| total > params.gas_schedule.block_gas_limit)
    {
        return Err(NodeError::consensus(
            "scheduled and transaction gas exceeds block gas limit",
        ));
    }
    Ok(())
}

fn declared_block_gas<'a>(transactions: impl Iterator<Item = &'a Transaction>) -> Result<u64> {
    transactions
        .filter(|tx| tx.tx_type == TransactionType::Contract)
        .try_fold(0_u64, |sum, tx| {
            sum.checked_add(
                tx.gas_limit.ok_or_else(|| {
                    NodeError::consensus("CONTRACT transaction requires gas limit")
                })?,
            )
            .ok_or_else(|| NodeError::consensus("block declared gas overflow"))
        })
}

fn scheduled_declared_gas_at_height(
    state: &ChainState,
    block_height: Height,
    block_gas_limit: u64,
) -> Result<u64> {
    let mut total = 0_u64;
    for call in state.due_scheduled_calls(block_height)? {
        let call = call?;
        let next = total
            .checked_add(call.gas_limit)
            .ok_or_else(|| NodeError::consensus("scheduled call gas overflow"))?;
        if next > block_gas_limit {
            break;
        }
        total = next;
    }
    Ok(total)
}

#[cfg(test)]
mod token_memory_tests;

#[cfg(test)]
mod schedule_selection_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod operational_failure_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod native_settlement_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn contract_with_gas(gas_limit: Option<u64>, nonce: u64) -> Transaction {
        Transaction {
            id: TransactionId::parse(format!("{nonce:064x}")).unwrap(),
            chain_id: ChainId::parse("gas-test").unwrap(),
            tx_type: TransactionType::Contract,
            inputs: Vec::new(),
            outputs: Vec::new(),
            payload: TransactionPayload::Contract(ContractPayload::Deploy {
                code: ": main ;".to_owned(),
                salt: nonce.to_string(),
                upgrade_authority: None,
            }),
            timestamp_ms: nonce,
            expiry_height: None,
            gas_limit,
        }
    }

    #[test]
    fn declared_contract_gas_is_bounded_before_execution() {
        let params = ProtocolParams::default();
        let txs = (0..6)
            .map(|nonce| contract_with_gas(Some(10_000_000), nonce))
            .collect::<Vec<_>>();
        let error = validate_declared_block_gas_with_reserved(txs.iter(), &params, 0).unwrap_err();
        assert!(error.to_string().contains("exceeds block gas limit"));
    }

    #[test]
    fn declared_contract_gas_requires_every_contract_budget() {
        let params = ProtocolParams::default();
        let txs = [contract_with_gas(None, 1)];
        let error = validate_declared_block_gas_with_reserved(txs.iter(), &params, 0).unwrap_err();
        assert!(error.to_string().contains("requires gas limit"));
    }

    #[cfg(all(not(target_arch = "wasm32"), panic = "unwind"))]
    #[test]
    fn native_preview_unwind_restores_the_original_unpublished_overlay() {
        let directory = tempfile::tempdir().unwrap();
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        state.enable_disk_state(Some(directory.path())).unwrap();
        let contract = |number| Address::parse(format!("0xc0{number:038x}")).unwrap();
        let record = |address: Address| ContractRecord {
            address,
            code: ": main ;".into(),
            deployed_tx_id: TransactionId::parse("11".repeat(32)).unwrap(),
            upgrade_authority: None,
        };
        state
            .test_contracts_mut()
            .insert(contract(1), record(contract(1)))
            .unwrap();
        let original = state.clone();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut journal = StateTransition::default();
            let _: Result<()> = restore_preview_overlay(&mut state, |state| {
                journal.preview(state, |state, journal| {
                    journal.apply(
                        state,
                        StateEffect::Contract {
                            address: contract(2),
                            before: None,
                            after: Some(record(contract(2))),
                        },
                    )?;
                    panic!("intentional native preview panic");
                })
            });
        }));
        assert!(panic.is_err());
        assert_eq!(state.contracts().resident_overlay_len(), 1);
        assert_eq!(state, original);
    }

    #[test]
    fn block_transition_restores_preview_and_reapplies_touched_state() {
        let chain_id = ChainId::parse("transition-preview").unwrap();
        let validator = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let executor = TransactionExecutor::new(NonEmptySignatureVerifier);
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        let genesis = executor
            .apply_genesis_allocations(
                &mut state,
                &chain_id,
                vec![TxOutput {
                    address: validator.clone(),
                    amount_satoshis: Amount::from_satoshis(1_000_000_000),
                }],
                1_000,
                &validator,
                &BTreeMap::new(),
            )
            .unwrap();
        let base = state.clone();
        let mut incomplete = base.clone();
        incomplete.clear_derived_views();
        let incomplete_base = incomplete.clone();
        let error = executor
            .build_block_transition_with_options(
                &mut incomplete,
                &genesis,
                &chain_id,
                &validator,
                11_000,
                Vec::new(),
                BlockBuildOptions::default(),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("materialization is not initialized")
        );
        assert_eq!(incomplete, incomplete_base);

        let (block, transition, _) = executor
            .build_block_transition_with_options(
                &mut state,
                &genesis,
                &chain_id,
                &validator,
                11_000,
                Vec::new(),
                BlockBuildOptions::default(),
            )
            .unwrap();

        assert_eq!(state, base);
        assert_eq!(transition.effect_count(), 3);
        assert_eq!(transition.touched_key_count(), 3);
        assert_eq!(transition.state_hash(), &block.state_hash);
        transition.apply(&mut state);
        assert_eq!(state.state_hash().unwrap(), block.state_hash);
        assert_eq!(state.height(), 1);
    }

    fn scheduled_test_state() -> (ChainState, Address, Address) {
        let caller = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let contract = Address::parse("0x2222222222222222222222222222222222222222").unwrap();
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        state
            .test_contracts_mut()
            .insert(
                contract.clone(),
                ContractRecord {
                    address: contract.clone(),
                    code: ": main msg-data@ \"value\" value@ \"result\" store-storage ;".into(),
                    deployed_tx_id: TransactionId::parse("2".repeat(64)).unwrap(),
                    upgrade_authority: Some(caller.clone()),
                },
            )
            .unwrap();
        (state, caller, contract)
    }

    fn scheduled_payload_tx(
        caller: &Address,
        contract: &Address,
        nonce: u64,
        execute_at_height: Height,
    ) -> Transaction {
        Transaction {
            id: TransactionId::parse(format!("{nonce:064x}")).unwrap(),
            chain_id: ChainId::parse("schedule-test").unwrap(),
            tx_type: TransactionType::Contract,
            inputs: vec![TxInput {
                tx_id: TransactionId::parse("a".repeat(64)).unwrap(),
                output_index: 0,
                address: caller.clone(),
                signature: "signed".to_owned(),
            }],
            outputs: Vec::new(),
            payload: TransactionPayload::Contract(ContractPayload::ScheduleCall {
                contract_address: contract.clone(),
                method: "set".to_owned(),
                data: serde_json::json!({ "value": nonce }),
                execute_at_height,
            }),
            timestamp_ms: nonce,
            expiry_height: None,
            gas_limit: Some(50_000),
        }
    }

    #[test]
    fn scheduled_call_executes_once_at_due_height() {
        let (mut state, caller, contract) = scheduled_test_state();
        let executor = TransactionExecutor::new(NonEmptySignatureVerifier);
        let tx = scheduled_payload_tx(&caller, &contract, 7, 10);
        let payload = match &tx.payload {
            TransactionPayload::Contract(payload) => payload,
            _ => unreachable!(),
        };
        executor
            .apply_contract_payload(
                &mut state,
                &mut StateTransition::default(),
                &tx,
                payload,
                5,
                ProtocolRules::V1,
            )
            .unwrap();
        assert!(state.scheduled_calls().contains_key(&tx.id).unwrap());

        let (early, gas) = executor
            .execute_due_scheduled_calls(
                &mut state,
                &mut StateTransition::default(),
                9,
                900,
                50_000_000,
                ProtocolRules::V1,
            )
            .unwrap();
        assert!(early.is_empty());
        assert_eq!(gas, 0);

        let (due, gas) = executor
            .execute_due_scheduled_calls(
                &mut state,
                &mut StateTransition::default(),
                10,
                1_000,
                50_000_000,
                ProtocolRules::V1,
            )
            .unwrap();
        assert_eq!(due.len(), 1);
        assert!(due[0].success, "scheduled receipt: {:?}", due[0]);
        assert_eq!(gas, 50_000);
        assert!(state.scheduled_calls().is_empty().unwrap());
        assert_eq!(
            state.contract_storage().get(&contract, "result").unwrap(),
            Some(crate::state::ContractValue::int(7).unwrap())
        );

        let (again, _) = executor
            .execute_due_scheduled_calls(
                &mut state,
                &mut StateTransition::default(),
                11,
                1_100,
                50_000_000,
                ProtocolRules::V1,
            )
            .unwrap();
        assert!(again.is_empty());
    }

    #[test]
    fn scheduled_call_fails_closed_when_code_changes() {
        let (mut state, caller, contract) = scheduled_test_state();
        let executor = TransactionExecutor::new(NonEmptySignatureVerifier);
        let tx = scheduled_payload_tx(&caller, &contract, 8, 10);
        let payload = match &tx.payload {
            TransactionPayload::Contract(payload) => payload,
            _ => unreachable!(),
        };
        executor
            .apply_contract_payload(
                &mut state,
                &mut StateTransition::default(),
                &tx,
                payload,
                5,
                ProtocolRules::V1,
            )
            .unwrap();
        let mut contract_record = state.contracts().get(&contract).unwrap().unwrap();
        contract_record.code = ": main ;".into();
        state
            .test_contracts_mut()
            .insert(contract.clone(), contract_record)
            .unwrap();

        let (receipts, _) = executor
            .execute_due_scheduled_calls(
                &mut state,
                &mut StateTransition::default(),
                10,
                1_000,
                50_000_000,
                ProtocolRules::V1,
            )
            .unwrap();
        assert_eq!(receipts.len(), 1);
        assert!(!receipts[0].success);
        assert!(
            receipts[0]
                .error
                .as_deref()
                .unwrap()
                .contains("code changed")
        );
        assert!(state.scheduled_calls().is_empty().unwrap());
    }

    #[test]
    fn scheduled_call_cancellation_requires_owner() {
        let (mut state, caller, contract) = scheduled_test_state();
        let executor = TransactionExecutor::new(NonEmptySignatureVerifier);
        let scheduled_tx = scheduled_payload_tx(&caller, &contract, 9, 10);
        let payload = match &scheduled_tx.payload {
            TransactionPayload::Contract(payload) => payload,
            _ => unreachable!(),
        };
        executor
            .apply_contract_payload(
                &mut state,
                &mut StateTransition::default(),
                &scheduled_tx,
                payload,
                5,
                ProtocolRules::V1,
            )
            .unwrap();

        let mut cancel_tx = scheduled_payload_tx(&caller, &contract, 10, 11);
        cancel_tx.payload = TransactionPayload::Contract(ContractPayload::CancelScheduledCall {
            schedule_id: scheduled_tx.id.clone(),
        });
        cancel_tx.inputs[0].address =
            Address::parse("0x3333333333333333333333333333333333333333").unwrap();
        let cancel_payload = match &cancel_tx.payload {
            TransactionPayload::Contract(payload) => payload,
            _ => unreachable!(),
        };
        assert!(
            executor
                .apply_contract_payload(
                    &mut state,
                    &mut StateTransition::default(),
                    &cancel_tx,
                    cancel_payload,
                    6,
                    ProtocolRules::V1,
                )
                .unwrap_err()
                .to_string()
                .contains("owner")
        );

        cancel_tx.inputs[0].address = caller;
        executor
            .apply_contract_payload(
                &mut state,
                &mut StateTransition::default(),
                &cancel_tx,
                cancel_payload,
                6,
                ProtocolRules::V1,
            )
            .unwrap();
        assert!(state.scheduled_calls().is_empty().unwrap());
    }

    #[test]
    fn contract_can_atomically_create_execute_and_cancel_owned_schedules() {
        let (mut state, origin, target) = scheduled_test_state();
        let creator = Address::parse("0x4444444444444444444444444444444444444444").unwrap();
        let creator_code = format!(
            ": main value-record dup 9 swap \"value\" value! \"set\" \"{target}\" 2 25000 schedule-call! ;"
        );
        state
            .test_contracts_mut()
            .insert(
                creator.clone(),
                ContractRecord {
                    address: creator.clone(),
                    code: creator_code.into(),
                    deployed_tx_id: TransactionId::parse("4".repeat(64)).unwrap(),
                    upgrade_authority: Some(origin.clone()),
                },
            )
            .unwrap();
        let executor = TransactionExecutor::new(NonEmptySignatureVerifier);
        let call_tx = |id_digit: char| Transaction {
            id: TransactionId::parse(id_digit.to_string().repeat(64)).unwrap(),
            chain_id: ChainId::parse("schedule-test").unwrap(),
            tx_type: TransactionType::Contract,
            inputs: vec![TxInput {
                tx_id: TransactionId::parse("a".repeat(64)).unwrap(),
                output_index: 0,
                address: origin.clone(),
                signature: "signed".to_owned(),
            }],
            outputs: Vec::new(),
            payload: TransactionPayload::Contract(ContractPayload::Call {
                contract_address: creator.clone(),
                method: "arm".to_owned(),
                data: serde_json::json!({}),
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: None,
            }),
            timestamp_ms: 500,
            expiry_height: None,
            gas_limit: Some(100_000),
        };

        let arm_tx = call_tx('5');
        let arm_payload = match &arm_tx.payload {
            TransactionPayload::Contract(payload) => payload,
            _ => unreachable!(),
        };
        let arm_execution = executor
            .apply_contract_payload(
                &mut state,
                &mut StateTransition::default(),
                &arm_tx,
                arm_payload,
                5,
                ProtocolRules::V1,
            )
            .unwrap();
        assert!(arm_execution.gas_used >= 25_000);
        assert_eq!(arm_execution.events[0].event_name, "ScheduledCallCreated");
        let schedule_id = state
            .scheduled_calls()
            .keys()
            .next()
            .unwrap()
            .unwrap()
            .clone();
        let pending = state.scheduled_calls().get(&schedule_id).unwrap().unwrap();
        assert_eq!(pending.caller, creator);
        assert_eq!(pending.creator_contract.as_ref(), Some(&creator));
        assert_eq!(pending.execute_at_height, 7);

        let (due, _) = executor
            .execute_due_scheduled_calls(
                &mut state,
                &mut StateTransition::default(),
                7,
                700,
                50_000_000,
                ProtocolRules::V1,
            )
            .unwrap();
        assert_eq!(due.len(), 1);
        assert!(due[0].success, "scheduled receipt: {:?}", due[0]);
        assert_eq!(
            state.contract_storage().get(&target, "result").unwrap(),
            Some(crate::state::ContractValue::int(9).unwrap())
        );

        let second_arm = call_tx('6');
        let second_payload = match &second_arm.payload {
            TransactionPayload::Contract(payload) => payload,
            _ => unreachable!(),
        };
        executor
            .apply_contract_payload(
                &mut state,
                &mut StateTransition::default(),
                &second_arm,
                second_payload,
                8,
                ProtocolRules::V1,
            )
            .unwrap();
        let cancel_id = state
            .scheduled_calls()
            .keys()
            .next()
            .unwrap()
            .unwrap()
            .clone();
        let mut creator_record = state.contracts().get(&creator).unwrap().unwrap();
        creator_record.code = format!(": main \"{cancel_id}\" cancel-schedule! ;").into();
        state
            .test_contracts_mut()
            .insert(creator.clone(), creator_record)
            .unwrap();
        let cancel_tx = call_tx('7');
        let cancel_payload = match &cancel_tx.payload {
            TransactionPayload::Contract(payload) => payload,
            _ => unreachable!(),
        };
        let cancellation = executor
            .apply_contract_payload(
                &mut state,
                &mut StateTransition::default(),
                &cancel_tx,
                cancel_payload,
                9,
                ProtocolRules::V1,
            )
            .unwrap();
        assert!(state.scheduled_calls().is_empty().unwrap());
        assert_eq!(
            cancellation.events.last().unwrap().event_name,
            "ScheduledCallCancelled"
        );
    }

    #[test]
    fn scheduled_call_replay_matches_locally_built_blocks() {
        let caller = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let contract = Address::parse("0x2222222222222222222222222222222222222222").unwrap();
        let validator = Address::parse("0x3333333333333333333333333333333333333333").unwrap();
        let chain_id = ChainId::parse("scheduled-replay").unwrap();
        let executor = TransactionExecutor::new(NonEmptySignatureVerifier);
        let mut initial = ChainState::new(ProtocolParams::default()).unwrap();
        let genesis = executor
            .apply_genesis_allocations(
                &mut initial,
                &chain_id,
                vec![
                    TxOutput {
                        address: caller.clone(),
                        amount_satoshis: Amount::from_satoshis(1_000_000_000),
                    },
                    TxOutput {
                        address: validator.clone(),
                        amount_satoshis: Amount::from_satoshis(1_000_000_000),
                    },
                ],
                1_000,
                &validator,
                &BTreeMap::new(),
            )
            .unwrap();
        let genesis_tx_id = genesis.transactions[0].id.clone();
        initial
            .test_contracts_mut()
            .insert(
                contract.clone(),
                ContractRecord {
                    address: contract.clone(),
                    code: ": main msg-data@ \"value\" value@ \"result\" store-storage ;".into(),
                    deployed_tx_id: TransactionId::parse("4".repeat(64)).unwrap(),
                    upgrade_authority: None,
                },
            )
            .unwrap();
        let mut schedule = Transaction {
            id: TransactionId::parse("0".repeat(64)).unwrap(),
            chain_id: chain_id.clone(),
            tx_type: TransactionType::Contract,
            inputs: vec![TxInput {
                tx_id: genesis_tx_id,
                output_index: 0,
                address: caller,
                signature: "signed".to_owned(),
            }],
            outputs: Vec::new(),
            payload: TransactionPayload::Contract(ContractPayload::ScheduleCall {
                contract_address: contract.clone(),
                method: "set".to_owned(),
                data: serde_json::json!({ "value": 42 }),
                execute_at_height: 2,
            }),
            timestamp_ms: 11_000,
            expiry_height: None,
            gas_limit: Some(50_000),
        };
        schedule.id = TransactionId::parse(calculate_transaction_id(&schedule).unwrap()).unwrap();

        let (block_one, state_one, _) = executor
            .build_block(
                &initial,
                &genesis,
                &chain_id,
                &validator,
                11_000,
                vec![schedule],
            )
            .unwrap();
        let (replayed_one, _) = executor
            .validate_and_apply_block(&initial, &genesis, &block_one)
            .unwrap();
        let mut viewless_initial = initial.clone();
        viewless_initial.clear_derived_views();
        let (viewless_replayed_one, _) = executor
            .validate_and_apply_block(&viewless_initial, &genesis, &block_one)
            .unwrap();
        assert_eq!(viewless_replayed_one, replayed_one);
        assert_eq!(state_one, replayed_one);
        assert_eq!(
            state_one.state_hash().unwrap(),
            replayed_one.state_hash().unwrap()
        );
        assert_eq!(state_one.scheduled_calls().len().unwrap(), 1);

        let (block_two, state_two, local_receipt) = executor
            .build_block(
                &state_one,
                &block_one,
                &chain_id,
                &validator,
                21_000,
                Vec::new(),
            )
            .unwrap();
        let (replayed_two, replayed_receipt) = executor
            .validate_and_apply_block(&replayed_one, &block_one, &block_two)
            .unwrap();
        let mut viewless_replayed_one = replayed_one.clone();
        viewless_replayed_one.clear_derived_views();
        let (viewless_replayed_two, viewless_receipt) = executor
            .validate_and_apply_block(&viewless_replayed_one, &block_one, &block_two)
            .unwrap();
        assert_eq!(viewless_replayed_two, replayed_two);
        assert_eq!(viewless_receipt, replayed_receipt);
        assert_eq!(state_two, replayed_two);
        assert_eq!(
            state_two.state_hash().unwrap(),
            replayed_two.state_hash().unwrap()
        );
        assert_eq!(local_receipt, replayed_receipt);
        assert!(state_two.scheduled_calls().is_empty().unwrap());
        assert_eq!(local_receipt.receipts.len(), 2);
        assert!(local_receipt.receipts[1].success);
        assert_eq!(
            state_two
                .contract_storage()
                .get(&contract, "result")
                .unwrap(),
            Some(crate::state::ContractValue::int(42).unwrap())
        );
    }

    #[test]
    fn device_capability_enforces_scope_sequence_rate_and_sponsor_outputs() {
        let owner = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let delegate = Address::parse("0x2222222222222222222222222222222222222222").unwrap();
        let contract = Address::parse("0x3333333333333333333333333333333333333333").unwrap();
        let capability_id = TransactionId::parse("4".repeat(64)).unwrap();
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        state
            .test_device_capabilities_mut()
            .insert(
                capability_id.clone(),
                DeviceCapability {
                    capability_id: capability_id.clone(),
                    owner: owner.clone(),
                    delegate: delegate.clone(),
                    contract_address: contract.clone(),
                    methods: vec!["FILE".to_owned(), "submitEnvironment".to_owned()],
                    expires_at_height: 50,
                    max_gas_per_call: 100_000,
                    max_calls_per_block: 1,
                    delegate_as_actor: true,
                    fee_balance_satoshis: Amount::from_satoshis(1_000_000),
                    storage_remaining_bytes: 100,
                    next_sequence: 0,
                    last_used_height: None,
                    calls_at_last_height: 0,
                    revoked: false,
                },
            )
            .unwrap();
        let mut tx = Transaction {
            id: TransactionId::parse("5".repeat(64)).unwrap(),
            chain_id: ChainId::parse("capability-test").unwrap(),
            tx_type: TransactionType::Contract,
            inputs: vec![],
            outputs: vec![],
            payload: TransactionPayload::Contract(ContractPayload::Call {
                contract_address: contract,
                method: "submitEnvironment".to_owned(),
                data: serde_json::json!({ "temperature": 22 }),
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: Some(crate::transaction::CapabilityAuthorization {
                    capability_id: capability_id.clone(),
                    sequence: 0,
                    signature: "delegate-signature".to_owned(),
                }),
            }),
            timestamp_ms: 1,
            expiry_height: None,
            gas_limit: Some(100_000),
        };

        assert_eq!(
            validate_capability_authorization(&state, &tx, 10).unwrap(),
            Some(delegate.clone())
        );
        let mut reserved_method = tx.clone();
        if let TransactionPayload::Contract(ContractPayload::Call { method, .. }) =
            &mut reserved_method.payload
        {
            *method = "FILE".to_owned();
        }
        assert!(validate_capability_authorization(&state, &reserved_method, 10).is_err());
        let mut file_tx = tx.clone();
        file_tx.tx_type = TransactionType::File;
        file_tx.gas_limit = None;
        file_tx.payload = TransactionPayload::File(crate::transaction::FilePayload {
            cid: crate::unixfs::describe_bytes(b"abc").unwrap().cid,
            size: 3,
            storage: "helia".to_owned(),
            filename: None,
            mime_type: None,
            authorization: tx.capability_authorization().cloned(),
        });
        assert_eq!(
            validate_capability_authorization(&state, &file_tx, 10).unwrap(),
            Some(delegate)
        );
        consume_capability_authorization(
            &mut state,
            &mut StateTransition::default(),
            &tx,
            10,
            Amount::from_satoshis(1),
        )
        .unwrap();
        assert!(validate_capability_authorization(&state, &tx, 10).is_err());

        if let TransactionPayload::Contract(ContractPayload::Call {
            authorization: Some(authorization),
            ..
        }) = &mut tx.payload
        {
            authorization.sequence = 1;
        }
        assert!(validate_capability_authorization(&state, &tx, 10).is_err());
        assert!(validate_capability_authorization(&state, &tx, 11).is_ok());

        tx.outputs.push(TxOutput {
            address: Address::parse("0x9999999999999999999999999999999999999999").unwrap(),
            amount_satoshis: Amount::from_satoshis(1),
        });
        assert!(validate_capability_authorization(&state, &tx, 11).is_err());
    }

    #[test]
    fn capability_contract_call_refunds_unused_gas_to_fee_vault() {
        let owner = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let delegate = Address::parse("0x2222222222222222222222222222222222222222").unwrap();
        let contract = Address::parse("0x3333333333333333333333333333333333333333").unwrap();
        let capability_id = TransactionId::parse("5".repeat(64)).unwrap();
        let chain_id = ChainId::parse("capability-refund-test").unwrap();
        let initial_fee_balance = Amount::from_satoshis(1_000_000);
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        state
            .test_contracts_mut()
            .insert(
                contract.clone(),
                ContractRecord {
                    address: contract.clone(),
                    code: ": main true ;".into(),
                    deployed_tx_id: TransactionId::parse("6".repeat(64)).unwrap(),
                    upgrade_authority: None,
                },
            )
            .unwrap();
        state
            .test_device_capabilities_mut()
            .insert(
                capability_id.clone(),
                DeviceCapability {
                    capability_id: capability_id.clone(),
                    owner,
                    delegate,
                    contract_address: contract.clone(),
                    methods: vec!["ping".to_owned()],
                    expires_at_height: 50,
                    max_gas_per_call: 100_000,
                    max_calls_per_block: 1,
                    delegate_as_actor: true,
                    fee_balance_satoshis: initial_fee_balance,
                    storage_remaining_bytes: 0,
                    next_sequence: 0,
                    last_used_height: None,
                    calls_at_last_height: 0,
                    revoked: false,
                },
            )
            .unwrap();
        let mut tx = Transaction {
            id: TransactionId::parse("0".repeat(64)).unwrap(),
            chain_id: chain_id.clone(),
            tx_type: TransactionType::Contract,
            inputs: Vec::new(),
            outputs: Vec::new(),
            payload: TransactionPayload::Contract(ContractPayload::Call {
                contract_address: contract,
                method: "ping".to_owned(),
                data: serde_json::json!({}),
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: Some(crate::transaction::CapabilityAuthorization {
                    capability_id: capability_id.clone(),
                    sequence: 0,
                    signature: "delegate-signature".to_owned(),
                }),
            }),
            timestamp_ms: 1,
            expiry_height: None,
            gas_limit: Some(100_000),
        };
        tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
        let maximum_fee = consensus::calculate_required_fee(&tx, state.protocol_params()).unwrap();

        let receipt = TransactionExecutor::new(NonEmptySignatureVerifier)
            .apply_non_coinbase(
                &mut state,
                &mut StateTransition::default(),
                &tx,
                10,
                &chain_id,
                ProtocolRules::V1,
            )
            .unwrap();

        assert!(receipt.success, "capability receipt: {receipt:?}");
        assert!(receipt.gas_used < tx.gas_limit.unwrap());
        assert_eq!(
            receipt.gas_refund,
            consensus::calculate_gas_refund(
                tx.gas_limit.unwrap(),
                receipt.gas_used,
                state.protocol_params(),
            )
            .unwrap()
        );
        assert_eq!(
            receipt.fee_charged,
            maximum_fee.checked_sub(receipt.gas_refund).unwrap()
        );
        let capability = &state
            .device_capabilities()
            .get(&capability_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            capability.fee_balance_satoshis,
            initial_fee_balance
                .checked_sub(receipt.fee_charged)
                .unwrap()
        );
        assert_eq!(capability.next_sequence, 1);
    }

    #[test]
    fn capability_top_up_preserves_scope_and_increases_fee_balance() {
        let owner = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let delegate = Address::parse("0x2222222222222222222222222222222222222222").unwrap();
        let contract = Address::parse("0x3333333333333333333333333333333333333333").unwrap();
        let capability_id = TransactionId::parse("4".repeat(64)).unwrap();
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        state
            .test_device_capabilities_mut()
            .insert(
                capability_id.clone(),
                DeviceCapability {
                    capability_id: capability_id.clone(),
                    owner: owner.clone(),
                    delegate: delegate.clone(),
                    contract_address: contract,
                    methods: vec!["sendMessage".to_owned()],
                    expires_at_height: 50,
                    max_gas_per_call: 100_000,
                    max_calls_per_block: 1,
                    delegate_as_actor: true,
                    fee_balance_satoshis: Amount::from_satoshis(100),
                    storage_remaining_bytes: 1_024,
                    next_sequence: 7,
                    last_used_height: Some(9),
                    calls_at_last_height: 1,
                    revoked: false,
                },
            )
            .unwrap();
        let payload = ContractPayload::TopUpCapability {
            capability_id: capability_id.clone(),
            amount_satoshis: Amount::from_satoshis(250),
        };
        let tx = Transaction {
            id: TransactionId::parse("5".repeat(64)).unwrap(),
            chain_id: ChainId::parse("capability-test").unwrap(),
            tx_type: TransactionType::Contract,
            inputs: vec![TxInput {
                tx_id: TransactionId::parse("6".repeat(64)).unwrap(),
                output_index: 0,
                address: owner,
                signature: "owner-signature".to_owned(),
            }],
            outputs: vec![],
            payload: TransactionPayload::Contract(payload.clone()),
            timestamp_ms: 1,
            expiry_height: None,
            gas_limit: Some(100_000),
        };
        let execution = TransactionExecutor::new(NonEmptySignatureVerifier)
            .apply_contract_payload(
                &mut state,
                &mut StateTransition::default(),
                &tx,
                &payload,
                10,
                ProtocolRules::V1,
            )
            .unwrap();
        let capability = &state
            .device_capabilities()
            .get(&capability_id)
            .unwrap()
            .unwrap();
        assert_eq!(capability.fee_balance_satoshis.as_u128(), 350);
        assert_eq!(capability.next_sequence, 7);
        assert_eq!(capability.storage_remaining_bytes, 1_024);
        assert_eq!(execution.events[0].event_name, "DeviceCapabilityToppedUp");
    }
}
