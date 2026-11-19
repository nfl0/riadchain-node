use crate::block::{Block, BlockHeader, SuccessionProof};
use crate::canonical::verify_transaction_id;
use crate::crypto::BlockSigner;
use crate::error::{NodeError, Result};
use crate::executor::{BlockBuildOptions, BlockReceipt, SignatureVerifier, TransactionExecutor};
use crate::mempool::Mempool;
use crate::protocol::ProtocolParams;
use crate::state::{ChainState, ContractValue, Utxo, UtxoKey};
use crate::transaction::{Transaction, TransactionType, TxOutput};
use crate::transition::BlockTransition;
use crate::types::{Address, Amount, BlockHash, ChainId, Height, TransactionId};
use crate::vm::{VmContext, VmExecution};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

const MAX_EQUIVOCATION_EVIDENCE: usize = 32;

/// Default number of recent blocks retained by in-memory node adapters.
pub const DEFAULT_MAX_IN_MEMORY_BLOCKS: usize = 256;
/// Default serialized-byte budget for recent in-memory blocks and receipts.
pub const DEFAULT_MAX_IN_MEMORY_HISTORY_BYTES: usize = 256 * 1024 * 1024;

#[derive(Clone)]
struct RecentBlock {
    block: Block,
    serialized_bytes: usize,
}

impl RecentBlock {
    fn new(block: Block, receipt: Option<&BlockReceipt>) -> Self {
        let serialized_bytes = crate::json_size::serialized_len(&block)
            .unwrap_or(usize::MAX)
            .saturating_add(receipt.map_or(0, |value| {
                crate::json_size::serialized_len(value).unwrap_or(usize::MAX)
            }));
        Self {
            block,
            serialized_bytes,
        }
    }
}

/// Authenticated evidence that a signed block conflicts with canonical history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EquivocationEvidence {
    /// Conflicting block height.
    pub height: Height,
    /// Shared parent hash.
    pub parent_hash: BlockHash,
    /// Owner whose authorized signer produced the conflicting block.
    pub validator_address: Address,
    /// Already accepted canonical hash.
    pub canonical_hash: BlockHash,
    /// Newly observed conflicting hash.
    pub conflicting_hash: BlockHash,
}

/// Local clock and chain-freshness assessment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalTipHealth {
    /// Receiver wall-clock time used for this assessment.
    pub now_ms: u64,
    /// Timestamp carried by the canonical tip.
    pub tip_timestamp_ms: u64,
    /// Receiver time when this process last observed the canonical tip change.
    pub tip_observed_at_ms: u64,
    /// Time since this process last observed a canonical tip change.
    pub tip_age_ms: u64,
    /// Governed freshness window for the current tip.
    pub freshness_window_ms: u64,
    /// Whether the tip is within the accepted future clock allowance.
    pub clock_sane: bool,
    /// Whether the tip is recent enough for local readiness.
    pub tip_fresh: bool,
    /// Whether authenticated equivocation has halted this node facade.
    pub fork_alarm: bool,
    /// Whether local clock/fork checks consider the node ready.
    pub ready: bool,
}

/// Genesis configuration for a new Rust node chain.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisConfig {
    /// Chain id.
    pub chain_id: ChainId,
    /// Initial validator.
    pub initial_validator: Address,
    /// Protocol params.
    pub protocol_params: ProtocolParams,
    /// Initial allocations.
    pub allocations: Vec<TxOutput>,
    /// Initial account-owned operational block signers, committed by signed genesis.
    #[serde(default)]
    pub production_signers: BTreeMap<Address, Address>,
    /// Genesis timestamp.
    pub timestamp_ms: u64,
}

/// In-process node facade over chain state, blocks, mempool, and executor.
#[derive(Clone)]
pub struct RiadNode<V> {
    chain_id: ChainId,
    validator: Address,
    state: ChainState,
    block_base_height: Height,
    blocks: VecDeque<RecentBlock>,
    history_bytes: usize,
    // Replay-derived pre-block authorizations for retained equivocation evidence.
    production_signers_by_height: BTreeMap<Height, Address>,
    receipts_by_tx: BTreeMap<TransactionId, (Height, usize)>,
    block_receipts: BTreeMap<Height, BlockReceipt>,
    equivocation_evidence: VecDeque<EquivocationEvidence>,
    fork_alarm: Option<EquivocationEvidence>,
    tip_observed_at_ms: u64,
    mempool: Mempool,
    executor: TransactionExecutor<V>,
}

impl<V: SignatureVerifier> RiadNode<V> {
    /// Create a node from genesis config.
    pub fn from_genesis(config: GenesisConfig, verifier: V) -> Result<Self> {
        Self::from_genesis_with_protocol_schedule(config, verifier, Default::default())
    }

    /// Initialize a node with the activation schedule agreed outside the chain.
    pub fn from_genesis_with_protocol_schedule(
        config: GenesisConfig,
        verifier: V,
        schedule: crate::protocol_version::ProtocolUpgradeSchedule,
    ) -> Result<Self> {
        schedule.validate()?;
        if config.allocations.len() as u64 > crate::protocol::MAX_OUTPUTS {
            return Err(NodeError::invalid(
                "allocations",
                "genesis cannot contain more than 4096 outputs",
            ));
        }
        if config.initial_validator.is_contract() {
            return Err(NodeError::invalid(
                "initial_validator",
                "must be an account address",
            ));
        }
        let mut state = ChainState::new(config.protocol_params)?;
        let mut executor = TransactionExecutor::with_protocol_schedule(verifier, schedule)?;
        let genesis = executor.apply_genesis_allocations(
            &mut state,
            &config.chain_id,
            config.allocations,
            config.timestamp_ms,
            &config.initial_validator,
            &config.production_signers,
        )?;
        if !crate::consensus::production_eligible(
            &state,
            &config.initial_validator,
            state.protocol_params().min_stake_satoshis,
        )? {
            return Err(NodeError::invalid(
                "allocations",
                "initial producer must hold the minimum confirmed balance",
            ));
        }
        executor.bind_chain_context(config.chain_id.clone(), genesis.hash.clone());
        let genesis = RecentBlock::new(genesis, None);
        let history_bytes = genesis.serialized_bytes;
        Ok(Self {
            chain_id: config.chain_id,
            validator: config.initial_validator,
            state,
            block_base_height: 0,
            blocks: VecDeque::from([genesis]),
            history_bytes,
            production_signers_by_height: BTreeMap::new(),
            receipts_by_tx: BTreeMap::new(),
            block_receipts: BTreeMap::new(),
            equivocation_evidence: VecDeque::new(),
            fork_alarm: None,
            tip_observed_at_ms: unix_time_ms(),
            mempool: Mempool::new(),
            executor,
        })
    }

    /// Return current state.
    pub fn state(&self) -> &ChainState {
        &self.state
    }

    /// Operator-agreed consensus activation schedule used for replay and production.
    pub fn protocol_schedule(&self) -> &crate::protocol_version::ProtocolUpgradeSchedule {
        self.executor.protocol_schedule()
    }

    /// Return the active chain id.
    pub fn chain_id(&self) -> &ChainId {
        &self.chain_id
    }

    /// Return the locally configured validator address.
    pub fn validator_address(&self) -> &Address {
        &self.validator
    }

    /// Return the canonical tip.
    pub fn tip(&self) -> &Block {
        &self
            .blocks
            .back()
            .expect("node always has a genesis block after construction")
            .block
    }

    /// Assess local tip freshness and fork safety using the current wall clock.
    pub fn local_tip_health(&self) -> LocalTipHealth {
        self.local_tip_health_at(unix_time_ms())
    }

    /// Assess local tip freshness and fork safety at an explicit wall-clock time.
    pub fn local_tip_health_at(&self, now_ms: u64) -> LocalTipHealth {
        let tip_timestamp_ms = self.tip().timestamp_ms;
        let maximum_future = now_ms.saturating_add(crate::consensus::MAX_FUTURE_BLOCK_DRIFT_MS);
        let clock_sane = tip_timestamp_ms <= maximum_future;
        let freshness_window_ms =
            crate::consensus::local_tip_freshness_window_ms(self.state.protocol_params());
        let tip_age_ms = now_ms.saturating_sub(self.tip_observed_at_ms);
        let tip_fresh = clock_sane && tip_age_ms <= freshness_window_ms;
        let fork_alarm = self.fork_alarm.is_some();
        LocalTipHealth {
            now_ms,
            tip_timestamp_ms,
            tip_observed_at_ms: self.tip_observed_at_ms,
            tip_age_ms,
            freshness_window_ms,
            clock_sane,
            tip_fresh,
            fork_alarm,
            ready: clock_sane && tip_fresh && !fork_alarm,
        }
    }

    /// Return bounded authenticated equivocation evidence observed by this node.
    pub fn equivocation_evidence(&self) -> &VecDeque<EquivocationEvidence> {
        &self.equivocation_evidence
    }

    /// Return the fail-stop equivocation alarm, when one has been raised.
    pub fn fork_alarm(&self) -> Option<&EquivocationEvidence> {
        self.fork_alarm.as_ref()
    }

    /// Return a block by height.
    pub fn block_by_height(&self, height: Height) -> Option<&Block> {
        let offset = height.checked_sub(self.block_base_height)?;
        self.blocks.get(offset as usize).map(|cached| &cached.block)
    }

    /// Oldest canonical height retained by this in-memory facade.
    pub fn oldest_retained_height(&self) -> Height {
        self.block_base_height
    }

    /// Return a block by hash.
    pub fn block_by_hash(&self, hash: &BlockHash) -> Option<&Block> {
        self.blocks
            .iter()
            .find(|cached| &cached.block.hash == hash)
            .map(|cached| &cached.block)
    }

    /// Return block headers, ordered descending when `order_desc` is true.
    pub fn block_headers(&self, limit: usize, offset: usize, order_desc: bool) -> Vec<BlockHeader> {
        let mut headers = self
            .blocks
            .iter()
            .map(|cached| cached.block.header())
            .collect::<Vec<BlockHeader>>();
        if order_desc {
            headers.reverse();
        }
        headers.into_iter().skip(offset).take(limit).collect()
    }

    /// Submit a transaction to the mempool.
    pub fn submit_transaction(&mut self, tx: Transaction) -> Result<TransactionId> {
        self.ensure_consensus_operational()?;
        verify_transaction_id(&tx)?;
        if tx.chain_id != self.chain_id {
            return Err(NodeError::Mempool(
                "transaction chain id mismatch".to_owned(),
            ));
        }
        self.executor.validate_for_mempool(
            &self.state,
            &tx,
            self.tip().index.saturating_add(1),
            &self.chain_id,
        )?;
        let max_count = usize::try_from(
            self.state
                .protocol_params()
                .max_transactions_per_block
                .saturating_mul(4),
        )
        .unwrap_or(usize::MAX);
        let max_bytes = self
            .state
            .protocol_params()
            .max_block_bytes
            .saturating_mul(4);
        let tx_id = tx.id.clone();
        self.mempool
            .insert(tx, unix_time_ms(), max_count, max_bytes)?;
        Ok(tx_id)
    }

    /// Return pending transactions.
    pub fn pending_transactions(&self) -> Vec<Transaction> {
        self.mempool.pending()
    }

    /// Borrow pending transactions in deterministic client-time order.
    pub(crate) fn pending_transaction_refs(&self) -> Vec<&Transaction> {
        self.mempool.pending_refs()
    }

    /// Borrow distinct matching pending transactions in deterministic client-time order.
    pub(crate) fn pending_transaction_refs_by_ids(
        &self,
        tx_ids: &[TransactionId],
    ) -> Vec<&Transaction> {
        self.mempool.pending_refs_by_ids(tx_ids)
    }

    /// Return a bounded pending-transaction page and the total count.
    pub fn pending_transactions_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> (Vec<Transaction>, usize) {
        self.mempool.pending_page(offset, limit)
    }

    /// Return a bounded transaction-id ordered mempool page and the total count.
    pub fn pending_transactions_page_by_id(
        &self,
        offset: usize,
        limit: usize,
    ) -> (Vec<Transaction>, usize) {
        self.mempool.pending_page_by_id(offset, limit)
    }

    /// Return pending transactions by id.
    pub fn pending_transactions_by_ids(&self, tx_ids: &[TransactionId]) -> Vec<Transaction> {
        self.pending_transaction_refs_by_ids(tx_ids)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Return pending ids.
    pub fn pending_ids(&self) -> Vec<TransactionId> {
        self.mempool.pending_ids()
    }

    /// Return the pending transaction count without allocating a list of ids.
    pub fn pending_count(&self) -> usize {
        self.mempool.len()
    }

    /// Return a bounded pending-id page and the total count.
    pub fn pending_ids_page(&self, offset: usize, limit: usize) -> (Vec<TransactionId>, usize) {
        self.mempool.pending_ids_page(offset, limit)
    }

    /// Select a deterministic, protocol-bounded block candidate from the mempool.
    ///
    /// The predicate lets durable adapters exclude transactions whose external
    /// prerequisites (such as staged FILE bytes) are not currently available.
    pub fn select_pending_transactions<F>(&self, mut is_mineable: F) -> Result<Vec<Transaction>>
    where
        F: FnMut(&Transaction) -> Result<bool>,
    {
        let next_height = self.tip().index.saturating_add(1);
        let (mut selected_gas, block_gas_limit) = self
            .executor
            .next_block_gas_allocation(&self.state, next_height)?;
        let params = self.state.protocol_params();
        let max_transactions = usize::try_from(params.max_transactions_per_block.saturating_sub(1))
            .unwrap_or(usize::MAX);
        let byte_budget = params.max_block_bytes.saturating_sub(64 * 1024);
        let mut selected_bytes = 0u64;
        let mut selected = Vec::new();
        for (tx, tx_bytes) in self.mempool.pending_refs_with_sizes() {
            if selected.len() >= max_transactions {
                break;
            }
            // Reuse admission validation against the policy effective in this
            // candidate block. Previously admitted transactions remain available
            // under their original IDs, but cannot stall parameter activation.
            match self
                .executor
                .validate_for_mempool(&self.state, tx, next_height, &self.chain_id)
            {
                Ok(()) => {}
                Err(
                    NodeError::Invalid { .. } | NodeError::Consensus(_) | NodeError::Mempool(_),
                ) => continue,
                Err(error) => return Err(error),
            }
            if !is_mineable(tx)? {
                continue;
            }
            let gas_budget = if tx.tx_type == TransactionType::Contract {
                tx.gas_limit.ok_or_else(|| {
                    NodeError::consensus("CONTRACT transaction requires gas limit")
                })?
            } else {
                0
            };
            let Some(next_bytes) = selected_bytes.checked_add(tx_bytes) else {
                continue;
            };
            let Some(next_gas) = selected_gas.checked_add(gas_budget) else {
                continue;
            };
            if next_bytes > byte_budget || next_gas > block_gas_limit {
                continue;
            }
            selected_bytes = next_bytes;
            selected_gas = next_gas;
            selected.push(tx.clone());
        }
        Ok(selected)
    }

    /// Evict expired mempool entries using governed age and height limits.
    pub fn prune_mempool(&mut self, now_ms: u64) {
        let next_height = self.tip().index.saturating_add(1);
        let max_age = self.state.protocol_params().mempool_max_age_ms;
        self.mempool.evict_expired(now_ms, max_age, next_height);
    }

    /// Produce a block from pending transactions.
    pub fn produce_block(&mut self, timestamp_ms: u64) -> Result<BlockReceipt> {
        self.ensure_consensus_operational()?;
        let txs = self.pending_for_next_block()?;
        let previous = &self.blocks.back().expect("retained tip is present").block;
        let (block, transition, receipt) = self.executor.build_block_transition_with_options(
            &mut self.state,
            previous,
            &self.chain_id,
            &self.validator,
            timestamp_ms,
            txs,
            BlockBuildOptions::default(),
        )?;
        let params = self.state.protocol_params();
        crate::consensus::validate_block_shell(previous, &block, params)?;
        crate::consensus::validate_validator_succession(&self.state, previous, &block, params)?;
        crate::consensus::validate_block_limits(&block, params)?;
        self.commit_applied_block(block, transition, receipt.clone())?;
        Ok(receipt)
    }

    /// Produce a signed block from pending transactions.
    pub fn produce_signed_block<S: BlockSigner>(
        &mut self,
        timestamp_ms: u64,
        signer: &S,
        is_succession: bool,
        succession_proof: Option<SuccessionProof>,
    ) -> Result<BlockReceipt> {
        let (block, transition, receipt) =
            self.build_signed_block(timestamp_ms, signer, is_succession, succession_proof)?;
        self.commit_applied_block(block, transition, receipt.clone())?;
        Ok(receipt)
    }

    /// Produce a signed block from an explicit deterministic transaction set.
    pub fn produce_signed_block_from_transactions<S: BlockSigner>(
        &mut self,
        timestamp_ms: u64,
        signer: &S,
        is_succession: bool,
        succession_proof: Option<SuccessionProof>,
        transactions: Vec<Transaction>,
    ) -> Result<BlockReceipt> {
        let (block, transition, receipt) = self.build_signed_block_from_transactions(
            timestamp_ms,
            signer,
            is_succession,
            succession_proof,
            transactions,
        )?;
        self.commit_applied_block(block, transition, receipt.clone())?;
        Ok(receipt)
    }

    /// Accept a block from a peer.
    pub fn accept_block(&mut self, block: Block) -> Result<BlockReceipt> {
        if block.index <= self.tip().index {
            return self.handle_known_height_block(block);
        }
        let (transition, receipt) = self.validate_next_block(&block)?;
        self.commit_applied_block(block, transition, receipt.clone())?;
        Ok(receipt)
    }

    /// Return active UTXOs for an address.
    pub fn utxos(&self, address: &Address) -> Result<Vec<Utxo>> {
        self.state.utxos_for_address(address)
    }

    /// Return a bounded UTXO page for the isolated browser adapter.
    pub fn utxos_page(
        &self,
        address: &Address,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<Utxo>, usize)> {
        self.state.utxos_page_for_address(address, offset, limit)
    }

    /// Return a stable UTXO page starting strictly after an outpoint.
    pub fn utxos_page_after(
        &self,
        address: &Address,
        after: Option<&UtxoKey>,
        limit: usize,
    ) -> Result<(Vec<Utxo>, bool)> {
        self.state.utxos_page_after_address(address, after, limit)
    }

    /// Return balance for an address.
    pub fn balance(&self, address: &Address) -> Result<Amount> {
        self.state.balance_of(address)
    }

    /// Return unclaimed native validator rewards.
    pub fn validator_reward_balance(&self, address: &Address) -> Result<Amount> {
        self.state.validator_reward_balance(address)
    }

    /// Return a confirmed or pending transaction by id.
    pub fn transaction(&self, tx_id: &TransactionId) -> Option<TransactionContext> {
        for cached in &self.blocks {
            let block = &cached.block;
            if let Some(tx) = block.transactions.iter().find(|tx| &tx.id == tx_id) {
                return Some(TransactionContext {
                    transaction: tx.clone(),
                    block_index: Some(block.index),
                    block_hash: Some(block.hash.clone()),
                    status: TransactionStatus::Confirmed,
                });
            }
        }
        self.mempool
            .pending()
            .into_iter()
            .find(|tx| &tx.id == tx_id)
            .map(|transaction| TransactionContext {
                transaction,
                block_index: None,
                block_hash: None,
                status: TransactionStatus::Pending,
            })
    }

    /// Return a transaction receipt.
    pub fn receipt(&self, tx_id: &TransactionId) -> Option<&crate::executor::ExecutionReceipt> {
        let (height, index) = self.receipts_by_tx.get(tx_id)?;
        self.block_receipts.get(height)?.receipts.get(*index)
    }

    /// Return block receipts.
    pub fn block_receipts(&self, height: Height) -> Option<&BlockReceipt> {
        self.block_receipts.get(&height)
    }

    /// Return all indexed contract events matching optional filters.
    pub fn contract_events(
        &self,
        contract_address: Option<&Address>,
        event_name: Option<&str>,
        tx_id: Option<&TransactionId>,
    ) -> Vec<crate::state::ContractEvent> {
        self.block_receipts
            .values()
            .flat_map(|block| block.receipts.iter())
            .flat_map(|receipt| receipt.events.iter())
            .filter(|event| {
                contract_address.is_none_or(|address| &event.contract_address == address)
                    && event_name.is_none_or(|name| event.event_name == name)
                    && tx_id.is_none_or(|id| &event.tx_id == id)
            })
            .cloned()
            .collect()
    }

    /// Return a file record by CID.
    pub fn file_by_cid(&self, cid: &str) -> Result<Option<crate::state::FileRecord>> {
        self.state.files().get(&cid.to_owned())
    }

    /// Validate deployable source under the next block's rules using the bounded cache.
    pub fn validate_contract(&self, source: &str) -> Result<()> {
        let height = self
            .tip()
            .index
            .checked_add(1)
            .ok_or_else(|| NodeError::consensus("block height overflow"))?;
        let rules = self.executor.rules_at(height)?;
        self.executor
            .vm(self.state.protocol_params().vm_limits.clone(), rules)
            .validate_contract(source)
    }

    /// Execute a read-only contract view without committing writes.
    pub fn call_contract_view(
        &self,
        contract_address: &Address,
        method: &str,
        data: serde_json::Value,
        sender: Option<Address>,
    ) -> Result<VmExecution> {
        let data = ContractValue::from_json(&data).map_err(NodeError::consensus)?;
        self.call_contract_view_value(contract_address, method, data, sender)
    }

    /// Execute typed view arguments without interpreting ordinary record keys.
    pub(crate) fn call_contract_view_value(
        &self,
        contract_address: &Address,
        method: &str,
        data: ContractValue,
        sender: Option<Address>,
    ) -> Result<VmExecution> {
        let contract = self
            .state
            .contracts()
            .get(contract_address)?
            .ok_or_else(|| NodeError::consensus("unknown contract"))?;
        let sender = sender.unwrap_or_else(|| contract_address.clone());
        let tx_id = TransactionId::parse("0".repeat(64))?;
        let rules = self.executor.rules_at(self.tip().index)?;
        let vm = self
            .executor
            .vm(self.state.protocol_params().vm_limits.clone(), rules);
        let native_balances = self.state.execution_native_balances()?;
        let context = VmContext {
            chain_context: self.executor.chain_context(),
            contract_address,
            sender: &sender,
            tx_id: &tx_id,
            method,
            // The typed execution entry supplies frame arguments directly.
            data: &serde_json::Value::Null,
            value: Amount::ZERO,
            storage: self.state.contract_storage(),
            token_state: self.state.tokens(),
            native_balances,
            contracts: self.state.contracts(),
            token_spend: None,
            block_index: self.tip().index,
            timestamp_ms: self.tip().timestamp_ms,
        };
        vm.execute_contract_value(&contract.code, &context, &data)
    }

    /// Capture only immutable execution tables and the exact canonical view context.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn capture_contract_read_snapshot(
        &self,
    ) -> Result<crate::read_snapshot::ContractReadSnapshot> {
        let chain_context = self.executor.chain_context().cloned().ok_or_else(|| {
            NodeError::Storage("authenticated chain context is unavailable".to_owned())
        })?;
        let tip = self.tip();
        let rules = self.executor.rules_at(tip.index)?;
        Ok(crate::read_snapshot::ContractReadSnapshot::new(
            self.state.contract_read_snapshot()?,
            self.executor
                .vm(self.state.protocol_params().vm_limits.clone(), rules),
            chain_context,
            tip.header(),
        ))
    }

    /// Execute one transaction against an isolated state clone.
    pub fn simulate_transaction(
        &self,
        tx: Transaction,
    ) -> Result<crate::executor::ExecutionReceipt> {
        let tx_id = tx.id.clone();
        // Simulation needs execution state and the current tip, not retained
        // history, receipt/event caches, or unrelated pending transactions.
        let tip = RecentBlock::new(self.tip().clone(), None);
        let mut sandbox = Self {
            chain_id: self.chain_id.clone(),
            validator: self.tip().validator_address.clone(),
            state: self.state.clone(),
            block_base_height: self.tip().index,
            history_bytes: tip.serialized_bytes,
            blocks: VecDeque::from([tip]),
            production_signers_by_height: BTreeMap::new(),
            receipts_by_tx: BTreeMap::new(),
            block_receipts: BTreeMap::new(),
            equivocation_evidence: VecDeque::new(),
            fork_alarm: self.fork_alarm.clone(),
            tip_observed_at_ms: self.tip_observed_at_ms,
            mempool: Mempool::new(),
            executor: self.executor.clone(),
        };
        sandbox.submit_transaction(tx)?;
        let timestamp = sandbox
            .tip()
            .timestamp_ms
            .saturating_add(sandbox.state.protocol_params().block_interval_ms);
        let receipt = sandbox.produce_block(timestamp)?;
        receipt
            .receipts
            .into_iter()
            .find(|receipt| receipt.tx_id == tx_id)
            .ok_or_else(|| NodeError::consensus("simulation receipt missing"))
    }

    fn index_receipt(&mut self, receipt: BlockReceipt) {
        for (index, tx_receipt) in receipt.receipts.iter().enumerate() {
            self.receipts_by_tx
                .insert(tx_receipt.tx_id.clone(), (receipt.block_index, index));
        }
        self.block_receipts.insert(receipt.block_index, receipt);
    }

    /// Bound serialized blocks and receipts, retaining the current and previous block.
    ///
    /// Durable adapters remain responsible for serving older blocks and receipts.
    pub fn prune_history(&mut self, max_blocks: usize, max_bytes: usize) {
        let max_blocks = max_blocks.max(2);
        while self.blocks.len() > 2
            && (self.blocks.len() > max_blocks || self.history_bytes > max_bytes)
        {
            let removed = self
                .blocks
                .pop_front()
                .expect("retained history is nonempty");
            self.history_bytes = self.history_bytes.saturating_sub(removed.serialized_bytes);
            self.production_signers_by_height
                .remove(&removed.block.index);
            if let Some(receipt) = self.block_receipts.remove(&removed.block.index) {
                for tx_receipt in receipt.receipts {
                    self.receipts_by_tx.remove(&tx_receipt.tx_id);
                }
            }
        }
        self.block_base_height = self.blocks.front().map_or(0, |cached| cached.block.index);
        // Release oversized deque storage after a large history reduction,
        // while retaining spare capacity for ordinary append/prune cycles.
        if self.blocks.capacity() > self.blocks.len().saturating_mul(4) {
            self.blocks.shrink_to(self.blocks.len().saturating_mul(2));
        }
    }

    fn ensure_consensus_operational(&self) -> Result<()> {
        if let Some(evidence) = &self.fork_alarm {
            return Err(NodeError::consensus(format!(
                "node halted after authenticated validator equivocation at height {}: canonical {}, conflicting {}",
                evidence.height, evidence.canonical_hash, evidence.conflicting_hash
            )));
        }
        Ok(())
    }

    fn handle_known_height_block(&mut self, block: Block) -> Result<BlockReceipt> {
        let existing = self
            .block_by_height(block.index)
            .cloned()
            .ok_or_else(|| NodeError::consensus("known block height is unavailable"))?;
        if existing.hash == block.hash {
            return self
                .block_receipts
                .get(&block.index)
                .cloned()
                .ok_or_else(|| NodeError::consensus("duplicate genesis block"));
        }

        self.observe_known_height_conflict(&existing, &block)?;
        Err(NodeError::consensus("unreachable conflict result"))
    }

    pub(crate) fn observe_known_height_conflict(
        &mut self,
        existing: &Block,
        block: &Block,
    ) -> Result<()> {
        self.record_known_height_conflict(existing, block, false)
    }

    fn record_known_height_conflict(
        &mut self,
        existing: &Block,
        block: &Block,
        fully_validated: bool,
    ) -> Result<()> {
        if existing.index != block.index || existing.hash == block.hash {
            return Err(NodeError::consensus(
                "fork evidence must contain distinct blocks at one height",
            ));
        }
        let same_parent = existing.previous_hash == block.previous_hash;
        let same_validator = existing.validator_address == block.validator_address;
        // Persistent adapters already validate against replayed pre-height state.
        // In-memory adapters retain the historical binding, so later revocation
        // cannot conceal an earlier operational signer's equivocation.
        let attested = fully_validated
            || (same_validator
                && (self.executor.verify_block_attestation(block).is_ok()
                    || self
                        .production_signers_by_height
                        .get(&block.index)
                        .is_some_and(|signer| {
                            self.executor
                                .verify_block_attestation_as(block, signer)
                                .is_ok()
                        })));
        let authenticated = block.chain_id == self.chain_id && same_parent && attested;
        if !authenticated {
            return Err(NodeError::consensus(format!(
                "incoming block conflicts with canonical height {}",
                block.index
            )));
        }

        let evidence = EquivocationEvidence {
            height: block.index,
            parent_hash: block.previous_hash.clone(),
            validator_address: block.validator_address.clone(),
            canonical_hash: existing.hash.clone(),
            conflicting_hash: block.hash.clone(),
        };
        if !self
            .equivocation_evidence
            .iter()
            .any(|known| known.conflicting_hash == evidence.conflicting_hash)
        {
            if self.equivocation_evidence.len() == MAX_EQUIVOCATION_EVIDENCE {
                self.equivocation_evidence.pop_front();
            }
            self.equivocation_evidence.push_back(evidence.clone());
        }
        self.fork_alarm.get_or_insert(evidence.clone());
        let kind = if same_validator {
            "validator equivocation"
        } else {
            "canonical succession fork"
        };
        Err(NodeError::consensus(format!(
            "authenticated {kind} at height {}: canonical {}, conflicting {}",
            evidence.height, evidence.canonical_hash, evidence.conflicting_hash
        )))
    }

    #[cfg(test)]
    pub(crate) fn enable_disk_state(&mut self, parent: Option<&std::path::Path>) -> Result<()> {
        self.state.enable_disk_state(parent)
    }

    #[cfg(test)]
    pub(crate) fn flush_disk_state(&mut self) -> Result<()> {
        self.state.flush_disk_state()
    }

    #[cfg(test)]
    pub(crate) fn replay_from_blocks_with_genesis<F>(
        config: GenesisConfig,
        verifier: V,
        schedule: crate::protocol_version::ProtocolUpgradeSchedule,
        blocks: Vec<Block>,
        prepare_genesis: F,
    ) -> Result<Self>
    where
        F: Fn(&mut Self) -> Result<()> + Copy,
    {
        let mut node = Self::from_genesis_with_protocol_schedule(config, verifier, schedule)?;
        prepare_genesis(&mut node)?;
        if blocks.is_empty() {
            return Ok(node);
        }
        let local_genesis = node.tip().clone();
        let stored_genesis = blocks
            .first()
            .ok_or_else(|| NodeError::Storage("missing genesis block".to_owned()))?;
        if local_genesis.hash != stored_genesis.hash || local_genesis != *stored_genesis {
            return Err(NodeError::Storage(
                "stored genesis does not match trusted genesis config".to_owned(),
            ));
        }
        for block in blocks.into_iter().skip(1) {
            node.accept_block(block)?;
        }
        Ok(node)
    }

    pub(crate) fn validate_next_block(
        &mut self,
        block: &Block,
    ) -> Result<(BlockTransition, BlockReceipt)> {
        self.ensure_consensus_operational()?;
        let previous = &self.blocks.back().expect("retained tip is present").block;
        self.executor
            .validate_block_transition(&mut self.state, previous, block)
    }

    pub(crate) fn build_signed_block<S: BlockSigner>(
        &mut self,
        timestamp_ms: u64,
        signer: &S,
        is_succession: bool,
        succession_proof: Option<SuccessionProof>,
    ) -> Result<(Block, BlockTransition, BlockReceipt)> {
        let txs = self.pending_for_next_block()?;
        self.build_signed_block_from_transactions(
            timestamp_ms,
            signer,
            is_succession,
            succession_proof,
            txs,
        )
    }

    pub(crate) fn build_signed_block_from_transactions<S: BlockSigner>(
        &mut self,
        timestamp_ms: u64,
        signer: &S,
        is_succession: bool,
        succession_proof: Option<SuccessionProof>,
        transactions: Vec<Transaction>,
    ) -> Result<(Block, BlockTransition, BlockReceipt)> {
        self.ensure_consensus_operational()?;
        let previous = &self.blocks.back().expect("retained tip is present").block;
        let options = BlockBuildOptions {
            validator_public_key: signer.public_key_hex().map(str::to_owned),
            is_succession,
            succession_proof,
        };
        let (mut block, transition, receipt) = self.executor.build_block_transition_with_options(
            &mut self.state,
            previous,
            &self.chain_id,
            signer.validator_address(),
            timestamp_ms,
            transactions,
            options,
        )?;
        block.validator_signature = signer.sign_block(&block)?;
        self.executor
            .validate_built_block(&self.state, previous, &block)?;
        Ok((block, transition, receipt))
    }

    fn pending_for_next_block(&self) -> Result<Vec<Transaction>> {
        self.select_pending_transactions(|_| Ok(true))
    }

    pub(crate) fn commit_applied_block(
        &mut self,
        block: Block,
        transition: BlockTransition,
        receipt: BlockReceipt,
    ) -> Result<()> {
        if transition.state_hash() != &block.state_hash {
            return Err(NodeError::consensus(
                "validated block transition commitment mismatch",
            ));
        }
        if let Some(signer) = self.state.production_signer(&block.validator_address)? {
            self.production_signers_by_height
                .insert(block.index, signer.clone());
        }
        transition.apply(&mut self.state);
        let spent_inputs = block
            .transactions
            .iter()
            .flat_map(|tx| tx.inputs.iter())
            .map(|input| (input.tx_id.clone(), input.output_index))
            .collect::<std::collections::BTreeSet<_>>();
        let consumed_capability_sequences = block
            .transactions
            .iter()
            .filter_map(|tx| {
                tx.capability_authorization().map(|authorization| {
                    (authorization.capability_id.clone(), authorization.sequence)
                })
            })
            .collect::<std::collections::BTreeSet<_>>();
        self.mempool
            .remove_conflicts(&spent_inputs, &consumed_capability_sequences);
        for tx in block.transactions.iter().skip(1) {
            self.mempool.remove(&tx.id);
        }
        let block = RecentBlock::new(block, Some(&receipt));
        self.history_bytes = self.history_bytes.saturating_add(block.serialized_bytes);
        self.blocks.push_back(block);
        self.index_receipt(receipt);
        self.tip_observed_at_ms = unix_time_ms();
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(target_arch = "wasm32")]
fn unix_time_ms() -> u64 {
    js_sys::Date::now() as u64
}

/// Transaction status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionStatus {
    /// In mempool.
    Pending,
    /// Confirmed in a block.
    Confirmed,
}

/// Transaction query context.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransactionContext {
    /// Transaction.
    pub transaction: Transaction,
    /// Block height when confirmed.
    pub block_index: Option<Height>,
    /// Block hash when confirmed.
    pub block_hash: Option<BlockHash>,
    /// Status.
    pub status: TransactionStatus,
}

#[cfg(test)]
mod memory_tests {
    use super::*;
    use crate::canonical::calculate_transaction_id;
    use crate::executor::NonEmptySignatureVerifier;
    use crate::transaction::{TransactionPayload, TxInput};

    fn address(index: u8) -> Address {
        Address::parse(format!("0x{index:040x}")).unwrap()
    }

    fn fixture() -> RiadNode<NonEmptySignatureVerifier> {
        let mut protocol_params = ProtocolParams::regtest();
        protocol_params.fee_schedule.byte_rate_satoshis = Amount::ZERO;
        RiadNode::from_genesis(
            GenesisConfig {
                chain_id: ChainId::parse("node-memory-test").unwrap(),
                initial_validator: address(1),
                protocol_params,
                allocations: vec![
                    TxOutput {
                        address: address(1),
                        amount_satoshis: Amount::from_satoshis(2_000_000_000),
                    },
                    TxOutput {
                        address: address(2),
                        amount_satoshis: Amount::from_satoshis(1_000_000),
                    },
                ],
                production_signers: BTreeMap::new(),
                timestamp_ms: 0,
            },
            NonEmptySignatureVerifier,
        )
        .unwrap()
    }

    fn transfer(node: &RiadNode<NonEmptySignatureVerifier>, recipient: u8) -> Transaction {
        let funding = node.utxos(&address(2)).unwrap().remove(0);
        let mut tx = Transaction {
            id: TransactionId::parse("00".repeat(32)).unwrap(),
            chain_id: node.chain_id().clone(),
            tx_type: TransactionType::Transfer,
            inputs: vec![TxInput {
                tx_id: funding.key.tx_id,
                output_index: funding.key.output_index,
                address: address(2),
                signature: "fixture-signature".to_owned(),
            }],
            outputs: vec![
                TxOutput {
                    address: address(recipient),
                    amount_satoshis: Amount::from_satoshis(500_000),
                },
                TxOutput {
                    address: address(2),
                    amount_satoshis: Amount::from_satoshis(400_000),
                },
            ],
            payload: TransactionPayload::Transfer,
            timestamp_ms: node.tip().timestamp_ms + 100,
            expiry_height: None,
            gas_limit: None,
        };
        tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
        tx
    }

    #[test]
    fn classical_address_namespace_rejects_post_quantum_accounts() {
        use crate::canonical::calculate_block_hash;
        use crate::crypto::{NodeIdentity, Secp256k1SignatureVerifier};

        let producer = NodeIdentity::from_private_key_hex(&"11".repeat(32)).unwrap();
        let foreign = Address::from_pq_account([2; 32]);
        let config = GenesisConfig {
            chain_id: ChainId::parse("classic-address-namespace-test").unwrap(),
            initial_validator: producer.address().clone(),
            protocol_params: ProtocolParams::regtest(),
            allocations: vec![TxOutput {
                address: producer.address().clone(),
                amount_satoshis: Amount::from_satoshis(2_000_000_000),
            }],
            production_signers: BTreeMap::new(),
            timestamp_ms: 0,
        };
        let mut wrong_allocation = config.clone();
        wrong_allocation.allocations[0].address = foreign.clone();
        assert!(matches!(
            RiadNode::from_genesis(wrong_allocation, Secp256k1SignatureVerifier),
            Err(NodeError::Consensus(message)) if message.contains("address namespace")
        ));
        let mut wrong_validator = config.clone();
        wrong_validator.initial_validator = foreign.clone();
        assert!(matches!(
            RiadNode::from_genesis(wrong_validator, Secp256k1SignatureVerifier),
            Err(NodeError::Consensus(message)) if message.contains("classical account")
        ));
        let mut wrong_signer = config.clone();
        wrong_signer
            .production_signers
            .insert(producer.address().clone(), foreign.clone());
        assert!(matches!(
            RiadNode::from_genesis(wrong_signer, Secp256k1SignatureVerifier),
            Err(NodeError::Consensus(message)) if message.contains("genesis production signers")
        ));

        let mut node = RiadNode::from_genesis(config, Secp256k1SignatureVerifier).unwrap();
        let funding = node.utxos(producer.address()).unwrap().remove(0);
        let signed_transfer = |recipient| {
            let mut tx = Transaction {
                id: TransactionId::from_bytes([0; 32]),
                chain_id: node.chain_id().clone(),
                tx_type: TransactionType::Transfer,
                inputs: vec![TxInput {
                    tx_id: funding.key.tx_id.clone(),
                    output_index: funding.key.output_index,
                    address: producer.address().clone(),
                    signature: String::new(),
                }],
                outputs: vec![TxOutput {
                    address: recipient,
                    amount_satoshis: funding
                        .amount
                        .checked_sub(Amount::from_satoshis(1_000_000))
                        .unwrap(),
                }],
                payload: TransactionPayload::Transfer,
                timestamp_ms: 100,
                expiry_height: None,
                gas_limit: None,
            };
            tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
            tx.inputs[0].signature = producer.sign_bytes(tx.id.to_string().as_bytes());
            tx
        };
        let classic_transfer = signed_transfer(address(3));
        let foreign_transfer = signed_transfer(foreign);
        assert!(matches!(
            node.submit_transaction(foreign_transfer.clone()),
            Err(NodeError::Consensus(message)) if message.contains("address namespace")
        ));
        assert!(matches!(
            node.simulate_transaction(foreign_transfer.clone()),
            Err(NodeError::Consensus(message)) if message.contains("address namespace")
        ));
        assert!(matches!(
            node.produce_signed_block_from_transactions(100, &producer, false, None, vec![foreign_transfer.clone()]),
            Err(NodeError::Consensus(message)) if message.contains("address namespace")
        ));
        let (mut proposed, _, _) = node
            .build_signed_block_from_transactions(
                100,
                &producer,
                false,
                None,
                vec![classic_transfer],
            )
            .unwrap();
        let valid = proposed.clone();
        proposed.transactions[1] = foreign_transfer;
        proposed.hash = BlockHash::parse(calculate_block_hash(&proposed).unwrap()).unwrap();
        proposed.validator_signature = producer.sign_block(&proposed).unwrap();
        assert!(matches!(
            node.accept_block(proposed),
            Err(NodeError::Consensus(message)) if message.contains("address namespace")
        ));
        node.accept_block(valid).unwrap();
    }

    #[test]
    fn recent_receipts_share_bodies_and_prune_with_blocks() {
        let mut node = fixture();
        let transfer = transfer(&node, 3);
        let transfer_id = transfer.id.clone();
        node.submit_transaction(transfer).unwrap();
        for height in 1..=12 {
            node.produce_block(height * 100).unwrap();
        }
        let first_receipt = node.block_receipts(1).unwrap();
        assert!(std::ptr::eq(
            node.receipt(&transfer_id).unwrap(),
            &first_receipt.receipts[1],
        ));
        node.prune_history(5, usize::MAX);
        assert!(node.receipt(&transfer_id).is_none());
        assert_eq!(node.oldest_retained_height(), 8);
        for height in 1..=12 {
            let block = node.block_by_height(height);
            let block_receipt = node.block_receipts(height);
            assert_eq!(block.is_some(), height >= 8);
            assert_eq!(block_receipt.is_some(), height >= 8);
            if let Some(block_receipt) = block_receipt {
                for receipt in &block_receipt.receipts {
                    assert!(std::ptr::eq(node.receipt(&receipt.tx_id).unwrap(), receipt));
                }
            }
        }
        let oldest_tx = node.block_by_height(8).unwrap().transactions[0].id.clone();
        node.prune_history(0, 0);
        assert_eq!(node.oldest_retained_height(), 11);
        assert!(node.blocks.capacity() <= 4);
        assert!(node.receipt(&oldest_tx).is_none());
        assert!(node.block_receipts(8).is_none());
        for height in [11, 12] {
            let block = node.block_by_height(height).unwrap();
            assert!(node.receipt(&block.transactions[0].id).is_some());
        }
        node.produce_block(1_300).unwrap();
        node.prune_history(2, usize::MAX);
        assert_eq!(node.oldest_retained_height(), 12);
        assert!(node.block_receipts(11).is_none());
        assert!(node.block_receipts(13).is_some());
    }

    #[test]
    fn history_byte_budget_includes_receipts() {
        let mut node = fixture();
        for height in 1..=8 {
            node.produce_block(height * 100).unwrap();
        }
        let block_only_bytes = node
            .blocks
            .iter()
            .map(|cached| serde_json::to_vec(&cached.block).unwrap().len())
            .sum::<usize>();
        node.prune_history(usize::MAX, block_only_bytes);
        assert!(node.oldest_retained_height() > 0);
        let actual_bytes = node
            .blocks
            .iter()
            .map(|cached| serde_json::to_vec(&cached.block).unwrap().len())
            .sum::<usize>()
            + node
                .block_receipts
                .values()
                .map(|receipt| serde_json::to_vec(receipt).unwrap().len())
                .sum::<usize>();
        assert_eq!(node.history_bytes, actual_bytes);
        assert!(actual_bytes <= block_only_bytes);
    }

    #[test]
    fn idle_block_history_stays_bounded_while_exact_membership_is_retained() {
        let mut node = fixture();
        let initial_confirmed = node.state().confirmed_transaction_count();
        let mut high_water = 0;
        for height in 1..=1_024 {
            node.produce_block(height * 100).unwrap();
            node.prune_history(8, 64 * 1024);
            high_water = high_water.max(node.history_bytes);
            assert!(node.blocks.len() <= 8);
            assert!(node.block_receipts.len() <= 8);
            assert!(node.receipts_by_tx.len() <= 8);
        }
        assert!(high_water <= 64 * 1024);
        assert_eq!(node.blocks.len(), 8);
        assert_eq!(
            node.state().confirmed_transaction_count(),
            initial_confirmed + 1_024
        );
    }

    #[test]
    fn simulation_isolates_pending_conflicts_and_preserves_cached_history() {
        let mut node = fixture();
        for height in 1..=8 {
            node.produce_block(height * 100).unwrap();
        }
        let pending = transfer(&node, 3);
        node.submit_transaction(pending.clone()).unwrap();
        let simulated = transfer(&node, 4);
        let state = node.state().clone();
        let tip = node.tip().clone();
        let receipt_ids = node.receipts_by_tx.keys().cloned().collect::<Vec<_>>();
        let history_bytes = node.history_bytes;

        let receipt = node.simulate_transaction(simulated.clone()).unwrap();

        assert_eq!(receipt.tx_id, simulated.id);
        assert!(receipt.success);
        assert_eq!(receipt.fee_charged, Amount::from_satoshis(100_000));
        assert_eq!(node.state(), &state);
        assert_eq!(node.tip(), &tip);
        assert_eq!(node.pending_transactions(), vec![pending]);
        assert_eq!(node.history_bytes, history_bytes);
        assert_eq!(
            node.receipts_by_tx.keys().cloned().collect::<Vec<_>>(),
            receipt_ids
        );
        assert!(node.receipt(&simulated.id).is_none());
        assert_eq!(node.balance(&address(4)).unwrap(), Amount::ZERO);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn invalid_disk_block_previews_do_not_accumulate_contract_tombstones() {
        let directory = tempfile::tempdir().unwrap();
        let mut node = fixture();
        node.enable_disk_state(Some(directory.path())).unwrap();
        let original = node.state().clone();
        let original_overlays = node.state().contracts().resident_overlay_len();
        for number in 0..140 {
            let mut tx = transfer(&node, 3);
            tx.tx_type = TransactionType::Contract;
            tx.outputs = vec![TxOutput {
                address: address(2),
                amount_satoshis: Amount::from_satoshis(500_000),
            }];
            tx.payload =
                TransactionPayload::Contract(crate::transaction::ContractPayload::Deploy {
                    code: ": main ;".to_owned(),
                    salt: format!("invalid-preview-{number}"),
                    upgrade_authority: None,
                });
            tx.gas_limit = Some(1_000);
            tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
            let mut producer = node.clone();
            producer.submit_transaction(tx).unwrap();
            producer.produce_block(100).unwrap();
            let mut block = producer.tip().clone();
            block.state_hash = BlockHash::parse("00".repeat(32)).unwrap();
            block.hash =
                BlockHash::parse(crate::canonical::calculate_block_hash(&block).unwrap()).unwrap();
            assert!(node.validate_next_block(&block).is_err());
            assert_eq!(
                node.state().contracts().resident_overlay_len(),
                original_overlays
            );
        }
        assert_eq!(node.state(), &original);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn disk_simulation_keeps_publication_private_and_old_snapshots_pinned() {
        let directory = tempfile::tempdir().unwrap();
        let mut node = fixture();
        node.enable_disk_state(Some(directory.path())).unwrap();
        let before = node.state().clone();
        let tx = transfer(&node, 3);
        let simulated = node.simulate_transaction(tx.clone()).unwrap();
        assert!(simulated.success);
        assert_eq!(node.state(), &before);
        assert_eq!(node.balance(&address(3)).unwrap(), Amount::ZERO);

        node.submit_transaction(tx).unwrap();
        node.produce_block(100).unwrap();
        // A simulation that published into the same SQLite database would
        // advance its generation and make this genuine commit stale.
        node.flush_disk_state().unwrap();
        assert_eq!(
            node.balance(&address(3)).unwrap(),
            Amount::from_satoshis(500_000)
        );
        assert_eq!(before.balance_of(&address(3)).unwrap(), Amount::ZERO);
        assert_eq!(node.state().state_hash().unwrap(), node.tip().state_hash);
    }

    #[test]
    fn simulation_preserves_signature_expiry_and_fork_admission_checks() {
        let mut node = fixture();
        node.produce_block(100).unwrap();
        let state = node.state().clone();
        let mut invalid_signature = transfer(&node, 3);
        invalid_signature.inputs[0].signature.clear();
        invalid_signature.id =
            TransactionId::parse(calculate_transaction_id(&invalid_signature).unwrap()).unwrap();
        assert!(node.simulate_transaction(invalid_signature).is_err());
        let mut expired = transfer(&node, 3);
        expired.expiry_height = Some(1);
        expired.id = TransactionId::parse(calculate_transaction_id(&expired).unwrap()).unwrap();
        assert!(node.simulate_transaction(expired).is_err());

        node.fork_alarm = Some(EquivocationEvidence {
            height: 1,
            parent_hash: node.tip().previous_hash.clone(),
            validator_address: node.validator_address().clone(),
            canonical_hash: node.tip().hash.clone(),
            conflicting_hash: BlockHash::parse("ff".repeat(32)).unwrap(),
        });
        assert!(
            node.simulate_transaction(transfer(&node, 3))
                .unwrap_err()
                .to_string()
                .contains("node halted")
        );
        assert_eq!(node.state(), &state);
        assert_eq!(node.tip().index, 1);
        assert!(node.pending_ids().is_empty());
    }
}

#[cfg(test)]
mod protocol_rules_tests;
