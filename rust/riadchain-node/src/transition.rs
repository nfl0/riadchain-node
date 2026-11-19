use crate::error::{NodeError, Result};
use crate::protocol_version::ProtocolVersion;
use crate::state::{
    ChainState, ContractRecord, ContractValue, DeviceCapability, FileRecord, ScheduledCall,
    TokenRecord, Utxo, UtxoKey,
};
use crate::transaction::TxOutput;
use crate::types::{Address, Amount, BlockHash, Height, TransactionId};
#[cfg(test)]
use std::collections::BTreeSet;
#[cfg(panic = "unwind")]
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

/// Unforgeable crate-internal authority for applying effects without exposing
/// a direct `ChainState` mutation API to ordinary consensus modules.
pub(crate) struct TransitionAuthority(());

const TRANSITION_AUTHORITY: TransitionAuthority = TransitionAuthority(());

fn fail_stop_on_error_or_unwind(operation: impl FnOnce() -> Result<()>) {
    #[cfg(panic = "unwind")]
    {
        if !matches!(catch_unwind(AssertUnwindSafe(operation)), Ok(Ok(()))) {
            std::process::abort();
        }
    }

    #[cfg(not(panic = "unwind"))]
    {
        if operation().is_err() {
            std::process::abort();
        }
    }
}

/// Typed address of one authoritative consensus-state entry.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum StateKey {
    Utxo(UtxoKey),
    ConfirmedTransaction(TransactionId),
    ValidatorReward(Address),
    ProductionSigner(Address),
    Contract(Address),
    ContractStorage(Address, String),
    ScheduledCall(TransactionId),
    DeviceCapability(TransactionId),
    TokenNextId,
    TokenRecord(u128),
    TokenBalance(u128, Address),
    File(String),
    ActiveProtocolVersion,
    Height,
}

/// One validated old-to-new mutation of authoritative consensus state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum StateEffect {
    Utxo {
        key: UtxoKey,
        before: Option<Utxo>,
        after: Option<Utxo>,
    },
    ConfirmedTransaction {
        tx_id: TransactionId,
        before: bool,
        after: bool,
    },
    ValidatorReward {
        address: Address,
        before: Option<Amount>,
        after: Option<Amount>,
    },
    ProductionSigner {
        owner: Address,
        before: Option<Address>,
        after: Option<Address>,
    },
    Contract {
        address: Address,
        before: Option<ContractRecord>,
        after: Option<ContractRecord>,
    },
    ContractStorage {
        address: Address,
        slot: String,
        before: Option<ContractValue>,
        after: Option<ContractValue>,
    },
    ScheduledCall {
        id: TransactionId,
        before: Option<ScheduledCall>,
        after: Option<ScheduledCall>,
    },
    DeviceCapability {
        id: TransactionId,
        before: Option<DeviceCapability>,
        after: Option<DeviceCapability>,
    },
    TokenNextId {
        before: u128,
        after: u128,
    },
    TokenRecord {
        id: u128,
        before: Option<TokenRecord>,
        after: Option<TokenRecord>,
    },
    TokenBalance {
        token_id: u128,
        owner: Address,
        before: Option<u128>,
        after: Option<u128>,
    },
    File {
        cid: String,
        before: Option<FileRecord>,
        after: Option<FileRecord>,
    },
    ActiveProtocolVersion {
        before: ProtocolVersion,
        after: ProtocolVersion,
    },
    Height {
        before: Height,
        after: Height,
    },
}

impl StateEffect {
    /// Return the authoritative key changed by this effect.
    pub(crate) fn key(&self) -> StateKey {
        match self {
            Self::Utxo { key, .. } => StateKey::Utxo(key.clone()),
            Self::ConfirmedTransaction { tx_id, .. } => {
                StateKey::ConfirmedTransaction(tx_id.clone())
            }
            Self::ValidatorReward { address, .. } => StateKey::ValidatorReward(address.clone()),
            Self::ProductionSigner { owner, .. } => StateKey::ProductionSigner(owner.clone()),
            Self::Contract { address, .. } => StateKey::Contract(address.clone()),
            Self::ContractStorage { address, slot, .. } => {
                StateKey::ContractStorage(address.clone(), slot.clone())
            }
            Self::ScheduledCall { id, .. } => StateKey::ScheduledCall(id.clone()),
            Self::DeviceCapability { id, .. } => StateKey::DeviceCapability(id.clone()),
            Self::TokenNextId { .. } => StateKey::TokenNextId,
            Self::TokenRecord { id, .. } => StateKey::TokenRecord(*id),
            Self::TokenBalance {
                token_id, owner, ..
            } => StateKey::TokenBalance(*token_id, owner.clone()),
            Self::File { cid, .. } => StateKey::File(cid.clone()),
            Self::ActiveProtocolVersion { .. } => StateKey::ActiveProtocolVersion,
            Self::Height { .. } => StateKey::Height,
        }
    }
}

/// Ordered reversible changes produced by deterministic serial execution.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct StateTransition {
    effects: Vec<StateEffect>,
}

impl StateTransition {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn pq_effects(&self) -> &[StateEffect] {
        &self.effects
    }

    /// Apply and record one checked effect.
    pub(crate) fn apply(&mut self, state: &mut ChainState, mut effect: StateEffect) -> Result<()> {
        self.effects.try_reserve(1).map_err(|error| {
            NodeError::Storage(format!("state journal allocation failed: {error}"))
        })?;
        let previous_code = match &effect {
            StateEffect::Contract { address, .. } => state
                .contracts()
                .get(address)?
                .map(|record| record.code.clone()),
            _ => None,
        };
        state.apply_state_effect(&TRANSITION_AUTHORITY, &effect, false)?;
        if let StateEffect::Contract {
            address,
            before,
            after,
        } = &mut effect
        {
            // Original preconditions have succeeded. Journal values may now
            // share the same immutable source allocations as committed records.
            if let (Some(record), Some(code)) = (before, previous_code) {
                record.code = code;
            }
            if let Some(record) = after {
                record.code = state
                    .contracts()
                    .get(address)?
                    .ok_or_else(|| {
                        NodeError::consensus("contract disappeared during effect application")
                    })?
                    .code;
            }
        }
        self.effects.push(effect);
        Ok(())
    }

    /// Spend one authoritative UTXO through the journal.
    pub(crate) fn spend_utxo(&mut self, state: &mut ChainState, key: &UtxoKey) -> Result<Utxo> {
        let utxo = state.utxo(key)?.ok_or_else(|| {
            NodeError::consensus(format!("missing UTXO {}:{}", key.tx_id, key.output_index))
        })?;
        self.apply(
            state,
            StateEffect::Utxo {
                key: key.clone(),
                before: Some(utxo.clone()),
                after: None,
            },
        )?;
        Ok(utxo)
    }

    /// Create all transaction outputs through the journal.
    pub(crate) fn create_outputs(
        &mut self,
        state: &mut ChainState,
        tx_id: &TransactionId,
        outputs: &[TxOutput],
        height: Height,
    ) -> Result<()> {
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
            if state.utxo(&key)?.is_some() {
                return Err(NodeError::consensus("duplicate UTXO key"));
            }
            let utxo = Utxo {
                key: key.clone(),
                address: output.address.clone(),
                amount: output.amount_satoshis,
                created_at_height: height,
            };
            self.apply(
                state,
                StateEffect::Utxo {
                    key,
                    before: None,
                    after: Some(utxo),
                },
            )?;
        }
        Ok(())
    }

    /// Mark one transaction as confirmed through the journal.
    pub(crate) fn mark_confirmed(
        &mut self,
        state: &mut ChainState,
        tx_id: TransactionId,
    ) -> Result<()> {
        if state.is_transaction_confirmed(&tx_id)? {
            return Err(NodeError::consensus("duplicate confirmed transaction"));
        }
        self.apply(
            state,
            StateEffect::ConfirmedTransaction {
                tx_id,
                before: false,
                after: true,
            },
        )
    }

    /// Merge a successfully applied child journal into this transition.
    pub(crate) fn merge(&mut self, state: &mut ChainState, mut child: Self) -> Result<()> {
        if let Err(error) = self.effects.try_reserve(child.effects.len()) {
            child.rollback_or_abort(state);
            return Err(NodeError::Storage(format!(
                "state journal allocation failed: {error}"
            )));
        }
        self.effects.append(&mut child.effects);
        Ok(())
    }

    /// Run a child operation atomically. Success retains its effects; an error
    /// or unwind restores and discards the complete child journal. If rollback
    /// itself cannot be trusted, the process aborts rather than continuing
    /// from uncertain state.
    pub(crate) fn execute_atomically_with_rollback<T>(
        &mut self,
        state: &mut ChainState,
        operation: impl FnOnce(&mut ChainState, &mut Self) -> Result<T>,
    ) -> Result<T> {
        #[cfg(panic = "unwind")]
        {
            match catch_unwind(AssertUnwindSafe(|| operation(state, self))) {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(error)) => {
                    self.rollback_or_abort(state);
                    Err(error)
                }
                Err(panic) => {
                    self.rollback_or_abort(state);
                    resume_unwind(panic);
                }
            }
        }

        #[cfg(not(panic = "unwind"))]
        {
            match operation(state, self) {
                Ok(value) => Ok(value),
                Err(error) => {
                    self.rollback_or_abort(state);
                    Err(error)
                }
            }
        }
    }

    /// Run a complete preview and always restore its base state before
    /// returning or resuming an unwind.
    pub(crate) fn preview<T>(
        &mut self,
        state: &mut ChainState,
        operation: impl FnOnce(&mut ChainState, &mut Self) -> Result<T>,
    ) -> Result<T> {
        let value = self.execute_atomically_with_rollback(state, operation)?;
        self.revert_or_abort(state);
        Ok(value)
    }

    /// Undo all recorded effects in reverse order and empty this journal.
    fn rollback(&mut self, state: &mut ChainState) -> Result<()> {
        self.revert(state)?;
        self.effects.clear();
        Ok(())
    }

    /// Undo and discard this journal, aborting if the base cannot be restored.
    fn rollback_or_abort(&mut self, state: &mut ChainState) {
        fail_stop_on_error_or_unwind(|| self.rollback(state));
    }

    /// Revert the applied journal without discarding it.
    fn revert(&self, state: &mut ChainState) -> Result<()> {
        for effect in self.effects.iter().rev() {
            state.apply_state_effect(&TRANSITION_AUTHORITY, effect, true)?;
        }
        Ok(())
    }

    /// Undo this journal without discarding it, aborting if restoration fails.
    fn revert_or_abort(&self, state: &mut ChainState) {
        fail_stop_on_error_or_unwind(|| self.revert(state));
    }

    /// Apply an already validated journal to its unchanged authoritative base.
    fn apply_validated(&self, state: &mut ChainState) -> Result<()> {
        for effect in &self.effects {
            state.apply_state_effect(&TRANSITION_AUTHORITY, effect, false)?;
        }
        Ok(())
    }

    /// Apply a validated journal after canonical durability. Any error or
    /// unwind means the live state can no longer be trusted, so recovery must
    /// happen by restarting and replaying canonical history.
    fn apply_validated_or_abort(&self, state: &mut ChainState) {
        fail_stop_on_error_or_unwind(|| self.apply_validated(state));
    }

    /// Derive the next canonical commitment from only the recorded old/new entries.
    pub(crate) fn state_hash_after(&self, previous: &BlockHash) -> Result<BlockHash> {
        ChainState::state_hash_after_effects(previous, &self.effects)
    }

    /// Return the number of distinct authoritative keys touched.
    #[cfg(test)]
    pub(crate) fn touched_key_count(&self) -> usize {
        self.effects
            .iter()
            .map(StateEffect::key)
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// Return the number of effects, including repeated writes to one key.
    #[cfg(test)]
    pub(crate) fn effect_count(&self) -> usize {
        self.effects.len()
    }
}

/// Validated block-sized transition, ready to commit after canonical durability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BlockTransition {
    journal: StateTransition,
    state_hash: BlockHash,
}

impl BlockTransition {
    /// Wrap a fully validated journal and its resulting commitment.
    pub(crate) fn new(journal: StateTransition, state_hash: BlockHash) -> Self {
        Self {
            journal,
            state_hash,
        }
    }

    /// Apply the validated transition to the live authoritative state.
    pub(crate) fn apply(self, state: &mut ChainState) {
        self.journal.apply_validated_or_abort(state);
    }

    /// Return the resulting canonical state commitment.
    pub(crate) fn state_hash(&self) -> &BlockHash {
        &self.state_hash
    }

    #[cfg(test)]
    pub(crate) fn effect_count(&self) -> usize {
        self.journal.effect_count()
    }

    #[cfg(test)]
    pub(crate) fn touched_key_count(&self) -> usize {
        self.journal.touched_key_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ProtocolParams;
    use crate::state::{ContractRecord, DeviceCapability, FileRecord, ScheduledCall, TokenRecord};
    use serde_json::json;
    #[cfg(panic = "unwind")]
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn address(digit: char) -> Address {
        Address::parse(format!("0x{}", digit.to_string().repeat(40))).unwrap()
    }

    fn transaction_id(digit: char) -> TransactionId {
        TransactionId::parse(digit.to_string().repeat(64)).unwrap()
    }

    #[test]
    fn contract_journals_share_retained_source_without_weakening_preconditions() {
        let source = ": main 1 ;";
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        let mut journal = StateTransition::default();
        for digit in ['1', '2'] {
            let address = address(digit);
            journal
                .apply(
                    &mut state,
                    StateEffect::Contract {
                        address: address.clone(),
                        before: None,
                        after: Some(ContractRecord {
                            address,
                            code: source.into(),
                            deployed_tx_id: transaction_id(digit),
                            upgrade_authority: None,
                        }),
                    },
                )
                .unwrap();
        }
        let shared_source = state
            .contracts()
            .get(&address('1'))
            .unwrap()
            .unwrap()
            .code
            .as_ptr();
        for effect in &journal.effects {
            let StateEffect::Contract {
                after: Some(record),
                ..
            } = effect
            else {
                panic!("contract creation effect");
            };
            let stored = state.contracts().get(&record.address).unwrap().unwrap();
            assert_eq!(record.code.as_ptr(), stored.code.as_ptr());
        }
        let actual = state
            .contracts()
            .get(&address('1'))
            .unwrap()
            .unwrap()
            .clone();
        let mut separately_allocated_before = actual.clone();
        separately_allocated_before.code = source.into();
        let mut after = actual.clone();
        after.upgrade_authority = Some(address('3'));
        journal
            .apply(
                &mut state,
                StateEffect::Contract {
                    address: address('1'),
                    before: Some(separately_allocated_before),
                    after: Some(after),
                },
            )
            .unwrap();
        let StateEffect::Contract {
            before: Some(before),
            after: Some(after),
            ..
        } = journal.effects.last().unwrap()
        else {
            panic!("contract metadata effect");
        };
        assert_eq!(before.code.as_ptr(), shared_source);
        assert_eq!(after.code.as_ptr(), shared_source);

        let base = state.clone();
        let mut incorrect = state
            .contracts()
            .get(&address('1'))
            .unwrap()
            .unwrap()
            .clone();
        incorrect.code = ": main 999 ;".into();
        let error = journal
            .apply(
                &mut state,
                StateEffect::Contract {
                    address: address('1'),
                    before: Some(incorrect),
                    after: None,
                },
            )
            .unwrap_err();
        assert!(error.to_string().contains("precondition"));
        assert_eq!(state, base);
        assert_eq!(journal.effects.len(), 3);
        journal.rollback(&mut state).unwrap();
        assert!(state.contracts().is_empty().unwrap());
        state.validate_derived_views().unwrap();
    }

    #[test]
    fn every_effect_domain_and_repeated_write_has_an_exact_inverse() {
        let owner = address('1');
        let other = address('2');
        let validator = address('3');
        let tx_id = transaction_id('a');
        let schedule_id = transaction_id('b');
        let capability_id = transaction_id('c');
        let utxo_key = UtxoKey {
            tx_id: tx_id.clone(),
            output_index: 0,
        };
        let first_utxo = Utxo {
            key: utxo_key.clone(),
            address: owner.clone(),
            amount: Amount::from_satoshis(40),
            created_at_height: 1,
        };
        let replacement_utxo = Utxo {
            key: utxo_key.clone(),
            address: other.clone(),
            amount: Amount::from_satoshis(50),
            created_at_height: 2,
        };
        let contract = ContractRecord {
            address: other.clone(),
            code: ": main 1 ;".into(),
            deployed_tx_id: tx_id.clone(),
            upgrade_authority: Some(owner.clone()),
        };
        let schedule = ScheduledCall {
            schedule_id: schedule_id.clone(),
            caller: owner.clone(),
            creator_contract: Some(other.clone()),
            contract_address: other.clone(),
            method: "tick".to_owned(),
            data: json!({"n": 1}),
            execute_at_height: 3,
            scheduled_at_height: 1,
            gas_limit: 100,
            code_hash: Some("code".to_owned()),
        };
        let capability = DeviceCapability {
            capability_id: capability_id.clone(),
            owner: owner.clone(),
            delegate: validator.clone(),
            contract_address: other.clone(),
            methods: vec!["tick".to_owned()],
            expires_at_height: 10,
            max_gas_per_call: 100,
            max_calls_per_block: 2,
            delegate_as_actor: false,
            fee_balance_satoshis: Amount::from_satoshis(20),
            storage_remaining_bytes: 30,
            next_sequence: 0,
            last_used_height: None,
            calls_at_last_height: 0,
            revoked: false,
        };
        let token = TokenRecord {
            name: "House".to_owned(),
            symbol: "HOME".to_owned(),
            token_type: 0,
            creator: other.clone(),
            supply: 7,
            max_supply: 100,
            uri: None,
        };
        let file = FileRecord {
            tx_id: tx_id.clone(),
            cid: "bafy-transition".to_owned(),
            size: 12,
            storage: "local".to_owned(),
            filename: Some("proof.txt".to_owned()),
            mime_type: Some("text/plain".to_owned()),
            owner: owner.clone(),
            block_index: 1,
        };
        let effects = vec![
            StateEffect::Utxo {
                key: utxo_key.clone(),
                before: None,
                after: Some(first_utxo.clone()),
            },
            StateEffect::Utxo {
                key: utxo_key.clone(),
                before: Some(first_utxo.clone()),
                after: Some(replacement_utxo.clone()),
            },
            StateEffect::Utxo {
                key: utxo_key.clone(),
                before: Some(replacement_utxo),
                after: None,
            },
            StateEffect::Utxo {
                key: utxo_key,
                before: None,
                after: Some(first_utxo),
            },
            StateEffect::ConfirmedTransaction {
                tx_id: tx_id.clone(),
                before: false,
                after: true,
            },
            StateEffect::ConfirmedTransaction {
                tx_id: tx_id.clone(),
                before: true,
                after: false,
            },
            StateEffect::ConfirmedTransaction {
                tx_id: tx_id.clone(),
                before: false,
                after: true,
            },
            StateEffect::ValidatorReward {
                address: validator.clone(),
                before: None,
                after: Some(Amount::from_satoshis(4)),
            },
            StateEffect::ValidatorReward {
                address: validator.clone(),
                before: Some(Amount::from_satoshis(4)),
                after: Some(Amount::from_satoshis(6)),
            },
            StateEffect::Contract {
                address: other.clone(),
                before: None,
                after: Some(contract),
            },
            StateEffect::ContractStorage {
                address: other.clone(),
                slot: "slot".to_owned(),
                before: None,
                after: Some(ContractValue::from_json(&json!({"value": 1})).unwrap()),
            },
            StateEffect::ContractStorage {
                address: other.clone(),
                slot: "slot".to_owned(),
                before: Some(ContractValue::from_json(&json!({"value": 1})).unwrap()),
                after: None,
            },
            StateEffect::ContractStorage {
                address: other.clone(),
                slot: "slot".to_owned(),
                before: None,
                after: Some(ContractValue::from_json(&json!({"value": 2})).unwrap()),
            },
            StateEffect::ScheduledCall {
                id: schedule_id,
                before: None,
                after: Some(schedule),
            },
            StateEffect::DeviceCapability {
                id: capability_id,
                before: None,
                after: Some(capability),
            },
            StateEffect::TokenNextId {
                before: 1,
                after: 2,
            },
            StateEffect::TokenRecord {
                id: 1,
                before: None,
                after: Some(token),
            },
            StateEffect::TokenBalance {
                token_id: 1,
                owner: owner.clone(),
                before: None,
                after: Some(7),
            },
            StateEffect::File {
                cid: file.cid.clone(),
                before: None,
                after: Some(file),
            },
            StateEffect::ActiveProtocolVersion {
                before: 1,
                after: 2,
            },
            StateEffect::Height {
                before: 0,
                after: 1,
            },
        ];

        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        let base = state.clone();
        let base_hash = base.state_hash().unwrap();
        let mut transition = StateTransition::default();
        for effect in effects {
            transition.apply(&mut state, effect).unwrap();
        }
        state.validate_materialization().unwrap();
        assert_eq!(
            transition.state_hash_after(&base_hash).unwrap(),
            state.state_hash().unwrap()
        );
        let candidate = state.clone();

        transition.revert(&mut state).unwrap();
        assert_eq!(state, base);
        assert_eq!(state.state_hash().unwrap(), base_hash);

        transition.apply_validated(&mut state).unwrap();
        assert_eq!(state, candidate);
        transition.revert(&mut state).unwrap();
        assert_eq!(state, base);
    }

    #[test]
    fn effect_errors_and_child_errors_are_atomic() {
        let owner = address('1');
        let other = address('2');
        let initial_tx = transaction_id('a');
        let overflow_tx = transaction_id('b');
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        state
            .create_outputs(
                &initial_tx,
                &[TxOutput {
                    address: owner.clone(),
                    amount_satoshis: Amount::from_satoshis(u128::MAX),
                }],
                0,
            )
            .unwrap();
        let base = state.clone();
        let overflow_key = UtxoKey {
            tx_id: overflow_tx,
            output_index: 0,
        };
        let overflow_effect = StateEffect::Utxo {
            key: overflow_key.clone(),
            before: None,
            after: Some(Utxo {
                key: overflow_key,
                address: owner.clone(),
                amount: Amount::from_satoshis(1),
                created_at_height: 1,
            }),
        };
        let mut transition = StateTransition::default();
        assert!(transition.apply(&mut state, overflow_effect).is_err());
        assert_eq!(state, base);
        assert_eq!(transition.effect_count(), 0);

        let wrong_old = StateEffect::ValidatorReward {
            address: owner.clone(),
            before: Some(Amount::from_satoshis(1)),
            after: Some(Amount::from_satoshis(2)),
        };
        assert!(transition.apply(&mut state, wrong_old).is_err());
        assert_eq!(state, base);

        let error = transition
            .execute_atomically_with_rollback::<()>(&mut state, |state, transition| {
                transition.apply(
                    state,
                    StateEffect::ValidatorReward {
                        address: other,
                        before: None,
                        after: Some(Amount::from_satoshis(1)),
                    },
                )?;
                Err(NodeError::consensus("deliberate child failure"))
            })
            .unwrap_err();
        assert!(error.to_string().contains("deliberate child failure"));
        assert_eq!(state, base);
        assert_eq!(transition.effect_count(), 0);
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn preview_resumes_panics_after_restoring_authoritative_and_derived_state() {
        let owner = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let recipient = Address::parse("0x2222222222222222222222222222222222222222").unwrap();
        let change = Address::parse("0x3333333333333333333333333333333333333333").unwrap();
        let initial_tx = TransactionId::parse("a".repeat(64)).unwrap();
        let preview_tx = TransactionId::parse("b".repeat(64)).unwrap();
        let normal_tx = TransactionId::parse("c".repeat(64)).unwrap();
        let initial_key = UtxoKey {
            tx_id: initial_tx.clone(),
            output_index: 0,
        };
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        state
            .create_outputs(
                &initial_tx,
                &[TxOutput {
                    address: owner.clone(),
                    amount_satoshis: Amount::from_satoshis(100),
                }],
                0,
            )
            .unwrap();
        let base = state.clone();
        let base_hash = base.state_hash().unwrap();

        let panic = catch_unwind(AssertUnwindSafe(|| {
            let mut preview = StateTransition::default();
            let _: Result<()> = preview.preview(&mut state, |state, preview| {
                preview.spend_utxo(state, &initial_key)?;
                preview.create_outputs(
                    state,
                    &preview_tx,
                    &[
                        TxOutput {
                            address: recipient.clone(),
                            amount_satoshis: Amount::from_satoshis(60),
                        },
                        TxOutput {
                            address: change.clone(),
                            amount_satoshis: Amount::from_satoshis(40),
                        },
                    ],
                    1,
                )?;
                panic!("intentional preview panic");
            });
        }))
        .expect_err("preview panic must resume after rollback");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"intentional preview panic")
        );

        assert_eq!(state, base);
        assert_eq!(state.state_hash().unwrap(), base_hash);
        for address in [&owner, &recipient, &change] {
            assert_eq!(
                state.utxos_for_address(address).unwrap(),
                base.utxos_for_address(address).unwrap()
            );
            assert_eq!(
                state.balance_of(address).unwrap(),
                base.balance_of(address).unwrap()
            );
            assert_eq!(
                state.authoritative_utxos_for_address(address),
                base.authoritative_utxos_for_address(address)
            );
            assert_eq!(
                state.authoritative_balance_of(address).unwrap(),
                base.authoritative_balance_of(address).unwrap()
            );
        }

        let mut rejected = StateTransition::default();
        let error = rejected
            .preview::<()>(&mut state, |state, rejected| {
                rejected.spend_utxo(state, &initial_key)?;
                Err(NodeError::consensus("intentional preview rejection"))
            })
            .unwrap_err();
        assert!(error.to_string().contains("intentional preview rejection"));
        assert_eq!(state, base);

        let mut normal = StateTransition::default();
        normal.spend_utxo(&mut state, &initial_key).unwrap();
        normal
            .create_outputs(
                &mut state,
                &normal_tx,
                &[TxOutput {
                    address: recipient,
                    amount_satoshis: Amount::from_satoshis(100),
                }],
                1,
            )
            .unwrap();
        normal.revert(&mut state).unwrap();
        assert_eq!(state, base);
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn nested_unwind_boundaries_restore_each_journal_exactly_once() {
        let first = address('1');
        let second = address('2');
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        let base = state.clone();
        let base_hash = base.state_hash().unwrap();

        let panic = catch_unwind(AssertUnwindSafe(|| {
            let mut outer = StateTransition::default();
            let _: Result<()> = outer.preview(&mut state, |state, outer| {
                outer.apply(
                    state,
                    StateEffect::ValidatorReward {
                        address: first,
                        before: None,
                        after: Some(Amount::from_satoshis(1)),
                    },
                )?;
                let mut child = StateTransition::default();
                child.execute_atomically_with_rollback(state, |state, child| {
                    child.apply(
                        state,
                        StateEffect::ValidatorReward {
                            address: second,
                            before: None,
                            after: Some(Amount::from_satoshis(1)),
                        },
                    )?;
                    panic!("nested transition panic");
                })
            });
        }))
        .expect_err("nested panic must resume");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"nested transition panic")
        );
        assert_eq!(state, base);
        assert_eq!(state.state_hash().unwrap(), base_hash);

        let mut subsequent = StateTransition::default();
        subsequent
            .apply(
                &mut state,
                StateEffect::Height {
                    before: 0,
                    after: 1,
                },
            )
            .unwrap();
        assert_eq!(state.height(), 1);
    }
}
