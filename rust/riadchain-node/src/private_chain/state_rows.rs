//! Canonical rows for the signed state commitment.
//!
//! Read the same authoritative tables as `state_hash`, while ignoring cached
//! curve points, query indexes, and other derived views. Reuse the existing
//! consensus entry bytes as values and identify records by their primary keys.

use std::collections::BTreeMap;

use crate::transition::StateKey;

use super::{
    ChainState, ConsensusEncoder, NodeError, ProtocolParams, Result, StateEffect,
    active_protocol_version_accumulator_entry, confirmed_transaction_accumulator_entry,
    contract_accumulator_entry, contract_storage_accumulator_entry,
    device_capability_accumulator_entry, encode_protocol_params, file_accumulator_entry,
    height_accumulator_entry, production_signer_accumulator_entry,
    protocol_params_accumulator_entry, scheduled_call_accumulator_entry,
    state_effect_accumulator_entries, token_balance_accumulator_entry,
    token_next_id_accumulator_entry, token_record_accumulator_entry, utxo_accumulator_entry,
    validator_reward_accumulator_entry,
};

type RowKey = (Vec<u8>, Vec<u8>);
type Rows = BTreeMap<RowKey, Vec<u8>>;
type RowUpdate = (RowKey, Option<Vec<u8>>);

impl ChainState {
    /// Scan authoritative state records for a full state commitment rebuild.
    pub(crate) fn pq_rows(&self) -> Result<Rows> {
        let mut rows = BTreeMap::new();
        self.visit_pq_rows(|key, value| insert_row(&mut rows, key, value))?;
        Ok(rows)
    }

    pub(crate) fn visit_pq_rows(
        &self,
        mut visit: impl FnMut(RowKey, Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let mut insert = |key, value| visit(row_key(&key)?, value);

        self.utxos.visit(|key, utxo| {
            let value = utxo_accumulator_entry(&key, &utxo)?;
            insert(StateKey::Utxo(key), value)
        })?;
        self.confirmed_transactions.visit(|tx_id| {
            let value = confirmed_transaction_accumulator_entry(&tx_id)?;
            insert(StateKey::ConfirmedTransaction(tx_id), value)
        })?;
        self.validator_rewards.visit(|address, balance| {
            let value = validator_reward_accumulator_entry(&address, balance)?;
            insert(StateKey::ValidatorReward(address), value)
        })?;
        self.production_signers.visit(|owner, signer| {
            let value = production_signer_accumulator_entry(&owner, &signer)?;
            insert(StateKey::ProductionSigner(owner), value)
        })?;
        self.contracts.visit(|address, contract| {
            let value = contract_accumulator_entry(&address, &contract)?;
            insert(StateKey::Contract(address), value)
        })?;
        for entry in self.contract_storage.iter() {
            let ((address, slot), value) = entry?;
            let value = contract_storage_accumulator_entry(&address, &slot, &value)?;
            insert(StateKey::ContractStorage(address, slot), value)?;
        }
        self.scheduled_calls.visit(|id, call| {
            let value = scheduled_call_accumulator_entry(&id, &call)?;
            insert(StateKey::ScheduledCall(id), value)
        })?;
        self.device_capabilities.visit(|id, capability| {
            let value = device_capability_accumulator_entry(&id, &capability)?;
            insert(StateKey::DeviceCapability(id), value)
        })?;
        insert(
            StateKey::TokenNextId,
            token_next_id_accumulator_entry(self.tokens.next_token_id)?,
        )?;
        self.tokens.records.visit(|id, record| {
            let value = token_record_accumulator_entry(id, &record)?;
            insert(StateKey::TokenRecord(id), value)
        })?;
        self.tokens.balances.visit(|(id, owner), balance| {
            let value = token_balance_accumulator_entry(id, &owner, balance)?;
            insert(StateKey::TokenBalance(id, owner), value)
        })?;
        self.files.visit(|cid, file| {
            let value = file_accumulator_entry(&cid, &file)?;
            insert(StateKey::File(cid), value)
        })?;
        insert(
            StateKey::ActiveProtocolVersion,
            active_protocol_version_accumulator_entry(self.active_protocol_version)?,
        )?;
        insert(StateKey::Height, height_accumulator_entry(self.height)?)?;
        visit(
            (b"chain".to_vec(), b"protocol-params".to_vec()),
            protocol_params_accumulator_entry(&self.protocol_params)?,
        )
    }
}

/// Convert the journal into ordered upserts and deletions for the state tree.
pub(crate) fn pq_row_updates(effects: &[StateEffect]) -> Result<Vec<RowUpdate>> {
    effects
        .iter()
        .map(|effect| {
            let (_, after) = state_effect_accumulator_entries(effect)?;
            Ok((row_key(&effect.key())?, after))
        })
        .collect()
}

/// Encode immutable genesis protocol parameters with the node's consensus codec.
pub(crate) fn pq_protocol_params_bytes(params: &ProtocolParams) -> Result<Vec<u8>> {
    encode_protocol_params(params)
}

fn insert_row(rows: &mut Rows, key: RowKey, value: Vec<u8>) -> Result<()> {
    if rows.insert(key, value).is_some() {
        return Err(NodeError::consensus("duplicate state key"));
    }
    Ok(())
}

fn row_key(key: &StateKey) -> Result<RowKey> {
    let (namespace, key): (&[u8], Vec<u8>) = match key {
        StateKey::Utxo(key) => {
            let mut encoded = key.tx_id.as_bytes().to_vec();
            encoded.extend_from_slice(&key.output_index.to_be_bytes());
            (b"utxo", encoded)
        }
        StateKey::ConfirmedTransaction(id) => (b"confirmed-transaction", id.as_bytes().to_vec()),
        StateKey::ValidatorReward(address) => {
            (b"validator-reward", address.as_str().as_bytes().to_vec())
        }
        StateKey::ProductionSigner(owner) => {
            (b"production-signer", owner.as_str().as_bytes().to_vec())
        }
        StateKey::Contract(address) => (b"contract", address.as_str().as_bytes().to_vec()),
        StateKey::ContractStorage(address, slot) => {
            let mut encoded = ConsensusEncoder::versioned();
            encoded.push_string(address.as_str())?;
            encoded.push_string(slot)?;
            (b"contract-storage", encoded.finish())
        }
        StateKey::ScheduledCall(id) => (b"scheduled-call", id.as_bytes().to_vec()),
        StateKey::DeviceCapability(id) => (b"device-capability", id.as_bytes().to_vec()),
        StateKey::TokenNextId => (b"token-registry", b"next-id".to_vec()),
        StateKey::TokenRecord(id) => (b"token-record", id.to_be_bytes().to_vec()),
        StateKey::TokenBalance(id, owner) => {
            let mut encoded = id.to_be_bytes().to_vec();
            encoded.extend_from_slice(owner.as_str().as_bytes());
            (b"token-balance", encoded)
        }
        StateKey::File(cid) => (b"file-record", cid.as_bytes().to_vec()),
        StateKey::ActiveProtocolVersion => (b"chain", b"active-protocol-version".to_vec()),
        StateKey::Height => (b"chain", b"height".to_vec()),
    };
    Ok((namespace.to_vec(), key))
}
