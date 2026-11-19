//! Native materialization and bounded checkpoint records. Canonical history is authority.
use super::*;
use crate::state_table::{
    MAX_STATE_RECORD_BYTES, StateDatabase, StateImport, StateSnapshot, TableChanges, TableKey,
};
use serde::de::DeserializeOwned;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

pub(super) const DERIVED_TABLE_IDS: [u8; 6] = [11, 12, 13, 14, 15, 16];

// These identifiers describe only the local cache/checkpoint representation.
macro_rules! tables {
    ($state:ident, $operation:ident) => {
        $operation!(
            $state,
            (1, utxos),
            (2, validator_rewards),
            (3, production_signers),
            (4, contracts),
            (5, contract_storage.entries),
            (6, scheduled_calls),
            (7, device_capabilities),
            (8, tokens.records),
            (9, tokens.balances),
            (10, files),
            (11, derived_views.utxos_by_address),
            (12, derived_views.balances_by_address),
            (13, derived_views.scheduled_calls.by_height),
            (14, derived_views.scheduled_calls.by_creator),
            (15, derived_views.files_by_height),
            (16, derived_views.token_balances_by_owner)
        )
    };
}

#[derive(Serialize, Deserialize)]
struct StateHeader {
    utxo_accumulator: Option<String>,
    confirmed_transactions_accumulator: Option<String>,
    next_token_id: u128,
    protocol_params: ProtocolParams,
    active_protocol_version: ProtocolVersion,
    height: Height,
}

impl ChainState {
    /// Move a portable materialization to a private database on its data filesystem.
    #[cfg(test)]
    pub(crate) fn enable_disk_state(&mut self, parent: Option<&Path>) -> Result<()> {
        if self.utxos.database().is_some() {
            return Ok(());
        }
        let database = StateDatabase::new(parent)?;
        macro_rules! import {
            ($state:ident, $(($id:literal, $($field:ident).+)),+ $(,)?) => {
                database.commit(&[$(&$state.$($field).+.import($id) as &dyn TableChanges),+])?
            };
        }
        let state = self;
        let snapshot = tables!(state, import);
        state.rebase_tables(snapshot);
        Ok(())
    }

    /// Publish all prepared table changes together, only at an explicit durable boundary.
    /// Simulation and checkpoint clones must never invoke this operation.
    pub(crate) fn flush_disk_state(&mut self) -> Result<()> {
        let Some(database) = self.utxos.database() else {
            return Ok(());
        };
        macro_rules! publish {
            ($state:ident, $(($id:literal, $($field:ident).+)),+ $(,)?) => {
                database.publish(&[$(&$state.$($field).+ as &dyn TableChanges),+])?
            };
        }
        let state = self;
        let snapshot = tables!(state, publish);
        state.rebase_tables(snapshot);
        Ok(())
    }

    pub(super) fn rebase_tables(&mut self, snapshot: Arc<StateSnapshot>) {
        macro_rules! rebase {
            ($state:ident, $(($id:literal, $($field:ident).+)),+ $(,)?) => {
                $($state.$($field).+.rebase(Arc::clone(&snapshot), $id);)+
            };
        }
        let state = self;
        tables!(state, rebase);
    }

    /// Stream a checkpoint without copying whole maps or limiting total state size.
    pub(crate) fn write_checkpoint_state<W: Write>(&self, writer: &mut W) -> Result<()> {
        crate::memory::check_headroom()?;
        let header = StateHeader {
            utxo_accumulator: self.utxo_accumulator.clone(),
            confirmed_transactions_accumulator: self.confirmed_transactions_accumulator.clone(),
            next_token_id: self.tokens.next_token_id,
            protocol_params: self.protocol_params.clone(),
            active_protocol_version: self.active_protocol_version,
            height: self.height,
        };
        write_record(writer, &header)?;
        macro_rules! write_table {
            ($id:literal, $table:expr) => {{
                writer.write_all(&[$id])?;
                for entry in $table.iter() {
                    crate::memory::check_headroom()?;
                    write_record(writer, &entry?)?;
                }
                writer.write_all(&0u32.to_be_bytes())?;
            }};
        }
        write_table!(1, self.utxos);
        write_table!(2, self.validator_rewards);
        write_table!(3, self.production_signers);
        write_table!(4, self.contracts);
        write_table!(5, self.contract_storage.entries);
        write_table!(6, self.scheduled_calls);
        write_table!(7, self.device_capabilities);
        write_table!(8, self.tokens.records);
        write_table!(9, self.tokens.balances);
        write_table!(10, self.files);
        writer.write_all(&[0])?;
        Ok(())
    }

    /// Load each bounded record directly into a new private database.
    pub(crate) fn read_checkpoint_state<R: Read>(
        reader: &mut R,
        parent: Option<&Path>,
    ) -> Result<Self> {
        let header: StateHeader = read_record(reader)?
            .ok_or_else(|| NodeError::Storage("missing checkpoint state header".to_owned()))?;
        header.protocol_params.validate()?;
        let database = StateDatabase::new(parent)?;
        let mut importer = database.begin_import()?;
        read_table::<UtxoKey, Utxo, _>(reader, &mut importer, 1)?;
        read_table::<Address, Amount, _>(reader, &mut importer, 2)?;
        read_table::<Address, Address, _>(reader, &mut importer, 3)?;
        read_table::<Address, ContractRecord, _>(reader, &mut importer, 4)?;
        read_table::<(Address, String), ContractValue, _>(reader, &mut importer, 5)?;
        read_table::<TransactionId, ScheduledCall, _>(reader, &mut importer, 6)?;
        read_table::<TransactionId, DeviceCapability, _>(reader, &mut importer, 7)?;
        read_table::<u128, TokenRecord, _>(reader, &mut importer, 8)?;
        read_table::<(u128, Address), u128, _>(reader, &mut importer, 9)?;
        read_table::<String, FileRecord, _>(reader, &mut importer, 10)?;
        let mut terminator = [0];
        reader.read_exact(&mut terminator)?;
        if terminator != [0] {
            return Err(NodeError::Storage(
                "invalid checkpoint state terminator".to_owned(),
            ));
        }
        let snapshot = importer.finish()?;
        let mut state = Self::new(header.protocol_params)?;
        state.utxo_accumulator = header.utxo_accumulator;
        state.confirmed_transactions_accumulator = header.confirmed_transactions_accumulator;
        state.tokens.next_token_id = header.next_token_id;
        state.active_protocol_version = header.active_protocol_version;
        state.height = header.height;
        state.rebase_tables(snapshot);
        state.derived_views.complete = false;
        Ok(state)
    }

    pub(crate) fn write_pq_checkpoint_state<W: Write>(&self, writer: &mut W) -> Result<()> {
        self.write_checkpoint_state(writer)?;
        self.confirmed_transactions
            .visit(|id| write_record(writer, &id))?;
        writer.write_all(&0u32.to_be_bytes())?;
        Ok(())
    }

    pub(crate) fn read_pq_checkpoint_state<R: Read>(
        reader: &mut R,
        parent: &Path,
        check: &impl Fn() -> Result<()>,
    ) -> Result<Self> {
        let mut state = Self::read_checkpoint_state(reader, Some(parent))?;
        if state.utxo_accumulator.is_some() || state.confirmed_transactions_accumulator.is_some() {
            return Err(NodeError::Storage(
                "invalid curve commitment in PQ checkpoint".into(),
            ));
        }
        state.pq_state_tree = true;
        while let Some(id) = read_record::<_, TransactionId>(reader)? {
            if !state.confirmed_transactions.insert(id)? {
                return Err(NodeError::Storage(
                    "repeated confirmed transaction in PQ checkpoint".into(),
                ));
            }
        }
        state.validate_authoritative_internal_consistency_with(check)?;
        Ok(state)
    }
}

pub(crate) fn write_record<W: Write, T: Serialize>(writer: &mut W, record: &T) -> Result<()> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(record, &mut bytes)
        .map_err(|e| NodeError::Encoding(format!("checkpoint record: {e}")))?;
    if bytes.len() > MAX_STATE_RECORD_BYTES {
        return Err(NodeError::Storage(
            "checkpoint record exceeds size bound".to_owned(),
        ));
    }
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&bytes)?;
    Ok(())
}

pub(crate) fn read_record<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>> {
    crate::memory::check_headroom()?;
    let mut length = [0; 4];
    reader.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 {
        return Ok(None);
    }
    if length > MAX_STATE_RECORD_BYTES {
        return Err(NodeError::Storage(
            "checkpoint record exceeds size bound".to_owned(),
        ));
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|e| NodeError::ResourceExhausted(format!("checkpoint record allocation: {e}")))?;
    bytes.resize(length, 0);
    reader.read_exact(&mut bytes)?;
    let mut cursor = std::io::Cursor::new(bytes);
    let value = ciborium::de::from_reader_with_recursion_limit(
        &mut cursor,
        riadchain_core::contract_value::MAX_CONTRACT_VALUE_DEPTH * 4 + 32,
    )
    .map_err(|e| NodeError::Storage(format!("checkpoint record decoding: {e}")))?;
    if cursor.position() != length as u64 {
        return Err(NodeError::Storage(
            "trailing checkpoint record bytes".to_owned(),
        ));
    }
    Ok(Some(value))
}

fn read_table<K: TableKey, V: Serialize + DeserializeOwned, R: Read>(
    reader: &mut R,
    importer: &mut StateImport<'_>,
    namespace: u8,
) -> Result<()> {
    let mut tag = [0];
    reader.read_exact(&mut tag)?;
    if tag[0] != namespace {
        return Err(NodeError::Storage(
            "checkpoint table order mismatch".to_owned(),
        ));
    }
    let mut previous: Option<K> = None;
    while let Some((key, value)) = read_record::<_, (K, V)>(reader)? {
        if previous.as_ref().is_some_and(|old| old >= &key) {
            return Err(NodeError::Storage(
                "checkpoint keys are not strictly ordered".to_owned(),
            ));
        }
        importer.insert(namespace, &key, &value)?;
        previous = Some(key);
    }
    Ok(())
}

impl ChainState {
    pub(super) fn validate_native_scheduled_creator_counts(&self) -> Result<()> {
        let source = self
            .scheduled_calls
            .database()
            .ok_or_else(|| NodeError::Storage("native schedule database is absent".to_owned()))?;
        let database = StateDatabase::new(Some(source.scratch_parent()))?;
        let mut writer = database.begin_import()?;
        self.scheduled_calls.visit(|_, call| {
            if let Some(creator) = call.creator_contract {
                let count: usize = writer.get(1, &creator)?.unwrap_or(0);
                writer.insert(
                    1,
                    &creator,
                    &count.checked_add(1).ok_or_else(|| {
                        NodeError::Storage("scheduled-call creator count overflow".to_owned())
                    })?,
                )?;
            }
            Ok(())
        })?;
        let snapshot = writer.finish()?;
        let expected: StateTable<Address, usize> = snapshot.table(1);
        if expected.len()? != self.derived_views.scheduled_calls.by_creator.len()? {
            return Err(NodeError::Storage(
                "scheduled-call creator indexes do not match canonical state".to_owned(),
            ));
        }
        let mut actual = self.derived_views.scheduled_calls.by_creator.iter();
        for expected in expected.iter() {
            let expected = expected?;
            let actual = actual.next().transpose()?;
            if actual.as_ref() != Some(&expected) {
                return Err(NodeError::Storage(
                    "scheduled-call creator indexes do not match canonical state".to_owned(),
                ));
            }
        }
        if actual.next().transpose()?.is_some() {
            return Err(NodeError::Storage(
                "scheduled-call creator index contains extra rows".to_owned(),
            ));
        }
        Ok(())
    }
}
