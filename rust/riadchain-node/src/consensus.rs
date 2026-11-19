use crate::block::Block;
use crate::canonical::{encode_signed_transaction, verify_transaction_id};
use crate::error::{NodeError, Result};
use crate::protocol::{BLOCK_ENVELOPE_RESERVE_BYTES, ProtocolParams};
use crate::state::{ChainState, Utxo, UtxoKey};
use crate::transaction::{
    ContractPayload, FilePayload, Transaction, TransactionPayload, TransactionType,
};
use crate::types::{Address, Amount};

/// Maximum positive clock skew accepted at the live node boundary.
///
/// This is deliberately not part of deterministic replay. Nodes use it before
/// producing or accepting a live block so a validator cannot advance chain
/// time arbitrarily ahead of reasonably synchronized peers.
pub const MAX_FUTURE_BLOCK_DRIFT_MS: u64 = 2_000;
const MAX_FILE_NAME_BYTES: usize = 255;
const MAX_FILE_MIME_TYPE_BYTES: usize = 127;

/// Whether a signing account's confirmed, spendable balance permits production.
///
/// Uses the replay-validated execution balance materialization. Contract accounts
/// and unclaimed validator rewards never confer block-production eligibility.
pub fn production_eligible(
    state: &ChainState,
    address: &Address,
    minimum_stake: Amount,
) -> Result<bool> {
    if address.is_contract() {
        return Ok(false);
    }
    let balance = state.execution_balance_of(address)?;
    Ok(!balance.is_zero() && balance >= minimum_stake)
}

fn eligible_successors<'a>(
    state: &'a ChainState,
    previous_validator: &'a Address,
    minimum_stake: Amount,
    authority: &'a impl Fn(&Address) -> Result<bool>,
) -> Result<impl Iterator<Item = Result<Utxo>> + 'a> {
    let balances = state.execution_native_balances()?;
    Ok(balances.iter().filter_map(move |entry| {
        let candidate = (|| {
            let (address, balance) = entry?;
            if &address == previous_validator
                || address.is_contract()
                || balance.is_zero()
                || balance < minimum_stake
                || !authority(&address)?
            {
                return Ok(None);
            }
            let representative = state
                .execution_representative_utxo(&address)?
                .ok_or_else(|| NodeError::consensus("funded successor has no active UTXO"))?;
            Ok(Some(representative))
        })();
        candidate.transpose()
    }))
}

/// Count the ordered candidates and locate their rotation without retaining
/// one record per funded account. The optional candidate index is rotated.
fn successor_positions(
    state: &ChainState,
    previous_validator: &Address,
    minimum_stake: Amount,
    candidate_address: Option<&Address>,
    authority: &impl Fn(&Address) -> Result<bool>,
) -> Result<(u64, u64, Option<u64>)> {
    let mut count = 0_u64;
    let mut pivot = 0_u64;
    let mut position = None;
    for candidate in eligible_successors(state, previous_validator, minimum_stake, authority)? {
        let candidate = candidate?;
        if candidate_address == Some(&candidate.address) {
            position = Some(count);
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| NodeError::consensus("successor count overflow"))?;
        if &candidate.address <= previous_validator {
            pivot = count;
        }
    }
    if pivot == count {
        pivot = 0;
    }
    let position = position.map(|position| {
        if position >= pivot {
            position - pivot
        } else {
            count - (pivot - position)
        }
    });
    Ok((count, pivot, position))
}

fn succession_window(previous_timestamp: u64, timestamp: u64, timeout: u64) -> Result<Option<u64>> {
    if timeout == 0 {
        return Err(NodeError::consensus("succession timeout must be positive"));
    }
    let elapsed = timestamp
        .checked_sub(previous_timestamp)
        .ok_or_else(|| NodeError::consensus("block timestamp moved backwards"))?;
    Ok(elapsed
        .checked_sub(timeout)
        .map(|elapsed| elapsed / timeout))
}

/// Select the funded successor for a deterministic timeout window.
///
/// The first window begins one timeout after the previous block. Subsequent
/// windows rotate through funded accounts, wrapping indefinitely so an offline
/// candidate cannot prevent another account from taking over. The lowest-key
/// UTXO represents the account; its individual amount need not meet the minimum.
pub fn selected_successor_at(
    state: &ChainState,
    previous_validator: &Address,
    minimum_stake: Amount,
    previous_timestamp: u64,
    timestamp: u64,
    timeout: u64,
) -> Result<Option<Utxo>> {
    selected_successor_with_authority(
        state,
        previous_validator,
        minimum_stake,
        previous_timestamp,
        timestamp,
        timeout,
        &|_| Ok(true),
    )
}

/// Select successors using the profile's explicit, pre-block production authorization.
pub(crate) fn selected_successor_with_authority(
    state: &ChainState,
    previous_validator: &Address,
    minimum_stake: Amount,
    previous_timestamp: u64,
    timestamp: u64,
    timeout: u64,
    authority: &impl Fn(&Address) -> Result<bool>,
) -> Result<Option<Utxo>> {
    let Some(window) = succession_window(previous_timestamp, timestamp, timeout)? else {
        return Ok(None);
    };
    let (count, pivot, _) =
        successor_positions(state, previous_validator, minimum_stake, None, authority)?;
    if count == 0 {
        return Ok(None);
    }
    let offset = window % count;
    let tail = count - pivot;
    let mut index = if offset < tail {
        pivot + offset
    } else {
        offset - tail
    };
    for candidate in eligible_successors(state, previous_validator, minimum_stake, authority)? {
        let candidate = candidate?;
        if index == 0 {
            return Ok(Some(candidate));
        }
        index -= 1;
    }
    Err(NodeError::Storage(
        "successor ordering changed during selection".to_owned(),
    ))
}

/// Return when a funded account next owns a succession window.
///
/// Returns `now` when the account is already selected, a future window start
/// when it must wait, or `None` when it is not an eligible successor. Callers
/// must wait for future results rather than producing future-dated blocks.
pub fn next_succession_timestamp(
    state: &ChainState,
    previous_validator: &Address,
    candidate_address: &Address,
    minimum_stake: Amount,
    previous_timestamp: u64,
    now: u64,
    timeout: u64,
) -> Result<Option<u64>> {
    next_succession_with_authority(
        state,
        previous_validator,
        candidate_address,
        minimum_stake,
        previous_timestamp,
        now,
        timeout,
        &|_| Ok(true),
    )
}

/// Calculate the next authorized candidate window without modifying the shared selector.
#[allow(clippy::too_many_arguments)]
pub(crate) fn next_succession_with_authority(
    state: &ChainState,
    previous_validator: &Address,
    candidate_address: &Address,
    minimum_stake: Amount,
    previous_timestamp: u64,
    now: u64,
    timeout: u64,
    authority: &impl Fn(&Address) -> Result<bool>,
) -> Result<Option<u64>> {
    if timeout == 0 {
        return Err(NodeError::consensus("succession timeout must be positive"));
    }
    let (count, _, index) = successor_positions(
        state,
        previous_validator,
        minimum_stake,
        Some(candidate_address),
        authority,
    )?;
    let Some(index) = index else {
        return Ok(None);
    };
    let first = previous_timestamp
        .checked_add(timeout)
        .ok_or_else(|| NodeError::consensus("timestamp overflow"))?;
    let window = now.checked_sub(first).map(|elapsed| elapsed / timeout);
    let target_window = match window {
        Some(window) if window % count == index => return Ok(Some(now)),
        Some(window) => {
            let current = window % count;
            let advance = if index > current {
                index - current
            } else {
                count - (current - index)
            };
            window
                .checked_add(advance)
                .ok_or_else(|| NodeError::consensus("succession window overflow"))?
        }
        None => index,
    };
    target_window
        .checked_mul(timeout)
        .and_then(|offset| first.checked_add(offset))
        .map(Some)
        .ok_or_else(|| NodeError::consensus("timestamp overflow"))
}

/// Validate deterministic block timestamp bounds.
///
/// The local wall clock is intentionally not an input.
pub fn validate_block_timestamp(
    block_timestamp: u64,
    previous_timestamp: u64,
    is_succession: bool,
    params: &ProtocolParams,
) -> Result<()> {
    let minimum_offset = if is_succession {
        params.succession_timeout_ms
    } else {
        params.network_mode.block_interval_ms()
    };
    let minimum = previous_timestamp
        .checked_add(minimum_offset)
        .ok_or_else(|| NodeError::consensus("timestamp overflow"))?;
    if block_timestamp < minimum {
        return Err(NodeError::consensus(format!(
            "block timestamp too early: minimum {minimum}, got {block_timestamp}"
        )));
    }
    // Downtime may last arbitrarily long. Live admission bounds future clock
    // skew separately; replay only checks deterministic minimum progression.
    Ok(())
}

/// Reject a live block timestamp that is too far ahead of the receiver clock.
///
/// Historical timestamps are accepted. This check is a local admission guard,
/// not a state-transition rule, because wall-clock time must never affect
/// deterministic replay or state hashes.
pub fn validate_live_block_clock(block_timestamp: u64, now_ms: u64) -> Result<()> {
    let maximum = now_ms
        .checked_add(MAX_FUTURE_BLOCK_DRIFT_MS)
        .ok_or_else(|| NodeError::consensus("local wall-clock overflow"))?;
    if block_timestamp > maximum {
        return Err(NodeError::consensus(format!(
            "block timestamp exceeds live clock allowance: maximum {maximum}, got {block_timestamp}"
        )));
    }
    Ok(())
}

/// Return the maximum age at which a local tip can still be considered fresh.
///
/// A healthy chain should either produce at the fixed interval or enter
/// succession by the timeout. The extra drift allowance prevents a small
/// amount of clock skew from flipping readiness at the exact boundary.
pub fn local_tip_freshness_window_ms(params: &ProtocolParams) -> u64 {
    params
        .succession_timeout_ms
        .saturating_add(MAX_FUTURE_BLOCK_DRIFT_MS)
        .max(
            params
                .network_mode
                .block_interval_ms()
                .saturating_mul(4)
                .saturating_add(MAX_FUTURE_BLOCK_DRIFT_MS),
        )
}

/// Validate block continuity and deterministic timestamp progression.
pub fn validate_block_shell(
    previous: &Block,
    block: &Block,
    params: &ProtocolParams,
) -> Result<()> {
    if block.index != previous.index + 1 {
        return Err(NodeError::consensus("block height is not contiguous"));
    }
    if block.chain_id != previous.chain_id {
        return Err(NodeError::consensus("block chain id mismatch"));
    }
    if block.previous_hash != previous.hash {
        return Err(NodeError::consensus("block previous hash mismatch"));
    }
    validate_block_timestamp(
        block.timestamp_ms,
        previous.timestamp_ms,
        block.is_succession,
        params,
    )
}

/// Validate succession-based validator replacement against the pre-block state.
pub fn validate_validator_succession(
    state: &ChainState,
    previous: &Block,
    block: &Block,
    params: &ProtocolParams,
) -> Result<()> {
    validate_succession_with_authority(state, previous, block, params, &|_| Ok(true))
}

/// Validate production against the profile's pre-block authority predicate.
pub(crate) fn validate_succession_with_authority(
    state: &ChainState,
    previous: &Block,
    block: &Block,
    params: &ProtocolParams,
    authority: &impl Fn(&Address) -> Result<bool>,
) -> Result<()> {
    let elapsed = block
        .timestamp_ms
        .checked_sub(previous.timestamp_ms)
        .ok_or_else(|| NodeError::consensus("block timestamp moved backwards"))?;
    let same_validator = block.validator_address == previous.validator_address;
    if !authority(&block.validator_address)? {
        return Err(NodeError::consensus(
            "account has no explicit production authority",
        ));
    }
    if !production_eligible(state, &block.validator_address, params.min_stake_satoshis)? {
        return Err(NodeError::consensus(
            "validator does not have the minimum confirmed spendable balance",
        ));
    }
    let recoverable = elapsed >= params.succession_timeout_ms;

    if !recoverable {
        if !same_validator {
            return Err(NodeError::consensus(
                "only current validator may produce before succession timeout",
            ));
        }
        if block.is_succession || block.succession_proof.is_some() {
            return Err(NodeError::consensus(
                "succession proof is forbidden before timeout",
            ));
        }
        return Ok(());
    }

    if same_validator {
        if block.is_succession || block.succession_proof.is_some() {
            return Err(NodeError::consensus(
                "current validator must not mark a succession block",
            ));
        }
        return Ok(());
    }

    if !block.is_succession {
        return Err(NodeError::consensus(
            "replacement validator must mark succession block",
        ));
    }
    let selected = selected_successor_with_authority(
        state,
        &previous.validator_address,
        params.min_stake_satoshis,
        previous.timestamp_ms,
        block.timestamp_ms,
        params.succession_timeout_ms,
        authority,
    )?
    .ok_or_else(|| NodeError::consensus("no eligible validator successor"))?;
    if block.validator_address != selected.address {
        return Err(NodeError::consensus(
            "validator is not the deterministic successor",
        ));
    }
    let proof = block
        .succession_proof
        .as_ref()
        .ok_or_else(|| NodeError::consensus("succession block missing stake proof"))?;
    let key = UtxoKey {
        tx_id: proof.tx_id.clone(),
        output_index: proof.output_index,
    };
    let utxo = state
        .utxo(&key)?
        .ok_or_else(|| NodeError::consensus("succession proof UTXO not found"))?;
    if utxo.address != block.validator_address {
        return Err(NodeError::consensus(
            "succession proof address does not match validator",
        ));
    }
    if utxo.amount != proof.amount {
        return Err(NodeError::consensus(
            "succession proof amount does not match UTXO",
        ));
    }
    if key != selected.key {
        return Err(NodeError::consensus(
            "succession proof is not the deterministic stake output",
        ));
    }
    if block.transactions.iter().any(|tx| {
        tx.inputs
            .iter()
            .any(|input| input.tx_id == key.tx_id && input.output_index == key.output_index)
    }) {
        return Err(NodeError::consensus(
            "succession proof UTXO cannot be spent in the succession block",
        ));
    }
    Ok(())
}

/// Validate block byte and transaction-count limits.
pub fn validate_block_limits(block: &Block, params: &ProtocolParams) -> Result<()> {
    if block.transactions.len() as u64 > params.max_transactions_per_block {
        return Err(NodeError::consensus(
            "block transaction count exceeds limit",
        ));
    }
    let block_bytes = crate::json_size::serialized_len(block)? as u64;
    if block_bytes > params.max_block_bytes {
        return Err(NodeError::consensus("block bytes exceed limit"));
    }
    Ok(())
}

/// Validate transaction shape before execution.
pub fn validate_transaction_shape(tx: &Transaction, params: &ProtocolParams) -> Result<()> {
    verify_transaction_id(tx)?;
    if tx.outputs.len() as u64 > params.max_outputs_per_transaction {
        return Err(NodeError::consensus("too many transaction outputs"));
    }
    let tx_bytes = encode_signed_transaction(tx)?.len() as u64;
    if tx_bytes > params.max_tx_bytes {
        return Err(NodeError::consensus("transaction bytes exceed limit"));
    }
    // Blocks persist JSON while fee calculation uses canonical transaction bytes.
    // Reject an inflated JSON transaction at admission instead of retaining one
    // that can never fit any block under this network's envelope limit.
    let stored_tx_limit = params
        .max_block_bytes
        .checked_sub(BLOCK_ENVELOPE_RESERVE_BYTES)
        .ok_or_else(|| NodeError::consensus("block envelope exceeds block byte limit"))?;
    if crate::json_size::serialized_len(tx)? as u64 > stored_tx_limit {
        return Err(NodeError::consensus(
            "stored transaction JSON exceeds block transaction capacity",
        ));
    }
    if tx.tx_type == TransactionType::Contract {
        let gas_limit = tx
            .gas_limit
            .ok_or_else(|| NodeError::consensus("CONTRACT transaction requires gas limit"))?;
        if gas_limit == 0 {
            return Err(NodeError::consensus(
                "CONTRACT transaction gas limit must be positive",
            ));
        }
        if gas_limit > params.gas_schedule.max_gas_per_tx {
            return Err(NodeError::consensus("transaction gas limit exceeded"));
        }
    }
    let capability_authorized = match &tx.payload {
        TransactionPayload::Contract(ContractPayload::Call { authorization, .. }) => {
            authorization.is_some()
        }
        TransactionPayload::File(file) => file.authorization.is_some(),
        _ => false,
    };
    if tx.tx_type != TransactionType::Coinbase && tx.inputs.is_empty() && !capability_authorized {
        return Err(NodeError::consensus(
            "non-coinbase transaction requires input",
        ));
    }
    if tx
        .outputs
        .iter()
        .any(|output| output.amount_satoshis.is_zero())
    {
        return Err(NodeError::consensus(
            "transaction output amount must be positive",
        ));
    }
    Ok(())
}

/// Calculate the minimum fee required by protocol params.
pub fn calculate_required_fee(tx: &Transaction, params: &ProtocolParams) -> Result<Amount> {
    let schedule = &params.fee_schedule;
    let mut fee = schedule.base_fee_satoshis;
    let byte_fee = schedule
        .byte_rate_satoshis
        .checked_mul_u128(encode_signed_transaction(tx)?.len() as u128)?;
    fee = fee.checked_add(byte_fee)?;
    if tx.tx_type == TransactionType::File
        && let TransactionPayload::File(file) = &tx.payload
    {
        fee = fee.checked_add(
            schedule
                .storage_rate_satoshis
                .checked_mul_u128(file.size as u128)?,
        )?;
    }
    if tx.tx_type == TransactionType::Contract {
        fee = fee.checked_add(calculate_gas_execution_fee(
            tx.gas_limit.unwrap_or(0),
            params,
        )?)?;
    }
    Ok(fee)
}

/// Calculate the deterministic execution fee for a quantity of consumed gas.
///
/// Gas is charged in whole `gas_units_per_satoshi` buckets, matching the
/// maximum-fee reservation made during transaction admission.
pub fn calculate_gas_execution_fee(gas: u64, params: &ProtocolParams) -> Result<Amount> {
    let schedule = &params.fee_schedule;
    let units = schedule.gas_units_per_satoshi.as_u128();
    if units == 0 {
        return Err(NodeError::consensus(
            "gas units per satoshi must be positive",
        ));
    }
    let buckets = (gas as u128).div_ceil(units);
    schedule.gas_rate_satoshis.checked_mul_u128(buckets)
}

/// Calculate the unused-gas refund from a transaction gas reservation.
pub fn calculate_gas_refund(
    gas_limit: u64,
    gas_used: u64,
    params: &ProtocolParams,
) -> Result<Amount> {
    if gas_used > gas_limit {
        return Err(NodeError::consensus(
            "contract execution exceeded its gas limit",
        ));
    }
    calculate_gas_execution_fee(gas_limit, params)?
        .checked_sub(calculate_gas_execution_fee(gas_used, params)?)
}

/// Validate a canonical FILE payload.
pub fn validate_file_payload(file: &FilePayload, params: &ProtocolParams) -> Result<()> {
    crate::unixfs::validate_cid(&file.cid)
        .map_err(|error| NodeError::consensus(error.to_string()))?;
    if file.storage != "helia" {
        return Err(NodeError::consensus("unsupported FILE storage backend"));
    }
    if file.size > params.max_file_bytes {
        return Err(NodeError::consensus(
            "FILE payload size exceeds protocol limit",
        ));
    }
    if let Some(filename) = &file.filename
        && (filename.is_empty()
            || filename.trim() != filename
            || filename.len() > MAX_FILE_NAME_BYTES
            || filename == "."
            || filename == ".."
            || filename
                .chars()
                .any(|character| character.is_control() || matches!(character, '/' | '\\')))
    {
        return Err(NodeError::consensus("invalid canonical FILE filename"));
    }
    if let Some(mime_type) = &file.mime_type {
        let mut parts = mime_type.split('/');
        let media_type = parts.next().unwrap_or_default();
        let subtype = parts.next().unwrap_or_default();
        if mime_type.is_empty()
            || mime_type.len() > MAX_FILE_MIME_TYPE_BYTES
            || parts.next().is_some()
            || !is_mime_token(media_type)
            || !is_mime_token(subtype)
        {
            return Err(NodeError::consensus("invalid canonical FILE MIME type"));
        }
    }
    Ok(())
}

fn is_mime_token(value: &str) -> bool {
    value
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                )
        })
}

/// Validate block FILE availability attestations.
pub fn validate_file_availability(
    block: &Block,
    expected_file_tx_count: usize,
    params: &ProtocolParams,
) -> Result<()> {
    if block.file_availability.len() != expected_file_tx_count {
        return Err(NodeError::consensus(
            "block file availability entries do not match FILE transaction count",
        ));
    }
    let file_transactions = block
        .transactions
        .iter()
        .filter(|transaction| transaction.tx_type == TransactionType::File);
    for (transaction, entry) in file_transactions.zip(&block.file_availability) {
        let TransactionPayload::File(file) = &transaction.payload else {
            return Err(NodeError::consensus(
                "FILE transaction has a mismatched payload type",
            ));
        };
        validate_file_payload(file, params)?;
        if transaction.id != entry.tx_id || file.cid != entry.cid || file.size != entry.size {
            return Err(NodeError::consensus(
                "file availability is not in canonical transaction order or does not match its FILE payload",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::FileAvailability;
    use crate::transaction::TxOutput;
    use crate::types::{Address, BlockHash, ChainId, TransactionId};

    const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

    fn file_transaction(digit: char, size: u64) -> Transaction {
        Transaction {
            id: TransactionId::parse(digit.to_string().repeat(64)).unwrap(),
            chain_id: ChainId::parse("file-consensus-test").unwrap(),
            tx_type: TransactionType::File,
            inputs: Vec::new(),
            outputs: Vec::new(),
            payload: TransactionPayload::File(FilePayload {
                cid: CID.to_owned(),
                size,
                storage: "helia".to_owned(),
                filename: None,
                mime_type: None,
                authorization: None,
            }),
            timestamp_ms: 0,
            expiry_height: None,
            gas_limit: None,
        }
    }

    #[test]
    fn deterministic_timestamp_and_live_clock_boundaries_are_inclusive() {
        let params = ProtocolParams {
            succession_timeout_ms: 30_000,
            ..ProtocolParams::default()
        };
        let previous = 100_000;

        assert!(validate_block_timestamp(109_999, previous, false, &params).is_err());
        assert!(validate_block_timestamp(110_000, previous, false, &params).is_ok());
        assert!(validate_block_timestamp(125_000, previous, false, &params).is_ok());
        assert!(validate_block_timestamp(125_001, previous, false, &params).is_ok());
        assert!(validate_block_timestamp(u64::MAX, previous, false, &params).is_ok());

        assert!(validate_block_timestamp(129_999, previous, true, &params).is_err());
        assert!(validate_block_timestamp(130_000, previous, true, &params).is_ok());
        assert!(validate_block_timestamp(140_000, previous, true, &params).is_ok());
        assert!(validate_block_timestamp(140_001, previous, true, &params).is_ok());
        assert!(validate_block_timestamp(u64::MAX, previous, true, &params).is_ok());

        let now = 1_000_000;
        assert!(validate_live_block_clock(0, now).is_ok());
        assert!(validate_live_block_clock(now, now).is_ok());
        assert!(validate_live_block_clock(now + MAX_FUTURE_BLOCK_DRIFT_MS, now).is_ok());
        assert!(validate_live_block_clock(now + MAX_FUTURE_BLOCK_DRIFT_MS + 1, now).is_err());
    }

    #[test]
    fn timestamp_arithmetic_fails_closed_without_wrapping() {
        let params = ProtocolParams {
            succession_timeout_ms: 30_000,
            ..ProtocolParams::default()
        };

        assert!(validate_block_timestamp(u64::MAX, u64::MAX - 9_999, false, &params).is_err());
        assert!(validate_block_timestamp(u64::MAX, u64::MAX - 29_999, true, &params).is_err());
        assert!(validate_live_block_clock(u64::MAX, u64::MAX).is_err());
        assert_eq!(local_tip_freshness_window_ms(&params), 42_000);
    }

    #[test]
    fn successor_selection_is_independent_of_utxo_insertion_order() {
        let current = Address::parse("0xffffffffffffffffffffffffffffffffffffffff").unwrap();
        let first = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let sparse = Address::parse("0x9999999999999999999999999999999999999999").unwrap();
        let minimum = Amount::from_satoshis(100);
        let genesis_tx = TransactionId::parse("00".repeat(32)).unwrap();
        let low_key = TransactionId::parse("11".repeat(32)).unwrap();
        let high_key = TransactionId::parse("22".repeat(32)).unwrap();
        let below_key = TransactionId::parse("01".repeat(32)).unwrap();
        let sparse_key = TransactionId::parse("33".repeat(32)).unwrap();
        let current_key = TransactionId::parse("44".repeat(32)).unwrap();
        let entries = [
            (low_key.clone(), first.clone(), minimum),
            (high_key, first.clone(), Amount::from_satoshis(101)),
            (below_key, first.clone(), Amount::from_satoshis(99)),
            (sparse_key, sparse, minimum),
            (current_key, current.clone(), Amount::from_satoshis(1_000)),
        ];

        let build = |reverse: bool| {
            let mut state = ChainState::new(ProtocolParams::default()).unwrap();
            state.initialize_genesis(&genesis_tx, &[]).unwrap();
            let iterator: Box<dyn Iterator<Item = &(TransactionId, Address, Amount)>> = if reverse {
                Box::new(entries.iter().rev())
            } else {
                Box::new(entries.iter())
            };
            for (tx_id, address, amount) in iterator {
                state
                    .create_outputs(
                        tx_id,
                        &[TxOutput {
                            address: address.clone(),
                            amount_satoshis: *amount,
                        }],
                        1,
                    )
                    .unwrap();
            }
            state
        };

        let forward = build(false);
        let reverse = build(true);
        assert_eq!(forward, reverse);
        let expected = UtxoKey {
            tx_id: TransactionId::parse("01".repeat(32)).unwrap(),
            output_index: 0,
        };
        let selected_forward = selected_successor_at(&forward, &current, minimum, 0, 20, 20)
            .unwrap()
            .unwrap();
        let selected_reverse = selected_successor_at(&reverse, &current, minimum, 0, 20, 20)
            .unwrap()
            .unwrap();
        assert_eq!(selected_forward, selected_reverse);
        assert_eq!(selected_forward.address, first);
        assert_eq!(selected_forward.key, expected);
        assert_eq!(selected_forward.amount, Amount::from_satoshis(99));
    }

    #[test]
    fn fragmented_successors_keep_representative_keys_and_rotating_windows() {
        let before = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let previous = Address::parse("0x2222222222222222222222222222222222222222").unwrap();
        let after = Address::parse("0x3333333333333333333333333333333333333333").unwrap();
        let underfunded = Address::parse("0x4444444444444444444444444444444444444444").unwrap();
        let contract = Address::parse("0xc000000000000000000000000000000000000001").unwrap();
        let tx_id = TransactionId::parse("55".repeat(32)).unwrap();
        let mut outputs = Vec::new();
        for owner in [&after, &before] {
            outputs.extend((0..256).map(|_| TxOutput {
                address: owner.clone(),
                amount_satoshis: Amount::from_satoshis(1),
            }));
        }
        for (owner, amount) in [(&previous, 1_000), (&underfunded, 199), (&contract, 1_000)] {
            outputs.push(TxOutput {
                address: owner.clone(),
                amount_satoshis: Amount::from_satoshis(amount),
            });
        }
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        state.create_outputs(&tx_id, &outputs, 1).unwrap();
        let base = state.clone();
        let minimum = Amount::from_satoshis(200);
        assert!(
            selected_successor_at(&state, &previous, minimum, 1_000, 1_019, 20)
                .unwrap()
                .is_none()
        );
        for (timestamp, address, output_index) in [
            (1_020, &after, 0),
            (1_039, &after, 0),
            (1_040, &before, 256),
            (1_060, &after, 0),
            (1_080, &before, 256),
        ] {
            let selected = selected_successor_at(&state, &previous, minimum, 1_000, timestamp, 20)
                .unwrap()
                .unwrap();
            assert_eq!(&selected.address, address);
            assert_eq!(
                selected.key,
                UtxoKey {
                    tx_id: tx_id.clone(),
                    output_index
                }
            );
            assert_eq!(selected.amount, Amount::from_satoshis(1));
        }
        assert_eq!(
            next_succession_timestamp(&state, &previous, &before, minimum, 1_000, 1_000, 20)
                .unwrap(),
            Some(1_040)
        );
        assert_eq!(
            next_succession_timestamp(&state, &previous, &after, minimum, 1_000, 1_030, 20)
                .unwrap(),
            Some(1_030)
        );
        assert_eq!(
            next_succession_timestamp(&state, &previous, &after, minimum, 1_000, 1_050, 20)
                .unwrap(),
            Some(1_060)
        );
        assert_eq!(
            next_succession_timestamp(&state, &previous, &contract, minimum, 1_000, 1_020, 20)
                .unwrap(),
            None
        );
        assert_eq!(state, base);
    }

    #[test]
    fn many_successors_keep_rotation_and_window_positions_across_disk_pages() {
        const OWNERS: u64 = 2_049;
        let owner = |number: u64| Address::parse(format!("0x{number:040x}")).unwrap();
        let previous = owner(1_024);
        let mut state = ChainState::new(ProtocolParams::default()).unwrap();
        state
            .create_outputs(
                &TransactionId::parse("99".repeat(32)).unwrap(),
                &(1..=OWNERS)
                    .rev()
                    .map(|number| TxOutput {
                        address: owner(number),
                        amount_satoshis: Amount::from_satoshis(100),
                    })
                    .collect::<Vec<_>>(),
                1,
            )
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let directory = tempfile::tempdir().unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        state.enable_disk_state(Some(directory.path())).unwrap();
        for window in [0, 1, 1_024, 1_025, 2_047, 2_048, 4_097, 10_000] {
            let offset = window % (OWNERS - 1);
            let number = if offset < 1_025 {
                1_025 + offset
            } else {
                1 + offset - 1_025
            };
            let expected = owner(number);
            let selected = selected_successor_at(
                &state,
                &previous,
                Amount::from_satoshis(100),
                0,
                window + 1,
                1,
            )
            .unwrap()
            .unwrap();
            assert_eq!(selected.address, expected);
            assert_eq!(selected.key.output_index, (OWNERS - number) as u32);
            assert_eq!(
                next_succession_timestamp(
                    &state,
                    &previous,
                    &expected,
                    Amount::from_satoshis(100),
                    0,
                    window + 1,
                    1,
                )
                .unwrap(),
                Some(window + 1)
            );
            assert_eq!(
                next_succession_timestamp(
                    &state,
                    &previous,
                    &expected,
                    Amount::from_satoshis(100),
                    0,
                    0,
                    1,
                )
                .unwrap(),
                Some(offset + 1)
            );
        }
    }

    #[test]
    fn gas_fee_and_refund_round_up_by_governed_bucket() {
        let params = ProtocolParams::default();
        assert_eq!(
            calculate_gas_execution_fee(0, &params).unwrap(),
            Amount::ZERO
        );
        assert_eq!(
            calculate_gas_execution_fee(1, &params).unwrap(),
            params.fee_schedule.gas_rate_satoshis
        );
        assert_eq!(
            calculate_gas_execution_fee(10, &params).unwrap(),
            params.fee_schedule.gas_rate_satoshis
        );
        assert_eq!(
            calculate_gas_execution_fee(11, &params).unwrap(),
            params
                .fee_schedule
                .gas_rate_satoshis
                .checked_mul_u128(2)
                .unwrap()
        );
        assert_eq!(
            calculate_gas_refund(100, 41, &params).unwrap(),
            params
                .fee_schedule
                .gas_rate_satoshis
                .checked_mul_u128(5)
                .unwrap()
        );
        assert!(calculate_gas_refund(100, 101, &params).is_err());
    }

    #[test]
    fn invalid_zero_gas_bucket_fails_without_panicking() {
        let mut params = ProtocolParams::default();
        params.fee_schedule.gas_units_per_satoshi = Amount::ZERO;
        assert!(calculate_gas_execution_fee(1, &params).is_err());
    }

    #[test]
    fn file_metadata_is_bounded_and_safe_for_downstream_consumers() {
        let params = ProtocolParams::default();
        let valid = FilePayload {
            cid: CID.to_owned(),
            size: 1,
            storage: "helia".to_owned(),
            filename: Some("note.txt".to_owned()),
            mime_type: Some("application/vnd.riadchain+json".to_owned()),
            authorization: None,
        };
        assert!(validate_file_payload(&valid, &params).is_ok());

        for mutate in [
            |file: &mut FilePayload| file.filename = Some("../secret".to_owned()),
            |file: &mut FilePayload| file.filename = Some("x".repeat(256)),
            |file: &mut FilePayload| file.mime_type = Some("Text/Plain".to_owned()),
            |file: &mut FilePayload| file.mime_type = Some("text/plain; charset=utf-8".to_owned()),
        ] {
            let mut invalid = valid.clone();
            mutate(&mut invalid);
            assert!(validate_file_payload(&invalid, &params).is_err());
        }
    }

    #[test]
    fn file_availability_must_follow_file_transaction_order() {
        let first = file_transaction('a', 1);
        let second = file_transaction('b', 2);
        let block = Block {
            protocol_version: crate::protocol_version::INITIAL_PROTOCOL_VERSION,
            index: 1,
            chain_id: ChainId::parse("file-consensus-test").unwrap(),
            timestamp_ms: 0,
            transactions: vec![first.clone(), second.clone()],
            file_availability: vec![
                FileAvailability {
                    tx_id: second.id,
                    cid: CID.to_owned(),
                    size: 2,
                },
                FileAvailability {
                    tx_id: first.id,
                    cid: CID.to_owned(),
                    size: 1,
                },
            ],
            previous_hash: BlockHash::parse("0".repeat(64)).unwrap(),
            state_hash: BlockHash::parse("1".repeat(64)).unwrap(),
            hash: BlockHash::parse("2".repeat(64)).unwrap(),
            validator_public_key: None,
            validator_address: Address::parse(format!("0x{:040x}", 1)).unwrap(),
            validator_signature: "signature".to_owned(),
            is_succession: false,
            succession_proof: None,
        };
        assert!(validate_file_availability(&block, 2, &ProtocolParams::default()).is_err());
    }
}
