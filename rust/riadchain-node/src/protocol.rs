use crate::error::{NodeError, Result};
use crate::types::Amount;
use serde::{Deserialize, Serialize};

/// Maximum canonical encoded size of one contract storage or return value.
pub const MAX_CONTRACT_VALUE_BYTES: usize = 64 * 1024;

/// Fixed interval between ordinary blocks, in milliseconds.
pub const BLOCK_INTERVAL_MS: u64 = 10_000;
/// Fixed fast interval for isolated regression-test networks.
pub const REGTEST_BLOCK_INTERVAL_MS: u64 = 100;

/// Genesis-authenticated network rules; a local flag cannot change them later.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// Ordinary private home or company network.
    #[default]
    Private,
    /// Disposable developer network with accelerated block cadence.
    Regtest,
}

impl NetworkMode {
    /// Fixed minimum interval for ordinary blocks in this network mode.
    pub const fn block_interval_ms(self) -> u64 {
        match self {
            Self::Private => BLOCK_INTERVAL_MS,
            Self::Regtest => REGTEST_BLOCK_INTERVAL_MS,
        }
    }

    /// Stable public representation used in genesis and RPC.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Regtest => "regtest",
        }
    }
}
/// Smallest allowed succession timeout: three ordinary blocks.
pub const MIN_SUCCESSION_TIMEOUT_MS: u64 = 3 * BLOCK_INTERVAL_MS;
/// Longest allowed private-network succession timeout: one hour.
pub const MAX_SUCCESSION_TIMEOUT_MS: u64 = 60 * 60 * 1_000;
/// Minimum transaction capacity preserves useful signed contract operations.
pub const MIN_MAX_TX_BYTES: u64 = 128 * 1024;
/// Space reserved around stored transaction JSON for the block envelope.
pub const BLOCK_ENVELOPE_RESERVE_BYTES: u64 = 64 * 1024;
/// Minimum archive object capacity: one MiB.
pub const MIN_MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum transactions per block, including coinbase.
pub const MAX_TRANSACTIONS_PER_BLOCK: u64 = 10_000;
/// Maximum outputs per transaction or genesis fan-out.
pub const MAX_OUTPUTS: u64 = 4_096;
/// Longest pending-transaction retention: seven days.
pub const MAX_MEMPOOL_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
/// Maximum peer acknowledgements required for a FILE transaction.
pub const MAX_FILE_PEER_ACKS: u64 = 8;
/// Longest lifetime for a FILE peer acknowledgement: ten minutes.
pub const MAX_FILE_PEER_ACK_TTL_MS: u64 = 10 * 60 * 1_000;
/// Minimum production balance: one satoshi, so an empty account can never produce.
pub const MIN_STAKE_SATOSHIS: u128 = 1;
/// Maximum production balance requirement: one million RDC, a provisional policy limit.
pub const MAX_STAKE_SATOSHIS: u128 = 100_000_000_000_000;
/// Maximum per-block subsidy: ten thousand RDC, a provisional policy limit.
pub const MAX_BLOCK_SUBSIDY_SATOSHIS: u128 = 1_000_000_000_000;
/// Maximum fixed transaction fee: one RDC, a provisional policy limit.
pub const MAX_BASE_FEE_SATOSHIS: u128 = 100_000_000;
/// Provisional maximum fee rate per canonical transaction byte or gas bucket.
pub const MAX_BYTE_OR_GAS_FEE_RATE_SATOSHIS: u128 = 1_000;
/// Provisional maximum fee rate per stored FILE byte.
pub const MAX_STORAGE_FEE_RATE_SATOSHIS: u128 = 10_000;
/// Minimum transaction gas capacity for ordinary contract operations.
pub const MIN_MAX_GAS_PER_TX: u64 = 100_000;

/// Largest transaction the HTTP and canonical encoders will accept.
pub const HARD_MAX_TX_BYTES: u64 = 16 * 1024 * 1024;
/// Largest canonical block record supported by durable storage.
pub const HARD_MAX_BLOCK_BYTES: u64 = 64 * 1024 * 1024;
/// Largest FILE object supported by the staging transport.
pub const HARD_MAX_FILE_BYTES: u64 = 300 * 1024 * 1024;

/// Fee policy used by transaction validation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FeeSchedule {
    /// Fixed fee charged to every non-coinbase transaction.
    #[serde(alias = "baseFeeSatoshis")]
    pub base_fee_satoshis: Amount,
    /// Fee per canonical signed transaction byte.
    #[serde(alias = "byteRateSatoshis")]
    pub byte_rate_satoshis: Amount,
    /// Fee per gas-rate bucket.
    #[serde(alias = "gasRateSatoshis")]
    pub gas_rate_satoshis: Amount,
    /// Gas units covered by one gas-rate fee unit.
    #[serde(alias = "gasUnitsPerSatoshi")]
    pub gas_units_per_satoshi: Amount,
    /// Fee per stored file byte.
    #[serde(alias = "storageRateSatoshis")]
    pub storage_rate_satoshis: Amount,
}

/// Block and transaction gas policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GasSchedule {
    /// Maximum gas one transaction may request.
    #[serde(alias = "maxGasPerTx")]
    pub max_gas_per_tx: u64,
    /// Maximum gas a block may include.
    #[serde(alias = "blockGasLimit")]
    pub block_gas_limit: u64,
}

/// Deterministic VM resource limits.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmLimits {
    /// Maximum data stack depth.
    #[serde(alias = "maxStackDepth")]
    pub max_stack_depth: u32,
    /// Maximum return stack depth.
    #[serde(alias = "maxReturnStackDepth")]
    pub max_return_stack_depth: u32,
    /// Maximum addressable VM memory cells.
    #[serde(alias = "maxMemoryCells")]
    pub max_memory_cells: u32,
    /// Maximum instructions per transaction.
    #[serde(alias = "maxInstructions")]
    pub max_instructions: u32,
    /// Maximum string size.
    #[serde(alias = "maxStringChars")]
    pub max_string_chars: u32,
    /// Maximum array length.
    #[serde(alias = "maxArrayLength")]
    pub max_array_length: u32,
    /// Maximum bigint width.
    #[serde(alias = "maxBigIntBits")]
    pub max_big_int_bits: u32,
    /// Maximum exponent for integer power operations.
    #[serde(alias = "maxPowExponent")]
    pub max_pow_exponent: u32,
}

/// Absolute gas ceilings enforced by this binary.
pub const HARD_MAX_GAS_SCHEDULE: GasSchedule = GasSchedule {
    max_gas_per_tx: 10_000_000,
    block_gas_limit: 50_000_000,
};

/// Absolute Charlie resource ceilings enforced by this binary.
pub const HARD_MAX_VM_LIMITS: VmLimits = VmLimits {
    max_stack_depth: 8_192,
    max_return_stack_depth: 8_192,
    max_memory_cells: 1_048_576,
    max_instructions: 1_000_000,
    max_string_chars: 65_536,
    max_array_length: 16_384,
    max_big_int_bits: 4_096,
    max_pow_exponent: 1_024,
};

/// Operational VM policy floors, preserving useful integer and contract primitives.
/// These are protocol policy limits, not a benchmark of a particular machine.
pub const MIN_VM_LIMITS: VmLimits = VmLimits {
    max_stack_depth: 64,
    max_return_stack_depth: 64,
    max_memory_cells: 1_024,
    max_instructions: 10_000,
    max_string_chars: 4_096,
    max_array_length: 256,
    max_big_int_bits: 256,
    max_pow_exponent: 256,
};

/// Consensus-critical protocol parameters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolParams {
    /// Immutable network mode, authenticated by signed genesis and state commitments.
    #[serde(alias = "networkMode")]
    pub network_mode: NetworkMode,
    /// Fixed block interval for the authenticated mode, reported for clients.
    pub block_interval_ms: u64,
    /// Subsidy minted by each non-genesis block.
    pub block_subsidy_satoshis: Amount,
    /// Minimum validator stake.
    pub min_stake_satoshis: Amount,
    /// Succession timeout.
    pub succession_timeout_ms: u64,
    /// Maximum canonical signed transaction bytes.
    pub max_tx_bytes: u64,
    /// Maximum FILE payload bytes.
    pub max_file_bytes: u64,
    /// Maximum stored JSON block bytes.
    pub max_block_bytes: u64,
    /// Maximum transactions per block including coinbase.
    pub max_transactions_per_block: u64,
    /// Maximum outputs per transaction.
    pub max_outputs_per_transaction: u64,
    /// Mempool max age.
    pub mempool_max_age_ms: u64,
    /// Peer ack count required to mine FILE transactions.
    pub file_min_peer_acks_for_mining: u64,
    /// Peer ack TTL.
    pub file_peer_ack_ttl_ms: u64,
    /// Fee schedule.
    pub fee_schedule: FeeSchedule,
    /// Gas schedule.
    pub gas_schedule: GasSchedule,
    /// VM limits.
    pub vm_limits: VmLimits,
}

impl Default for ProtocolParams {
    fn default() -> Self {
        Self {
            network_mode: NetworkMode::Private,
            block_interval_ms: BLOCK_INTERVAL_MS,
            block_subsidy_satoshis: Amount::from_satoshis(1000 * 100_000_000),
            min_stake_satoshis: Amount::from_satoshis(100_000_000),
            succession_timeout_ms: 120_000,
            max_tx_bytes: 1_000_000,
            max_file_bytes: 300 * 1024 * 1024,
            max_block_bytes: 10_000_000,
            max_transactions_per_block: 10_000,
            max_outputs_per_transaction: 512,
            mempool_max_age_ms: 24 * 60 * 60 * 1000,
            file_min_peer_acks_for_mining: 1,
            file_peer_ack_ttl_ms: 30_000,
            fee_schedule: FeeSchedule {
                base_fee_satoshis: Amount::from_satoshis(100_000),
                byte_rate_satoshis: Amount::from_satoshis(100),
                gas_rate_satoshis: Amount::from_satoshis(1),
                gas_units_per_satoshi: Amount::from_satoshis(10),
                storage_rate_satoshis: Amount::from_satoshis(1_000),
            },
            gas_schedule: GasSchedule {
                max_gas_per_tx: 10_000_000,
                block_gas_limit: 50_000_000,
            },
            vm_limits: VmLimits {
                max_stack_depth: 8192,
                max_return_stack_depth: 8192,
                max_memory_cells: 1_048_576,
                max_instructions: 1_000_000,
                max_string_chars: 65_536,
                max_array_length: 16_384,
                max_big_int_bits: 4096,
                max_pow_exponent: 1024,
            },
        }
    }
}

impl ProtocolParams {
    /// Accelerated defaults for a disposable developer network, using the same execution rules.
    pub fn regtest() -> Self {
        Self {
            network_mode: NetworkMode::Regtest,
            block_interval_ms: REGTEST_BLOCK_INTERVAL_MS,
            succession_timeout_ms: 12 * REGTEST_BLOCK_INTERVAL_MS,
            file_min_peer_acks_for_mining: 0,
            ..Self::default()
        }
    }

    /// Validate fixed rules, provisional private-network policy bounds and resource relationships.
    pub fn validate(&self) -> Result<()> {
        let interval = self.network_mode.block_interval_ms();
        let max_succession_timeout = match self.network_mode {
            NetworkMode::Private => MAX_SUCCESSION_TIMEOUT_MS,
            NetworkMode::Regtest => 60 * interval,
        };
        if self.block_interval_ms != interval {
            return Err(NodeError::invalid(
                "block_interval_ms",
                format!(
                    "{} network cadence must equal {interval} ms",
                    self.network_mode.as_str()
                ),
            ));
        }
        let scalar_bounds = [
            (
                "succession_timeout_ms",
                self.succession_timeout_ms,
                3 * interval,
                max_succession_timeout,
            ),
            (
                "max_tx_bytes",
                self.max_tx_bytes,
                MIN_MAX_TX_BYTES,
                HARD_MAX_TX_BYTES,
            ),
            (
                "max_block_bytes",
                self.max_block_bytes,
                MIN_MAX_TX_BYTES + BLOCK_ENVELOPE_RESERVE_BYTES,
                HARD_MAX_BLOCK_BYTES,
            ),
            (
                "max_file_bytes",
                self.max_file_bytes,
                MIN_MAX_FILE_BYTES,
                HARD_MAX_FILE_BYTES,
            ),
            (
                "max_transactions_per_block",
                self.max_transactions_per_block,
                2,
                MAX_TRANSACTIONS_PER_BLOCK,
            ),
            (
                "max_outputs_per_transaction",
                self.max_outputs_per_transaction,
                2,
                MAX_OUTPUTS,
            ),
            (
                "mempool_max_age_ms",
                self.mempool_max_age_ms,
                interval,
                MAX_MEMPOOL_AGE_MS,
            ),
            (
                "file_min_peer_acks_for_mining",
                self.file_min_peer_acks_for_mining,
                0,
                MAX_FILE_PEER_ACKS,
            ),
            (
                "file_peer_ack_ttl_ms",
                self.file_peer_ack_ttl_ms,
                interval,
                MAX_FILE_PEER_ACK_TTL_MS,
            ),
            (
                "gas_schedule.max_gas_per_tx",
                self.gas_schedule.max_gas_per_tx,
                MIN_MAX_GAS_PER_TX,
                HARD_MAX_GAS_SCHEDULE.max_gas_per_tx,
            ),
            (
                "gas_schedule.block_gas_limit",
                self.gas_schedule.block_gas_limit,
                MIN_MAX_GAS_PER_TX,
                HARD_MAX_GAS_SCHEDULE.block_gas_limit,
            ),
        ];
        for (field, value, minimum, maximum) in scalar_bounds {
            validate_bound(
                field,
                u128::from(value),
                u128::from(minimum),
                u128::from(maximum),
            )?;
        }
        let amount_bounds = [
            (
                "min_stake_satoshis",
                self.min_stake_satoshis.as_u128(),
                MIN_STAKE_SATOSHIS,
                MAX_STAKE_SATOSHIS,
            ),
            (
                "block_subsidy_satoshis",
                self.block_subsidy_satoshis.as_u128(),
                0,
                MAX_BLOCK_SUBSIDY_SATOSHIS,
            ),
            (
                "fee_schedule.base_fee_satoshis",
                self.fee_schedule.base_fee_satoshis.as_u128(),
                0,
                MAX_BASE_FEE_SATOSHIS,
            ),
            (
                "fee_schedule.byte_rate_satoshis",
                self.fee_schedule.byte_rate_satoshis.as_u128(),
                0,
                MAX_BYTE_OR_GAS_FEE_RATE_SATOSHIS,
            ),
            (
                "fee_schedule.gas_rate_satoshis",
                self.fee_schedule.gas_rate_satoshis.as_u128(),
                0,
                MAX_BYTE_OR_GAS_FEE_RATE_SATOSHIS,
            ),
            (
                "fee_schedule.storage_rate_satoshis",
                self.fee_schedule.storage_rate_satoshis.as_u128(),
                0,
                MAX_STORAGE_FEE_RATE_SATOSHIS,
            ),
            (
                "fee_schedule.gas_units_per_satoshi",
                self.fee_schedule.gas_units_per_satoshi.as_u128(),
                1,
                u128::from(HARD_MAX_GAS_SCHEDULE.block_gas_limit),
            ),
        ];
        for (field, value, minimum, maximum) in amount_bounds {
            validate_bound(field, value, minimum, maximum)?;
        }
        let minimum_block_bytes = self
            .max_tx_bytes
            .checked_add(BLOCK_ENVELOPE_RESERVE_BYTES)
            .ok_or_else(|| {
                NodeError::invalid(
                    "max_block_bytes",
                    "transaction capacity and block envelope overflow",
                )
            })?;
        if self.max_block_bytes < minimum_block_bytes {
            return Err(NodeError::invalid(
                "max_block_bytes",
                format!(
                    "must retain {BLOCK_ENVELOPE_RESERVE_BYTES} bytes beyond max_tx_bytes for the block envelope"
                ),
            ));
        }
        if self.gas_schedule.max_gas_per_tx > self.gas_schedule.block_gas_limit {
            return Err(NodeError::invalid(
                "gas_schedule.block_gas_limit",
                "must be at least max_gas_per_tx",
            ));
        }
        let vm_bounds = [
            (
                "vm_limits.max_stack_depth",
                self.vm_limits.max_stack_depth,
                MIN_VM_LIMITS.max_stack_depth,
                HARD_MAX_VM_LIMITS.max_stack_depth,
            ),
            (
                "vm_limits.max_return_stack_depth",
                self.vm_limits.max_return_stack_depth,
                MIN_VM_LIMITS.max_return_stack_depth,
                HARD_MAX_VM_LIMITS.max_return_stack_depth,
            ),
            (
                "vm_limits.max_memory_cells",
                self.vm_limits.max_memory_cells,
                MIN_VM_LIMITS.max_memory_cells,
                HARD_MAX_VM_LIMITS.max_memory_cells,
            ),
            (
                "vm_limits.max_instructions",
                self.vm_limits.max_instructions,
                MIN_VM_LIMITS.max_instructions,
                HARD_MAX_VM_LIMITS.max_instructions,
            ),
            (
                "vm_limits.max_string_chars",
                self.vm_limits.max_string_chars,
                MIN_VM_LIMITS.max_string_chars,
                HARD_MAX_VM_LIMITS.max_string_chars,
            ),
            (
                "vm_limits.max_array_length",
                self.vm_limits.max_array_length,
                MIN_VM_LIMITS.max_array_length,
                HARD_MAX_VM_LIMITS.max_array_length,
            ),
            (
                "vm_limits.max_big_int_bits",
                self.vm_limits.max_big_int_bits,
                MIN_VM_LIMITS.max_big_int_bits,
                HARD_MAX_VM_LIMITS.max_big_int_bits,
            ),
            (
                "vm_limits.max_pow_exponent",
                self.vm_limits.max_pow_exponent,
                MIN_VM_LIMITS.max_pow_exponent,
                HARD_MAX_VM_LIMITS.max_pow_exponent,
            ),
        ];
        for (field, value, minimum, maximum) in vm_bounds {
            validate_bound(
                field,
                u128::from(value),
                u128::from(minimum),
                u128::from(maximum),
            )?;
        }
        Ok(())
    }
}

fn validate_bound(field: &'static str, value: u128, minimum: u128, maximum: u128) -> Result<()> {
    if value < minimum || value > maximum {
        return Err(NodeError::invalid(
            field,
            format!("must be between {minimum} and {maximum}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_limits_above_durable_hard_caps() {
        let params = ProtocolParams {
            max_block_bytes: HARD_MAX_BLOCK_BYTES + 1,
            ..ProtocolParams::default()
        };
        assert!(params.validate().is_err());

        let params = ProtocolParams {
            max_tx_bytes: HARD_MAX_TX_BYTES + 1,
            max_block_bytes: HARD_MAX_TX_BYTES + 1,
            ..ProtocolParams::default()
        };
        assert!(params.validate().is_err());

        let params = ProtocolParams {
            max_file_bytes: HARD_MAX_FILE_BYTES + 1,
            ..ProtocolParams::default()
        };
        assert!(params.validate().is_err());
    }

    #[test]
    fn default_protocol_limits_fit_durable_hard_caps() {
        let params = ProtocolParams::default();
        params.validate().unwrap();
        assert!(params.max_tx_bytes <= HARD_MAX_TX_BYTES);
        assert!(params.max_block_bytes <= HARD_MAX_BLOCK_BYTES);
        assert!(params.max_file_bytes <= HARD_MAX_FILE_BYTES);
        assert!(params.gas_schedule.max_gas_per_tx <= HARD_MAX_GAS_SCHEDULE.max_gas_per_tx);
        assert!(params.gas_schedule.block_gas_limit <= HARD_MAX_GAS_SCHEDULE.block_gas_limit);
        assert_eq!(params.vm_limits, HARD_MAX_VM_LIMITS);
    }

    #[test]
    fn private_network_bounds_accept_endpoints_and_reject_values_outside_them() {
        let params = ProtocolParams {
            max_tx_bytes: MIN_MAX_TX_BYTES,
            max_block_bytes: HARD_MAX_BLOCK_BYTES,
            gas_schedule: GasSchedule {
                max_gas_per_tx: MIN_MAX_GAS_PER_TX,
                block_gas_limit: HARD_MAX_GAS_SCHEDULE.block_gas_limit,
            },
            ..ProtocolParams::default()
        };
        let ranges = [
            (
                "succession_timeout_ms",
                MIN_SUCCESSION_TIMEOUT_MS as u128,
                MAX_SUCCESSION_TIMEOUT_MS as u128,
            ),
            (
                "max_tx_bytes",
                MIN_MAX_TX_BYTES as u128,
                HARD_MAX_TX_BYTES as u128,
            ),
            (
                "max_block_bytes",
                (MIN_MAX_TX_BYTES + BLOCK_ENVELOPE_RESERVE_BYTES) as u128,
                HARD_MAX_BLOCK_BYTES as u128,
            ),
            (
                "max_file_bytes",
                MIN_MAX_FILE_BYTES as u128,
                HARD_MAX_FILE_BYTES as u128,
            ),
            (
                "max_transactions_per_block",
                2,
                MAX_TRANSACTIONS_PER_BLOCK as u128,
            ),
            ("max_outputs_per_transaction", 2, MAX_OUTPUTS as u128),
            (
                "mempool_max_age_ms",
                BLOCK_INTERVAL_MS as u128,
                MAX_MEMPOOL_AGE_MS as u128,
            ),
            (
                "file_min_peer_acks_for_mining",
                0,
                MAX_FILE_PEER_ACKS as u128,
            ),
            (
                "file_peer_ack_ttl_ms",
                BLOCK_INTERVAL_MS as u128,
                MAX_FILE_PEER_ACK_TTL_MS as u128,
            ),
            ("min_stake_satoshis", MIN_STAKE_SATOSHIS, MAX_STAKE_SATOSHIS),
            ("block_subsidy_satoshis", 0, MAX_BLOCK_SUBSIDY_SATOSHIS),
            ("fee_schedule.base_fee_satoshis", 0, MAX_BASE_FEE_SATOSHIS),
            (
                "fee_schedule.byte_rate_satoshis",
                0,
                MAX_BYTE_OR_GAS_FEE_RATE_SATOSHIS,
            ),
            (
                "fee_schedule.gas_rate_satoshis",
                0,
                MAX_BYTE_OR_GAS_FEE_RATE_SATOSHIS,
            ),
            (
                "fee_schedule.storage_rate_satoshis",
                0,
                MAX_STORAGE_FEE_RATE_SATOSHIS,
            ),
            (
                "fee_schedule.gas_units_per_satoshi",
                1,
                HARD_MAX_GAS_SCHEDULE.block_gas_limit as u128,
            ),
            (
                "gas_schedule.max_gas_per_tx",
                MIN_MAX_GAS_PER_TX as u128,
                HARD_MAX_GAS_SCHEDULE.max_gas_per_tx as u128,
            ),
            (
                "gas_schedule.block_gas_limit",
                MIN_MAX_GAS_PER_TX as u128,
                HARD_MAX_GAS_SCHEDULE.block_gas_limit as u128,
            ),
            (
                "vm_limits.max_stack_depth",
                MIN_VM_LIMITS.max_stack_depth as u128,
                HARD_MAX_VM_LIMITS.max_stack_depth as u128,
            ),
            (
                "vm_limits.max_return_stack_depth",
                MIN_VM_LIMITS.max_return_stack_depth as u128,
                HARD_MAX_VM_LIMITS.max_return_stack_depth as u128,
            ),
            (
                "vm_limits.max_memory_cells",
                MIN_VM_LIMITS.max_memory_cells as u128,
                HARD_MAX_VM_LIMITS.max_memory_cells as u128,
            ),
            (
                "vm_limits.max_instructions",
                MIN_VM_LIMITS.max_instructions as u128,
                HARD_MAX_VM_LIMITS.max_instructions as u128,
            ),
            (
                "vm_limits.max_string_chars",
                MIN_VM_LIMITS.max_string_chars as u128,
                HARD_MAX_VM_LIMITS.max_string_chars as u128,
            ),
            (
                "vm_limits.max_array_length",
                MIN_VM_LIMITS.max_array_length as u128,
                HARD_MAX_VM_LIMITS.max_array_length as u128,
            ),
            (
                "vm_limits.max_big_int_bits",
                MIN_VM_LIMITS.max_big_int_bits as u128,
                HARD_MAX_VM_LIMITS.max_big_int_bits as u128,
            ),
            (
                "vm_limits.max_pow_exponent",
                MIN_VM_LIMITS.max_pow_exponent as u128,
                HARD_MAX_VM_LIMITS.max_pow_exponent as u128,
            ),
        ];
        for (field, minimum, maximum) in ranges {
            for (value, valid) in [(minimum, true), (maximum, true), (maximum + 1, false)] {
                let mut encoded = serde_json::to_value(&params).unwrap();
                let slot = field
                    .split('.')
                    .fold(&mut encoded, |value, key| &mut value[key]);
                *slot = if slot.is_string() {
                    serde_json::Value::String(value.to_string())
                } else {
                    serde_json::Value::from(u64::try_from(value).unwrap())
                };
                let candidate: ProtocolParams = serde_json::from_value(encoded).unwrap();
                assert_eq!(candidate.validate().is_ok(), valid, "{field}={value}");
            }
            let mut encoded = serde_json::to_value(&params).unwrap();
            let slot = field
                .split('.')
                .fold(&mut encoded, |value, key| &mut value[key]);
            if minimum == 0 {
                *slot = if slot.is_string() {
                    serde_json::Value::String("-1".to_owned())
                } else {
                    serde_json::json!(-1)
                };
                assert!(
                    serde_json::from_value::<ProtocolParams>(encoded).is_err(),
                    "{field}=-1"
                );
            } else {
                *slot = if slot.is_string() {
                    serde_json::Value::String((minimum - 1).to_string())
                } else {
                    serde_json::Value::from(u64::try_from(minimum - 1).unwrap())
                };
                let candidate: ProtocolParams = serde_json::from_value(encoded).unwrap();
                assert!(candidate.validate().is_err(), "{field}={}", minimum - 1);
            }
        }
    }

    #[test]
    fn private_network_bounds_preserve_envelope_gas_relationships_and_free_fees() {
        let mut params = ProtocolParams::default();
        params.max_block_bytes = params.max_tx_bytes + BLOCK_ENVELOPE_RESERVE_BYTES;
        params.validate().unwrap();
        params.max_block_bytes -= 1;
        assert!(
            params
                .validate()
                .unwrap_err()
                .to_string()
                .contains("block envelope")
        );
        params.max_block_bytes += 1;
        params.gas_schedule.block_gas_limit = params.gas_schedule.max_gas_per_tx - 1;
        assert!(
            params
                .validate()
                .unwrap_err()
                .to_string()
                .contains("max_gas_per_tx")
        );
        params.gas_schedule.block_gas_limit = params.gas_schedule.max_gas_per_tx;
        params.fee_schedule.base_fee_satoshis = Amount::ZERO;
        params.fee_schedule.byte_rate_satoshis = Amount::ZERO;
        params.fee_schedule.gas_rate_satoshis = Amount::ZERO;
        params.fee_schedule.storage_rate_satoshis = Amount::ZERO;
        params.block_subsidy_satoshis = Amount::ZERO;
        params.file_min_peer_acks_for_mining = 0;
        params.validate().unwrap();
        params.max_transactions_per_block = 1;
        assert!(params.validate().is_err());
    }

    #[test]
    fn gas_and_vm_limits_cannot_exceed_binary_hard_caps() {
        let mut params = ProtocolParams::default();
        params.gas_schedule.max_gas_per_tx = HARD_MAX_GAS_SCHEDULE.max_gas_per_tx + 1;
        assert!(params.validate().is_err());

        let fields: [fn(&mut VmLimits); 8] = [
            |limits| limits.max_stack_depth = HARD_MAX_VM_LIMITS.max_stack_depth + 1,
            |limits| {
                limits.max_return_stack_depth = HARD_MAX_VM_LIMITS.max_return_stack_depth + 1;
            },
            |limits| limits.max_memory_cells = HARD_MAX_VM_LIMITS.max_memory_cells + 1,
            |limits| limits.max_instructions = HARD_MAX_VM_LIMITS.max_instructions + 1,
            |limits| limits.max_string_chars = HARD_MAX_VM_LIMITS.max_string_chars + 1,
            |limits| limits.max_array_length = HARD_MAX_VM_LIMITS.max_array_length + 1,
            |limits| limits.max_big_int_bits = HARD_MAX_VM_LIMITS.max_big_int_bits + 1,
            |limits| limits.max_pow_exponent = HARD_MAX_VM_LIMITS.max_pow_exponent + 1,
        ];
        for mutate in fields {
            let mut params = ProtocolParams::default();
            mutate(&mut params.vm_limits);
            assert!(params.validate().is_err());
        }
    }
}
