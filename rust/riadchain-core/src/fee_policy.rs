use std::str::FromStr;

use num_bigint::BigInt;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GasExecutionFeeRequest {
    pub gas_used: String,
    pub gas_units_per_satoshi: String,
    pub gas_rate_satoshis: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeeBreakdownRequest {
    pub tx_type: String,
    pub signed_tx_size_bytes: String,
    pub gas_for_fee: String,
    pub file_size_bytes: String,
    pub base_fee_satoshis: String,
    pub byte_rate_satoshis: String,
    pub gas_units_per_satoshi: String,
    pub gas_rate_satoshis: String,
    pub storage_rate_satoshis: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FeeBreakdownResult {
    pub base_fee: String,
    pub size_fee: String,
    pub execution_fee: String,
    pub storage_fee: String,
    pub total_fee: String,
}

pub fn calculate_gas_execution_fee(request: &GasExecutionFeeRequest) -> Result<String, String> {
    let gas_used = parse_non_negative_bigint(&request.gas_used, "gasUsed")?;
    let gas_units_per_satoshi =
        parse_positive_bigint(&request.gas_units_per_satoshi, "gasUnitsPerSatoshi")?;
    let gas_rate_satoshis =
        parse_non_negative_bigint(&request.gas_rate_satoshis, "gasRateSatoshis")?;
    Ok((ceil_div(&gas_used, &gas_units_per_satoshi) * gas_rate_satoshis).to_string())
}

pub fn calculate_fee_breakdown(
    request: &FeeBreakdownRequest,
) -> Result<FeeBreakdownResult, String> {
    let base_fee = parse_non_negative_bigint(&request.base_fee_satoshis, "baseFeeSatoshis")?;
    let signed_tx_size_bytes =
        parse_non_negative_bigint(&request.signed_tx_size_bytes, "signedTxSizeBytes")?;
    let byte_rate = parse_non_negative_bigint(&request.byte_rate_satoshis, "byteRateSatoshis")?;
    let size_fee = signed_tx_size_bytes * byte_rate;

    let execution_fee = if request.tx_type == "CONTRACT" {
        BigInt::from_str(&calculate_gas_execution_fee(&GasExecutionFeeRequest {
            gas_used: request.gas_for_fee.clone(),
            gas_units_per_satoshi: request.gas_units_per_satoshi.clone(),
            gas_rate_satoshis: request.gas_rate_satoshis.clone(),
        })?)
        .expect("gas execution fee is a decimal string")
    } else {
        BigInt::zero()
    };

    let storage_fee = if request.tx_type == "FILE" {
        let file_size = parse_non_negative_bigint(&request.file_size_bytes, "fileSizeBytes")?;
        let storage_rate =
            parse_non_negative_bigint(&request.storage_rate_satoshis, "storageRateSatoshis")?;
        file_size * storage_rate
    } else {
        BigInt::zero()
    };

    let total_fee = &base_fee + &size_fee + &execution_fee + &storage_fee;
    Ok(FeeBreakdownResult {
        base_fee: base_fee.to_string(),
        size_fee: size_fee.to_string(),
        execution_fee: execution_fee.to_string(),
        storage_fee: storage_fee.to_string(),
        total_fee: total_fee.to_string(),
    })
}

fn ceil_div(numerator: &BigInt, denominator: &BigInt) -> BigInt {
    if numerator <= &BigInt::zero() {
        BigInt::zero()
    } else {
        ((numerator - BigInt::one()) / denominator) + BigInt::one()
    }
}

fn parse_non_negative_bigint(value: &str, label: &str) -> Result<BigInt, String> {
    let parsed = BigInt::from_str(value).map_err(|_| format!("{label} must be an integer"))?;
    if parsed < BigInt::zero() {
        return Err(format!("{label} must be non-negative"));
    }
    Ok(parsed)
}

fn parse_positive_bigint(value: &str, label: &str) -> Result<BigInt, String> {
    let parsed = parse_non_negative_bigint(value, label)?;
    if parsed <= BigInt::zero() {
        return Err(format!("{label} must be positive"));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gas_execution_fee_uses_ceil_division() {
        assert_eq!(
            calculate_gas_execution_fee(&GasExecutionFeeRequest {
                gas_used: "0".to_string(),
                gas_units_per_satoshi: "10".to_string(),
                gas_rate_satoshis: "3".to_string(),
            })
            .unwrap(),
            "0"
        );
        assert_eq!(
            calculate_gas_execution_fee(&GasExecutionFeeRequest {
                gas_used: "11".to_string(),
                gas_units_per_satoshi: "10".to_string(),
                gas_rate_satoshis: "3".to_string(),
            })
            .unwrap(),
            "6"
        );
    }

    #[test]
    fn fee_breakdown_preserves_arbitrary_precision() {
        let result = calculate_fee_breakdown(&FeeBreakdownRequest {
            tx_type: "FILE".to_string(),
            signed_tx_size_bytes: "100000000000000000000".to_string(),
            gas_for_fee: "0".to_string(),
            file_size_bytes: "100000000000000000000".to_string(),
            base_fee_satoshis: "5".to_string(),
            byte_rate_satoshis: "7".to_string(),
            gas_units_per_satoshi: "10".to_string(),
            gas_rate_satoshis: "3".to_string(),
            storage_rate_satoshis: "11".to_string(),
        })
        .unwrap();
        assert_eq!(result.size_fee, "700000000000000000000");
        assert_eq!(result.storage_fee, "1100000000000000000000");
        assert_eq!(result.total_fee, "1800000000000000000005");
    }
}
