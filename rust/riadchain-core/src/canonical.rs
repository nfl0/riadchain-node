use serde::Deserialize;
use serde_json::{Map, Number, Value};
use tiny_keccak::{Hasher, Keccak};

const BIGINT_MARKER: &str = "__riadchainCanonicalBigInt";
const PAYLOAD_TRANSPORT_MARKER: &str = "__riadchainCanonicalTransportValue";
const MAX_CANONICAL_PAYLOAD_DEPTH: usize = 128;
const CANONICAL_TRANSACTION_HASH_LAYOUT_VERSION: i64 = 1;
const CANONICAL_SIGNED_TRANSACTION_LAYOUT_VERSION: i64 = 1;
const CANONICAL_BLOCK_LAYOUT_VERSION: i64 = 2;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxInput {
    pub tx_id: String,
    pub output_index: Value,
    pub address: String,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TxOutput {
    pub address: String,
    pub amount: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalTransaction {
    #[serde(default)]
    pub id: Option<String>,
    pub chain_id: String,
    #[serde(rename = "type")]
    pub tx_type: String,
    #[serde(default)]
    pub inputs: Vec<TxInput>,
    #[serde(default)]
    pub outputs: Vec<TxOutput>,
    #[serde(default)]
    pub payload: Value,
    pub timestamp: Value,
    #[serde(default)]
    pub expiry_height: Option<Value>,
    #[serde(default)]
    pub gas_limit: Option<Value>,
    /// True only for the bridge-only lossless payload AST.
    #[serde(skip)]
    pub payload_is_transport: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileAvailabilityEntry {
    pub tx_id: String,
    pub cid: String,
    pub size: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuccessionProof {
    pub tx_id: String,
    pub output_index: Value,
    pub amount: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalBlockHashPayload {
    pub protocol_version: u32,
    pub index: Value,
    pub chain_id: String,
    pub timestamp: Value,
    #[serde(default)]
    pub transactions: Vec<CanonicalTransaction>,
    #[serde(default)]
    pub file_availability: Vec<FileAvailabilityEntry>,
    pub previous_hash: String,
    pub state_hash: String,
    pub validator_address: String,
    #[serde(default)]
    pub is_succession: bool,
    #[serde(default)]
    pub succession_proof: Option<SuccessionProof>,
}

#[derive(Debug, Clone, PartialEq)]
enum CanonValue {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    BigInt(String),
    Array(Vec<CanonValue>),
    Object(Vec<(String, CanonValue)>),
}

fn to_safe_i64(value: &Value, field: &str) -> Result<i64, String> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|v| i64::try_from(v).ok()))
            .filter(|v| v.unsigned_abs() <= 9_007_199_254_740_991)
            .ok_or_else(|| format!("Canonical encoding requires {field} to be a safe integer")),
        Value::String(text) => text
            .parse::<i64>()
            .ok()
            .filter(|v| v.unsigned_abs() <= 9_007_199_254_740_991)
            .ok_or_else(|| format!("Canonical encoding requires {field} to be a safe integer")),
        Value::Object(map) => marker_bigint(map)
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| v.unsigned_abs() <= 9_007_199_254_740_991)
            .ok_or_else(|| format!("Canonical encoding requires {field} to be a safe integer")),
        _ => Err(format!(
            "Canonical encoding requires {field} to be a safe integer"
        )),
    }
}

fn marker_bigint(map: &Map<String, Value>) -> Option<String> {
    if map.len() != 1 {
        return None;
    }
    match map.get(BIGINT_MARKER)? {
        Value::String(text) => normalize_bigint_decimal(text),
        Value::Number(number) => number
            .as_i64()
            .map(|value| value.to_string())
            .or_else(|| number.as_u64().map(|value| value.to_string())),
        _ => None,
    }
}

fn to_bigint(value: &Value, field: &str) -> Result<String, String> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .filter(|value| value.unsigned_abs() <= 9_007_199_254_740_991)
            .map(|value| value.to_string())
            .or_else(|| {
                number
                    .as_u64()
                    .filter(|value| *value <= 9_007_199_254_740_991)
                    .map(|value| value.to_string())
            })
            .ok_or_else(|| format!("Canonical encoding requires {field} to be an integer")),
        Value::String(text) => normalize_bigint_decimal(text)
            .ok_or_else(|| format!("Canonical encoding requires {field} to be an integer")),
        Value::Object(map) => marker_bigint(map)
            .ok_or_else(|| format!("Canonical encoding requires {field} to be an integer")),
        _ => Err(format!(
            "Canonical encoding requires {field} to be an integer"
        )),
    }
}

fn normalize_bigint_decimal(value: &str) -> Option<String> {
    let (negative, digits) = value
        .strip_prefix('-')
        .map_or((false, value), |digits| (true, digits));
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Some("0".to_string());
    }
    Some(if negative {
        format!("-{digits}")
    } else {
        digits.to_string()
    })
}

fn canonicalize_payload(value: &Value, allow_transport: bool) -> Result<CanonValue, String> {
    canonicalize_payload_at_depth(value, 0, allow_transport)
}

fn canonicalize_payload_at_depth(
    value: &Value,
    depth: usize,
    allow_transport: bool,
) -> Result<CanonValue, String> {
    if depth > MAX_CANONICAL_PAYLOAD_DEPTH {
        return Err("Canonical payload nesting limit exceeded".to_string());
    }
    match value {
        Value::Null => Ok(CanonValue::Null),
        Value::Bool(value) => Ok(CanonValue::Bool(*value)),
        Value::Number(value) => Ok(CanonValue::Number(value.clone())),
        Value::String(value) => Ok(CanonValue::String(value.clone())),
        Value::Array(values) => values
            .iter()
            .map(|value| canonicalize_payload_at_depth(value, depth + 1, allow_transport))
            .collect::<Result<Vec<_>, _>>()
            .map(CanonValue::Array),
        Value::Object(map) => {
            if allow_transport {
                if let Some(transport) = payload_transport_value(map) {
                    return canonicalize_payload_transport(transport, depth);
                }
            }
            if map.len() > u16::MAX as usize {
                return Err(
                    "Canonical encoding cannot serialize an object with more than 65535 keys"
                        .to_string(),
                );
            }
            let mut entries = map
                .iter()
                .map(|(key, value)| {
                    Ok((
                        key.clone(),
                        canonicalize_payload_at_depth(value, depth + 1, allow_transport)?,
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            Ok(CanonValue::Object(entries))
        }
    }
}

fn payload_transport_value(map: &Map<String, Value>) -> Option<&Value> {
    (map.len() == 1)
        .then(|| map.get(PAYLOAD_TRANSPORT_MARKER))
        .flatten()
}

fn canonicalize_payload_transport(value: &Value, depth: usize) -> Result<CanonValue, String> {
    if depth > MAX_CANONICAL_PAYLOAD_DEPTH {
        return Err("Canonical payload nesting limit exceeded".to_string());
    }
    let Value::Array(fields) = value else {
        return Err("Canonical payload transport value must be an array".to_string());
    };
    let Some(Value::String(kind)) = fields.first() else {
        return Err("Canonical payload transport value requires a string kind".to_string());
    };
    match kind.as_str() {
        "null" if fields.len() == 1 => Ok(CanonValue::Null),
        "boolean" if fields.len() == 2 => fields[1]
            .as_bool()
            .map(CanonValue::Bool)
            .ok_or_else(|| "Canonical payload transport boolean is invalid".to_string()),
        "number" if fields.len() == 2 => fields[1]
            .as_number()
            .cloned()
            .map(CanonValue::Number)
            .ok_or_else(|| "Canonical payload transport number is invalid".to_string()),
        "string" if fields.len() == 2 => fields[1]
            .as_str()
            .map(|value| CanonValue::String(value.to_string()))
            .ok_or_else(|| "Canonical payload transport string is invalid".to_string()),
        "bigint" if fields.len() == 2 => fields[1]
            .as_str()
            .and_then(normalize_bigint_decimal)
            .map(CanonValue::BigInt)
            .ok_or_else(|| "Canonical payload transport bigint is invalid".to_string()),
        "array" if fields.len() == 2 => {
            let entries = fields[1]
                .as_array()
                .ok_or_else(|| "Canonical payload transport array is invalid".to_string())?;
            entries
                .iter()
                .map(|entry| {
                    let map = entry.as_object().ok_or_else(|| {
                        "Canonical payload transport array entry is invalid".to_string()
                    })?;
                    let transport = payload_transport_value(map).ok_or_else(|| {
                        "Canonical payload transport array entry is untagged".to_string()
                    })?;
                    canonicalize_payload_transport(transport, depth + 1)
                })
                .collect::<Result<Vec<_>, _>>()
                .map(CanonValue::Array)
        }
        "object" if fields.len() == 2 => {
            let entries = fields[1]
                .as_array()
                .ok_or_else(|| "Canonical payload transport object is invalid".to_string())?;
            if entries.len() > u16::MAX as usize {
                return Err(
                    "Canonical encoding cannot serialize an object with more than 65535 keys"
                        .to_string(),
                );
            }
            let mut object = Vec::with_capacity(entries.len());
            for entry in entries {
                let pair = entry
                    .as_array()
                    .filter(|pair| pair.len() == 2)
                    .ok_or_else(|| {
                        "Canonical payload transport object entry is invalid".to_string()
                    })?;
                let key = pair[0].as_str().ok_or_else(|| {
                    "Canonical payload transport object key is invalid".to_string()
                })?;
                let map = pair[1].as_object().ok_or_else(|| {
                    "Canonical payload transport object value is invalid".to_string()
                })?;
                let transport = payload_transport_value(map).ok_or_else(|| {
                    "Canonical payload transport object value is untagged".to_string()
                })?;
                object.push((
                    key.to_string(),
                    canonicalize_payload_transport(transport, depth + 1)?,
                ));
            }
            object.sort_by(|left, right| left.0.cmp(&right.0));
            if object.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err("Canonical payload transport object has duplicate keys".to_string());
            }
            Ok(CanonValue::Object(object))
        }
        _ => Err(format!(
            "Unsupported canonical payload transport kind or shape: {kind}"
        )),
    }
}

fn encode_uint(major: u8, value: u64, out: &mut Vec<u8>) {
    if value < 24 {
        out.push((major << 5) | value as u8);
    } else if value <= u8::MAX as u64 {
        out.push((major << 5) | 24);
        out.push(value as u8);
    } else if value <= u16::MAX as u64 {
        out.push((major << 5) | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        out.push((major << 5) | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push((major << 5) | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn encode_number(number: &Number, out: &mut Vec<u8>) -> Result<(), String> {
    if let Some(value) = number.as_u64() {
        if value <= u32::MAX as u64 {
            encode_uint(0, value, out);
        } else {
            out.push(0xfb);
            out.extend_from_slice(&(value as f64).to_bits().to_be_bytes());
        }
        return Ok(());
    }
    if let Some(value) = number.as_i64() {
        if value >= 0 {
            let value = value as u64;
            if value <= u32::MAX as u64 {
                encode_uint(0, value, out);
            } else {
                out.push(0xfb);
                out.extend_from_slice(&(value as f64).to_bits().to_be_bytes());
            }
        } else {
            let encoded = (-1 - value) as u64;
            if encoded <= u32::MAX as u64 {
                encode_uint(1, encoded, out);
            } else {
                out.push(0xfb);
                out.extend_from_slice(&(value as f64).to_bits().to_be_bytes());
            }
        }
        return Ok(());
    }
    let value = number
        .as_f64()
        .ok_or_else(|| "Canonical encoding cannot serialize non-finite number".to_string())?;
    out.push(0xfb);
    out.extend_from_slice(&value.to_bits().to_be_bytes());
    Ok(())
}

fn encode_bigint(value: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let value = normalize_bigint_decimal(value)
        .ok_or_else(|| "Canonical encoding requires a valid bigint".to_string())?;
    if !value.starts_with('-') {
        if let Ok(value) = value.parse::<u64>() {
            out.push(0x1b);
            out.extend_from_slice(&value.to_be_bytes());
        } else {
            encode_bignum_tag(2, &decimal_to_bytes(&value)?, out);
        }
    } else {
        let encoded = subtract_one_decimal(&value[1..])?;
        if let Ok(value) = encoded.parse::<u64>() {
            out.push(0x3b);
            out.extend_from_slice(&value.to_be_bytes());
        } else {
            encode_bignum_tag(3, &decimal_to_bytes(&encoded)?, out);
        }
    }
    Ok(())
}

fn subtract_one_decimal(value: &str) -> Result<String, String> {
    let mut digits = value.as_bytes().to_vec();
    if digits.is_empty() || digits.iter().all(|digit| *digit == b'0') {
        return Err("Canonical encoding cannot decrement zero bigint magnitude".to_string());
    }
    for index in (0..digits.len()).rev() {
        if digits[index] > b'0' {
            digits[index] -= 1;
            break;
        }
        digits[index] = b'9';
    }
    let text = std::str::from_utf8(&digits).map_err(|error| error.to_string())?;
    let value = text.trim_start_matches('0');
    Ok(if value.is_empty() {
        "0".to_string()
    } else {
        value.to_string()
    })
}

fn decimal_to_bytes(value: &str) -> Result<Vec<u8>, String> {
    let mut digits = value
        .bytes()
        .map(|byte| byte.checked_sub(b'0').filter(|digit| *digit <= 9))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| "Canonical encoding requires decimal bigint digits".to_string())?;
    let mut bytes = Vec::new();
    while digits.iter().any(|digit| *digit != 0) {
        let mut carry = 0u16;
        for digit in &mut digits {
            let value = carry * 10 + u16::from(*digit);
            *digit = (value / 256) as u8;
            carry = value % 256;
        }
        bytes.push(carry as u8);
        let first_non_zero = digits
            .iter()
            .position(|digit| *digit != 0)
            .unwrap_or(digits.len());
        digits.drain(..first_non_zero);
    }
    if bytes.is_empty() {
        bytes.push(0);
    }
    bytes.reverse();
    Ok(bytes)
}

fn encode_bignum_tag(tag: u64, magnitude: &[u8], out: &mut Vec<u8>) {
    encode_uint(6, tag, out);
    encode_uint(2, magnitude.len() as u64, out);
    out.extend_from_slice(magnitude);
}

fn encode_str(value: &str, out: &mut Vec<u8>) {
    encode_uint(3, value.len() as u64, out);
    out.extend_from_slice(value.as_bytes());
}

fn encode_value(value: &CanonValue, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        CanonValue::Null => out.push(0xf6),
        CanonValue::Bool(true) => out.push(0xf5),
        CanonValue::Bool(false) => out.push(0xf4),
        CanonValue::Number(number) => encode_number(number, out)?,
        CanonValue::String(value) => encode_str(value, out),
        CanonValue::BigInt(value) => encode_bigint(value, out)?,
        CanonValue::Array(values) => {
            encode_uint(4, values.len() as u64, out);
            for value in values {
                encode_value(value, out)?;
            }
        }
        CanonValue::Object(entries) => {
            out.push(0xb9);
            out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
            for (key, value) in entries {
                encode_str(key, out);
                encode_value(value, out)?;
            }
        }
    }
    Ok(())
}

fn array(values: Vec<CanonValue>) -> CanonValue {
    CanonValue::Array(values)
}

fn string(value: impl Into<String>) -> CanonValue {
    CanonValue::String(value.into())
}

fn integer(value: i64) -> CanonValue {
    CanonValue::Number(Number::from(value))
}

fn encode_input(input: &TxInput, include_signature: bool) -> Result<CanonValue, String> {
    let mut values = vec![
        string(&input.tx_id),
        integer(to_safe_i64(&input.output_index, "tx input outputIndex")?),
        string(&input.address),
    ];
    if include_signature {
        values.push(string(input.signature.as_deref().unwrap_or("")));
    }
    Ok(array(values))
}

fn encode_output(output: &TxOutput) -> Result<CanonValue, String> {
    Ok(array(vec![
        string(&output.address),
        CanonValue::BigInt(to_bigint(&output.amount, "tx output amount")?),
    ]))
}

fn encode_transaction_shape(
    tx: &CanonicalTransaction,
    include_id: bool,
    include_signatures: bool,
) -> Result<CanonValue, String> {
    if !matches!(
        tx.tx_type.as_str(),
        "TRANSFER" | "CONTRACT" | "FILE" | "COINBASE"
    ) {
        return Err(format!(
            "Unsupported canonical transaction type: {}",
            tx.tx_type
        ));
    }
    let mut values = vec![integer(if include_id {
        CANONICAL_SIGNED_TRANSACTION_LAYOUT_VERSION
    } else {
        CANONICAL_TRANSACTION_HASH_LAYOUT_VERSION
    })];
    if include_id {
        values.push(string(tx.id.as_deref().unwrap_or("")));
    }
    values.extend([
        string(&tx.chain_id),
        string(&tx.tx_type),
        array(
            tx.inputs
                .iter()
                .map(|input| encode_input(input, include_signatures))
                .collect::<Result<Vec<_>, _>>()?,
        ),
        array(
            tx.outputs
                .iter()
                .map(encode_output)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        canonicalize_transaction_payload(tx, include_signatures)?,
        integer(to_safe_i64(&tx.timestamp, "tx timestamp")?),
        match &tx.expiry_height {
            Some(Value::Null) | None => CanonValue::Null,
            Some(value) => integer(to_safe_i64(value, "tx expiryHeight")?),
        },
        match &tx.gas_limit {
            Some(Value::Null) | None => CanonValue::Null,
            Some(value) => integer(to_safe_i64(value, "tx gasLimit")?),
        },
    ]);
    Ok(array(values))
}

fn canonicalize_transaction_payload(
    tx: &CanonicalTransaction,
    include_signatures: bool,
) -> Result<CanonValue, String> {
    let mut payload = canonicalize_payload(&tx.payload, tx.payload_is_transport)?;
    if !include_signatures {
        if let CanonValue::Object(entries) = &mut payload {
            if let Some((_, CanonValue::Object(authorization))) =
                entries.iter_mut().find(|(key, _)| key == "authorization")
            {
                authorization.retain(|(key, _)| key != "signature");
            }
        }
    }
    Ok(payload)
}

fn encode_file_availability(entry: &FileAvailabilityEntry) -> Result<CanonValue, String> {
    Ok(array(vec![
        string(&entry.tx_id),
        string(&entry.cid),
        integer(to_safe_i64(&entry.size, "file availability size")?),
    ]))
}

fn encode_succession_proof(proof: &Option<SuccessionProof>) -> Result<CanonValue, String> {
    let Some(proof) = proof else {
        return Ok(CanonValue::Null);
    };
    Ok(array(vec![
        string(&proof.tx_id),
        integer(to_safe_i64(
            &proof.output_index,
            "succession proof outputIndex",
        )?),
        string(&proof.amount),
    ]))
}

fn encode_block_for_hash(block: &CanonicalBlockHashPayload) -> Result<CanonValue, String> {
    if block.protocol_version == 0 {
        return Err("Canonical block protocolVersion must be a positive uint32".to_string());
    }
    Ok(array(vec![
        integer(CANONICAL_BLOCK_LAYOUT_VERSION),
        integer(i64::from(block.protocol_version)),
        integer(to_safe_i64(&block.index, "block index")?),
        string(&block.chain_id),
        integer(to_safe_i64(&block.timestamp, "block timestamp")?),
        array(
            block
                .transactions
                .iter()
                .map(|tx| encode_transaction_shape(tx, true, true))
                .collect::<Result<Vec<_>, _>>()?,
        ),
        array(
            block
                .file_availability
                .iter()
                .map(encode_file_availability)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        string(&block.previous_hash),
        string(&block.state_hash),
        string(&block.validator_address),
        CanonValue::Bool(block.is_succession),
        encode_succession_proof(&block.succession_proof)?,
    ]))
}

fn encode_to_bytes(value: &CanonValue) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    encode_value(value, &mut out)?;
    Ok(out)
}

pub fn keccak256_hex(bytes: &[u8]) -> String {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut output);
    let mut hex = String::with_capacity(64);
    for byte in output {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub fn encode_transaction_for_hash(tx: &CanonicalTransaction) -> Result<Vec<u8>, String> {
    encode_to_bytes(&encode_transaction_shape(tx, false, false)?)
}

pub fn encode_signed_transaction(tx: &CanonicalTransaction) -> Result<Vec<u8>, String> {
    encode_to_bytes(&encode_transaction_shape(tx, true, true)?)
}

pub fn encode_block_hash_payload(block: &CanonicalBlockHashPayload) -> Result<Vec<u8>, String> {
    encode_to_bytes(&encode_block_for_hash(block)?)
}

pub fn calculate_transaction_hash(tx: &CanonicalTransaction) -> Result<String, String> {
    Ok(keccak256_hex(&encode_transaction_for_hash(tx)?))
}

pub fn calculate_block_hash(block: &CanonicalBlockHashPayload) -> Result<String, String> {
    Ok(keccak256_hex(&encode_block_hash_payload(block)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_cbor_x_basic_shapes() {
        let mut out = Vec::new();
        encode_value(
            &array(vec![
                integer(1),
                string("a"),
                CanonValue::Null,
                CanonValue::Bool(true),
            ]),
            &mut out,
        )
        .unwrap();
        assert_eq!(hex(&out), "84016161f6f5");

        let object = CanonValue::Object(vec![
            ("a".to_string(), integer(1)),
            ("z".to_string(), integer(2)),
        ]);
        let mut out = Vec::new();
        encode_value(&object, &mut out).unwrap();
        assert_eq!(hex(&out), "b90002616101617a02");
    }

    #[test]
    fn encodes_bigints_like_cbor_x() {
        let mut out = Vec::new();
        encode_value(&CanonValue::BigInt("1".to_string()), &mut out).unwrap();
        assert_eq!(hex(&out), "1b0000000000000001");

        let mut out = Vec::new();
        encode_value(&CanonValue::BigInt("-1".to_string()), &mut out).unwrap();
        assert_eq!(hex(&out), "3b0000000000000000");
    }

    #[test]
    fn encodes_arbitrary_precision_bigints() {
        let mut out = Vec::new();
        encode_value(
            &CanonValue::BigInt(
                "10000000000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            ),
            &mut out,
        )
        .unwrap();
        assert!(hex(&out).starts_with("c2"));
        assert!(out.len() > 16);
    }

    #[test]
    fn encodes_large_json_numbers_like_cbor_x() {
        let mut out = Vec::new();
        encode_value(&integer(1_781_663_680_653), &mut out).unwrap();
        assert_eq!(hex(&out), "fb4279ed36e488d000");
    }

    #[test]
    fn capability_signature_is_excluded_only_from_the_transaction_id_payload() {
        let transaction = |signature: &str, sequence: u64| {
            serde_json::from_value::<CanonicalTransaction>(serde_json::json!({
                "id": "2".repeat(64),
                "chainId": "riadchain-v1",
                "type": "CONTRACT",
                "inputs": [],
                "outputs": [],
                "payload": {
                    "action": "call",
                    "authorization": {
                        "capabilityId": "c".repeat(64),
                        "sequence": sequence,
                        "signature": signature
                    },
                    "contractAddress": "0x00000000000000000000000000000000000000cc",
                    "data": null,
                    "method": "set"
                },
                "timestamp": 1,
                "gasLimit": 50000
            }))
            .unwrap()
        };
        let first = transaction("first", 7);
        let changed_signature = transaction("second", 7);
        let changed_sequence = transaction("first", 8);

        assert_eq!(
            encode_transaction_for_hash(&first).unwrap(),
            encode_transaction_for_hash(&changed_signature).unwrap()
        );
        assert_eq!(
            calculate_transaction_hash(&first).unwrap(),
            calculate_transaction_hash(&changed_signature).unwrap()
        );
        assert_ne!(
            encode_signed_transaction(&first).unwrap(),
            encode_signed_transaction(&changed_signature).unwrap()
        );
        assert_ne!(
            calculate_transaction_hash(&first).unwrap(),
            calculate_transaction_hash(&changed_sequence).unwrap()
        );
    }

    #[test]
    fn bridge_transport_marker_is_ordinary_without_explicit_transport_provenance() {
        let mut transaction: CanonicalTransaction = serde_json::from_value(serde_json::json!({
            "id": "2".repeat(64),
            "chainId": "riadchain-v1",
            "type": "CONTRACT",
            "inputs": [],
            "outputs": [],
            "payload": {
                "__riadchainCanonicalTransportValue": ["bigint", "7"]
            },
            "timestamp": 1
        }))
        .unwrap();
        let ordinary_bytes = encode_transaction_for_hash(&transaction).unwrap();
        transaction.payload_is_transport = true;
        let transport_bytes = encode_transaction_for_hash(&transaction).unwrap();
        assert_ne!(ordinary_bytes, transport_bytes);
        assert!(
            String::from_utf8_lossy(&ordinary_bytes).contains("__riadchainCanonicalTransportValue")
        );
    }

    fn fixture_transport(value: &Value) -> Value {
        let tagged = |fields: Vec<Value>| serde_json::json!({ (PAYLOAD_TRANSPORT_MARKER): Value::Array(fields) });
        match value {
            Value::Null => tagged(vec![Value::String("null".to_string())]),
            Value::Bool(value) => tagged(vec![
                Value::String("boolean".to_string()),
                Value::Bool(*value),
            ]),
            Value::Number(value) => tagged(vec![
                Value::String("number".to_string()),
                Value::Number(value.clone()),
            ]),
            Value::String(value) => tagged(vec![
                Value::String("string".to_string()),
                Value::String(value.clone()),
            ]),
            Value::Array(values) => tagged(vec![
                Value::String("array".to_string()),
                Value::Array(values.iter().map(fixture_transport).collect()),
            ]),
            Value::Object(map)
                if map.len() == 1
                    && map
                        .get("$riadchainBigInt")
                        .and_then(Value::as_str)
                        .is_some() =>
            {
                tagged(vec![
                    Value::String("bigint".to_string()),
                    map["$riadchainBigInt"].clone(),
                ])
            }
            Value::Object(map) => tagged(vec![
                Value::String("object".to_string()),
                Value::Array(
                    map.iter()
                        .map(|(key, value)| {
                            Value::Array(vec![Value::String(key.clone()), fixture_transport(value)])
                        })
                        .collect(),
                ),
            ]),
        }
    }

    fn restore_fixture_schema_bigints(value: &mut Value) {
        match value {
            Value::Array(values) => {
                for value in values {
                    restore_fixture_schema_bigints(value);
                }
            }
            Value::Object(map)
                if map.len() == 1
                    && map
                        .get("$riadchainBigInt")
                        .and_then(Value::as_str)
                        .is_some() =>
            {
                let amount = map.remove("$riadchainBigInt").unwrap();
                map.insert(BIGINT_MARKER.to_string(), amount);
            }
            Value::Object(map) => {
                for value in map.values_mut() {
                    restore_fixture_schema_bigints(value);
                }
            }
            _ => {}
        }
    }

    fn transaction_from_fixture(value: &Value) -> CanonicalTransaction {
        let mut value = value.clone();
        let payload = value
            .as_object_mut()
            .unwrap()
            .remove("payload")
            .unwrap_or(Value::Null);
        restore_fixture_schema_bigints(&mut value);
        value
            .as_object_mut()
            .unwrap()
            .insert("payload".to_string(), fixture_transport(&payload));
        let mut transaction: CanonicalTransaction = serde_json::from_value(value).unwrap();
        transaction.payload_is_transport = true;
        transaction
    }

    #[test]
    fn matches_checked_in_language_neutral_golden_vectors() {
        let corpus: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/canonical-v1.json"))
                .unwrap();
        let mut transactions = std::collections::BTreeMap::new();
        for vector in corpus["transactions"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            let transaction = transaction_from_fixture(&vector["transaction"]);
            assert_eq!(
                hex(&encode_transaction_for_hash(&transaction).unwrap()),
                vector["transactionBytesHex"].as_str().unwrap(),
                "transaction bytes for {name}"
            );
            assert_eq!(
                calculate_transaction_hash(&transaction).unwrap(),
                vector["transactionHash"].as_str().unwrap(),
                "transaction hash for {name}"
            );
            assert_eq!(
                hex(&encode_signed_transaction(&transaction).unwrap()),
                vector["signedTransactionBytesHex"].as_str().unwrap(),
                "signed transaction bytes for {name}"
            );
            transactions.insert(name.to_string(), transaction);
        }

        for vector in corpus["blocks"].as_array().unwrap() {
            let fields = &vector["block"];
            let block = CanonicalBlockHashPayload {
                protocol_version: fields["protocolVersion"].as_u64().unwrap() as u32,
                index: fields["index"].clone(),
                chain_id: fields["chainId"].as_str().unwrap().to_string(),
                timestamp: fields["timestamp"].clone(),
                transactions: fields["transactionNames"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|name| transactions[name.as_str().unwrap()].clone())
                    .collect(),
                file_availability: serde_json::from_value(fields["fileAvailability"].clone())
                    .unwrap(),
                previous_hash: fields["previousHash"].as_str().unwrap().to_string(),
                state_hash: fields["stateHash"].as_str().unwrap().to_string(),
                validator_address: fields["validatorAddress"].as_str().unwrap().to_string(),
                is_succession: fields["isSuccession"].as_bool().unwrap(),
                succession_proof: serde_json::from_value(fields["successionProof"].clone())
                    .unwrap(),
            };
            assert_eq!(
                hex(&encode_block_hash_payload(&block).unwrap()),
                vector["blockHashBytesHex"].as_str().unwrap()
            );
            assert_eq!(
                calculate_block_hash(&block).unwrap(),
                vector["blockHash"].as_str().unwrap()
            );
        }
    }

    #[test]
    fn rejects_unsafe_schema_integers_and_overdeep_payloads_without_panicking() {
        let mut transaction = transaction_from_fixture(&serde_json::json!({
            "id": "1".repeat(64),
            "chainId": "riadchain-v1",
            "type": "TRANSFER",
            "inputs": [],
            "outputs": [{
                "address": "0x00000000000000000000000000000000000000aa",
                "amount": { "$riadchainBigInt": "1" }
            }],
            "payload": null,
            "timestamp": 1
        }));
        transaction.timestamp = Value::from(i64::MIN);
        assert!(encode_transaction_for_hash(&transaction)
            .unwrap_err()
            .contains("safe integer"));
        transaction.timestamp = Value::from(1);
        let mut deep = Value::Null;
        for _ in 0..=MAX_CANONICAL_PAYLOAD_DEPTH + 1 {
            deep = Value::Array(vec![deep]);
        }
        transaction.payload = deep;
        assert!(encode_transaction_for_hash(&transaction)
            .unwrap_err()
            .contains("nesting limit"));
    }

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            use std::fmt::Write;
            let _ = write!(&mut output, "{byte:02x}");
        }
        output
    }
}
