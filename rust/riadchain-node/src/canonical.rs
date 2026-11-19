use crate::block::{Block, SuccessionProof};
use crate::error::{NodeError, Result};
use crate::transaction::{
    ContractAuthorityUpdate, ContractPayload, FilePayload, Transaction, TransactionPayload,
    TransactionType,
};
use serde_json::Value;
use sha3::{Digest, Keccak256};

const CANONICAL_TRANSACTION_HASH_LAYOUT_VERSION: u64 = 1;
const CANONICAL_SIGNED_TRANSACTION_LAYOUT_VERSION: u64 = 1;
const CANONICAL_BLOCK_LAYOUT_VERSION: u64 = 2;

/// Hash deterministic bytes with Keccak-256 and return lowercase hex.
pub fn keccak256_hex(bytes: &[u8]) -> String {
    let mut hasher = Keccak256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Deterministic transaction id bytes. Signatures and existing id are excluded.
pub fn encode_transaction_for_id(tx: &Transaction) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    cbor_array(&mut out, 9)?;
    cbor_u64(&mut out, CANONICAL_TRANSACTION_HASH_LAYOUT_VERSION);
    cbor_text(&mut out, tx.chain_id.as_str())?;
    cbor_text(&mut out, tx_type_name(tx.tx_type))?;
    encode_tx_inputs(&mut out, tx, false)?;
    encode_tx_outputs(&mut out, tx)?;
    cbor_json(
        &mut out,
        &transaction_payload_to_ts_json_for_hash(&tx.payload)?,
    )?;
    cbor_js_u64(&mut out, tx.timestamp_ms);
    cbor_option_js_u64(&mut out, tx.expiry_height);
    cbor_option_js_u64(&mut out, tx.gas_limit);
    Ok(out)
}

/// Deterministic signed transaction bytes. Signatures and id are included.
pub fn encode_signed_transaction(tx: &Transaction) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    cbor_array(&mut out, 10)?;
    cbor_u64(&mut out, CANONICAL_SIGNED_TRANSACTION_LAYOUT_VERSION);
    cbor_text(&mut out, &tx.id.to_string())?;
    cbor_text(&mut out, tx.chain_id.as_str())?;
    cbor_text(&mut out, tx_type_name(tx.tx_type))?;
    encode_tx_inputs(&mut out, tx, true)?;
    encode_tx_outputs(&mut out, tx)?;
    cbor_json(&mut out, &transaction_payload_to_ts_json(&tx.payload)?)?;
    cbor_js_u64(&mut out, tx.timestamp_ms);
    cbor_option_js_u64(&mut out, tx.expiry_height);
    cbor_option_js_u64(&mut out, tx.gas_limit);
    Ok(out)
}

/// Calculate the transaction id for a transaction.
pub fn calculate_transaction_id(tx: &Transaction) -> Result<String> {
    Ok(keccak256_hex(&encode_transaction_for_id(tx)?))
}

/// Deterministic block hash bytes. Signature, public key, and existing hash are excluded.
pub fn encode_block_for_hash(block: &Block) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    cbor_array(&mut out, 12)?;
    cbor_u64(&mut out, CANONICAL_BLOCK_LAYOUT_VERSION);
    cbor_u64(&mut out, u64::from(block.protocol_version));
    cbor_js_u64(&mut out, block.index);
    cbor_text(&mut out, block.chain_id.as_str())?;
    cbor_js_u64(&mut out, block.timestamp_ms);
    cbor_array(&mut out, block.transactions.len())?;
    for tx in &block.transactions {
        out.extend_from_slice(&encode_signed_transaction(tx)?);
    }
    cbor_array(&mut out, block.file_availability.len())?;
    for entry in &block.file_availability {
        cbor_array(&mut out, 3)?;
        cbor_text(&mut out, &entry.tx_id.to_string())?;
        cbor_text(&mut out, &entry.cid)?;
        cbor_js_u64(&mut out, entry.size);
    }
    cbor_text(&mut out, block.previous_hash.as_str())?;
    cbor_text(&mut out, block.state_hash.as_str())?;
    cbor_text(&mut out, block.validator_address.as_str())?;
    cbor_bool(&mut out, block.is_succession);
    encode_succession_proof_json(&mut out, block.succession_proof.as_ref())?;
    Ok(out)
}

/// Calculate the canonical block hash.
pub fn calculate_block_hash(block: &Block) -> Result<String> {
    Ok(keccak256_hex(&encode_block_for_hash(block)?))
}

/// Public/protobuf payload shape used by the TypeScript implementation.
pub fn transaction_payload_to_ts_json(payload: &TransactionPayload) -> Result<Value> {
    Ok(match payload {
        TransactionPayload::File(file) => file_payload_to_ts_json(file),
        TransactionPayload::Contract(contract) => contract_payload_to_ts_json(contract)?,
        TransactionPayload::Transfer | TransactionPayload::Coinbase => Value::Null,
    })
}

fn transaction_payload_to_ts_json_for_hash(payload: &TransactionPayload) -> Result<Value> {
    let mut value = transaction_payload_to_ts_json(payload)?;
    if let Some(authorization) = value
        .as_object_mut()
        .and_then(|object| object.get_mut("authorization"))
        .and_then(Value::as_object_mut)
    {
        authorization.remove("signature");
    }
    Ok(value)
}

fn file_payload_to_ts_json(file: &FilePayload) -> Value {
    let mut map = serde_json::Map::new();
    if let Some(filename) = &file.filename {
        map.insert("filename".to_owned(), Value::String(filename.clone()));
    }
    map.insert("cid".to_owned(), Value::String(file.cid.clone()));
    map.insert("size".to_owned(), Value::Number(file.size.into()));
    map.insert("storage".to_owned(), Value::String(file.storage.clone()));
    if let Some(mime_type) = &file.mime_type {
        map.insert("mimeType".to_owned(), Value::String(mime_type.clone()));
    }
    if let Some(authorization) = &file.authorization {
        map.insert(
            "authorization".to_owned(),
            serde_json::to_value(authorization).expect("capability authorization serializes"),
        );
    }
    Value::Object(map)
}

fn contract_payload_to_ts_json(payload: &ContractPayload) -> Result<Value> {
    let mut map = serde_json::Map::new();
    match payload {
        ContractPayload::Deploy {
            code,
            salt,
            upgrade_authority,
        } => {
            map.insert("action".to_owned(), Value::String("deploy".to_owned()));
            map.insert("code".to_owned(), Value::String(code.clone()));
            if !salt.is_empty() {
                map.insert("salt".to_owned(), Value::String(salt.clone()));
            }
            if let Some(authority) = upgrade_authority {
                map.insert(
                    "upgradeAuthority".to_owned(),
                    Value::String(authority.as_str().to_owned()),
                );
            }
        }
        ContractPayload::Upgrade {
            contract_address,
            new_code,
            new_authority,
        } => {
            map.insert("action".to_owned(), Value::String("upgrade".to_owned()));
            map.insert(
                "contractAddress".to_owned(),
                Value::String(contract_address.as_str().to_owned()),
            );
            map.insert("newCode".to_owned(), Value::String(new_code.clone()));
            match new_authority {
                ContractAuthorityUpdate::Unchanged => {}
                ContractAuthorityUpdate::Renounce => {
                    map.insert("newAuthority".to_owned(), Value::Null);
                }
                ContractAuthorityUpdate::Set(authority) => {
                    map.insert(
                        "newAuthority".to_owned(),
                        Value::String(authority.as_str().to_owned()),
                    );
                }
            }
        }
        ContractPayload::Call {
            contract_address,
            method,
            data,
            value_satoshis,
            token_spend,
            authorization,
        } => {
            map.insert("action".to_owned(), Value::String("call".to_owned()));
            map.insert(
                "contractAddress".to_owned(),
                Value::String(contract_address.as_str().to_owned()),
            );
            map.insert("method".to_owned(), Value::String(method.clone()));
            map.insert("data".to_owned(), data.clone());
            if !value_satoshis.is_zero() {
                map.insert(
                    "value".to_owned(),
                    Value::String(value_satoshis.to_string()),
                );
            }
            if let Some(intents) = token_spend {
                map.insert("tokenSpend".to_owned(), intents.clone());
            }
            if let Some(authorization) = authorization {
                map.insert(
                    "authorization".to_owned(),
                    serde_json::to_value(authorization)?,
                );
            }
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
            map.insert(
                "action".to_owned(),
                Value::String("grant_capability".to_owned()),
            );
            map.insert(
                "delegate".to_owned(),
                Value::String(delegate.as_str().to_owned()),
            );
            map.insert(
                "contractAddress".to_owned(),
                Value::String(contract_address.as_str().to_owned()),
            );
            map.insert("methods".to_owned(), serde_json::to_value(methods)?);
            map.insert(
                "expiresAtHeight".to_owned(),
                Value::Number((*expires_at_height).into()),
            );
            map.insert(
                "maxGasPerCall".to_owned(),
                Value::Number((*max_gas_per_call).into()),
            );
            map.insert(
                "maxCallsPerBlock".to_owned(),
                Value::Number((*max_calls_per_block).into()),
            );
            map.insert(
                "delegateAsActor".to_owned(),
                Value::Bool(*delegate_as_actor),
            );
            map.insert(
                "feeBudget".to_owned(),
                Value::String(fee_budget_satoshis.to_string()),
            );
            map.insert(
                "storageBudgetBytes".to_owned(),
                Value::Number((*storage_budget_bytes).into()),
            );
        }
        ContractPayload::RevokeCapability { capability_id } => {
            map.insert(
                "action".to_owned(),
                Value::String("revoke_capability".to_owned()),
            );
            map.insert(
                "capabilityId".to_owned(),
                Value::String(capability_id.to_string()),
            );
        }
        ContractPayload::TopUpCapability {
            capability_id,
            amount_satoshis,
        } => {
            map.insert(
                "action".to_owned(),
                Value::String("top_up_capability".to_owned()),
            );
            map.insert(
                "capabilityId".to_owned(),
                Value::String(capability_id.to_string()),
            );
            map.insert(
                "amount".to_owned(),
                Value::String(amount_satoshis.to_string()),
            );
        }
        ContractPayload::ScheduleCall {
            contract_address,
            method,
            data,
            execute_at_height,
        } => {
            map.insert(
                "action".to_owned(),
                Value::String("schedule_call".to_owned()),
            );
            map.insert(
                "contractAddress".to_owned(),
                Value::String(contract_address.as_str().to_owned()),
            );
            map.insert("method".to_owned(), Value::String(method.clone()));
            map.insert("data".to_owned(), data.clone());
            map.insert(
                "executeAtHeight".to_owned(),
                Value::Number((*execute_at_height).into()),
            );
        }
        ContractPayload::CancelScheduledCall { schedule_id } => {
            map.insert(
                "action".to_owned(),
                Value::String("cancel_scheduled_call".to_owned()),
            );
            map.insert(
                "scheduleId".to_owned(),
                Value::String(schedule_id.to_string()),
            );
        }
    }
    Ok(Value::Object(map))
}

fn tx_type_name(tx_type: TransactionType) -> &'static str {
    match tx_type {
        TransactionType::File => "FILE",
        TransactionType::Contract => "CONTRACT",
        TransactionType::Transfer => "TRANSFER",
        TransactionType::Coinbase => "COINBASE",
    }
}

fn encode_tx_inputs(out: &mut Vec<u8>, tx: &Transaction, include_signature: bool) -> Result<()> {
    cbor_array(out, tx.inputs.len())?;
    for input in &tx.inputs {
        cbor_array(out, if include_signature { 4 } else { 3 })?;
        cbor_text(out, &input.tx_id.to_string())?;
        cbor_js_u64(out, u64::from(input.output_index));
        cbor_text(out, input.address.as_str())?;
        if include_signature {
            cbor_text(out, &input.signature)?;
        }
    }
    Ok(())
}

fn encode_tx_outputs(out: &mut Vec<u8>, tx: &Transaction) -> Result<()> {
    cbor_array(out, tx.outputs.len())?;
    for output in &tx.outputs {
        cbor_array(out, 2)?;
        cbor_text(out, output.address.as_str())?;
        cbor_big_uint(out, output.amount_satoshis.as_u128());
    }
    Ok(())
}

fn encode_succession_proof_json(out: &mut Vec<u8>, proof: Option<&SuccessionProof>) -> Result<()> {
    match proof {
        Some(proof) => {
            cbor_array(out, 3)?;
            cbor_text(out, &proof.tx_id.to_string())?;
            cbor_js_u64(out, u64::from(proof.output_index));
            cbor_text(out, &proof.amount.to_string())?;
        }
        None => cbor_null(out),
    }
    Ok(())
}

fn cbor_json(out: &mut Vec<u8>, value: &Value) -> Result<()> {
    match value {
        Value::Null => cbor_null(out),
        Value::Bool(value) => cbor_bool(out, *value),
        Value::Number(number) => {
            if let Some(value) = number.as_u64() {
                cbor_js_u64(out, value);
            } else if let Some(value) = number.as_i64() {
                cbor_js_i64(out, value);
            } else if let Some(value) = number.as_f64() {
                out.push(0xfb);
                out.extend_from_slice(&value.to_bits().to_be_bytes());
            } else {
                return Err(NodeError::Encoding("unsupported JSON number".to_owned()));
            }
        }
        Value::String(value) => cbor_text(out, value)?,
        Value::Array(entries) => {
            cbor_array(out, entries.len())?;
            for entry in entries {
                cbor_json(out, entry)?;
            }
        }
        Value::Object(map) => {
            if map.len() > u16::MAX as usize {
                return Err(NodeError::Encoding("CBOR map too large".to_owned()));
            }
            // cbor-x encodes plain JS object maps with a 16-bit map length.
            out.push(0xb9);
            out.extend_from_slice(&(map.len() as u16).to_be_bytes());
            let mut keys = map.keys().collect::<Vec<_>>();
            keys.sort();
            for key in keys {
                cbor_text(out, key)?;
                cbor_json(out, &map[key])?;
            }
        }
    }
    Ok(())
}

fn cbor_array(out: &mut Vec<u8>, len: usize) -> Result<()> {
    cbor_len(out, 0x80, len)
}

fn cbor_text(out: &mut Vec<u8>, value: &str) -> Result<()> {
    cbor_len(out, 0x60, value.len())?;
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn cbor_len(out: &mut Vec<u8>, major: u8, len: usize) -> Result<()> {
    if len < 24 {
        out.push(major | len as u8);
    } else if len <= u8::MAX as usize {
        out.push(major | 24);
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(major | 25);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= u32::MAX as usize {
        out.push(major | 26);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    } else {
        return Err(NodeError::Encoding("CBOR item too large".to_owned()));
    }
    Ok(())
}

fn cbor_u64(out: &mut Vec<u8>, value: u64) {
    if value < 24 {
        out.push(value as u8);
    } else if value <= u8::MAX as u64 {
        out.push(0x18);
        out.push(value as u8);
    } else if value <= u16::MAX as u64 {
        out.push(0x19);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        out.push(0x1a);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(0x1b);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn cbor_js_u64(out: &mut Vec<u8>, value: u64) {
    if value <= u32::MAX as u64 {
        cbor_u64(out, value);
    } else {
        cbor_f64(out, value as f64);
    }
}

fn cbor_big_uint(out: &mut Vec<u8>, value: u128) {
    if value <= u64::MAX as u128 {
        // cbor-x preserves JS bigint as 64-bit unsigned integer even when the
        // value would fit in a smaller CBOR integer width.
        out.push(0x1b);
        out.extend_from_slice(&(value as u64).to_be_bytes());
        return;
    }
    out.push(0xc2);
    let bytes = value.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let magnitude = &bytes[first..];
    cbor_len(out, 0x40, magnitude.len()).expect("u128 magnitude length fits CBOR");
    out.extend_from_slice(magnitude);
}

fn cbor_i64(out: &mut Vec<u8>, value: i64) {
    if value >= 0 {
        cbor_u64(out, value as u64);
    } else {
        let encoded = (-1i128 - value as i128) as u64;
        if encoded < 24 {
            out.push(0x20 | encoded as u8);
        } else if encoded <= u8::MAX as u64 {
            out.push(0x38);
            out.push(encoded as u8);
        } else if encoded <= u16::MAX as u64 {
            out.push(0x39);
            out.extend_from_slice(&(encoded as u16).to_be_bytes());
        } else if encoded <= u32::MAX as u64 {
            out.push(0x3a);
            out.extend_from_slice(&(encoded as u32).to_be_bytes());
        } else {
            out.push(0x3b);
            out.extend_from_slice(&encoded.to_be_bytes());
        }
    }
}

fn cbor_js_i64(out: &mut Vec<u8>, value: i64) {
    if value >= 0 {
        cbor_js_u64(out, value as u64);
    } else if value >= i32::MIN as i64 {
        cbor_i64(out, value);
    } else {
        cbor_f64(out, value as f64);
    }
}

fn cbor_option_js_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(value) => cbor_js_u64(out, value),
        None => cbor_null(out),
    }
}

fn cbor_f64(out: &mut Vec<u8>, value: f64) {
    out.push(0xfb);
    out.extend_from_slice(&value.to_bits().to_be_bytes());
}

fn cbor_bool(out: &mut Vec<u8>, value: bool) {
    out.push(if value { 0xf5 } else { 0xf4 });
}

fn cbor_null(out: &mut Vec<u8>) {
    out.push(0xf6);
}

/// Fail if a transaction's embedded id does not match its canonical id.
pub fn verify_transaction_id(tx: &Transaction) -> Result<()> {
    let expected = calculate_transaction_id(tx)?;
    if tx.id.to_string() != expected {
        return Err(NodeError::consensus(format!(
            "transaction id mismatch: expected {expected}, got {}",
            tx.id
        )));
    }
    Ok(())
}

/// Fail if a block's embedded hash does not match its canonical hash.
pub fn verify_block_hash(block: &Block) -> Result<()> {
    let expected = calculate_block_hash(block)?;
    if block.hash.as_str() != expected {
        return Err(NodeError::consensus(format!(
            "block hash mismatch: expected {expected}, got {}",
            block.hash
        )));
    }
    Ok(())
}
