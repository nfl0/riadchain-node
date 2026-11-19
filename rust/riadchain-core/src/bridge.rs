use std::ffi::{c_char, CStr, CString};

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

use crate::canonical::{
    calculate_block_hash, calculate_transaction_hash, encode_block_hash_payload,
    encode_signed_transaction, encode_transaction_for_hash, CanonicalBlockHashPayload,
    CanonicalTransaction,
};
use crate::charlie::{
    compile_contract, compile_program, execute_compiled, execute_pure, CharlieCompileRequest,
    CharlieExecuteRequest, CharlieHost, CharlieHostOutcome, CharlieHostRequest, CharlieLimits,
    CharlieRules, CharlieRunConfig, CharlieValue,
};
use crate::contract_value::ContractValue;
use crate::crypto::{verify_and_recover, VerifyAndRecoverRequest};
use crate::fee_policy::{
    calculate_fee_breakdown, calculate_gas_execution_fee, FeeBreakdownRequest,
    GasExecutionFeeRequest,
};
use crate::storage_scan::storage_scan_page;
use std::ops::Bound::{Excluded, Included, Unbounded};

#[derive(Debug, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "camelCase")]
enum Request {
    TransactionHash(CanonicalTransaction),
    BlockHash(CanonicalBlockHashPayload),
    TransactionBytes(CanonicalTransaction),
    SignedTransactionBytes(CanonicalTransaction),
    BlockHashBytes(CanonicalBlockHashPayload),
    VerifyAndRecover(VerifyAndRecoverRequest),
    GasExecutionFee(GasExecutionFeeRequest),
    FeeBreakdown(FeeBreakdownRequest),
    CharlieCompile(CharlieCompileRequest),
    CharlieExecutePure(CharlieExecuteRequest),
    CharlieExecuteSandbox(CharlieSandboxRequest),
    TypedData(TypedDataRequest),
    ContractValue(ContractValueRequest),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypedDataRequest {
    domain: String,
    value: Value,
}

#[derive(Debug, Deserialize)]
struct ContractValueRequest {
    value: Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CharlieSandboxRequest {
    code: String,
    #[serde(default = "crate::charlie::default_charlie_protocol_version")]
    protocol_version: u32,
    method: String,
    #[serde(default)]
    data: Value,
    address: String,
    sender: String,
    tx_id: String,
    /// Developer-supplied synthetic identity; never authenticated chain evidence.
    #[serde(default)]
    chain_id: String,
    #[serde(default)]
    genesis_hash: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    storage: BTreeMap<String, Value>,
    #[serde(default)]
    balance: String,
    #[serde(default)]
    block_index: u64,
    #[serde(default)]
    timestamp_ms: u64,
    #[serde(default)]
    gas_limit: Option<u64>,
    #[serde(default)]
    limits: Option<CharlieLimits>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CharlieSandboxEvent {
    name: String,
    data: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CharlieSandboxResult {
    success: bool,
    error: Option<String>,
    stack: Vec<Value>,
    gas_used: u64,
    instruction_count: u64,
    storage: BTreeMap<String, Value>,
    balance: String,
    events: Vec<CharlieSandboxEvent>,
}

struct SandboxHost {
    address: String,
    sender: String,
    tx_id: String,
    chain_id: String,
    genesis_hash: String,
    message: Value,
    value: String,
    storage: BTreeMap<String, ContractValue>,
    max_array_length: usize,
    balance: u128,
    block_index: u64,
    timestamp_ms: u64,
    events: Vec<CharlieSandboxEvent>,
}

impl SandboxHost {
    fn typed(value: &Value) -> Result<CharlieValue, String> {
        CharlieValue::from_json(value)
    }

    fn result(value: Value) -> Result<CharlieHostOutcome, String> {
        Ok(CharlieHostOutcome::value(Self::typed(&value)?, 0))
    }
}

impl CharlieHost for SandboxHost {
    fn call(
        &mut self,
        request: CharlieHostRequest,
        gas_remaining: u64,
    ) -> Result<CharlieHostOutcome, String> {
        let value = |value| Ok(CharlieHostOutcome::value(value, 0));
        match request {
            #[cfg(test)]
            CharlieHostRequest::TestFuture => Err("Test Charlie host is unavailable".to_owned()),
            CharlieHostRequest::VerifySignature { .. } => value(CharlieValue::bool(false)),
            CharlieHostRequest::NativeBalance { address } => {
                let balance = if address.eq_ignore_ascii_case(&self.address) {
                    self.balance
                } else {
                    0
                };
                value(CharlieValue::int(balance)?)
            }
            CharlieHostRequest::StorageGet { account, slot } => {
                let visible = account
                    .as_deref()
                    .is_none_or(|account| account.eq_ignore_ascii_case(&self.address));
                Ok(CharlieHostOutcome::value(
                    CharlieValue::from_contract_value(
                        if visible {
                            self.storage.get(&slot)
                        } else {
                            None
                        }
                        .unwrap_or(&ContractValue::Null),
                    )?,
                    0,
                ))
            }
            CharlieHostRequest::StorageScan {
                prefix,
                after,
                limit,
            } => {
                let lower = after.as_deref().map_or(Included(prefix.as_str()), Excluded);
                let slots = self
                    .storage
                    .range::<str, _>((lower, Unbounded))
                    .map(|(key, value)| (key.as_str(), Some(value)));
                let page = storage_scan_page(
                    slots,
                    &prefix,
                    after.as_deref(),
                    limit,
                    self.max_array_length,
                    gas_remaining,
                )
                .map_err(|error| error.reason)?;
                Ok(CharlieHostOutcome::value(
                    CharlieValue::from_contract_value(&page.value)?,
                    page.gas_used,
                ))
            }
            CharlieHostRequest::StorageSet { slot, value } => {
                self.storage.insert(slot, value.to_contract_value()?);
                Ok(CharlieHostOutcome::empty(0))
            }
            CharlieHostRequest::StorageDelete { slot } => {
                self.storage.remove(&slot);
                Ok(CharlieHostOutcome::empty(0))
            }
            CharlieHostRequest::Throw { message } => Err(message),
            CharlieHostRequest::MessageSender
            | CharlieHostRequest::TransactionOrigin
            | CharlieHostRequest::TopLevelCaller => {
                value(CharlieValue::string(self.sender.clone())?)
            }
            CharlieHostRequest::MessageValue => value(CharlieValue::int_decimal(&self.value)?),
            CharlieHostRequest::MessageData => Self::result(self.message.clone()),
            CharlieHostRequest::MessageField { key } => {
                Self::result(self.message.get(&key).cloned().unwrap_or(Value::Null))
            }
            CharlieHostRequest::ContractAddress => {
                value(CharlieValue::string(self.address.clone())?)
            }
            CharlieHostRequest::TransactionId => value(CharlieValue::string(self.tx_id.clone())?),
            CharlieHostRequest::ChainId => value(CharlieValue::string(self.chain_id.clone())?),
            CharlieHostRequest::GenesisHash => {
                value(CharlieValue::string(self.genesis_hash.clone())?)
            }
            CharlieHostRequest::BlockIndex => value(CharlieValue::int(self.block_index)?),
            CharlieHostRequest::TimestampMillis => value(CharlieValue::int(self.timestamp_ms)?),
            CharlieHostRequest::EmitEvent { name, data } => {
                self.events.push(CharlieSandboxEvent {
                    name,
                    data: data.to_json()?,
                });
                Ok(CharlieHostOutcome::empty(0))
            }
            CharlieHostRequest::NativeTransfer { to, amount } => {
                if to.len() != 42
                    || !to.starts_with("0x")
                    || !to[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err("Invalid transfer recipient".to_string());
                }
                let amount = amount
                    .as_int()
                    .and_then(|value| u128::try_from(value).ok())
                    .filter(|value| *value > 0)
                    .ok_or_else(|| "Contract transfer amount must be positive".to_string())?;
                self.balance = self
                    .balance
                    .checked_sub(amount)
                    .ok_or_else(|| "Contract has insufficient local balance".to_string())?;
                Ok(CharlieHostOutcome::empty(0))
            }
            CharlieHostRequest::ContractCall { .. } => {
                Err("Local sandbox does not support cross-contract calls".to_string())
            }
            CharlieHostRequest::ContractDeploy { .. } => {
                Err("Local sandbox does not support nested deployments".to_string())
            }
            CharlieHostRequest::ScheduleCall { .. } | CharlieHostRequest::CancelSchedule { .. } => {
                Err("Local sandbox does not support scheduled calls".to_string())
            }
        }
    }
}

pub fn process_request(input: &str) -> Result<String, String> {
    let request: Request =
        serde_json::from_str(input).map_err(|error| format!("failed to parse request: {error}"))?;
    match request {
        Request::TransactionHash(mut tx) => {
            tx.payload_is_transport = true;
            calculate_transaction_hash(&tx)
        }
        Request::BlockHash(mut block) => {
            mark_block_payload_transport(&mut block);
            calculate_block_hash(&block)
        }
        Request::TransactionBytes(mut tx) => {
            tx.payload_is_transport = true;
            encode_transaction_for_hash(&tx).map(|bytes| to_hex(&bytes))
        }
        Request::SignedTransactionBytes(mut tx) => {
            tx.payload_is_transport = true;
            encode_signed_transaction(&tx).map(|bytes| to_hex(&bytes))
        }
        Request::BlockHashBytes(mut block) => {
            mark_block_payload_transport(&mut block);
            encode_block_hash_payload(&block).map(|bytes| to_hex(&bytes))
        }
        Request::VerifyAndRecover(request) => {
            serde_json::to_string(&verify_and_recover(&request)).map_err(|error| error.to_string())
        }
        Request::GasExecutionFee(request) => calculate_gas_execution_fee(&request),
        Request::FeeBreakdown(request) => {
            serde_json::to_string(&calculate_fee_breakdown(&request)?)
                .map_err(|error| error.to_string())
        }
        Request::TypedData(request) => {
            let value = ContractValue::from_json(&request.value)?;
            let bytes = crate::typed_data::canonical_typed_data_bytes(&request.domain, &value)?;
            Ok(serde_json::json!({
                "canonicalHex": hex::encode(&bytes),
                "digest": crate::typed_data::hash_typed_data_bytes(&bytes),
            })
            .to_string())
        }
        Request::ContractValue(request) => {
            let value = ContractValue::from_json(&request.value)?;
            Ok(
                serde_json::json!({"canonicalHex": hex::encode(value.canonical_bytes()?)})
                    .to_string(),
            )
        }
        Request::CharlieCompile(request) => compile_contract(&request)
            .and_then(|result| serde_json::to_string(&result).map_err(|error| error.to_string())),
        Request::CharlieExecutePure(request) => execute_pure(&request)
            .and_then(|result| serde_json::to_string(&result).map_err(|error| error.to_string())),
        Request::CharlieExecuteSandbox(request) => execute_charlie_sandbox(request)
            .and_then(|result| serde_json::to_string(&result).map_err(|error| error.to_string())),
    }
}

fn execute_charlie_sandbox(request: CharlieSandboxRequest) -> Result<CharlieSandboxResult, String> {
    let rules = CharlieRules::from_protocol_version(request.protocol_version)?;
    let compiled = compile_program(&request.code, true, rules)?;
    let limits = request.limits.unwrap_or_default();
    let mut message = request.data.as_object().cloned().unwrap_or_default();
    message.insert("method".to_owned(), Value::String(request.method));
    let initial_storage = request.storage.clone();
    let initial_balance = request
        .balance
        .parse::<u128>()
        .map_err(|_| "Invalid local sandbox balance".to_string())?;
    let attached = request
        .value
        .parse::<u128>()
        .map_err(|_| "Invalid local sandbox call value".to_string())?;
    let mut host = SandboxHost {
        address: request.address,
        sender: request.sender,
        tx_id: request.tx_id,
        chain_id: request.chain_id,
        genesis_hash: request.genesis_hash,
        message: Value::Object(message),
        value: request.value,
        storage: request
            .storage
            .iter()
            .map(|(key, value)| ContractValue::from_json(value).map(|value| (key.clone(), value)))
            .collect::<Result<_, _>>()?,
        max_array_length: limits.max_array_length,
        balance: initial_balance
            .checked_add(attached)
            .ok_or_else(|| "Local sandbox balance overflow".to_string())?,
        block_index: request.block_index,
        timestamp_ms: request.timestamp_ms,
        events: Vec::new(),
    };
    let execution = execute_compiled(
        &compiled,
        CharlieRunConfig {
            rules,
            entry: Some("main".to_owned()),
            stack: Vec::new(),
            gas_limit: request.gas_limit.unwrap_or(5_000_000),
            limits,
            gas_costs: rules.gas_costs(),
        },
        &mut host,
    );
    match execution {
        Ok(execution) => Ok(CharlieSandboxResult {
            success: true,
            error: None,
            stack: execution
                .stack
                .iter()
                .map(CharlieValue::to_json)
                .collect::<Result<_, _>>()?,
            gas_used: execution.gas_used,
            instruction_count: execution.instruction_count,
            storage: host
                .storage
                .iter()
                .map(|(key, value)| value.to_json().map(|value| (key.clone(), value)))
                .collect::<Result<_, _>>()?,
            balance: host.balance.to_string(),
            events: host.events,
        }),
        Err(error) => Ok(CharlieSandboxResult {
            success: false,
            error: Some(error.error),
            stack: Vec::new(),
            gas_used: error.gas_used,
            instruction_count: error.instruction_count,
            storage: initial_storage,
            balance: initial_balance.to_string(),
            events: Vec::new(),
        }),
    }
}

fn mark_block_payload_transport(block: &mut CanonicalBlockHashPayload) {
    for transaction in &mut block.transactions {
        transaction.payload_is_transport = true;
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn riadchain_wasm_call(input: &str) -> String {
    match process_request(input) {
        Ok(output) => serde_json::json!({ "ok": true, "output": output }).to_string(),
        Err(error) => serde_json::json!({ "ok": false, "error": error }).to_string(),
    }
}

/// # Safety
///
/// `input` must point to a valid NUL-terminated UTF-8 string for the duration
/// of this call. The returned pointer must be released exactly once with
/// [`riadchain_free`].
#[no_mangle]
pub unsafe extern "C" fn riadchain_call(input: *const c_char) -> *mut c_char {
    if input.is_null() {
        return ffi_response(Err("null request pointer".to_string()));
    }
    let input = unsafe { CStr::from_ptr(input) };
    let input = input
        .to_str()
        .map_err(|error| format!("request is not UTF-8: {error}"));
    ffi_response(input.and_then(process_request))
}

/// # Safety
///
/// `value` must be either null or a pointer returned by [`riadchain_call`]
/// that has not previously been freed.
#[no_mangle]
pub unsafe extern "C" fn riadchain_free(value: *mut c_char) {
    if !value.is_null() {
        drop(unsafe { CString::from_raw(value) });
    }
}

fn ffi_response(result: Result<String, String>) -> *mut c_char {
    let output = match result {
        Ok(output) => serde_json::json!({ "ok": true, "output": output }).to_string(),
        Err(error) => serde_json::json!({ "ok": false, "error": error }).to_string(),
    };
    CString::new(output)
        .expect("JSON bridge responses cannot contain NUL bytes")
        .into_raw()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::process_request;
    use serde_json::Value;

    fn scalar_sandbox_request(code: &str) -> Value {
        serde_json::json!({
            "op": "charlieExecuteSandbox",
            "payload": {
                "code": code,
                "method": "deposit",
                "data": {},
                "address": "0x1111111111111111111111111111111111111111",
                "sender": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "txId": "local-scalar",
                "value": "0",
                "storage": { "counter": 4 },
                "balance": "0",
                "gasLimit": 10000,
            }
        })
    }

    #[test]
    fn protocol3_sandbox_identity_is_explicitly_synthetic() {
        let mut request = scalar_sandbox_request(": main chain-id@ genesis-hash@ ;");
        request["payload"]["protocolVersion"] = serde_json::json!(3);
        request["payload"]["chainId"] = serde_json::json!("synthetic-chain");
        request["payload"]["genesisHash"] = serde_json::json!("synthetic-genesis");
        let result: Value =
            serde_json::from_str(&process_request(&request.to_string()).unwrap()).unwrap();
        assert_eq!(result["success"], true);
        assert_eq!(
            result["stack"],
            serde_json::json!(["synthetic-chain", "synthetic-genesis"])
        );
    }

    #[test]
    fn typed_data_oracle_uses_native_lossless_values() {
        let request = serde_json::json!({"op": "typedData", "payload": {"domain": "example/v1", "value": {"🌿": {"__riadchainCanonicalBigInt": "1208925819614629174706176"}, "a": null}}});
        let result: Value =
            serde_json::from_str(&process_request(&request.to_string()).unwrap()).unwrap();
        let bytes = hex::decode(result["canonicalHex"].as_str().unwrap()).unwrap();
        let record = crate::contract_value::ContractValue::from_cbor(&bytes).unwrap();
        assert_eq!(record.get("domain").unwrap().as_str(), Some("example/v1"));
        assert_eq!(
            record
                .get("value")
                .unwrap()
                .get("🌿")
                .unwrap()
                .as_int()
                .unwrap()
                .to_string(),
            "1208925819614629174706176"
        );
        assert_eq!(
            result["digest"],
            crate::typed_data::hash_typed_data_bytes(&bytes)
        );
    }

    #[test]
    fn malformed_requests_fail_closed() {
        for input in [
            "",
            "{",
            "{}",
            r#"{"op":"unknownOperation","payload":{}}"#,
            r#"{"op":"blockEnvelopeCommon","payload":{}}"#,
            r#"{"op":"gasExecutionFee","payload":null}"#,
        ] {
            let error = process_request(input).expect_err("malformed bridge request must fail");
            assert!(
                error.starts_with("failed to parse request:"),
                "unexpected bridge error for {input:?}: {error}",
            );
        }
    }

    #[test]
    fn sandbox_executes_host_calls_in_one_rust_request() {
        let request = serde_json::json!({
            "op": "charlieExecuteSandbox",
            "payload": {
                "code": ": main \"counter\" storage@ 1+ dup \"counter\" store-storage ;",
                "method": "increment",
                "data": {},
                "address": "0x1111111111111111111111111111111111111111",
                "sender": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "txId": "local-1",
                "value": "0",
                "storage": { "counter": 4 },
                "balance": "1000",
                "gasLimit": 10000
            }
        });
        let output = process_request(&request.to_string()).expect("sandbox request");
        let output: Value = serde_json::from_str(&output).expect("sandbox response");
        assert_eq!(output["success"], true);
        assert_eq!(
            output["storage"]["counter"]["__riadchainCanonicalBigInt"],
            "5"
        );
        assert_eq!(output["stack"][0]["__riadchainCanonicalBigInt"], "5");
        assert!(output["instructionCount"].as_u64().unwrap() < 20);
        assert_eq!(output["gasUsed"], 1104);
    }

    #[test]
    fn sandbox_scalar_hosts_preserve_metadata_and_maximum_transfers() {
        let code = format!(
            r#": main
            msg-value@ {maximum} = contract-address@ get-balance {maximum} = and
            msg-sender@ "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" = and
            tx-origin@ "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" = and
            top-level-caller@ "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" = and
            contract-address@ "0x1111111111111111111111111111111111111111" = and
            tx-id@ "local-scalar" = and "method" msg@ "deposit" = and
            block-index@ {height} = and timestamp-ms@ {height} = and
            "message" "invalid-signature" "invalid-address" verify-sig not and
            msg-value@ "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" transfer!
            contract-address@ get-balance 0 = and ;"#,
            maximum = u128::MAX,
            height = u64::MAX,
        );
        let mut request = scalar_sandbox_request(&code);
        request["payload"]["value"] = Value::String(u128::MAX.to_string());
        request["payload"]["blockIndex"] = Value::from(u64::MAX);
        request["payload"]["timestampMs"] = Value::from(u64::MAX);
        let output = process_request(&request.to_string()).unwrap();
        let output: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(output["success"], true);
        assert_eq!(output["stack"], serde_json::json!([true]));
        assert_eq!(output["balance"], "0");
        assert_eq!(
            output["storage"],
            serde_json::json!({
                "counter": { "__riadchainCanonicalBigInt": "4" }
            })
        );
    }

    #[test]
    fn sandbox_scalar_metadata_checks_core_string_bounds_before_dropping_values() {
        use crate::contract_value::MAX_CONTRACT_TEXT_BYTES;

        for (field, word) in [
            ("sender", "msg-sender@"),
            ("sender", "tx-origin@"),
            ("sender", "top-level-caller@"),
            ("address", "contract-address@"),
            ("txId", "tx-id@"),
        ] {
            let mut request = scalar_sandbox_request(&format!(": main {word} drop true ;"));
            request["payload"][field] = Value::String("x".repeat(MAX_CONTRACT_TEXT_BYTES + 1));
            request["payload"]["limits"] = serde_json::json!({
                "maxStringChars": MAX_CONTRACT_TEXT_BYTES + 1,
            });
            let output = process_request(&request.to_string()).unwrap();
            let output: Value = serde_json::from_str(&output).unwrap();
            assert_eq!(output["success"], false, "{word}: {output}");
            assert_eq!(output["error"], "Contract value text limit exceeded");
            assert_eq!(output["stack"], serde_json::json!([]));
            assert_eq!(output["gasUsed"], 1);
            assert_eq!(output["storage"], request["payload"]["storage"]);
        }
    }

    #[test]
    fn sandbox_scalar_transfer_failures_preserve_effect_rollback() {
        for amount in [
            "-1",
            "340282366920938463463374607431768211456",
            r#""7""#,
            "true",
            "null",
            "0",
        ] {
            let code = format!(
                r#": main 9 "counter" store-storage
                {amount} "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" transfer! ;"#
            );
            let mut request = scalar_sandbox_request(&code);
            request["payload"]["balance"] = Value::String("10".into());
            let output = process_request(&request.to_string()).unwrap();
            let output: Value = serde_json::from_str(&output).unwrap();
            assert_eq!(output["success"], false, "{amount}: {output}");
            assert_eq!(output["error"], "Contract transfer amount must be positive");
            assert_eq!(output["balance"], "10");
            assert_eq!(output["storage"], request["payload"]["storage"]);
            assert_eq!(output["events"], serde_json::json!([]));
        }
    }

    #[test]
    fn sandbox_scalar_hosts_obey_vm_limits_and_attached_value_string_checks() {
        for word in [
            "msg-value@",
            "contract-address@ get-balance",
            "block-index@",
            "timestamp-ms@",
        ] {
            let mut request = scalar_sandbox_request(&format!(": main {word} ;"));
            request["payload"]["value"] = Value::String(u128::MAX.to_string());
            request["payload"]["blockIndex"] = Value::from(u64::MAX);
            request["payload"]["timestampMs"] = Value::from(u64::MAX);
            request["payload"]["limits"] = serde_json::json!({ "maxBigIntBits": 32 });
            let output = process_request(&request.to_string()).unwrap();
            let output: Value = serde_json::from_str(&output).unwrap();
            assert_eq!(output["success"], false, "{word}: {output}");
            assert_eq!(output["error"], "BigInt exceeds maximum bit length");
            assert_eq!(output["balance"], "0");
        }
        for value in ["+1", "01", "-0"] {
            let mut request = scalar_sandbox_request(": main msg-value@ ;");
            request["payload"]["value"] = Value::String(value.into());
            // The explicit string adapter retains canonical spelling checks.
            match process_request(&request.to_string()) {
                Ok(output) => {
                    let output: Value = serde_json::from_str(&output).unwrap();
                    assert_eq!(output["success"], false, "{value}: {output}");
                    assert_eq!(
                        output["error"],
                        "Contract integer must use canonical decimal spelling"
                    );
                }
                Err(error) => assert_eq!(error, "Invalid local sandbox call value"),
            }
        }
    }

    #[test]
    fn sandbox_failure_discards_host_effects() {
        let request = serde_json::json!({
            "op": "charlieExecuteSandbox",
            "payload": {
                "code": ": main 9 \"counter\" store-storage \"stop\" contract-throw ;",
                "method": "fail",
                "address": "0x1111111111111111111111111111111111111111",
                "sender": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "txId": "local-2",
                "value": "0",
                "storage": { "counter": 4 },
                "balance": "1000"
            }
        });
        let output = process_request(&request.to_string()).expect("sandbox request");
        let output: Value = serde_json::from_str(&output).expect("sandbox response");
        assert_eq!(output["success"], false);
        assert_eq!(output["storage"]["counter"], 4);
        assert_eq!(output["balance"], "1000");
    }

    #[test]
    fn sandbox_returns_from_loops_without_running_later_host_effects() {
        for body in [
            "begin 0 exit until",
            "begin 0 exit again",
            "begin 0 exit while 98 repeat",
            "begin true while 0 exit repeat",
        ] {
            let request = serde_json::json!({
                "op": "charlieExecuteSandbox",
                "payload": {
                    "code": format!(": main {body} 9 \"counter\" store-storage ;"),
                    "method": "earlyReturn",
                    "address": "0x1111111111111111111111111111111111111111",
                    "sender": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "txId": "local-loop-exit",
                    "value": "0",
                    "storage": { "counter": 4 },
                    "balance": "1000",
                    "gasLimit": 1000
                }
            });
            let output = process_request(&request.to_string()).expect("sandbox request");
            let output: Value = serde_json::from_str(&output).expect("sandbox response");
            assert_eq!(output["success"], true, "loop: {body}; response: {output}");
            assert_eq!(
                output["stack"],
                serde_json::json!([{ "__riadchainCanonicalBigInt": "0" }]),
                "loop: {body}",
            );
            assert_eq!(
                output["storage"]["counter"],
                serde_json::json!({ "__riadchainCanonicalBigInt": "4" }),
                "loop: {body}"
            );
            assert_eq!(output["balance"], "1000", "loop: {body}");
            assert_eq!(output["events"], serde_json::json!([]), "loop: {body}");
        }
    }
}
