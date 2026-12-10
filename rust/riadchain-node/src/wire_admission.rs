//! Bound collection amplification before Prost and transaction JSON decoding.
//!
//! HTTP/peer byte limits bound copied strings and byte payloads, but a repeated
//! empty message occupies only two wire bytes and can allocate a large Rust
//! structure. This pass borrows length-delimited fields using Prost's parser;
//! A nonmaterializing serde pass accounts for JSON trees embedded in payloads.
//! Prost and serde_json still own decoding and format validation.

use crate::error::{NodeError, Result};
use crate::pb;
use crate::protocol::{HARD_MAX_BLOCK_BYTES, MAX_OUTPUTS, MAX_TRANSACTIONS_PER_BLOCK};
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use std::fmt;
use std::mem::size_of;

// Valid 64 MiB canonical blocks include substantial identity/signature/JSON
// bytes per input/output. Twice that hard ceiling conservatively covers their
// generated collection backing allocations, including spare Vec capacity.
// This is not a heap/process cap: copied field bytes remain body-byte bounded.
const MAX_COLLECTION_ALLOCATION_BYTES: usize = 2 * HARD_MAX_BLOCK_BYTES as usize;
const MAX_PENDING_BY_IDS_REQUEST: usize = 256;
const MAX_PENDING_RESPONSE_COUNT: usize = 256;
pub(crate) const MAX_BATCH_TRANSACTIONS: usize = MAX_TRANSACTIONS_PER_BLOCK as usize;

#[derive(Default)]
struct Budget(usize);

impl Budget {
    fn allocation(&mut self, bytes: usize) -> Result<()> {
        self.0 = self
            .0
            .checked_add(bytes)
            .filter(|bytes| *bytes <= MAX_COLLECTION_ALLOCATION_BYTES)
            .ok_or_else(|| {
                NodeError::invalid("rpc.body", "request decoding allocation exceeds limit")
            })?;
        Ok(())
    }

    fn collection_item<T>(&mut self, count: &mut usize, maximum: usize) -> Result<()> {
        if *count >= maximum {
            return Err(NodeError::invalid(
                "rpc.body",
                "protobuf collection count exceeds limit",
            ));
        }
        // Two slots per item cover geometric Vec growth. Two extra slots on
        // first use cover the minimum four-slot allocation for these types.
        let slots = if *count == 0 { 4 } else { 2 };
        self.0 = self
            .0
            .checked_add(slots * size_of::<T>())
            .filter(|bytes| *bytes <= MAX_COLLECTION_ALLOCATION_BYTES)
            .ok_or_else(|| {
                NodeError::invalid("rpc.body", "protobuf collection allocation exceeds limit")
            })?;
        *count += 1;
        Ok(())
    }
}

// Transaction payloads are a JSON boundary, not ContractValue RPC JSON. Preserve
// serde_json's ordinary numbers, duplicate-field handling and recursion limit.
// This visitor retains no tree: it charges the allocations that Value decoding
// would make before that decoding is allowed to allocate them.
struct JsonSeed<'a>(&'a mut Budget);

impl<'de> DeserializeSeed<'de> for JsonSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl JsonSeed<'_> {
    fn charge<E: serde::de::Error>(&mut self, bytes: usize) -> std::result::Result<(), E> {
        self.0.allocation(bytes).map_err(E::custom)
    }
}

impl<'de> Visitor<'de> for JsonSeed<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded transaction payload JSON")
    }

    fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(mut self, value: &str) -> std::result::Result<(), E> {
        self.charge(value.len())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> std::result::Result<(), A::Error> {
        let mut first = true;
        while let Some(()) = sequence.next_element_seed(JsonItemSeed {
            budget: self.0,
            // Vec's first nonempty allocation reserves four slots; two slots
            // thereafter conservatively cover geometric capacity growth.
            slots: if first { 4 } else { 2 },
        })? {
            first = false;
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> std::result::Result<(), A::Error> {
        let mut first = true;
        while let Some(()) = map.next_key_seed(JsonSeed(self.0))? {
            // preserve_order uses IndexMap: cover its entry Vec, hash table,
            // String key and Value, including spare capacity. Count duplicate
            // keys too, before their values can allocate a discarded tree.
            self.charge::<A::Error>(
                (if first { 4 } else { 2 })
                    * (size_of::<String>()
                        + size_of::<serde_json::Value>()
                        + 2 * size_of::<usize>()),
            )?;
            first = false;
            map.next_value_seed(JsonSeed(self.0))?;
        }
        Ok(())
    }
}

struct JsonItemSeed<'a> {
    budget: &'a mut Budget,
    slots: usize,
}

impl<'de> DeserializeSeed<'de> for JsonItemSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<(), D::Error> {
        self.budget
            .allocation(self.slots * size_of::<serde_json::Value>())
            .map_err(D::Error::custom)?;
        JsonSeed(self.budget).deserialize(deserializer)
    }
}

fn payload_json(body: &[u8], budget: &mut Budget) -> Result<()> {
    // Prost copies payload_json into its generated message. The HTTP wire body
    // has its own reservation; account for this retained copy separately.
    budget.allocation(body.len())?;
    if body.is_empty() {
        return Ok(());
    }
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    JsonSeed(budget)
        .deserialize(&mut deserializer)
        .map_err(|error| NodeError::Encoding(error.to_string()))?;
    deserializer
        .end()
        .map_err(|error| NodeError::Encoding(error.to_string()))
}

/// Apply the same hard JSON allocation bound to direct and peer-domain decoding.
pub(crate) fn check_payload_json(body: &[u8]) -> Result<()> {
    payload_json(body, &mut Budget::default())
}

fn encoding(error: prost::DecodeError) -> NodeError {
    NodeError::Encoding(error.to_string())
}

fn fields(mut body: &[u8], mut visit: impl FnMut(u32, &[u8]) -> Result<()>) -> Result<()> {
    while !body.is_empty() {
        let (tag, wire_type) = decode_key(&mut body).map_err(encoding)?;
        if wire_type == WireType::LengthDelimited {
            let length = decode_varint(&mut body).map_err(encoding)?;
            let length = usize::try_from(length)
                .ok()
                .filter(|length| *length <= body.len())
                .ok_or_else(|| {
                    NodeError::Encoding("protobuf field length exceeds body".to_owned())
                })?;
            let (field, rest) = body.split_at(length);
            body = rest;
            visit(tag, field)?;
        } else {
            skip_field(wire_type, tag, &mut body, DecodeContext::default()).map_err(encoding)?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct TransactionCounts {
    inputs: usize,
    outputs: usize,
}

fn transaction(body: &[u8], budget: &mut Budget, counts: &mut TransactionCounts) -> Result<()> {
    fields(body, |tag, field| match tag {
        4 => budget.collection_item::<pb::TxInput>(&mut counts.inputs, usize::MAX),
        5 => budget.collection_item::<pb::TxOutput>(&mut counts.outputs, MAX_OUTPUTS as usize),
        6 => payload_json(field, budget),
        _ => Ok(()),
    })
}

#[derive(Default)]
struct BlockCounts {
    transactions: usize,
    files: usize,
}

fn block(body: &[u8], budget: &mut Budget, counts: &mut BlockCounts) -> Result<()> {
    fields(body, |tag, field| match tag {
        4 => {
            budget.collection_item::<pb::Transaction>(
                &mut counts.transactions,
                MAX_TRANSACTIONS_PER_BLOCK as usize,
            )?;
            transaction(field, budget, &mut TransactionCounts::default())
        }
        5 => budget.collection_item::<pb::FileAvailability>(
            &mut counts.files,
            MAX_TRANSACTIONS_PER_BLOCK as usize,
        ),
        _ => Ok(()),
    })
}

/// Check supported request collections before generated decoding allocates them.
pub(crate) fn check_request(path: &str, body: &[u8]) -> Result<usize> {
    let mut budget = Budget::default();
    match path {
        "/riadchain.v1.TxService/Send" | "/riadchain.v1.TxService/Simulate" => {
            let mut counts = TransactionCounts::default();
            fields(body, |tag, field| {
                if tag == 1 {
                    transaction(field, &mut budget, &mut counts)
                } else {
                    Ok(())
                }
            })
        }
        "/riadchain.v1.TxService/SendBatch" => {
            transaction_list(body, &mut budget, MAX_BATCH_TRANSACTIONS)
        }
        "/riadchain.v1.ChainService/SubmitBlock" => {
            let mut counts = BlockCounts::default();
            fields(body, |tag, field| {
                if tag == 1 {
                    block(field, &mut budget, &mut counts)
                } else {
                    Ok(())
                }
            })
        }
        "/riadchain.v1.TxService/GetPendingByIds" => {
            identifiers(body, &mut budget, MAX_PENDING_BY_IDS_REQUEST)
        }
        _ => Ok(()),
    }?;
    Ok(budget.0)
}

fn transaction_list(body: &[u8], budget: &mut Budget, maximum: usize) -> Result<()> {
    let mut count = 0;
    fields(body, |tag, field| {
        if tag == 1 {
            budget.collection_item::<pb::Transaction>(&mut count, maximum)?;
            transaction(field, budget, &mut TransactionCounts::default())?;
        }
        Ok(())
    })
}

fn identifiers(body: &[u8], budget: &mut Budget, maximum: usize) -> Result<()> {
    let mut count = 0;
    fields(body, |tag, field| {
        if tag == 1 {
            // Domain IDs always have exactly 64 hex bytes. Reject empty IDs
            // before their repeated String slots amplify a small wire body.
            if field.len() != 64 {
                return Err(NodeError::invalid(
                    "transaction_id",
                    "expected 64 hex characters",
                ));
            }
            budget.collection_item::<String>(&mut count, maximum)?;
        }
        Ok(())
    })
}

pub(crate) fn check_transaction(body: &[u8]) -> Result<()> {
    transaction(
        body,
        &mut Budget::default(),
        &mut TransactionCounts::default(),
    )
}

pub(crate) fn check_block(body: &[u8]) -> Result<()> {
    block(body, &mut Budget::default(), &mut BlockCounts::default())
}

pub(crate) fn check_block_page(body: &[u8]) -> Result<()> {
    let mut budget = Budget::default();
    let mut count = 0;
    fields(body, |tag, field| {
        if tag == 1 {
            budget.collection_item::<pb::Block>(&mut count, 256)?;
            block(field, &mut budget, &mut BlockCounts::default())?;
        }
        Ok(())
    })
}

pub(crate) fn check_pending_transactions(body: &[u8]) -> Result<()> {
    transaction_list(body, &mut Budget::default(), MAX_PENDING_RESPONSE_COUNT)
}

pub(crate) fn check_identifiers(body: &[u8]) -> Result<()> {
    identifiers(body, &mut Budget::default(), usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc_types::RpcRequest;
    use crate::transaction::{Transaction, TransactionPayload, TransactionType, TxInput, TxOutput};
    use crate::types::{Address, Amount, ChainId, TransactionId};
    use prost::Message;
    use prost::encoding::{encode_key, encode_varint};

    fn message(tag: u32, body: &[u8]) -> Vec<u8> {
        let mut encoded = Vec::new();
        encode_key(tag, WireType::LengthDelimited, &mut encoded);
        encode_varint(body.len() as u64, &mut encoded);
        encoded.extend_from_slice(body);
        encoded
    }

    fn transaction_fixture() -> Transaction {
        let mut tx = Transaction {
            id: TransactionId::parse("aa".repeat(32)).unwrap(),
            chain_id: ChainId::parse("wire-admission").unwrap(),
            tx_type: TransactionType::Transfer,
            inputs: vec![TxInput {
                tx_id: TransactionId::parse("bb".repeat(32)).unwrap(),
                output_index: 0,
                address: Address::parse(format!("0x{}", "11".repeat(20))).unwrap(),
                signature: "sig".to_owned(),
            }],
            outputs: vec![TxOutput {
                address: Address::parse(format!("0x{}", "22".repeat(20))).unwrap(),
                amount_satoshis: Amount::from_satoshis(1),
            }],
            payload: TransactionPayload::Transfer,
            timestamp_ms: 1,
            expiry_height: None,
            gas_limit: None,
        };
        tx.id =
            TransactionId::parse(crate::canonical::calculate_transaction_id(&tx).unwrap()).unwrap();
        tx
    }

    #[test]
    fn transaction_json_arrays_reserve_tree_capacity_in_shared_admission() {
        let payload = format!("{{\"ignored\":[{}null]}}", "null,".repeat(4095));
        let body = message(1, &message(6, payload.as_bytes()));
        let mut reserved = 0;
        RpcRequest::decode_with_budget("/riadchain.v1.TxService/Simulate", &body, |bytes| {
            reserved = bytes;
            Ok(())
        })
        .unwrap();
        assert!(reserved > 4096 * size_of::<serde_json::Value>());
        assert!(reserved > body.len());

        let mut rejected_before_decode = false;
        let error =
            RpcRequest::decode_with_budget("/riadchain.v1.TxService/Simulate", &body, |bytes| {
                rejected_before_decode = bytes > 64 * 1024;
                Err(NodeError::invalid("rpc.body", "shared capacity exhausted"))
            })
            .unwrap_err();
        assert!(rejected_before_decode);
        assert!(error.to_string().contains("shared capacity exhausted"));
    }

    #[test]
    fn repeated_transaction_and_json_fields_cannot_reset_allocation_budget() {
        let first = message(1, &message(6, br#"{"ignored":[null,null]}"#));
        let second = message(1, &message(6, br#"{"action":"deploy"}"#));
        let one = check_request("/riadchain.v1.TxService/Send", &first).unwrap();
        let two = check_request("/riadchain.v1.TxService/Send", &second).unwrap();
        let mut combined = first;
        combined.extend(second);
        assert_eq!(
            check_request("/riadchain.v1.TxService/Send", &combined).unwrap(),
            one + two,
        );
        let payload = br#"{"ignored":[null,null],"ignored":[null,null]}"#;
        let mut budget = Budget(MAX_COLLECTION_ALLOCATION_BYTES - payload.len() - 500);
        let error = payload_json(payload, &mut budget).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("decoding allocation exceeds limit")
        );
    }

    #[test]
    fn transaction_json_preflight_preserves_ordinary_json_rules() {
        for payload in [
            r#"{"n":18446744073709551615,"negative":-2,"float":1.25,"unicode":"é","escaped":"\u0000","duplicate":1,"duplicate":2}"#.to_owned(),
            "null".to_owned(),
            "".to_owned(),
            "[1,]".to_owned(),
            format!("{}0{}", "[".repeat(128), "]".repeat(128)),
        ] {
            assert_eq!(
                check_payload_json(payload.as_bytes()).is_ok(),
                payload.is_empty() || serde_json::from_str::<serde_json::Value>(&payload).is_ok(),
                "{payload}"
            );
        }
    }

    #[test]
    fn generated_batch_decoder_rejects_empty_message_amplification() {
        let body = [0x0a, 0].repeat(MAX_BATCH_TRANSACTIONS + 1);
        let error = RpcRequest::decode("/riadchain.v1.TxService/SendBatch", &body).unwrap_err();
        assert!(error.to_string().contains("protobuf collection count"));
    }

    #[test]
    fn generated_send_decoder_rejects_nested_input_allocation_amplification() {
        let inputs = MAX_COLLECTION_ALLOCATION_BYTES / (2 * size_of::<pb::TxInput>()) + 1;
        let fragment = message(1, &[0x22, 0].repeat(inputs / 2 + 1));
        // Prost merges duplicate singular messages. The shared budget must
        // include both fragments before either reaches generated decoding.
        let error =
            RpcRequest::decode("/riadchain.v1.TxService/Send", &fragment.repeat(2)).unwrap_err();
        assert!(error.to_string().contains("protobuf collection allocation"));
    }

    #[test]
    fn duplicate_singular_transaction_fields_share_output_bounds() {
        let fragment = message(1, &[0x2a, 0].repeat(MAX_OUTPUTS as usize / 2 + 1));
        let body = fragment.repeat(2);
        let error = RpcRequest::decode("/riadchain.v1.TxService/Simulate", &body).unwrap_err();
        assert!(error.to_string().contains("protobuf collection count"));
    }

    #[test]
    fn peer_block_page_rejects_empty_transaction_amplification() {
        let block = [0x22, 0].repeat(MAX_TRANSACTIONS_PER_BLOCK as usize + 1);
        let error =
            crate::wire_conversions::decode_blocks_after_response(&message(1, &block)).unwrap_err();
        assert!(error.to_string().contains("protobuf collection count"));
        assert!(crate::wire_conversions::decode_tx_ids_response(&[0x0a, 0]).is_err());
        let pending = [0x0a, 0].repeat(MAX_PENDING_RESPONSE_COUNT + 1);
        assert!(
            crate::wire_conversions::decode_transaction_list_response(&pending)
                .unwrap_err()
                .to_string()
                .contains("protobuf collection count")
        );
    }

    #[test]
    fn full_batch_and_hard_output_bound_preserve_generated_roundtrip() {
        let tx = transaction_fixture();
        let proto = pb::Transaction::from(&tx);
        let batch = pb::SendTxBatchRequest {
            txs: vec![proto.clone(); MAX_BATCH_TRANSACTIONS],
        };
        let decoded =
            RpcRequest::decode("/riadchain.v1.TxService/SendBatch", &batch.encode_to_vec())
                .unwrap();
        let RpcRequest::TxServiceSendBatch(decoded) = decoded else {
            panic!("wrong request");
        };
        assert_eq!(decoded, batch);

        let mut tx = tx;
        tx.outputs = vec![tx.outputs[0].clone(); MAX_OUTPUTS as usize];
        tx.id =
            TransactionId::parse(crate::canonical::calculate_transaction_id(&tx).unwrap()).unwrap();
        let encoded = crate::wire_conversions::encode_transaction(&tx).unwrap();
        assert_eq!(
            crate::wire_conversions::decode_transaction(&encoded).unwrap(),
            tx
        );
    }

    #[test]
    fn prost_unknown_groups_and_singular_merging_keep_normal_behavior() {
        let tx = pb::Transaction::from(&transaction_fixture());
        let mut first = tx.clone();
        first.outputs.clear();
        let second = pb::Transaction {
            outputs: tx.outputs.clone(),
            ..Default::default()
        };
        let mut encoded = message(1, &first.encode_to_vec());
        encoded.extend_from_slice(&message(1, &second.encode_to_vec()));
        encode_key(100, WireType::StartGroup, &mut encoded);
        encode_key(101, WireType::Varint, &mut encoded);
        encode_varint(42, &mut encoded);
        encode_key(100, WireType::EndGroup, &mut encoded);
        let decoded = RpcRequest::decode("/riadchain.v1.TxService/Send", &encoded).unwrap();
        let RpcRequest::TxServiceSend(decoded) = decoded else {
            panic!("wrong request");
        };
        assert_eq!(decoded.tx, Some(tx));

        // Known fields retain Prost's wire-type validation; unknown groups
        // retain its nesting and matching end-tag checks.
        assert!(
            RpcRequest::decode("/riadchain.v1.TxService/Send", &message(1, &[0x20, 0])).is_err()
        );
        assert!(RpcRequest::decode("/riadchain.v1.TxService/Send", &[0x0a, 0x7f]).is_err());
        let mut bad_group = Vec::new();
        encode_key(100, WireType::StartGroup, &mut bad_group);
        encode_key(101, WireType::EndGroup, &mut bad_group);
        assert!(RpcRequest::decode("/riadchain.v1.TxService/Send", &bad_group).is_err());
    }
}
