//! Connect framing and bounded FILE streams around generated protobuf codecs.

use crate::error::{NodeError, Result};
use crate::pb;
use crate::protocol::HARD_MAX_FILE_BYTES;
use crate::types::TransactionId;
use base64::Engine;
use prost::Message;
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;

use crate::state::ContractValue;
use riadchain_core::contract_value::{
    MAX_CONTRACT_AGGREGATE_BYTES as MAX_RPC_VALUE_BYTES,
    MAX_CONTRACT_CONTAINER_ITEMS as MAX_RPC_CONTAINER_ITEMS,
    MAX_CONTRACT_INTEGER_DECIMAL_BYTES as MAX_RPC_INTEGER_DECIMAL_BYTES,
    MAX_CONTRACT_TEXT_BYTES as MAX_RPC_TEXT_BYTES, MAX_CONTRACT_VALUE_DEPTH,
    MAX_CONTRACT_VALUE_NODES as MAX_RPC_VALUE_NODES,
};

pub use crate::rpc_types::{RpcError, RpcRequest, RpcResponse, RpcResult};
pub use crate::wire_conversions::*;

/// Connect unary binary content type.
pub const CONNECT_PROTO_CONTENT_TYPE: &str = "application/proto";
/// Connect streaming binary content type.
pub const CONNECT_PROTO_STREAM_CONTENT_TYPE: &str = "application/connect+proto";
/// Maximum FILE data-frame size, including protobuf metadata.
pub const MAX_FILE_FRAME_BYTES: usize = 1024 * 1024 + 1024;
const MAX_END_ENVELOPE_BYTES: usize = 64 * 1024;

/// Parsed request encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestEncoding {
    /// Unary protobuf body.
    Proto,
    /// Connect streaming protobuf envelope.
    ProtoStream,
}

/// Return true when the content type represents unary protobuf.
pub fn is_proto_content_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case(CONNECT_PROTO_CONTENT_TYPE)
}
/// Return true when the content type represents streaming protobuf.
pub fn is_proto_stream_content_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case(CONNECT_PROTO_STREAM_CONTENT_TYPE)
}

struct ConnectFrame {
    end: bool,
    bytes: Vec<u8>,
}

fn read_connect_header(
    reader: &mut impl Read,
    max_message_bytes: usize,
) -> Result<Option<(bool, usize)>> {
    let mut flags = [0u8; 1];
    match reader.read(&mut flags) {
        Ok(0) => return Ok(None),
        Ok(1) => {}
        Ok(_) => unreachable!("one-byte buffer"),
        Err(error) => return Err(error.into()),
    }
    let mut raw_len = [0u8; 4];
    reader.read_exact(&mut raw_len)?;
    let len = u32::from_be_bytes(raw_len) as usize;
    if flags[0] & !0b0000_0011 != 0 || flags[0] & 0b0000_0001 != 0 {
        return Err(NodeError::Encoding(
            "unsupported connect envelope flags".to_owned(),
        ));
    }
    let end = flags[0] & 0b0000_0010 != 0;
    let limit = if end {
        MAX_END_ENVELOPE_BYTES
    } else {
        max_message_bytes
    };
    if len > limit {
        return Err(NodeError::Encoding(
            "connect frame exceeds bounded size limit".to_owned(),
        ));
    }
    Ok(Some((end, len)))
}

fn ensure_connect_end(reader: &mut impl Read) -> Result<()> {
    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(NodeError::Encoding(
            "connect end envelope must be final".to_owned(),
        ));
    }
    Ok(())
}

fn read_connect_frame(
    reader: &mut impl Read,
    max_message_bytes: usize,
) -> Result<Option<ConnectFrame>> {
    let Some((end, len)) = read_connect_header(reader, max_message_bytes)? else {
        return Ok(None);
    };
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes)?;
    if end {
        ensure_connect_end(reader)?;
    }
    Ok(Some(ConnectFrame { end, bytes }))
}

fn decode_message<M: Message + Default>(bytes: &[u8]) -> Result<M> {
    M::decode(bytes).map_err(|error| NodeError::Encoding(error.to_string()))
}

/// Borrow a buffered unary protobuf message without copying its payload.
/// FILE streams use their bounded reader/visitor instead of this unary decoder.
pub fn decode_request_body(encoding: RequestEncoding, body: &[u8]) -> Result<Vec<&[u8]>> {
    if encoding == RequestEncoding::Proto {
        return Ok(vec![body]);
    }
    let mut reader = std::io::Cursor::new(body);
    let mut messages = Vec::new();
    while let Some((end, len)) = read_connect_header(&mut reader, body.len())? {
        let start = reader.position() as usize;
        if len > body.len() - start {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        let message = &body[start..start + len];
        reader.set_position((start + len) as u64);
        if end {
            ensure_connect_end(&mut reader)?;
            break;
        }
        if !messages.is_empty() {
            return Err(NodeError::Encoding(
                "unary RPC requires exactly one message".to_owned(),
            ));
        }
        messages.push(message);
    }
    Ok(messages)
}

/// Encode one Connect streaming envelope.
pub fn encode_connect_envelope(message: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(message.len())
        .map_err(|_| NodeError::Encoding("connect message too large".to_owned()))?;
    let mut out = Vec::with_capacity(5 + message.len());
    out.push(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(message);
    Ok(out)
}

/// Encode a successful Connect streaming response and mandatory end marker.
pub fn encode_connect_stream_response(message: &[u8]) -> Result<Vec<u8>> {
    let mut out = encode_connect_envelope(message)?;
    out.push(0b0000_0010);
    out.extend_from_slice(&2_u32.to_be_bytes());
    out.extend_from_slice(b"{}");
    Ok(out)
}

/// Decode bounded peer FILE chunks bound to the requested transaction and content.
pub fn decode_file_stream_reader(
    mut reader: impl Read,
    expected_tx_id: &TransactionId,
    expected_cid: &str,
    expected_size: u64,
    writer: &mut impl Write,
) -> Result<(TransactionId, String, u64, usize)> {
    if expected_size > HARD_MAX_FILE_BYTES {
        return Err(NodeError::Encoding(
            "peer FILE exceeds hard size limit".to_owned(),
        ));
    }
    let max_content_bytes = usize::try_from(expected_size)
        .map_err(|_| NodeError::Encoding("peer FILE size exceeds platform".to_owned()))?;
    let mut metadata: Option<(TransactionId, String, u64)> = None;
    let mut content_len = 0usize;
    let mut saw_end = false;
    while let Some(frame) = read_connect_frame(&mut reader, MAX_FILE_FRAME_BYTES)? {
        if frame.end {
            saw_end = true;
            break;
        }
        let chunk: pb::FileChunk = decode_message(&frame.bytes)?;
        if chunk.tx_id.len() > 256 || chunk.cid.len() > 512 || chunk.cid.is_empty() {
            return Err(NodeError::Encoding(
                "invalid peer FILE chunk metadata".to_owned(),
            ));
        }
        let coordinates = (TransactionId::parse(chunk.tx_id)?, chunk.cid, chunk.size);
        if metadata
            .as_ref()
            .is_some_and(|expected| expected != &coordinates)
        {
            return Err(NodeError::Encoding(
                "peer FILE stream metadata changed between chunks".to_owned(),
            ));
        }
        if coordinates.0 != *expected_tx_id
            || coordinates.1 != expected_cid
            || coordinates.2 != expected_size
        {
            return Err(NodeError::Encoding(
                "peer FILE response does not match requested transaction".to_owned(),
            ));
        }
        if content_len.saturating_add(chunk.content.len()) > max_content_bytes {
            return Err(NodeError::Encoding(
                "peer FILE stream exceeds advertised size".to_owned(),
            ));
        }
        writer.write_all(&chunk.content)?;
        content_len += chunk.content.len();
        metadata.get_or_insert(coordinates);
    }
    if !saw_end {
        return Err(NodeError::Encoding(
            "peer FILE stream is missing final Connect envelope".to_owned(),
        ));
    }
    let (tx_id, cid, size) =
        metadata.ok_or_else(|| NodeError::Encoding("empty peer FILE stream".to_owned()))?;
    if content_len as u64 != size {
        return Err(NodeError::Encoding(format!(
            "peer FILE stream is truncated: expected {size} bytes, got {content_len}"
        )));
    }
    Ok((tx_id, cid, size, content_len))
}

// UnixFS DAG hashing uses these tiny protobuf encoding primitives. RPC messages
// themselves use generated prost codecs, never this low-level field API.
/// Append an unsigned varint field used by the fixed UnixFS hashing profile.
pub fn put_uint64(out: &mut Vec<u8>, field: u32, value: u64) {
    prost::encoding::uint64::encode(field, &value, out);
}
/// Append a length-delimited field used by the fixed UnixFS hashing profile.
pub fn put_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    prost::encoding::encode_key(field, prost::encoding::WireType::LengthDelimited, out);
    prost::encoding::encode_varint(value.len() as u64, out);
    out.extend_from_slice(value);
}
/// Append a raw varint used by the fixed UnixFS hashing profile.
pub fn put_raw_varint(out: &mut Vec<u8>, value: u64) {
    prost::encoding::encode_varint(value, out);
}
/// Encode bytes as padded standard Base64.
pub fn base64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub(crate) fn contract_value_for_rpc(value: &Value) -> Value {
    match value {
        Value::Array(entries) => Value::Array(entries.iter().map(contract_value_for_rpc).collect()),
        Value::Object(map) if map.len() == 1 && map.contains_key("__riadchainCanonicalBigInt") => {
            json!({
                "$riadchain.type": "bigint",
                "$riadchain.value": map["__riadchainCanonicalBigInt"],
            })
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), contract_value_for_rpc(value)))
                .collect(),
        ),
        value => value.clone(),
    }
}

/// Serialize the RPC presentation directly from immutable typed values.
pub(crate) fn encode_contract_rpc_json(value: &ContractValue) -> Result<Vec<u8>> {
    value.validate().map_err(NodeError::Encoding)?;
    serde_json::to_vec(&RpcContractValue(value))
        .map_err(|error| NodeError::Encoding(error.to_string()))
}

/// Borrow values and keys while preserving the existing RPC bigint envelopes.
struct RpcContractValue<'a>(&'a ContractValue);

impl Serialize for RpcContractValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self.0 {
            ContractValue::Null => serializer.serialize_unit(),
            ContractValue::Bool(value) => serializer.serialize_bool(*value),
            ContractValue::Int(value) => {
                let mut record = serializer.serialize_map(Some(2))?;
                record.serialize_entry("$riadchain.type", "bigint")?;
                record.serialize_entry("$riadchain.value", &DecimalString(value.as_ref()))?;
                record.end()
            }
            ContractValue::String(value) => serializer.serialize_str(value),
            ContractValue::List(values) => {
                let mut list = serializer.serialize_seq(Some(values.len()))?;
                for value in values.iter() {
                    list.serialize_element(&RpcContractValue(value))?;
                }
                list.end()
            }
            ContractValue::Record(values) => {
                if values.contains_key("$riadchain.type") || values.contains_key("$riadchain.value")
                {
                    return Err(serde::ser::Error::custom(
                        "contract record uses reserved RPC value keys",
                    ));
                }
                let mut record = serializer.serialize_map(Some(values.len()))?;
                for (key, value) in values.iter() {
                    record.serialize_entry(key, &RpcContractValue(value))?;
                }
                record.end()
            }
        }
    }
}

/// Format integer envelopes into the final output without an owned decimal string.
struct DecimalString<'a, T: fmt::Display + ?Sized>(&'a T);

impl<T: fmt::Display + ?Sized> Serialize for DecimalString<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}

#[cfg(test)]
fn typed_contract_value_for_rpc(value: &ContractValue) -> Result<Value> {
    value.validate().map_err(NodeError::Encoding)?;
    serde_json::to_value(RpcContractValue(value))
        .map_err(|error| NodeError::Encoding(error.to_string()))
}

// Use core's semantic ceilings while parsing, then validate the completed value.
const MAX_RPC_JSON_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default)]
struct RpcValueBudget {
    nodes: usize,
    bytes: usize,
}

impl RpcValueBudget {
    fn node<E: serde::de::Error>(&mut self, depth: usize) -> std::result::Result<(), E> {
        if depth > MAX_CONTRACT_VALUE_DEPTH {
            return Err(E::custom("Contract value nesting limit exceeded"));
        }
        self.nodes += 1;
        if self.nodes > MAX_RPC_VALUE_NODES {
            return Err(E::custom("Contract value node limit exceeded"));
        }
        Ok(())
    }

    fn bytes<E: serde::de::Error>(&mut self, count: usize) -> std::result::Result<(), E> {
        self.bytes = self
            .bytes
            .checked_add(count)
            .ok_or_else(|| E::custom("Contract value byte count overflow"))?;
        if self.bytes > MAX_RPC_VALUE_BYTES {
            return Err(E::custom("Contract value byte limit exceeded"));
        }
        Ok(())
    }

    fn text<E: serde::de::Error>(&mut self, text: &str) -> std::result::Result<(), E> {
        if text.len() > MAX_RPC_TEXT_BYTES {
            return Err(E::custom("Contract value text limit exceeded"));
        }
        self.bytes(text.len())
    }

    fn integer<E: serde::de::Error>(
        &mut self,
        value: ContractValue,
    ) -> std::result::Result<ContractValue, E> {
        self.bytes(4 + value.as_int().expect("integer value").bits().div_ceil(8) as usize)?;
        Ok(value)
    }
}

struct RpcTextSeed {
    max_bytes: usize,
    limit_error: &'static str,
}

impl<'de> DeserializeSeed<'de> for RpcTextSeed {
    type Value = String;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<String, D::Error> {
        deserializer.deserialize_string(self)
    }
}

impl<'de> Visitor<'de> for RpcTextSeed {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded RPC string")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> std::result::Result<String, E> {
        if value.len() > self.max_bytes {
            return Err(E::custom(self.limit_error));
        }
        Ok(value.to_owned())
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> std::result::Result<String, E> {
        if value.len() > self.max_bytes {
            return Err(E::custom(self.limit_error));
        }
        Ok(value)
    }
}

struct RpcValueSeed<'a> {
    budget: &'a mut RpcValueBudget,
    depth: usize,
    container_full: bool,
}

impl<'de> DeserializeSeed<'de> for RpcValueSeed<'_> {
    type Value = ContractValue;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<ContractValue, D::Error> {
        // Reject excessive nesting before asking serde to deserialize children.
        if self.container_full {
            return Err(D::Error::custom("Contract value container limit exceeded"));
        }
        self.budget.node::<D::Error>(self.depth)?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for RpcValueSeed<'_> {
    type Value = ContractValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded RPC contract value")
    }

    fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<ContractValue, E> {
        self.budget.bytes(2)?;
        Ok(ContractValue::Null)
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> std::result::Result<ContractValue, E> {
        self.budget.bytes(2)?;
        Ok(ContractValue::Bool(value))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> std::result::Result<ContractValue, E> {
        if value.unsigned_abs() > 9_007_199_254_740_991 {
            return Err(E::custom("Contract JSON numbers must be safe integers"));
        }
        self.budget
            .integer(ContractValue::int(value).map_err(E::custom)?)
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> std::result::Result<ContractValue, E> {
        if value > 9_007_199_254_740_991 {
            return Err(E::custom("Contract JSON numbers must be safe integers"));
        }
        self.budget
            .integer(ContractValue::int(value).map_err(E::custom)?)
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> std::result::Result<ContractValue, E> {
        Err(E::custom("Contract JSON numbers must be safe integers"))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> std::result::Result<ContractValue, E> {
        self.budget.text(value)?;
        self.budget.bytes(6)?;
        Ok(ContractValue::String(Arc::from(value)))
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut sequence: A,
    ) -> std::result::Result<ContractValue, A::Error> {
        self.budget.bytes(6)?;
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(RpcValueSeed {
            budget: self.budget,
            depth: self.depth + 1,
            container_full: values.len() == MAX_RPC_CONTAINER_ITEMS,
        })? {
            values.push(value);
        }
        Ok(ContractValue::List(values.into()))
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<ContractValue, A::Error> {
        let mut record = BTreeMap::new();
        let mut kind = None;
        let mut decimal = None;
        let mut count = 0;
        while let Some(key) = map.next_key_seed(RpcTextSeed {
            max_bytes: MAX_RPC_TEXT_BYTES,
            limit_error: "Contract value text limit exceeded",
        })? {
            count += 1;
            if count > MAX_RPC_CONTAINER_ITEMS {
                return Err(A::Error::custom("Contract value container limit exceeded"));
            }
            match key.as_str() {
                "$riadchain.type" if kind.is_none() => {
                    if !record.is_empty() {
                        return Err(A::Error::custom("invalid RPC contract bigint record"));
                    }
                    kind = Some(map.next_value_seed(RpcTextSeed {
                        max_bytes: 6,
                        limit_error: "invalid RPC contract bigint record",
                    })?);
                    if kind.as_deref() != Some("bigint") {
                        return Err(A::Error::custom("invalid RPC contract bigint record"));
                    }
                }
                "$riadchain.value" if decimal.is_none() => {
                    if !record.is_empty() {
                        return Err(A::Error::custom("invalid RPC contract bigint record"));
                    }
                    decimal = Some(map.next_value_seed(RpcTextSeed {
                        max_bytes: MAX_RPC_INTEGER_DECIMAL_BYTES,
                        limit_error: "Contract integer bit limit exceeded",
                    })?);
                }
                "$riadchain.type" | "$riadchain.value" => {
                    return Err(A::Error::custom("Duplicate RPC contract record key"));
                }
                _ => {
                    if kind.is_some() || decimal.is_some() {
                        return Err(A::Error::custom("invalid RPC contract bigint record"));
                    }
                    if record.contains_key(&key) {
                        return Err(A::Error::custom("Duplicate RPC contract record key"));
                    }
                    self.budget.text(&key)?;
                    self.budget.bytes(5)?;
                    let value = map.next_value_seed(RpcValueSeed {
                        budget: self.budget,
                        depth: self.depth + 1,
                        container_full: false,
                    })?;
                    record.insert(key, value);
                }
            }
        }
        if kind.is_some() || decimal.is_some() {
            if count != 2 || kind.as_deref() != Some("bigint") {
                return Err(A::Error::custom("invalid RPC contract bigint record"));
            }
            let decimal =
                decimal.ok_or_else(|| A::Error::custom("invalid RPC contract bigint value"))?;
            return self
                .budget
                .integer(ContractValue::int_decimal(&decimal).map_err(A::Error::custom)?);
        }
        self.budget.bytes(6)?;
        Ok(ContractValue::Record(Arc::new(record)))
    }
}

#[cfg(test)]
fn contract_value_from_rpc(value: &Value) -> Result<ContractValue> {
    let value = RpcValueSeed {
        budget: &mut RpcValueBudget::default(),
        depth: 0,
        container_full: false,
    }
    .deserialize(value)
    .map_err(|error| NodeError::Encoding(error.to_string()))?;
    value.validate().map_err(NodeError::Encoding)?;
    Ok(value)
}

/// Parse RPC values directly into their logical types, without JSON marker inference.
pub(crate) fn decode_contract_rpc_json(bytes: &[u8]) -> Result<ContractValue> {
    if bytes.len() > MAX_RPC_JSON_BYTES {
        return Err(NodeError::Encoding(
            "Contract value JSON input limit exceeded".into(),
        ));
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    deserializer.disable_recursion_limit();
    let value = RpcValueSeed {
        budget: &mut RpcValueBudget::default(),
        depth: 0,
        container_full: false,
    }
    .deserialize(&mut deserializer)
    .map_err(|error| NodeError::Encoding(error.to_string()))?;
    deserializer
        .end()
        .map_err(|error| NodeError::Encoding(error.to_string()))?;
    value.validate().map_err(NodeError::Encoding)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{Transaction, TransactionPayload, TransactionType, TxOutput};
    use crate::types::{Address, Amount, ChainId};

    fn transaction() -> Transaction {
        Transaction {
            id: TransactionId::parse("ab".repeat(32)).unwrap(),
            chain_id: ChainId::parse("generated-wire-tests").unwrap(),
            tx_type: TransactionType::Transfer,
            inputs: Vec::new(),
            outputs: vec![TxOutput {
                address: Address::parse("0x1111111111111111111111111111111111111111").unwrap(),
                amount_satoshis: Amount::from_satoshis(u128::MAX),
            }],
            payload: TransactionPayload::Transfer,
            timestamp_ms: u64::MAX,
            expiry_height: Some(u64::MAX - 1),
            gas_limit: Some(u64::MAX - 2),
        }
    }

    fn peer_body(chunks: &[pb::FileChunk], end: bool) -> Vec<u8> {
        let mut body: Vec<u8> = chunks
            .iter()
            .flat_map(|chunk| encode_connect_envelope(&chunk.encode_to_vec()).unwrap())
            .collect();
        if end {
            body.extend_from_slice(&[2, 0, 0, 0, 2, b'{', b'}']);
        }
        body
    }

    fn file_chunk(content: &[u8], size: u64) -> pb::FileChunk {
        pb::FileChunk {
            tx_id: "ab".repeat(32),
            cid: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned(),
            size,
            content: content.to_vec(),
        }
    }

    fn decode_peer_body(
        body: Vec<u8>,
        expected_size: u64,
        writer: &mut impl Write,
    ) -> Result<(TransactionId, String, u64, usize)> {
        let expected = file_chunk(b"", expected_size);
        decode_file_stream_reader(
            std::io::Cursor::new(body),
            &TransactionId::parse(expected.tx_id).unwrap(),
            &expected.cid,
            expected_size,
            writer,
        )
    }

    #[test]
    fn buffered_messages_borrow_payloads_and_share_stream_validation() {
        let payload = b"payload";
        let unary = decode_request_body(RequestEncoding::Proto, payload).unwrap();
        assert_eq!(unary, vec![payload.as_slice()]);
        assert_eq!(unary[0].as_ptr(), payload.as_ptr());

        let body = encode_connect_stream_response(payload).unwrap();
        let streamed = decode_request_body(RequestEncoding::ProtoStream, &body).unwrap();
        assert_eq!(streamed, vec![payload.as_slice()]);
        assert_eq!(streamed[0].as_ptr(), body[5..].as_ptr());
        let mut multiple = encode_connect_envelope(payload).unwrap();
        multiple.extend(encode_connect_envelope(payload).unwrap());
        assert!(decode_request_body(RequestEncoding::ProtoStream, &multiple).is_err());

        for malformed in [
            vec![0],
            vec![0, 0, 0, 0, 2, 1],
            vec![1, 0, 0, 0, 0],
            vec![4, 0, 0, 0, 0],
            vec![2, 0, 0, 0, 0, 1],
        ] {
            assert!(decode_request_body(RequestEncoding::ProtoStream, &malformed).is_err());
            assert!(read_connect_frame(&mut malformed.as_slice(), malformed.len()).is_err());
        }
    }

    #[test]
    fn generated_transaction_preserves_consensus_values_and_hash() {
        let tx = transaction();
        let decoded = decode_transaction(&encode_transaction(&tx).unwrap()).unwrap();
        assert_eq!(decoded, tx);
        assert_eq!(
            crate::canonical::calculate_transaction_id(&decoded).unwrap(),
            crate::canonical::calculate_transaction_id(&tx).unwrap()
        );
        assert_eq!(pb::Transaction::from(&tx).payload_json, b"null");
    }

    #[test]
    fn generated_transaction_rejects_invalid_domain_fields() {
        let mut proto = pb::Transaction::from(&transaction());
        proto.r#type = 123;
        assert!(
            transaction_from_proto(&proto)
                .unwrap_err()
                .to_string()
                .contains("unknown enum")
        );
        proto.r#type = pb::transaction::Type::Transfer as i32;
        proto.outputs[0].amount_satoshis = "-1".to_owned();
        assert!(transaction_from_proto(&proto).is_err());
    }

    #[test]
    fn typed_service_routing_uses_generated_messages_and_rejects_unknown_paths() {
        let tx = transaction();
        let request = RpcRequest::decode(
            "/riadchain.v1.TxService/Send",
            &pb::SendTxRequest {
                tx: Some((&tx).into()),
            }
            .encode_to_vec(),
        )
        .unwrap();
        assert_eq!(request.path(), "/riadchain.v1.TxService/Send");
        let RpcRequest::TxServiceSend(send) = request else {
            panic!("wrong service method");
        };
        assert_eq!(
            transaction_from_proto(send.tx.as_ref().unwrap()).unwrap(),
            tx
        );
        assert!(RpcRequest::decode("/unknown/Method", &[]).is_err());
        let response = RpcResponse::TxServiceSend(pb::SendTxResponse {
            message: "accepted".to_owned(),
            tx: Some((&tx).into()),
        });
        assert_eq!(
            pb::SendTxResponse::decode(response.encode_to_vec().as_slice())
                .unwrap()
                .message,
            "accepted"
        );
    }

    #[test]
    fn peer_file_stream_preserves_content_and_requires_complete_end_marker() {
        let body = peer_body(&[file_chunk(b"first", 11), file_chunk(b"second", 11)], true);
        let mut output = Vec::new();
        let decoded = decode_peer_body(body, 11, &mut output).unwrap();
        assert_eq!(decoded.2, 11);
        assert_eq!(decoded.3, 11);
        assert_eq!(output, b"firstsecond");
        assert!(
            decode_peer_body(
                peer_body(&[file_chunk(b"first", 11)], false),
                11,
                &mut std::io::sink()
            )
            .unwrap_err()
            .to_string()
            .contains("missing final")
        );
    }

    #[test]
    fn peer_file_stream_rejects_changed_metadata_and_truncated_advertised_bytes() {
        let mutations: [fn(&mut pb::FileChunk); 3] = [
            |chunk| chunk.tx_id = "cd".repeat(32),
            |chunk| chunk.cid = "different".to_owned(),
            |chunk| chunk.size += 1,
        ];
        for mutate in mutations {
            let mut changed = file_chunk(b"second", 11);
            mutate(&mut changed);
            let mut output = Vec::new();
            assert!(
                decode_peer_body(
                    peer_body(&[file_chunk(b"first", 11), changed], true),
                    11,
                    &mut output,
                )
                .unwrap_err()
                .to_string()
                .contains("metadata changed")
            );
            assert_eq!(output, b"first");
        }
        assert!(
            decode_peer_body(
                peer_body(&[file_chunk(b"first", 11)], true),
                11,
                &mut std::io::sink()
            )
            .unwrap_err()
            .to_string()
            .contains("truncated")
        );
    }

    #[test]
    fn peer_file_stream_rejects_wrong_requested_metadata_before_writing_content() {
        let expected_size = 7;
        let mutations: [fn(&mut pb::FileChunk); 4] = [
            |chunk| chunk.tx_id = "cd".repeat(32),
            |chunk| chunk.cid = "different".to_owned(),
            |chunk| chunk.size -= 1,
            |chunk| chunk.size += 1,
        ];
        for mutate in mutations {
            let mut chunk = file_chunk(b"content", expected_size);
            mutate(&mut chunk);
            let mut output = Vec::new();

            let error = decode_peer_body(peer_body(&[chunk], true), expected_size, &mut output)
                .unwrap_err();

            assert!(
                error
                    .to_string()
                    .contains("does not match requested transaction")
            );
            assert!(output.is_empty());
        }
    }

    #[test]
    fn peer_file_stream_rejects_oversized_content_before_writing_the_offending_chunk() {
        let mut output = Vec::new();
        let error = decode_peer_body(
            peer_body(&[file_chunk(b"first", 10), file_chunk(b"second", 10)], true),
            10,
            &mut output,
        )
        .unwrap_err();

        assert!(error.to_string().contains("exceeds advertised size"));
        assert_eq!(output, b"first");
    }

    #[test]
    fn peer_file_stream_retains_hard_content_and_frame_limits() {
        let mut output = Vec::new();
        let error = decode_peer_body(Vec::new(), HARD_MAX_FILE_BYTES + 1, &mut output).unwrap_err();
        assert!(error.to_string().contains("hard size limit"));
        assert!(output.is_empty());

        let mut header = vec![0];
        header.extend_from_slice(&((MAX_FILE_FRAME_BYTES + 1) as u32).to_be_bytes());
        let error = decode_peer_body(header, 7, &mut output).unwrap_err();
        assert!(error.to_string().contains("bounded size limit"));
        assert!(output.is_empty());
    }

    #[test]
    fn generated_empty_file_defaults_remain_valid() {
        let result = decode_peer_body(
            peer_body(&[file_chunk(b"", 0)], true),
            0,
            &mut std::io::sink(),
        )
        .unwrap();
        assert_eq!(result.2, 0);
        assert_eq!(result.3, 0);
    }

    #[test]
    fn connect_frames_reject_compression_and_nonfinal_end_marker() {
        let mut compressed = peer_body(&[file_chunk(b"content", 7)], true);
        compressed[0] = 1;
        assert!(
            decode_peer_body(compressed, 7, &mut Vec::new())
                .unwrap_err()
                .to_string()
                .contains("unsupported")
        );
        let mut trailing = vec![2, 0, 0, 0, 2, b'{', b'}'];
        trailing.extend(peer_body(&[file_chunk(b"content", 7)], true));
        assert!(
            decode_peer_body(trailing, 7, &mut Vec::new())
                .unwrap_err()
                .to_string()
                .contains("must be final")
        );
    }

    #[test]
    fn dynamic_bigint_values_roundtrip_and_reject_reserved_key_collisions() {
        let original =
            json!({"arguments": [{"__riadchainCanonicalBigInt": "18446744073709551616"}]});
        assert_eq!(
            contract_value_from_rpc(&contract_value_for_rpc(&original)).unwrap(),
            ContractValue::from_json(&original).unwrap()
        );
        assert!(
            contract_value_from_rpc(
                &json!({"$riadchain.type": "bigint", "$riadchain.value": "1", "extra": true})
            )
            .is_err()
        );
        assert!(
            contract_value_from_rpc(
                &json!({"$riadchain.type": "bigint", "$riadchain.value": "1.5"})
            )
            .is_err()
        );
    }

    #[test]
    fn typed_contract_rpc_distinguishes_integers_from_marker_shaped_records() {
        use crate::state::ContractValue;
        let integer = ContractValue::int_decimal("18446744073709551616").unwrap();
        let record = ContractValue::record(std::collections::BTreeMap::from([(
            "__riadchainCanonicalBigInt".into(),
            ContractValue::string("18446744073709551616").unwrap(),
        )]))
        .unwrap();
        let integer_wire = typed_contract_value_for_rpc(&integer).unwrap();
        let record_wire = typed_contract_value_for_rpc(&record).unwrap();
        assert_eq!(
            integer_wire,
            json!({"$riadchain.type":"bigint", "$riadchain.value":"18446744073709551616"})
        );
        assert_eq!(
            record_wire,
            json!({"__riadchainCanonicalBigInt":"18446744073709551616"})
        );
        assert_ne!(integer_wire, record_wire);
        let nested = ContractValue::list(vec![integer, record, ContractValue::Null]).unwrap();
        assert_eq!(
            typed_contract_value_for_rpc(&nested).unwrap(),
            json!([integer_wire, record_wire, null])
        );
        let presented = typed_contract_value_for_rpc(&nested).unwrap();
        assert_eq!(contract_value_from_rpc(&presented).unwrap(), nested);
        assert_eq!(
            decode_contract_rpc_json(&encode_contract_rpc_json(&nested).unwrap()).unwrap(),
            nested
        );
    }

    #[test]
    fn typed_contract_rpc_json_preserves_exact_envelopes_order_and_escaping() {
        let value = ContractValue::record(BTreeMap::from([
            ("z".into(), ContractValue::string("é🦀").unwrap()),
            (
                "marker".into(),
                ContractValue::record(BTreeMap::from([(
                    "__riadchainCanonicalBigInt".into(),
                    ContractValue::string("7").unwrap(),
                )]))
                .unwrap(),
            ),
            (
                "escaped".into(),
                ContractValue::string("line\n\"quote\"\\slash\0").unwrap(),
            ),
            (
                "a".into(),
                ContractValue::list(vec![
                    ContractValue::Null,
                    ContractValue::Bool(true),
                    ContractValue::int_decimal("-18446744073709551616").unwrap(),
                ])
                .unwrap(),
            ),
        ]))
        .unwrap();
        let expected = r#"{"a":[null,true,{"$riadchain.type":"bigint","$riadchain.value":"-18446744073709551616"}],"escaped":"line\n\"quote\"\\slash\u0000","marker":{"__riadchainCanonicalBigInt":"7"},"z":"é🦀"}"#;
        let encoded = encode_contract_rpc_json(&value).unwrap();
        assert_eq!(encoded, expected.as_bytes());
        assert_eq!(decode_contract_rpc_json(&encoded).unwrap(), value);
    }

    #[test]
    fn typed_contract_rpc_json_rejects_invalid_typed_value_limits() {
        let oversized = ContractValue::String("x".repeat(MAX_RPC_TEXT_BYTES + 1).into());
        assert!(
            encode_contract_rpc_json(&oversized)
                .unwrap_err()
                .to_string()
                .contains("text limit exceeded")
        );
        let mut too_deep = ContractValue::Null;
        for _ in 0..=MAX_CONTRACT_VALUE_DEPTH {
            too_deep = ContractValue::List(vec![too_deep].into());
        }
        assert!(
            encode_contract_rpc_json(&too_deep)
                .unwrap_err()
                .to_string()
                .contains("nesting limit exceeded")
        );
    }

    #[test]
    fn typed_contract_rpc_rejects_noncanonical_decimal_and_integer_resource_overflow() {
        for text in [
            "+1", "-0", "00", "01", "-01", " 1", "1 ", "", "-", "1.0", "1e2",
        ] {
            assert!(
                contract_value_from_rpc(
                    &json!({"$riadchain.type":"bigint", "$riadchain.value":text})
                )
                .is_err(),
                "{text:?}"
            );
        }
        for text in ["0", "1", "-1", "18446744073709551616"] {
            let value = contract_value_from_rpc(
                &json!({"$riadchain.type":"bigint", "$riadchain.value":text}),
            )
            .unwrap();
            assert_eq!(value, ContractValue::int_decimal(text).unwrap());
        }
        // Reject overlong decimal input before BigInt parsing, and independently
        // reject a bounded-length decimal whose magnitude exceeds 65536 bits.
        for digits in [19731, 19729] {
            let text = "9".repeat(digits);
            let error = contract_value_from_rpc(
                &json!({"$riadchain.type":"bigint", "$riadchain.value":text}),
            )
            .unwrap_err();
            assert!(error.to_string().contains("bit limit exceeded"));
        }
        assert!(
            contract_value_from_rpc(&json!({"$riadchain.type":"bigint", "$riadchain.value":7}))
                .is_err()
        );
    }

    #[test]
    fn typed_contract_rpc_rejects_reserved_key_collisions_at_any_depth() {
        use crate::state::ContractValue;
        for key in ["$riadchain.type", "$riadchain.value"] {
            let record = ContractValue::record(std::collections::BTreeMap::from([(
                key.into(),
                ContractValue::string("ordinary").unwrap(),
            )]))
            .unwrap();
            assert!(
                encode_contract_rpc_json(&record)
                    .unwrap_err()
                    .to_string()
                    .contains("reserved RPC value keys")
            );
            assert!(encode_contract_rpc_json(&ContractValue::list(vec![record]).unwrap()).is_err());
            assert!(contract_value_from_rpc(&json!({"nested":[{key:"ordinary"}]})).is_err());
        }
        for value in [
            json!({"$riadchain.type":"record", "$riadchain.value":"1"}),
            json!({"$riadchain.type":"bigint", "$riadchain.value":"1", "extra":true}),
        ] {
            assert!(contract_value_from_rpc(&value).is_err());
        }
    }

    #[test]
    fn typed_contract_rpc_json_roundtrips_the_full_nesting_limit() {
        // The integer envelope is one logical value, even at the depth limit.
        let mut nested = ContractValue::int_decimal("18446744073709551616").unwrap();
        for _ in 0..MAX_CONTRACT_VALUE_DEPTH {
            nested = ContractValue::List(vec![nested].into());
        }
        nested.validate().unwrap();
        let presented = typed_contract_value_for_rpc(&nested).unwrap();
        let bytes = encode_contract_rpc_json(&nested).unwrap();
        assert!(serde_json::from_slice::<Value>(&bytes).is_err());
        assert_eq!(decode_contract_rpc_json(&bytes).unwrap(), nested);
        assert_eq!(contract_value_from_rpc(&presented).unwrap(), nested);

        let too_deep = format!("[{}]", String::from_utf8(bytes).unwrap());
        assert!(
            decode_contract_rpc_json(too_deep.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("nesting limit exceeded")
        );
        assert!(
            contract_value_from_rpc(&Value::Array(vec![presented]))
                .unwrap_err()
                .to_string()
                .contains("nesting limit exceeded")
        );
        // Fail before parsing the deeper child, even when it is malformed.
        let malformed = format!("{}invalid{}", "[".repeat(257), "]".repeat(257));
        assert!(
            decode_contract_rpc_json(malformed.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("nesting limit exceeded")
        );
    }

    #[test]
    fn typed_contract_rpc_json_rejects_duplicates_trailing_data_and_invalid_numbers() {
        for bytes in [
            br#"{"ordinary":1,"ordinary":2}"#.as_slice(),
            br#"{"$riadchain.type":"bigint","$riadchain.type":"bigint","$riadchain.value":"1"}"#,
        ] {
            assert!(
                decode_contract_rpc_json(bytes)
                    .unwrap_err()
                    .to_string()
                    .contains("Duplicate RPC contract record key")
            );
        }
        for bytes in [b"null true".as_slice(), b"{}{}", b"[1] trailing"] {
            assert!(decode_contract_rpc_json(bytes).is_err());
        }
        for value in [json!(1.5), json!(9007199254740992_u64)] {
            assert!(contract_value_from_rpc(&value).is_err());
            assert!(decode_contract_rpc_json(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        assert_eq!(
            decode_contract_rpc_json(b"{\"value\":7}\n").unwrap(),
            ContractValue::from_json(&json!({"value":7})).unwrap()
        );
    }

    #[test]
    fn typed_contract_rpc_json_bounds_container_and_aggregate_allocations() {
        let too_many = format!("[{}]", vec!["null"; MAX_RPC_CONTAINER_ITEMS + 1].join(","));
        assert!(
            decode_contract_rpc_json(too_many.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("container limit exceeded")
        );
        let malformed_extra = format!(
            "[{},invalid]",
            vec!["null"; MAX_RPC_CONTAINER_ITEMS].join(",")
        );
        assert!(
            decode_contract_rpc_json(malformed_extra.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("container limit exceeded")
        );
        let too_much_text = serde_json::to_vec(&vec!["x".repeat(900_000); 5]).unwrap();
        assert!(
            decode_contract_rpc_json(&too_much_text)
                .unwrap_err()
                .to_string()
                .contains("byte limit exceeded")
        );
    }

    #[test]
    fn generated_receipt_preserves_exact_fee_and_refund() {
        let receipt = crate::executor::ExecutionReceipt {
            tx_id: transaction().id,
            success: true,
            gas_used: 12,
            fee_charged: Amount::from_satoshis(u128::MAX),
            gas_refund: Amount::from_satoshis(123),
            error: None,
            events: Vec::new(),
            call_tree: Vec::new(),
        };
        let proto = receipt_to_proto(&receipt, 42, None);
        let decoded = pb::TransactionReceipt::decode(proto.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.block_index, 42);
        assert_eq!(decoded.fee_charged, u128::MAX.to_string());
        assert_eq!(decoded.gas_refund, "123");
    }

    #[test]
    fn base64_encoding_matches_rfc4648_vectors() {
        for (bytes, encoded) in [
            (b"".as_slice(), ""),
            (b"f".as_slice(), "Zg=="),
            (b"fo".as_slice(), "Zm8="),
            (b"foo".as_slice(), "Zm9v"),
            (b"foobar".as_slice(), "Zm9vYmFy"),
            (b"\xfb\xff".as_slice(), "+/8="),
        ] {
            assert_eq!(base64_encode(bytes), encoded);
        }
    }
}
