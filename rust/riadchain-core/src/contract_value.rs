//! Immutable, lossless values shared by contract execution and persistence.
//!
//! Binary values use an explicit tagged CBOR tuple, so record keys never act as
//! type markers. JSON is an explicit adapter for the signed transaction bridge.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Cursor, Write};
use std::sync::Arc;

use num_bigint::{BigInt, Sign};
use num_traits::ToPrimitive;
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq, SerializeTuple};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value as JsonValue;

const BIGINT_MARKER: &str = "__riadchainCanonicalBigInt";
pub const MAX_CONTRACT_VALUE_DEPTH: usize = 256;
pub const MAX_CONTRACT_INTEGER_BITS: u64 = 65536;
pub const MAX_CONTRACT_CONTAINER_ITEMS: usize = 100_000;
pub const MAX_CONTRACT_TEXT_BYTES: usize = 1_000_000;
pub const MAX_CONTRACT_VALUE_NODES: usize = 1_048_576;
pub const MAX_CONTRACT_AGGREGATE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONTRACT_INTEGER_DECIMAL_BYTES: usize = 19730;

/// An immutable value. Cloning a container, string or integer shares its backing
/// allocation; thawing into Charlie creates independent mutable containers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ContractValue {
    #[default]
    Null,
    Bool(bool),
    Int(Arc<BigInt>),
    String(Arc<str>),
    List(Arc<[ContractValue]>),
    Record(Arc<BTreeMap<String, ContractValue>>),
}

impl ContractValue {
    pub fn null() -> Self {
        Self::Null
    }
    pub fn bool(value: bool) -> Self {
        Self::Bool(value)
    }
    pub fn int(value: impl Into<BigInt>) -> Result<Self, String> {
        let value = Self::Int(Arc::new(value.into()));
        value.validate()?;
        Ok(value)
    }
    /// Parse one canonical decimal integer without normalizing ambiguous input.
    pub fn int_decimal(text: &str) -> Result<Self, String> {
        let magnitude = text.strip_prefix('-').unwrap_or(text);
        if text.len() > MAX_CONTRACT_INTEGER_DECIMAL_BYTES {
            return Err("Contract integer bit limit exceeded".into());
        }
        if magnitude.is_empty()
            || !magnitude.bytes().all(|byte| byte.is_ascii_digit())
            || (magnitude.starts_with('0') && magnitude.len() != 1)
            || text == "-0"
        {
            return Err("Contract integer must use canonical decimal spelling".into());
        }
        let integer = text
            .parse::<BigInt>()
            .map_err(|_| "Invalid contract integer")?;
        Self::int(integer)
    }
    pub fn string(value: impl Into<String>) -> Result<Self, String> {
        let value = Self::String(Arc::from(value.into()));
        value.validate()?;
        Ok(value)
    }
    pub fn list(value: Vec<Self>) -> Result<Self, String> {
        let value = Self::List(value.into());
        value.validate()?;
        Ok(value)
    }
    pub fn record(value: BTreeMap<String, Self>) -> Result<Self, String> {
        let value = Self::Record(Arc::new(value));
        value.validate()?;
        Ok(value)
    }
    pub fn as_str(&self) -> Option<&str> {
        if let Self::String(value) = self {
            Some(value)
        } else {
            None
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        if let Self::Bool(value) = self {
            Some(*value)
        } else {
            None
        }
    }
    pub fn as_int(&self) -> Option<&BigInt> {
        if let Self::Int(value) = self {
            Some(value)
        } else {
            None
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        self.as_int()?.to_u64()
    }
    pub fn as_i64(&self) -> Option<i64> {
        self.as_int()?.to_i64()
    }
    pub fn as_u128(&self) -> Option<u128> {
        self.as_int()?.to_u128()
    }
    pub fn as_array(&self) -> Option<&[Self]> {
        if let Self::List(value) = self {
            Some(value)
        } else {
            None
        }
    }
    pub fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        if let Self::Record(value) = self {
            Some(value)
        } else {
            None
        }
    }
    pub fn get(&self, key: &str) -> Option<&Self> {
        self.as_object()?.get(key)
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Enforce semantic bounds independently of any particular node's byte cap.
    pub fn validate(&self) -> Result<(), String> {
        validate_value(self, 0, &mut Budget::default())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&BinaryRef(self), &mut bytes).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_CONTRACT_AGGREGATE_BYTES {
            return Err("Contract value byte limit exceeded".into());
        }
        Ok(bytes)
    }

    pub fn encoded_len(&self) -> Result<usize, String> {
        self.validate()?;
        let mut writer = CountWriter(0);
        ciborium::ser::into_writer(&BinaryRef(self), &mut writer).map_err(|e| e.to_string())?;
        Ok(writer.0)
    }

    /// Decode exactly one canonical value, rejecting trailing or noncanonical
    /// CBOR as well as ambiguous/nonminimal integer representations.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_CONTRACT_AGGREGATE_BYTES {
            return Err("Contract value byte limit exceeded".into());
        }
        let mut reader = Cursor::new(bytes);
        let value: Self = ciborium::de::from_reader_with_recursion_limit(
            &mut reader,
            MAX_CONTRACT_VALUE_DEPTH * 4 + 16,
        )
        .map_err(|e| e.to_string())?;
        if reader.position() != bytes.len() as u64 {
            return Err("Trailing contract value data".into());
        }
        if value.canonical_bytes()? != bytes {
            return Err("Noncanonical contract value encoding".into());
        }
        Ok(value)
    }

    /// Decode the current native signed-transaction JSON bridge. Only its exact
    /// singleton bigint marker is special; no RPC-specific marker is accepted.
    pub fn from_json(value: &JsonValue) -> Result<Self, String> {
        let value = value_from_json(value, 0, &mut Budget::default())?;
        value.validate()?;
        Ok(value)
    }

    /// JSON is a transport adapter, never the internal value representation.
    pub fn to_json(&self) -> Result<JsonValue, String> {
        self.validate()?;
        value_to_json(self)
    }
}

#[derive(Default)]
pub(crate) struct Budget {
    nodes: usize,
    bytes: usize,
}
impl Budget {
    pub(crate) fn scalar(&mut self, depth: usize) -> Result<(), String> {
        self.node(depth)?;
        self.bytes(2)
    }
    pub(crate) fn integer(&mut self, depth: usize, bits: u64) -> Result<(), String> {
        self.node(depth)?;
        if bits > MAX_CONTRACT_INTEGER_BITS {
            return Err("Contract integer bit limit exceeded".into());
        }
        self.bytes(4 + bits.div_ceil(8) as usize)
    }
    pub(crate) fn string(&mut self, depth: usize, text: &str) -> Result<(), String> {
        self.node(depth)?;
        self.text(text)?;
        self.bytes(6)
    }
    pub(crate) fn container(&mut self, depth: usize, len: usize) -> Result<(), String> {
        self.node(depth)?;
        check_items(len)?;
        self.bytes(6)
    }
    pub(crate) fn key(&mut self, key: &str) -> Result<(), String> {
        self.text(key)?;
        self.bytes(5)
    }
    fn node(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_CONTRACT_VALUE_DEPTH {
            return Err("Contract value nesting limit exceeded".into());
        }
        self.nodes = self
            .nodes
            .checked_add(1)
            .ok_or("Contract value node count overflow")?;
        if self.nodes > MAX_CONTRACT_VALUE_NODES {
            return Err("Contract value node limit exceeded".into());
        }
        Ok(())
    }
    fn bytes(&mut self, size: usize) -> Result<(), String> {
        self.bytes = self
            .bytes
            .checked_add(size)
            .ok_or("Contract value byte count overflow")?;
        if self.bytes > MAX_CONTRACT_AGGREGATE_BYTES {
            return Err("Contract value byte limit exceeded".into());
        }
        Ok(())
    }
    fn text(&mut self, text: &str) -> Result<(), String> {
        if text.len() > MAX_CONTRACT_TEXT_BYTES {
            return Err("Contract value text limit exceeded".into());
        }
        self.bytes(text.len())
    }
}
fn check_items(len: usize) -> Result<(), String> {
    if len > MAX_CONTRACT_CONTAINER_ITEMS {
        Err("Contract value container limit exceeded".into())
    } else {
        Ok(())
    }
}
fn validate_value(value: &ContractValue, depth: usize, budget: &mut Budget) -> Result<(), String> {
    match value {
        ContractValue::Null | ContractValue::Bool(_) => budget.scalar(depth)?,
        ContractValue::Int(value) => budget.integer(depth, value.bits())?,
        ContractValue::String(value) => budget.string(depth, value)?,
        ContractValue::List(values) => {
            budget.container(depth, values.len())?;
            for value in values.iter() {
                validate_value(value, depth + 1, budget)?;
            }
        }
        ContractValue::Record(values) => {
            budget.container(depth, values.len())?;
            for (key, value) in values.iter() {
                budget.key(key)?;
                validate_value(value, depth + 1, budget)?;
            }
        }
    }
    Ok(())
}
fn value_from_json(
    value: &JsonValue,
    depth: usize,
    budget: &mut Budget,
) -> Result<ContractValue, String> {
    budget.node(depth)?;
    match value {
        JsonValue::Null => Ok(ContractValue::Null),
        JsonValue::Bool(value) => Ok(ContractValue::Bool(*value)),
        JsonValue::Number(number) => {
            const SAFE: u64 = 9_007_199_254_740_991;
            let integer =
                if let Some(value) = number.as_i64().filter(|value| value.unsigned_abs() <= SAFE) {
                    BigInt::from(value)
                } else if let Some(value) = number.as_u64().filter(|value| *value <= SAFE) {
                    BigInt::from(value)
                } else {
                    return Err("Contract JSON numbers must be safe integers".into());
                };
            Ok(ContractValue::Int(Arc::new(integer)))
        }
        JsonValue::String(value) => {
            budget.text(value)?;
            Ok(ContractValue::String(Arc::from(value.as_str())))
        }
        JsonValue::Array(values) => {
            check_items(values.len())?;
            values
                .iter()
                .map(|value| value_from_json(value, depth + 1, budget))
                .collect::<Result<Vec<_>, _>>()
                .map(|values| ContractValue::List(values.into()))
        }
        JsonValue::Object(values)
            if values.len() == 1 && values.get(BIGINT_MARKER).is_some_and(JsonValue::is_string) =>
        {
            let text = values[BIGINT_MARKER].as_str().unwrap();
            let integer = ContractValue::int_decimal(text)?;
            budget.bytes(integer.as_int().unwrap().bits().div_ceil(8) as usize)?;
            Ok(integer)
        }
        JsonValue::Object(values) => {
            check_items(values.len())?;
            let mut record = BTreeMap::new();
            for (key, value) in values {
                budget.text(key)?;
                record.insert(key.clone(), value_from_json(value, depth + 1, budget)?);
            }
            Ok(ContractValue::Record(Arc::new(record)))
        }
    }
}
fn value_to_json(value: &ContractValue) -> Result<JsonValue, String> {
    Ok(match value {
        ContractValue::Null => JsonValue::Null,
        ContractValue::Bool(value) => JsonValue::Bool(*value),
        ContractValue::Int(value) => serde_json::json!({ BIGINT_MARKER: value.to_string() }),
        ContractValue::String(value) => JsonValue::String(value.to_string()),
        ContractValue::List(values) => {
            JsonValue::Array(values.iter().map(value_to_json).collect::<Result<_, _>>()?)
        }
        ContractValue::Record(values) => {
            if values.len() == 1
                && values
                    .get(BIGINT_MARKER)
                    .is_some_and(|value| value.as_str().is_some())
            {
                return Err("Contract record is ambiguous in the signed JSON bridge".into());
            }
            JsonValue::Object(
                values
                    .iter()
                    .map(|(key, value)| Ok((key.clone(), value_to_json(value)?)))
                    .collect::<Result<_, String>>()?,
            )
        }
    })
}

struct CountWriter(usize);
impl Write for CountWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .filter(|size| *size <= MAX_CONTRACT_AGGREGATE_BYTES)
            .ok_or_else(|| std::io::Error::other("Contract value byte limit exceeded"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct BinaryRef<'a>(&'a ContractValue);
struct BytesRef<'a>(&'a [u8]);
impl Serialize for BytesRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}
struct ListRef<'a>(&'a [ContractValue]);
impl Serialize for ListRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for value in self.0 {
            seq.serialize_element(&BinaryRef(value))?;
        }
        seq.end()
    }
}
struct RecordRef<'a>(&'a BTreeMap<String, ContractValue>);
impl Serialize for RecordRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in self.0 {
            map.serialize_entry(key, &BinaryRef(value))?;
        }
        map.end()
    }
}
impl Serialize for BinaryRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let length = match self.0 {
            ContractValue::Null => 1,
            ContractValue::Int(_) => 3,
            _ => 2,
        };
        let mut tuple = serializer.serialize_tuple(length)?;
        match self.0 {
            ContractValue::Null => tuple.serialize_element(&0u8)?,
            ContractValue::Bool(value) => {
                tuple.serialize_element(&1u8)?;
                tuple.serialize_element(value)?;
            }
            ContractValue::Int(value) => {
                tuple.serialize_element(&2u8)?;
                let (sign, mut bytes) = value.to_bytes_be();
                if sign == Sign::NoSign {
                    bytes.clear();
                }
                tuple.serialize_element(&(sign == Sign::Minus))?;
                tuple.serialize_element(&BytesRef(&bytes))?;
            }
            ContractValue::String(value) => {
                tuple.serialize_element(&3u8)?;
                tuple.serialize_element(value.as_ref())?;
            }
            ContractValue::List(value) => {
                tuple.serialize_element(&4u8)?;
                tuple.serialize_element(&ListRef(value))?;
            }
            ContractValue::Record(value) => {
                tuple.serialize_element(&5u8)?;
                tuple.serialize_element(&RecordRef(value))?;
            }
        }
        tuple.end()
    }
}
impl Serialize for ContractValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        BinaryRef(self).serialize(serializer)
    }
}

struct ValueSeed<'a> {
    depth: usize,
    budget: &'a mut Budget,
}
impl<'de> DeserializeSeed<'de> for ValueSeed<'_> {
    type Value = ContractValue;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.budget.node(self.depth).map_err(D::Error::custom)?;
        deserializer.deserialize_seq(self)
    }
}
impl<'de> Visitor<'de> for ValueSeed<'_> {
    type Value = ContractValue;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a tagged contract value tuple")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let tag: u8 = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("Missing contract value tag"))?;
        let value = match tag {
            0 => ContractValue::Null,
            1 => ContractValue::Bool(
                seq.next_element()?
                    .ok_or_else(|| A::Error::custom("Missing boolean"))?,
            ),
            2 => {
                let negative: bool = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("Missing integer sign"))?;
                let bytes: IntegerBytes = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("Missing integer magnitude"))?;
                if bytes.0.first() == Some(&0) || (negative && bytes.0.is_empty()) {
                    return Err(A::Error::custom("Nonminimal contract integer"));
                }
                self.budget.bytes(bytes.0.len()).map_err(A::Error::custom)?;
                ContractValue::Int(Arc::new(BigInt::from_bytes_be(
                    if negative { Sign::Minus } else { Sign::Plus },
                    &bytes.0,
                )))
            }
            3 => {
                let value: BoundedText = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("Missing text"))?;
                self.budget.text(&value.0).map_err(A::Error::custom)?;
                ContractValue::String(Arc::from(value.0))
            }
            4 => seq
                .next_element_seed(ListSeed {
                    depth: self.depth + 1,
                    budget: self.budget,
                })?
                .ok_or_else(|| A::Error::custom("Missing list"))?,
            5 => seq
                .next_element_seed(RecordSeed {
                    depth: self.depth + 1,
                    budget: self.budget,
                })?
                .ok_or_else(|| A::Error::custom("Missing record"))?,
            _ => return Err(A::Error::custom("Unknown contract value tag")),
        };
        if seq.next_element_seed(RejectSeed)?.is_some() {
            return Err(A::Error::custom("Extra contract value fields"));
        }
        Ok(value)
    }
}
struct RejectSeed;
impl<'de> DeserializeSeed<'de> for RejectSeed {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, _: D) -> Result<(), D::Error> {
        Err(D::Error::custom("Extra contract value fields"))
    }
}
struct ListSeed<'a> {
    depth: usize,
    budget: &'a mut Budget,
}
impl<'de> DeserializeSeed<'de> for ListSeed<'_> {
    type Value = ContractValue;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}
impl<'de> Visitor<'de> for ListSeed<'_> {
    type Value = ContractValue;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a contract list")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        if seq
            .size_hint()
            .is_some_and(|size| size > MAX_CONTRACT_CONTAINER_ITEMS)
        {
            return Err(A::Error::custom("Contract value container limit exceeded"));
        }
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(ValueSeed {
            depth: self.depth,
            budget: self.budget,
        })? {
            if values.len() == MAX_CONTRACT_CONTAINER_ITEMS {
                return Err(A::Error::custom("Contract value container limit exceeded"));
            }
            values.push(value);
        }
        Ok(ContractValue::List(values.into()))
    }
}
struct RecordSeed<'a> {
    depth: usize,
    budget: &'a mut Budget,
}
impl<'de> DeserializeSeed<'de> for RecordSeed<'_> {
    type Value = ContractValue;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for RecordSeed<'_> {
    type Value = ContractValue;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a contract record with unique text keys")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if map
            .size_hint()
            .is_some_and(|size| size > MAX_CONTRACT_CONTAINER_ITEMS)
        {
            return Err(A::Error::custom("Contract value container limit exceeded"));
        }
        let mut values = BTreeMap::new();
        while let Some(key) = map.next_key::<BoundedText>()? {
            if values.len() == MAX_CONTRACT_CONTAINER_ITEMS {
                return Err(A::Error::custom("Contract value container limit exceeded"));
            }
            if values.contains_key(&key.0) {
                return Err(A::Error::custom("Duplicate contract record key"));
            }
            self.budget.text(&key.0).map_err(A::Error::custom)?;
            let value = map.next_value_seed(ValueSeed {
                depth: self.depth,
                budget: self.budget,
            })?;
            values.insert(key.0, value);
        }
        Ok(ContractValue::Record(Arc::new(values)))
    }
}
impl<'de> Deserialize<'de> for ContractValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = ValueSeed {
            depth: 0,
            budget: &mut Budget::default(),
        }
        .deserialize(deserializer)?;
        value.validate().map_err(D::Error::custom)?;
        Ok(value)
    }
}
struct BoundedText(String);
impl<'de> Deserialize<'de> for BoundedText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct TextVisitor;
        impl Visitor<'_> for TextVisitor {
            type Value = BoundedText;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("bounded UTF-8 text")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.len() > MAX_CONTRACT_TEXT_BYTES {
                    return Err(E::custom("Contract value text limit exceeded"));
                }
                Ok(BoundedText(value.to_owned()))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                if value.len() > MAX_CONTRACT_TEXT_BYTES {
                    return Err(E::custom("Contract value text limit exceeded"));
                }
                Ok(BoundedText(value))
            }
        }
        d.deserialize_string(TextVisitor)
    }
}
struct IntegerBytes(Vec<u8>);
impl<'de> Deserialize<'de> for IntegerBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct BytesVisitor;
        impl Visitor<'_> for BytesVisitor {
            type Value = IntegerBytes;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a bounded integer magnitude byte string")
            }
            fn visit_bytes<E: serde::de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
                if value.len() > MAX_CONTRACT_INTEGER_BITS as usize / 8 {
                    return Err(E::custom("Contract integer bit limit exceeded"));
                }
                Ok(IntegerBytes(value.to_vec()))
            }
            fn visit_byte_buf<E: serde::de::Error>(self, value: Vec<u8>) -> Result<Self::Value, E> {
                if value.len() > MAX_CONTRACT_INTEGER_BITS as usize / 8 {
                    return Err(E::custom("Contract integer bit limit exceeded"));
                }
                Ok(IntegerBytes(value))
            }
        }
        d.deserialize_byte_buf(BytesVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_values_roundtrip_large_integers_and_records_compactly() {
        let huge = (BigInt::from(1u8) << 4095usize) + BigInt::from(37u8);
        let value = ContractValue::record(BTreeMap::from([
            (
                "negative".into(),
                ContractValue::int(-huge.clone()).unwrap(),
            ),
            ("positive".into(), ContractValue::int(huge).unwrap()),
            ("empty".into(), ContractValue::list(Vec::new()).unwrap()),
            ("null".into(), ContractValue::Null),
        ]))
        .unwrap();
        let bytes = value.canonical_bytes().unwrap();
        assert_eq!(bytes.len(), value.encoded_len().unwrap());
        assert_eq!(ContractValue::from_cbor(&bytes).unwrap(), value);
        let json = value.to_json().unwrap();
        assert_eq!(ContractValue::from_json(&json).unwrap(), value);
        let mut old_bytes = Vec::new();
        ciborium::ser::into_writer(&json, &mut old_bytes).unwrap();
        assert!(
            bytes.len() * 2 < old_bytes.len(),
            "binary magnitudes should eliminate decimal marker overhead"
        );
    }

    #[test]
    fn binary_values_preserve_keys_without_type_marker_collisions() {
        let value = ContractValue::record(BTreeMap::from([(
            BIGINT_MARKER.into(),
            ContractValue::string("7").unwrap(),
        )]))
        .unwrap();
        assert_eq!(
            ContractValue::from_cbor(&value.canonical_bytes().unwrap()).unwrap(),
            value
        );
        assert!(value.to_json().is_err());
        assert_ne!(value, ContractValue::int(7).unwrap());
    }

    #[test]
    fn canonical_decoder_rejects_malformed_and_nonminimal_values() {
        for bytes in [
            vec![0x83, 2, 0xf4, 0x41, 0], // positive zero must have empty magnitude
            vec![0x83, 2, 0xf5, 0x40],    // negative zero
            vec![0x83, 2, 0xf4, 0x42, 0, 1], // leading zero
            vec![0x81, 6],                // unknown type
            vec![0x82, 0, 0],             // extra tuple field
            vec![0x81, 0x18, 0],          // nonminimal tag integer
            vec![0x9f, 0, 0xff],          // indefinite tuple
            vec![0xc0, 0x81, 0],          // unsolicited CBOR tag
            vec![0x82, 5, 0xa2, 0x61, b'a', 0x81, 0, 0x61, b'a', 0x81, 0], // duplicate record key
            vec![0x82, 5, 0xa2, 0x61, b'b', 0x81, 0, 0x61, b'a', 0x81, 0], // unordered record
            vec![0x81, 0, 0],             // trailing input
            vec![0x82, 1, 0],             // boolean with wrong type
            vec![0x83, 2, 0xf4, 0x81, 1], // magnitude must be bytes
        ] {
            assert!(
                ContractValue::from_cbor(&bytes).is_err(),
                "accepted {bytes:?}"
            );
        }
    }

    #[test]
    fn generic_integer_width_and_nesting_have_checked_bounds() {
        let maximum =
            (BigInt::from(1u8) << (MAX_CONTRACT_INTEGER_BITS - 1) as usize) + BigInt::from(1u8);
        let value = ContractValue::int(maximum).unwrap();
        assert_eq!(
            ContractValue::from_cbor(&value.canonical_bytes().unwrap()).unwrap(),
            value
        );
        let too_large = ContractValue::Int(Arc::new(
            BigInt::from(1u8) << MAX_CONTRACT_INTEGER_BITS as usize,
        ));
        assert!(too_large.canonical_bytes().is_err());
        assert!(ciborium::ser::into_writer(&too_large, Vec::new()).is_err());

        let mut value = ContractValue::Null;
        let mut bytes = vec![0x81, 0];
        for _ in 0..MAX_CONTRACT_VALUE_DEPTH {
            value = ContractValue::List(vec![value].into());
            bytes.splice(0..0, [0x82, 4, 0x81]);
        }
        assert!(value.validate().is_ok());
        assert_eq!(ContractValue::from_cbor(&bytes).unwrap(), value);
        value = ContractValue::List(vec![value].into());
        bytes.splice(0..0, [0x82, 4, 0x81]);
        assert!(value.validate().is_err());
        assert!(ContractValue::from_cbor(&bytes).is_err());
    }

    #[test]
    fn json_bridge_rejects_floats_unsafe_numbers_and_other_markers() {
        for value in [
            serde_json::json!(1.5),
            serde_json::json!(9007199254740992u64),
            serde_json::json!({BIGINT_MARKER:"oops"}),
        ] {
            assert!(ContractValue::from_json(&value).is_err());
        }
        let ordinary = serde_json::json!({"$riadchainBigInt":"7"});
        assert!(ContractValue::from_json(&ordinary)
            .unwrap()
            .as_object()
            .is_some());
        assert_eq!(
            ContractValue::from_json(&serde_json::json!({BIGINT_MARKER:"-1"}))
                .unwrap()
                .as_i64(),
            Some(-1)
        );
        for text in [
            "+7", "-0", "00", "01", "-01", " 7", "7 ", "", "-", "1.0", "1e2",
        ] {
            assert!(ContractValue::int_decimal(text).is_err(), "{text:?}");
            assert!(
                ContractValue::from_json(&serde_json::json!({BIGINT_MARKER:text})).is_err(),
                "{text:?}"
            );
        }
        for text in ["0", "1", "-1", "18446744073709551616"] {
            assert_eq!(
                ContractValue::int_decimal(text)
                    .unwrap()
                    .as_int()
                    .unwrap()
                    .to_string(),
                text
            );
        }
        assert!(ContractValue::int_decimal(&"9".repeat(19731)).is_err());
    }

    #[test]
    fn public_variants_and_decoders_enforce_container_and_text_budgets() {
        let text = ContractValue::String(Arc::from("x".repeat(MAX_CONTRACT_TEXT_BYTES + 1)));
        assert!(text.validate().is_err());
        assert!(ciborium::ser::into_writer(&text, Vec::new()).is_err());
        let list =
            ContractValue::List(vec![ContractValue::Null; MAX_CONTRACT_CONTAINER_ITEMS + 1].into());
        assert!(list.canonical_bytes().is_err());
        let text = ContractValue::string("x".repeat(MAX_CONTRACT_TEXT_BYTES)).unwrap();
        let too_much = ContractValue::List(vec![text; 5].into());
        assert!(too_much.validate().is_err());
        // Declared container sizes are rejected before allocating their members.
        assert!(ContractValue::from_cbor(&[0x82, 4, 0x9a, 0, 1, 0x86, 0xa1]).is_err());
        // The integer's magnitude may not exceed the generic hard bit ceiling.
        let mut too_wide = vec![0x83, 2, 0xf4, 0x59, 0x20, 0x01];
        too_wide.extend(vec![1; MAX_CONTRACT_INTEGER_BITS as usize / 8 + 1]);
        assert!(ContractValue::from_cbor(&too_wide).is_err());
    }
}
