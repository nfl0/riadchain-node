//! Protocol-3 typed commitments and lossless byte encodings.
//!
//! Binary strings are canonical lowercase hex, rather than a new stored value.
use std::collections::BTreeMap;

use base64::Engine;
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

use crate::contract_value::ContractValue;

pub const MAX_TYPED_DATA_BYTES: usize = 64 * 1024;
pub const TYPED_DATA_PREFIX: &[u8] = b"riadchain/typed-data/v1\0";

pub fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty()
        || domain.len() > 128
        || !domain.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err("Typed hash domain must be 1..128 printable ASCII bytes without spaces".into());
    }
    Ok(())
}

pub fn canonical_typed_data_bytes(domain: &str, value: &ContractValue) -> Result<Vec<u8>, String> {
    validate_domain(domain)?;
    let record = ContractValue::record(BTreeMap::from([
        ("domain".into(), ContractValue::string(domain)?),
        ("value".into(), value.clone()),
    ]))?;
    // Count through the owning canonical serializer before allocating its bytes.
    if record.encoded_len()? > MAX_TYPED_DATA_BYTES {
        return Err("Typed hash canonical value exceeds 64 KiB".into());
    }
    record.canonical_bytes()
}

pub fn typed_data_hash(domain: &str, value: &ContractValue) -> Result<String, String> {
    let bytes = canonical_typed_data_bytes(domain, value)?;
    Ok(hash_typed_data_bytes(&bytes))
}

pub(crate) fn hash_typed_data_bytes(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(TYPED_DATA_PREFIX);
    hash.update(bytes);
    hex::encode(hash.finalize())
}

pub fn decode_hex(encoded: &str) -> Result<Vec<u8>, String> {
    if !encoded.len().is_multiple_of(2)
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Expected canonical lowercase hex without a prefix".into());
    }
    hex::decode(encoded).map_err(|_| "Invalid canonical hex".into())
}

pub fn decode_base64(encoded: &str) -> Result<Vec<u8>, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| "Expected canonical padded standard Base64".to_string())?;
    if base64::engine::general_purpose::STANDARD.encode(&bytes) != encoded {
        return Err("Expected canonical padded standard Base64".into());
    }
    Ok(bytes)
}

pub fn bytes_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn bytes_keccak256(bytes: &[u8]) -> String {
    let mut hash = Keccak::v256();
    hash.update(bytes);
    let mut output = [0; 32];
    hash.finalize(&mut output);
    hex::encode(output)
}

/// Length of a canonical definite CBOR header, used only for the charged VM
/// preflight. The owning ContractValue serializer still produces all bytes.
pub(crate) fn cbor_header_len(length: usize) -> usize {
    match length {
        0..=23 => 1,
        24..=255 => 2,
        256..=65535 => 3,
        65536..=4294967295 => 5,
        _ => 9,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_data_is_canonical_and_domain_separated() {
        let value =
            ContractValue::from_json(&serde_json::json!({"🌿": null, "z": -1, "a": "é"})).unwrap();
        let bytes = canonical_typed_data_bytes("example/v1", &value).unwrap();
        assert_eq!(
            ContractValue::from_cbor(&bytes).unwrap().get("value"),
            Some(&value)
        );
        assert_eq!(
            typed_data_hash("example/v1", &value).unwrap(),
            hash_typed_data_bytes(&bytes)
        );
        assert_ne!(
            typed_data_hash("example/v1", &value).unwrap(),
            typed_data_hash("example/v2", &value).unwrap()
        );
        assert_ne!(
            typed_data_hash("x", &ContractValue::int(1).unwrap()).unwrap(),
            typed_data_hash("x", &ContractValue::string("1").unwrap()).unwrap()
        );
        for domain in ["", "a b", "é", "\0"] {
            assert!(validate_domain(domain).is_err());
        }
        assert!(validate_domain(&"a".repeat(129)).is_err());
    }

    #[test]
    fn strict_binary_codecs_and_fixed_hash_vectors() {
        for input in ["0x00", "A0", "0", "gg", " 00", "é"] {
            assert!(decode_hex(input).is_err(), "{input}");
        }
        for input in ["Zg", "Zh==", "Zg===", "Zg==\n", "-w=="] {
            assert!(decode_base64(input).is_err(), "{input}");
        }
        assert_eq!(decode_hex("").unwrap(), b"");
        assert_eq!(decode_base64("").unwrap(), b"");
        assert_eq!(decode_base64("Zg==").unwrap(), b"f");
        assert_eq!(
            bytes_sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            bytes_keccak256(b""),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn typed_data_limit_counts_exact_cbor_before_allocation() {
        let value = ContractValue::string("a".repeat(MAX_TYPED_DATA_BYTES)).unwrap();
        assert!(canonical_typed_data_bytes("x", &value)
            .unwrap_err()
            .contains("64 KiB"));
    }
}
