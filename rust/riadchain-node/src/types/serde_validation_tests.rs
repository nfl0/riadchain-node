use super::{Address, AddressKind, BlockHash, ChainId};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::fmt::Debug;

fn cbor_bytes(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

fn assert_canonical_string<T>(raw: &str, expected: T)
where
    T: Serialize + DeserializeOwned + Eq + Debug,
{
    let json = serde_json::to_vec(raw).unwrap();
    assert_eq!(serde_json::to_vec(&expected).unwrap(), json);
    assert_eq!(serde_json::from_slice::<T>(&json).unwrap(), expected);
    let cbor = cbor_bytes(&raw);
    assert_eq!(cbor_bytes(&expected), cbor);
    assert_eq!(ciborium::from_reader::<T, _>(&cbor[..]).unwrap(), expected);
}

fn assert_rejected_string<T: DeserializeOwned>(raw: &str) {
    assert!(serde_json::from_slice::<T>(&serde_json::to_vec(raw).unwrap()).is_err());
    assert!(ciborium::from_reader::<T, _>(&cbor_bytes(&raw)[..]).is_err());
}

#[test]
fn address_deserialization_preserves_exact_strings_and_validates_namespaces() {
    for raw in [
        "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
        "0xc000000000000000000000000000000000000001",
        "0xc100000000000000000000000000000000000001",
        "0x0000000000000000000000000000000000001002",
    ] {
        assert_canonical_string(raw, Address::parse(raw).unwrap());
    }
    let uppercase = "0xC000000000000000000000000000000000000ABC";
    let expected = Address::parse(uppercase).unwrap();
    assert_eq!(expected.kind(), AddressKind::Contract);
    assert_eq!(
        serde_json::from_slice::<Address>(&serde_json::to_vec(uppercase).unwrap()).unwrap(),
        expected,
    );
    assert_eq!(
        ciborium::from_reader::<Address, _>(&cbor_bytes(&uppercase)[..]).unwrap(),
        expected,
    );
    for raw in [
        "".to_owned(),
        "0x00".to_owned(),
        format!("0X{}", "a".repeat(40)),
        format!("0x{}", "g".repeat(40)),
        format!("0x{}", "a".repeat(4096)),
    ] {
        assert_rejected_string::<Address>(&raw);
    }
}

#[test]
fn chain_id_deserialization_matches_bounded_trimmed_parser() {
    for raw in ["home".to_owned(), "é".repeat(64)] {
        assert_canonical_string(&raw, ChainId::parse(&raw).unwrap());
    }
    let raw = "  home network\n";
    let expected = ChainId::parse("home network").unwrap();
    assert_eq!(
        serde_json::from_slice::<ChainId>(&serde_json::to_vec(raw).unwrap()).unwrap(),
        expected,
    );
    assert_eq!(
        ciborium::from_reader::<ChainId, _>(&cbor_bytes(&raw)[..]).unwrap(),
        expected,
    );
    for raw in [
        "".to_owned(),
        " \n\t ".to_owned(),
        "a".repeat(129),
        "é".repeat(65),
    ] {
        assert_rejected_string::<ChainId>(&raw);
    }
}

#[test]
fn hash_deserialization_preserves_existing_lengths_and_normalization() {
    for raw in [
        "00".to_owned(),
        "ab".repeat(32),
        format!("02{}", "ab".repeat(32)),
    ] {
        assert_canonical_string(&raw, BlockHash::parse(&raw).unwrap());
        let uppercase = raw.to_uppercase();
        let expected = BlockHash::parse(&uppercase).unwrap();
        assert_eq!(
            serde_json::from_slice::<BlockHash>(&serde_json::to_vec(&uppercase).unwrap()).unwrap(),
            expected,
        );
        assert_eq!(
            ciborium::from_reader::<BlockHash, _>(&cbor_bytes(&uppercase)[..]).unwrap(),
            expected,
        );
    }
    for raw in [
        "".to_owned(),
        "0".repeat(63),
        "0".repeat(65),
        "g".repeat(64),
        "ab".repeat(2048),
    ] {
        assert_rejected_string::<BlockHash>(&raw);
    }
}

#[test]
fn address_map_keys_keep_json_and_checkpoint_cbor_encoding() {
    let owner = Address::parse("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf").unwrap();
    let signer = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
    let typed = BTreeMap::from([(owner.clone(), signer.clone())]);
    let strings = BTreeMap::from([(owner.to_string(), signer.to_string())]);
    assert_eq!(
        serde_json::to_vec(&typed).unwrap(),
        serde_json::to_vec(&strings).unwrap()
    );
    let cbor = cbor_bytes(&typed);
    assert_eq!(cbor, cbor_bytes(&strings));
    assert_eq!(
        ciborium::from_reader::<BTreeMap<Address, Address>, _>(&cbor[..]).unwrap(),
        typed,
    );
    let malformed = BTreeMap::from([("invalid-owner", signer.as_str())]);
    assert!(
        ciborium::from_reader::<BTreeMap<Address, Address>, _>(&cbor_bytes(&malformed)[..])
            .is_err()
    );
    assert!(
        serde_json::from_slice::<BTreeMap<Address, Address>>(
            &serde_json::to_vec(&malformed).unwrap()
        )
        .is_err()
    );
}
