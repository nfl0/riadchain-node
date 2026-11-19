use super::*;
use crate::types::Amount;

fn transaction(tx_type: TransactionType) -> Transaction {
    let address = Address::parse(format!("0x{}", "11".repeat(20))).unwrap();
    let mut tx = Transaction {
        id: TransactionId::parse("aa".repeat(32)).unwrap(),
        chain_id: ChainId::parse("payload-free-wire").unwrap(),
        tx_type,
        inputs: if tx_type == TransactionType::Transfer {
            vec![TxInput {
                tx_id: TransactionId::parse("bb".repeat(32)).unwrap(),
                output_index: 0,
                address: address.clone(),
                signature: "sig".to_owned(),
            }]
        } else {
            Vec::new()
        },
        outputs: vec![TxOutput {
            address,
            amount_satoshis: Amount::from_satoshis(1),
        }],
        payload: if tx_type == TransactionType::Transfer {
            TransactionPayload::Transfer
        } else {
            TransactionPayload::Coinbase
        },
        timestamp_ms: 1,
        expiry_height: None,
        gas_limit: None,
    };
    tx.id = TransactionId::parse(crate::canonical::calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}

#[test]
fn payload_free_transactions_roundtrip_null_and_omitted_payload_with_the_same_id() {
    for tx_type in [TransactionType::Transfer, TransactionType::Coinbase] {
        let tx = transaction(tx_type);
        assert_eq!(transaction_to_proto(&tx).payload_json, b"null");
        assert_eq!(
            decode_transaction(&encode_transaction(&tx).unwrap()).unwrap(),
            tx
        );
        for payload in [b"".as_slice(), b"null", b" \n null \t"] {
            let mut proto = transaction_to_proto(&tx);
            proto.payload_json = payload.to_vec();
            let decoded = decode_transaction(&proto.encode_to_vec()).unwrap();
            assert_eq!(decoded, tx);
            assert_eq!(
                crate::canonical::calculate_transaction_id(&decoded).unwrap(),
                tx.id.to_string()
            );
        }
    }
}

#[test]
fn payload_free_transactions_reject_extra_json_before_building_a_value_tree() {
    let large_array = format!("[{}0]", "[],".repeat(100_000)).into_bytes();
    for tx_type in [TransactionType::Transfer, TransactionType::Coinbase] {
        let tx = transaction(tx_type);
        for payload in [
            b"[]".as_slice(),
            b"{}",
            b"false",
            b"0",
            b"\"null\"",
            b"{\"type\":\"TRANSFER\",\"data\":null}",
            b"[[[[[]]]]]",
            &large_array,
        ] {
            let mut proto = transaction_to_proto(&tx);
            proto.payload_json = payload.to_vec();
            assert!(
                decode_transaction(&proto.encode_to_vec()).is_err(),
                "accepted {:?} payload",
                tx_type
            );
        }
    }
}

#[test]
fn payload_free_transactions_reject_malformed_or_trailing_json() {
    for tx_type in [TransactionType::Transfer, TransactionType::Coinbase] {
        for payload in [b"nul".as_slice(), b"nullfalse", b"null {}", b"[", b" "] {
            let mut proto = transaction_to_proto(&transaction(tx_type));
            proto.payload_json = payload.to_vec();
            assert!(decode_transaction(&proto.encode_to_vec()).is_err());
        }
    }
}
