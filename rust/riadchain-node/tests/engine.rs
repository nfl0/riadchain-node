//! Cross-language fixtures for the shared transaction body and FILE codecs.

use riadchain_core::canonical::{
    CanonicalTransaction as CoreCanonicalTransaction, TxInput as CoreTxInput,
    TxOutput as CoreTxOutput,
};
use riadchain_node::canonical::{
    calculate_transaction_id, encode_signed_transaction, encode_transaction_for_id,
    transaction_payload_to_ts_json,
};
use riadchain_node::transaction::{
    CapabilityAuthorization, ContractAuthorityUpdate, ContractPayload, Transaction,
    TransactionPayload, TransactionType, TxInput, TxOutput, transaction_payload_from_wire_value,
};
use riadchain_node::unixfs::describe_bytes;
use riadchain_node::wire::{decode_transaction, encode_transaction};
use riadchain_node::{Address, Amount, ChainId, TransactionId};

fn addr(n: u8) -> Address {
    Address::from_pq_account([n; 32])
}

fn chain_id() -> ChainId {
    ChainId::parse("test-chain").unwrap()
}

fn tx_id_placeholder() -> TransactionId {
    TransactionId::parse("0".repeat(64)).unwrap()
}

fn core_canonical_transaction(tx: &Transaction) -> CoreCanonicalTransaction {
    CoreCanonicalTransaction {
        id: Some(tx.id.to_string()),
        chain_id: tx.chain_id.as_str().to_owned(),
        tx_type: format!("{:?}", tx.tx_type).to_uppercase(),
        inputs: tx
            .inputs
            .iter()
            .map(|input| CoreTxInput {
                tx_id: input.tx_id.to_string(),
                output_index: serde_json::Value::from(input.output_index),
                address: input.address.as_str().to_owned(),
                signature: Some(input.signature.clone()),
            })
            .collect(),
        outputs: tx
            .outputs
            .iter()
            .map(|output| CoreTxOutput {
                address: output.address.as_str().to_owned(),
                amount: serde_json::Value::String(output.amount_satoshis.to_string()),
            })
            .collect(),
        payload: transaction_payload_to_ts_json(&tx.payload).unwrap(),
        timestamp: serde_json::Value::from(tx.timestamp_ms),
        expiry_height: tx.expiry_height.map(serde_json::Value::from),
        gas_limit: tx.gas_limit.map(serde_json::Value::from),
        payload_is_transport: false,
    }
}

fn assert_core_node_canonical_parity(tx: &Transaction) {
    let core = core_canonical_transaction(tx);
    assert_eq!(
        encode_transaction_for_id(tx).unwrap(),
        riadchain_core::canonical::encode_transaction_for_hash(&core).unwrap()
    );
    assert_eq!(
        encode_signed_transaction(tx).unwrap(),
        riadchain_core::canonical::encode_signed_transaction(&core).unwrap()
    );
}

fn signable_transfer(
    chain_id: &ChainId,
    input_tx: TransactionId,
    input_index: u32,
    owner: Address,
    recipient: Address,
    amount: Amount,
) -> Transaction {
    let mut tx = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain_id.clone(),
        tx_type: TransactionType::Transfer,
        inputs: vec![TxInput {
            tx_id: input_tx,
            output_index: input_index,
            address: owner,
            signature: "sig".to_owned(),
        }],
        outputs: vec![TxOutput {
            address: recipient,
            amount_satoshis: amount,
        }],
        payload: TransactionPayload::Transfer,
        timestamp_ms: 1,
        expiry_height: None,
        gas_limit: None,
    };
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}

#[test]
fn transaction_id_excludes_signatures() {
    let chain = chain_id();
    let input_tx = TransactionId::parse("a".repeat(64)).unwrap();
    let mut left = signable_transfer(
        &chain,
        input_tx.clone(),
        0,
        addr(2),
        addr(3),
        Amount::from_satoshis(100),
    );
    let mut right = left.clone();
    left.inputs[0].signature = "left".to_owned();
    right.inputs[0].signature = "right".to_owned();

    assert_core_node_canonical_parity(&left);
    assert_core_node_canonical_parity(&right);

    assert_eq!(
        calculate_transaction_id(&left).unwrap(),
        calculate_transaction_id(&right).unwrap()
    );

    let capability_id = TransactionId::parse("c".repeat(64)).unwrap();
    let mut delegated = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain,
        tx_type: TransactionType::Contract,
        inputs: Vec::new(),
        outputs: Vec::new(),
        payload: TransactionPayload::Contract(ContractPayload::Call {
            contract_address: Address::from_pq_contract([4; 32]),
            method: "set".to_owned(),
            data: serde_json::json!({ "value": 1 }),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: Some(CapabilityAuthorization {
                capability_id,
                sequence: 7,
                signature: "delegate-left".to_owned(),
            }),
        }),
        timestamp_ms: 1,
        expiry_height: None,
        gas_limit: Some(50_000),
    };
    assert_core_node_canonical_parity(&delegated);
    let delegated_hash = calculate_transaction_id(&delegated).unwrap();
    let original_signed_bytes = encode_signed_transaction(&delegated).unwrap();
    if let TransactionPayload::Contract(ContractPayload::Call {
        authorization: Some(authorization),
        ..
    }) = &mut delegated.payload
    {
        authorization.signature = "delegate-right".to_owned();
    } else {
        unreachable!();
    }
    assert_core_node_canonical_parity(&delegated);
    assert_eq!(
        calculate_transaction_id(&delegated).unwrap(),
        delegated_hash
    );
    assert_ne!(
        encode_signed_transaction(&delegated).unwrap(),
        original_signed_bytes
    );
    if let TransactionPayload::Contract(ContractPayload::Call {
        authorization: Some(authorization),
        ..
    }) = &mut delegated.payload
    {
        authorization.sequence += 1;
    } else {
        unreachable!();
    }
    assert_ne!(
        calculate_transaction_id(&delegated).unwrap(),
        delegated_hash
    );
}

#[test]
fn node_canonical_encoder_preserves_historical_wide_u64_layout_semantics() {
    let tx = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain_id(),
        tx_type: TransactionType::Transfer,
        inputs: Vec::new(),
        outputs: Vec::new(),
        payload: TransactionPayload::Transfer,
        timestamp_ms: u64::MAX,
        expiry_height: None,
        gas_limit: None,
    };
    let bytes = encode_transaction_for_id(&tx).unwrap();
    assert!(bytes.ends_with(&[0xfb, 0x43, 0xf0, 0, 0, 0, 0, 0, 0, 0xf6, 0xf6]));
    assert!(
        riadchain_core::canonical::encode_transaction_for_hash(&core_canonical_transaction(&tx))
            .unwrap_err()
            .contains("safe integer")
    );
}

#[test]
fn transaction_hash_matches_typescript_cbor_golden() {
    let tx = signable_transfer(
        &chain_id(),
        TransactionId::parse("a".repeat(64)).unwrap(),
        0,
        addr(2),
        addr(3),
        Amount::from_satoshis(100),
    );

    assert_eq!(
        calculate_transaction_id(&tx).unwrap(),
        "5b5e4c8a9b182ab4a9affb74343bf619d370805209dfd1dc966e0796942cb445"
    );
}

#[test]
fn typed_contract_upgrade_hashes_match_public_sdk_goldens() {
    let make = |payload: TransactionPayload, gas_limit| Transaction {
        id: tx_id_placeholder(),
        chain_id: ChainId::parse("riadchain-devnet").unwrap(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: TransactionId::parse("1".repeat(64)).unwrap(),
            output_index: 0,
            address: addr(0xaa),
            signature: String::new(),
        }],
        outputs: vec![TxOutput {
            address: addr(0xaa),
            amount_satoshis: Amount::from_satoshis(999_000),
        }],
        payload,
        timestamp_ms: 1_000,
        expiry_height: None,
        gas_limit,
    };
    let target = Address::from_pq_contract([0xbb; 32]);
    let upgrade = make(
        TransactionPayload::Contract(ContractPayload::Upgrade {
            contract_address: target.clone(),
            new_code: ": main 2 ;".to_owned(),
            new_authority: ContractAuthorityUpdate::Unchanged,
        }),
        Some(5_000_000),
    );
    assert_eq!(
        calculate_transaction_id(&upgrade).unwrap(),
        "a024a35e74fffb57455cbb3bbfb6c55044dc2cec76d30a4bfebf1f127cded0f1"
    );
    let renounce_payload = transaction_payload_from_wire_value(
        TransactionType::Contract,
        serde_json::json!({
            "action": "upgrade",
            "contractAddress": target,
            "newCode": ": main 3 ;",
            "newAuthority": null,
        }),
    )
    .unwrap();
    let renounce = make(renounce_payload, Some(5_000_000));
    assert_eq!(
        calculate_transaction_id(&renounce).unwrap(),
        "d6063be952c233e1bc266ce66c8e57c80ea5f60d867d1bcd47557ef3819bf53a"
    );
    let public_wire = encode_transaction(&renounce).unwrap();
    let decoded_wire = decode_transaction(&public_wire).unwrap();
    assert_eq!(decoded_wire, renounce);
    assert_eq!(
        calculate_transaction_id(&decoded_wire).unwrap(),
        "d6063be952c233e1bc266ce66c8e57c80ea5f60d867d1bcd47557ef3819bf53a"
    );
}

#[test]
fn unixfs_cid_matches_typescript_golden_boundaries() {
    let empty = Vec::<u8>::new();
    assert_eq!(
        describe_bytes(&empty).unwrap().cid,
        "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
    );

    let one_chunk = vec![0u8; 1024 * 1024];
    assert_eq!(
        describe_bytes(&one_chunk).unwrap().cid,
        "bafkreibq4fevl27rgurgnxbp7adh42aqiyd6ouflxhj3gzmcxcxzbh6lla"
    );

    let two_chunks = vec![0u8; 1024 * 1024 + 1];
    assert_eq!(
        describe_bytes(&two_chunks).unwrap().cid,
        "bafybeihd4yzq7n5umhjngdum4r6k2to7egxfkf2jz6thvwzf6djus22cmq"
    );

    let mut inc = vec![0u8; 1024 * 1024 + 1];
    for (index, byte) in inc.iter_mut().enumerate() {
        *byte = (index & 0xff) as u8;
    }
    assert_eq!(
        describe_bytes(&inc).unwrap().cid,
        "bafybeidilpoket5zygjfcrvh76gvmez7iwgzmf55stwnofqxvprkyjlf7y"
    );
}

#[test]
fn connect_stream_decoder_handles_end_and_rejects_compression_flags() {
    let message = b"payload";
    let mut stream = riadchain_node::wire::encode_connect_envelope(message).unwrap();
    stream.extend_from_slice(&[0x02, 0, 0, 0, 2, b'{', b'}']);
    assert_eq!(
        riadchain_node::wire::decode_request_body(
            riadchain_node::wire::RequestEncoding::ProtoStream,
            &stream,
        )
        .unwrap(),
        vec![message.to_vec()]
    );

    let compressed = [0x01, 0, 0, 0, 0];
    assert!(
        riadchain_node::wire::decode_request_body(
            riadchain_node::wire::RequestEncoding::ProtoStream,
            &compressed,
        )
        .is_err()
    );
}
