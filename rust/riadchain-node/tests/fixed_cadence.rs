use riadchain_node::canonical::{calculate_transaction_id, encode_signed_transaction};
use riadchain_node::consensus::validate_transaction_shape;
use riadchain_node::crypto::{NodeIdentity, RuntimeSignatureVerifier};
use riadchain_node::executor::NonEmptySignatureVerifier;
use riadchain_node::protocol::{
    BLOCK_ENVELOPE_RESERVE_BYTES, BLOCK_INTERVAL_MS, MIN_MAX_TX_BYTES, ProtocolParams,
};
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput,
};
use riadchain_node::{Address, Amount, ChainId, GenesisConfig, RiadNode, TransactionId, TxOutput};

fn identity() -> NodeIdentity {
    NodeIdentity::from_private_key_hex(&format!("{:064x}", 1)).unwrap()
}

fn config() -> GenesisConfig {
    let mut params = ProtocolParams::default();
    params.fee_schedule.base_fee_satoshis = Amount::ZERO;
    params.fee_schedule.byte_rate_satoshis = Amount::ZERO;
    params.max_tx_bytes = MIN_MAX_TX_BYTES;
    params.max_block_bytes = MIN_MAX_TX_BYTES + BLOCK_ENVELOPE_RESERVE_BYTES;
    params.max_transactions_per_block = 2;
    params.max_outputs_per_transaction = 2;
    GenesisConfig {
        production_signers: Default::default(),
        chain_id: ChainId::parse("fixed-cadence").unwrap(),
        initial_validator: identity().address().clone(),
        protocol_params: params,
        allocations: vec![TxOutput {
            address: identity().address().clone(),
            amount_satoshis: Amount::from_satoshis(1_000_000_000),
        }],
        timestamp_ms: 0,
    }
}

fn signed_transfer(node: &RiadNode<RuntimeSignatureVerifier>) -> Transaction {
    let signer = identity();
    let utxo = node.utxos(signer.address()).unwrap().remove(0);
    let mut transaction = Transaction {
        id: TransactionId::parse("0".repeat(64)).unwrap(),
        chain_id: node.chain_id().clone(),
        tx_type: TransactionType::Transfer,
        inputs: vec![TxInput {
            tx_id: utxo.key.tx_id,
            output_index: utxo.key.output_index,
            address: signer.address().clone(),
            signature: String::new(),
        }],
        outputs: vec![TxOutput {
            address: signer.address().clone(),
            amount_satoshis: utxo.amount,
        }],
        payload: TransactionPayload::Transfer,
        timestamp_ms: 1,
        expiry_height: None,
        gas_limit: None,
    };
    transaction.id = TransactionId::parse(calculate_transaction_id(&transaction).unwrap()).unwrap();
    transaction.inputs[0].signature = signer.sign_bytes(transaction.id.to_string().as_bytes());
    transaction
}

#[test]
fn fixed_cadence_rejects_other_genesis_values_and_removed_fields() {
    assert_eq!(
        ProtocolParams::default().block_interval_ms,
        BLOCK_INTERVAL_MS
    );
    for interval in [0, 100, 5_000, BLOCK_INTERVAL_MS - 1, BLOCK_INTERVAL_MS + 1] {
        let mut genesis = config();
        genesis.protocol_params.block_interval_ms = interval;
        let error = RiadNode::from_genesis(genesis, NonEmptySignatureVerifier)
            .err()
            .expect("nonprotocol cadence must fail")
            .to_string();
        assert!(error.contains("block_interval_ms"));
    }
    for field in ["governance", "genesis_premine_outputs"] {
        let mut params = serde_json::to_value(ProtocolParams::default()).unwrap();
        params[field] = serde_json::json!(64);
        assert!(serde_json::from_value::<ProtocolParams>(params).is_err());
    }
}

#[test]
fn fixed_cadence_boundaries_preserve_signed_transfers_at_minimum_block_capacity() {
    let mut node = RiadNode::from_genesis(config(), RuntimeSignatureVerifier::Secp256k1).unwrap();
    let transaction = signed_transfer(&node);
    let transaction_id = transaction.id.clone();
    node.submit_transaction(transaction).unwrap();
    assert!(
        node.produce_signed_block(BLOCK_INTERVAL_MS - 1, &identity(), false, None)
            .is_err()
    );
    assert_eq!(node.tip().index, 0);
    node.produce_signed_block(BLOCK_INTERVAL_MS, &identity(), false, None)
        .unwrap();
    assert!(node.receipt(&transaction_id).unwrap().success);
    assert!(
        serde_json::to_vec(node.tip()).unwrap().len() as u64
            <= node.state().protocol_params().max_block_bytes
    );
    assert!(
        node.produce_signed_block(2 * BLOCK_INTERVAL_MS - 1, &identity(), false, None)
            .is_err()
    );
    assert_eq!(node.tip().index, 1);
    node.produce_signed_block(2 * BLOCK_INTERVAL_MS, &identity(), false, None)
        .unwrap();
    assert_eq!(
        node.state().protocol_params().block_interval_ms,
        BLOCK_INTERVAL_MS
    );
}

#[test]
fn transaction_shape_rejects_json_inflation_beyond_block_capacity() {
    let node = RiadNode::from_genesis(config(), RuntimeSignatureVerifier::Secp256k1).unwrap();
    let mut transaction = signed_transfer(&node);
    // Contract arguments fit canonical CBOR but escaping expands stored JSON.
    transaction.tx_type = TransactionType::Contract;
    transaction.gas_limit = Some(100_000);
    transaction.payload = TransactionPayload::Contract(ContractPayload::Call {
        contract_address: Address::parse("0xc000000000000000000000000000000000000001").unwrap(),
        method: "store".to_owned(),
        data: serde_json::json!({ "text": "\0".repeat(24 * 1024) }),
        value_satoshis: Amount::ZERO,
        token_spend: None,
        authorization: None,
    });
    transaction.id = TransactionId::parse(calculate_transaction_id(&transaction).unwrap()).unwrap();
    transaction.inputs[0].signature = identity().sign_bytes(transaction.id.to_string().as_bytes());
    let params = node.state().protocol_params();
    assert!(encode_signed_transaction(&transaction).unwrap().len() as u64 <= params.max_tx_bytes);
    let error = validate_transaction_shape(&transaction, params)
        .unwrap_err()
        .to_string();
    assert!(error.contains("stored transaction JSON exceeds block transaction capacity"));
}

#[test]
fn removed_configuration_is_rejected_before_startup() {
    for (name, value) in [
        ("RIADCHAIN_BLOCK_INTERVAL_MS", "10000"),
        ("RIADCHAIN_GOVERNANCE_VOTING_PERIOD_BLOCKS", "100"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_riadchaind"))
            .env_clear()
            .current_dir(directory.path())
            .env(name, value)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(name));
        assert!(stderr.contains("unsupported; configure node.toml"));
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }
}
