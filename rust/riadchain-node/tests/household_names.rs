use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::executor::{NonEmptySignatureVerifier, derive_contract_deployment_address};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use riadchain_node::{Address, Amount, ChainId, GenesisConfig, RiadNode, TransactionId};

const NAME_REGISTRY_CODE: &str =
    include_str!("../../../dapps/RiadNames/contracts/name-registry.charlie");
const FILE_CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

fn address(n: u8) -> Address {
    Address::parse(format!("0x{n:040x}")).unwrap()
}

fn chain_id() -> ChainId {
    ChainId::parse("household-name-test").unwrap()
}

fn placeholder_id() -> TransactionId {
    TransactionId::parse("0".repeat(64)).unwrap()
}

fn genesis() -> GenesisConfig {
    GenesisConfig {
        production_signers: Default::default(),
        chain_id: chain_id(),
        initial_validator: address(1),
        protocol_params: ProtocolParams::regtest(),
        allocations: vec![
            TxOutput {
                address: address(1),
                amount_satoshis: ProtocolParams::regtest().min_stake_satoshis,
            },
            TxOutput {
                address: address(2),
                amount_satoshis: Amount::from_satoshis(100_000_000),
            },
            TxOutput {
                address: address(3),
                amount_satoshis: Amount::from_satoshis(100_000_000),
            },
        ],
        timestamp_ms: 0,
    }
}

fn contract_transaction(
    node: &RiadNode<NonEmptySignatureVerifier>,
    owner: Address,
    payload: ContractPayload,
    timestamp_ms: u64,
) -> Transaction {
    let input = node
        .utxos(&owner)
        .unwrap()
        .into_iter()
        .max_by_key(|utxo| utxo.amount.as_u128())
        .unwrap();
    let change = input
        .amount
        .checked_sub(Amount::from_satoshis(10_000_000))
        .unwrap();
    let mut transaction = Transaction {
        id: placeholder_id(),
        chain_id: chain_id(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: input.key.tx_id,
            output_index: input.key.output_index,
            address: owner.clone(),
            signature: "test-signature".to_owned(),
        }],
        outputs: vec![TxOutput {
            address: owner,
            amount_satoshis: change,
        }],
        payload: TransactionPayload::Contract(payload),
        timestamp_ms,
        expiry_height: None,
        gas_limit: Some(2_000_000),
    };
    transaction.id = TransactionId::parse(calculate_transaction_id(&transaction).unwrap()).unwrap();
    transaction
}

fn call(
    node: &mut RiadNode<NonEmptySignatureVerifier>,
    owner: Address,
    contract: Address,
    method: &str,
    data: serde_json::Value,
    timestamp_ms: u64,
) -> TransactionId {
    let transaction = contract_transaction(
        node,
        owner,
        ContractPayload::Call {
            contract_address: contract,
            method: method.to_owned(),
            data,
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
        timestamp_ms,
    );
    let transaction_id = transaction.id.clone();
    node.submit_transaction(transaction).unwrap();
    node.produce_block(timestamp_ms + 80).unwrap();
    transaction_id
}

fn file_registration(name: &str, cid: &str) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "label": "Archive root",
        "entityKind": "service",
        "destination": { "kind": "file", "target": cid, "transport": "" },
        "metadata": "Private network archive root"
    })
}

#[test]
fn household_names_enforce_typed_ownership_and_replay_to_the_same_state() {
    let config = genesis();
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let alice = address(2);
    let bob = address(3);
    let salt = "household-names";
    let contract =
        derive_contract_deployment_address(&alice, NAME_REGISTRY_CODE, salt, false).unwrap();

    let deploy = contract_transaction(
        &producer,
        alice.clone(),
        ContractPayload::Deploy {
            code: NAME_REGISTRY_CODE.to_owned(),
            salt: salt.to_owned(),
            upgrade_authority: None,
        },
        20,
    );
    let deploy_id = deploy.id.clone();
    producer.submit_transaction(deploy).unwrap();
    producer.produce_block(100).unwrap();
    assert!(producer.receipt(&deploy_id).unwrap().success);

    let root_before = producer.state().state_hash().unwrap();
    let register_id = call(
        &mut producer,
        alice.clone(),
        contract.clone(),
        "register",
        file_registration("home.files", FILE_CID),
        120,
    );
    let register_receipt = producer.receipt(&register_id).unwrap();
    assert!(register_receipt.success, "{:?}", register_receipt.error);
    assert_eq!(register_receipt.events[0].event_name, "NameRegistered");
    assert_ne!(root_before, producer.state().state_hash().unwrap());

    let slot = (contract.clone(), "name:home.files".to_owned());
    let registered = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        registered.get("label").and_then(|v| v.as_str()),
        Some("Archive root")
    );
    assert_eq!(
        registered.get("entityKind").and_then(|v| v.as_str()),
        Some("service")
    );
    assert_eq!(
        registered.get("owner").and_then(|v| v.as_str()),
        Some(alice.as_str())
    );
    assert_eq!(registered.get("revision").and_then(|v| v.as_u64()), Some(1));

    let invalid_id = call(
        &mut producer,
        bob.clone(),
        contract.clone(),
        "register",
        file_registration("home.invalid", "not-a-cid"),
        220,
    );
    let invalid_receipt = producer.receipt(&invalid_id).unwrap();
    assert!(!invalid_receipt.success);
    assert!(
        invalid_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("Invalid FILE")
    );
    assert!(
        !producer
            .state()
            .contract_storage()
            .get(&contract, "name:home.invalid")
            .unwrap()
            .is_some()
    );

    let duplicate_id = call(
        &mut producer,
        bob.clone(),
        contract.clone(),
        "register",
        file_registration("home.files", FILE_CID),
        320,
    );
    let duplicate_receipt = producer.receipt(&duplicate_id).unwrap();
    assert!(!duplicate_receipt.success);
    assert!(
        duplicate_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("already registered")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered.clone())
    );

    let unauthorized_id = call(
        &mut producer,
        bob.clone(),
        contract.clone(),
        "update",
        serde_json::json!({
            "name": "home.files",
            "label": "Attacker service",
            "entityKind": "service",
            "destination": {
                "kind": "service",
                "target": "mqtt://attacker.lan/files",
                "transport": "mqtt"
            },
            "metadata": "",
            "expectedRevision": 1
        }),
        420,
    );
    let unauthorized_receipt = producer.receipt(&unauthorized_id).unwrap();
    assert!(!unauthorized_receipt.success);
    assert!(
        unauthorized_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("Only the owner")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered.clone())
    );

    let update_id = call(
        &mut producer,
        alice.clone(),
        contract.clone(),
        "update",
        serde_json::json!({
            "name": "home.files",
            "label": "Primary archive service",
            "entityKind": "node",
            "destination": {
                "kind": "service",
                "target": "connect://backup-node.lan:9480",
                "transport": "connect"
            },
            "metadata": "Primary archive service",
            "expectedRevision": 1
        }),
        520,
    );
    assert!(producer.receipt(&update_id).unwrap().success);
    let updated = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        updated.get("label").and_then(|v| v.as_str()),
        Some("Primary archive service")
    );
    assert_eq!(
        updated.get("entityKind").and_then(|v| v.as_str()),
        Some("node")
    );
    assert_eq!(updated.get("revision").and_then(|v| v.as_u64()), Some(2));

    let stale_id = call(
        &mut producer,
        alice.clone(),
        contract.clone(),
        "revoke",
        serde_json::json!({ "name": "home.files", "expectedRevision": 1 }),
        620,
    );
    let stale_receipt = producer.receipt(&stale_id).unwrap();
    assert!(!stale_receipt.success);
    assert!(
        stale_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("changed since review")
    );
    assert!(stale_receipt.events.is_empty());
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(updated.clone())
    );

    let transfer_id = call(
        &mut producer,
        alice,
        contract.clone(),
        "transferOwnership",
        serde_json::json!({ "name": "home.files", "owner": bob.as_str(), "expectedRevision": 2 }),
        720,
    );
    assert!(producer.receipt(&transfer_id).unwrap().success);

    let revoke_id = call(
        &mut producer,
        bob,
        contract.clone(),
        "revoke",
        serde_json::json!({ "name": "home.files", "expectedRevision": 3 }),
        820,
    );
    let revoke_receipt = producer.receipt(&revoke_id).unwrap();
    assert!(revoke_receipt.success);
    assert_eq!(revoke_receipt.events[0].event_name, "NameRevoked");
    let revoked = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        revoked.get("status").and_then(|v| v.as_str()),
        Some("revoked")
    );
    assert_eq!(
        revoked.get("owner").and_then(|v| v.as_str()),
        Some(address(3).as_str())
    );
    assert_eq!(
        revoked.get("label").and_then(|v| v.as_str()),
        Some("Primary archive service")
    );
    assert_eq!(
        revoked.get("entityKind").and_then(|v| v.as_str()),
        Some("node")
    );
    assert_eq!(revoked.get("revision").and_then(|v| v.as_u64()), Some(4));

    for height in 1..=producer.tip().index {
        follower
            .accept_block(producer.block_by_height(height).unwrap().clone())
            .unwrap();
    }
    producer.state().validate_materialization().unwrap();
    follower.state().validate_materialization().unwrap();
    assert_eq!(producer.state(), follower.state());
    assert_eq!(
        producer.state().state_hash().unwrap(),
        follower.state().state_hash().unwrap()
    );
    for transaction_id in [
        deploy_id,
        register_id,
        invalid_id,
        duplicate_id,
        unauthorized_id,
        update_id,
        stale_id,
        transfer_id,
        revoke_id,
    ] {
        assert_eq!(
            producer.receipt(&transaction_id),
            follower.receipt(&transaction_id)
        );
    }
}
