use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::executor::{NonEmptySignatureVerifier, derive_contract_deployment_address};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use riadchain_node::{Address, Amount, ChainId, GenesisConfig, RiadNode, TransactionId};

const IDENTITY_CODE: &str =
    include_str!("../../../examples/household/contracts/identity-registry.charlie");

fn address(n: u8) -> Address {
    Address::parse(format!("0x{n:040x}")).unwrap()
}

fn chain_id() -> ChainId {
    ChainId::parse("household-identity-test").unwrap()
}

fn transaction_id_placeholder() -> TransactionId {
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
        id: transaction_id_placeholder(),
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

fn profile(signing_address: &Address, label: &str) -> serde_json::Value {
    serde_json::json!({
        "label": label,
        "kind": "device",
        "signingAddress": signing_address.as_str(),
        "roles": ["display", "home-control"],
        "tags": ["kitchen", "tablet"],
        "metadata": "Wall-mounted household controller",
        "capabilityRefs": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
    })
}

fn method_data(name: &str, profile: serde_json::Value) -> serde_json::Value {
    let mut data = profile.as_object().unwrap().clone();
    data.insert(
        "name".to_owned(),
        serde_json::Value::String(name.to_owned()),
    );
    serde_json::Value::Object(data)
}

#[test]
fn identity_registry_authorization_revocation_and_replay_are_deterministic() {
    let config = genesis();
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let alice = address(2);
    let bob = address(3);
    let salt = "household-identity";
    let contract = derive_contract_deployment_address(&alice, IDENTITY_CODE, salt, false).unwrap();

    let deploy = contract_transaction(
        &producer,
        alice.clone(),
        ContractPayload::Deploy {
            code: IDENTITY_CODE.to_owned(),
            salt: salt.to_owned(),
            upgrade_authority: None,
        },
        20,
    );
    let deploy_id = deploy.id.clone();
    producer.submit_transaction(deploy).unwrap();
    producer.produce_block(100).unwrap();
    assert!(producer.receipt(&deploy_id).unwrap().success);

    let root_before_registration = producer.state().state_hash().unwrap();
    let register_id = call(
        &mut producer,
        alice.clone(),
        contract.clone(),
        "register",
        method_data("kitchen-tablet", profile(&alice, "Kitchen tablet")),
        120,
    );
    let register_receipt = producer.receipt(&register_id).unwrap();
    assert!(register_receipt.success, "{:?}", register_receipt.error);
    assert_eq!(register_receipt.events[0].event_name, "IdentityRegistered");
    assert_ne!(
        root_before_registration,
        producer.state().state_hash().unwrap()
    );

    let slot = (contract.clone(), "identity:kitchen-tablet".to_owned());
    let registered_storage = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();

    let duplicate_id = call(
        &mut producer,
        bob.clone(),
        contract.clone(),
        "register",
        method_data("kitchen-tablet", profile(&bob, "Duplicate tablet")),
        220,
    );
    let duplicate_receipt = producer.receipt(&duplicate_id).unwrap();
    assert!(!duplicate_receipt.success);
    assert!(
        duplicate_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("already exists")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered_storage.clone())
    );

    let malformed_id = call(
        &mut producer,
        bob.clone(),
        contract.clone(),
        "register",
        method_data("Kitchen Tablet", profile(&bob, "Malformed tablet")),
        320,
    );
    let malformed_receipt = producer.receipt(&malformed_id).unwrap();
    assert!(!malformed_receipt.success);
    assert!(
        malformed_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("Invalid identity name")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered_storage.clone())
    );

    let unauthorized_id = call(
        &mut producer,
        bob,
        contract.clone(),
        "update",
        method_data("kitchen-tablet", profile(&address(3), "Hijacked tablet")),
        420,
    );
    let unauthorized_receipt = producer.receipt(&unauthorized_id).unwrap();
    assert!(!unauthorized_receipt.success);
    assert!(
        unauthorized_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("Only the controller")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered_storage.clone())
    );

    let update_id = call(
        &mut producer,
        alice.clone(),
        contract.clone(),
        "update",
        method_data("kitchen-tablet", profile(&alice, "Kitchen wall tablet")),
        520,
    );
    assert!(producer.receipt(&update_id).unwrap().success);

    let revoke_id = call(
        &mut producer,
        alice.clone(),
        contract.clone(),
        "revoke",
        serde_json::json!({ "name": "kitchen-tablet" }),
        620,
    );
    let revoke_receipt = producer.receipt(&revoke_id).unwrap();
    assert!(revoke_receipt.success);
    assert_eq!(revoke_receipt.events[0].event_name, "IdentityRevoked");
    let revoked_storage = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();
    assert_ne!(registered_storage, revoked_storage);

    let after_revoke_id = call(
        &mut producer,
        alice,
        contract,
        "update",
        method_data("kitchen-tablet", profile(&address(2), "Cannot revive")),
        720,
    );
    let after_revoke_receipt = producer.receipt(&after_revoke_id).unwrap();
    assert!(!after_revoke_receipt.success);
    assert!(
        after_revoke_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("revoked")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(revoked_storage.clone())
    );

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
        register_id,
        duplicate_id,
        malformed_id,
        unauthorized_id,
        update_id,
        revoke_id,
        after_revoke_id,
    ] {
        assert_eq!(
            producer.receipt(&transaction_id),
            follower.receipt(&transaction_id)
        );
    }
}
