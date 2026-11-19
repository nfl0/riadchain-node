use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::executor::{NonEmptySignatureVerifier, derive_contract_deployment_address};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use riadchain_node::{Address, Amount, ChainId, GenesisConfig, RiadNode, TransactionId};

const ESCROW_CODE: &str = include_str!("../../../examples/household/contracts/escrow.charlie");

fn address(n: u8) -> Address {
    Address::parse(format!("0x{n:040x}")).unwrap()
}

fn chain_id() -> ChainId {
    ChainId::parse("household-escrow-test").unwrap()
}

fn genesis() -> GenesisConfig {
    GenesisConfig {
        production_signers: Default::default(),
        chain_id: chain_id(),
        initial_validator: address(1),
        protocol_params: ProtocolParams::regtest(),
        allocations: (1..=4)
            .map(|owner| TxOutput {
                address: address(owner),
                amount_satoshis: Amount::from_satoshis(200_000_000),
            })
            .collect(),
        timestamp_ms: 0,
    }
}

fn contract_transaction(
    node: &RiadNode<NonEmptySignatureVerifier>,
    owner: Address,
    payload: ContractPayload,
    attached_value: Amount,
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
        .unwrap()
        .checked_sub(attached_value)
        .unwrap();
    let mut transaction = Transaction {
        id: TransactionId::parse("0".repeat(64)).unwrap(),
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
    value: Amount,
    timestamp_ms: u64,
) -> TransactionId {
    let transaction = contract_transaction(
        node,
        owner,
        ContractPayload::Call {
            contract_address: contract,
            method: method.to_owned(),
            data,
            value_satoshis: value,
            token_spend: None,
            authorization: None,
        },
        value,
        timestamp_ms,
    );
    let id = transaction.id.clone();
    node.submit_transaction(transaction).unwrap();
    node.produce_block(timestamp_ms + 80).unwrap();
    id
}

#[test]
fn escrow_authorization_exactly_once_settlement_and_replay_are_deterministic() {
    let config = genesis();
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let alice = address(2);
    let beneficiary = address(3);
    let approver = address(4);
    let salt = "household-escrow";
    let escrow = derive_contract_deployment_address(&alice, ESCROW_CODE, salt, false).unwrap();

    let deploy = contract_transaction(
        &producer,
        alice.clone(),
        ContractPayload::Deploy {
            code: ESCROW_CODE.to_owned(),
            salt: salt.to_owned(),
            upgrade_authority: None,
        },
        Amount::ZERO,
        20,
    );
    let deploy_id = deploy.id.clone();
    producer.submit_transaction(deploy).unwrap();
    producer.produce_block(100).unwrap();
    assert!(producer.receipt(&deploy_id).unwrap().success);

    let root_before = producer.state().state_hash().unwrap();
    let create_id = call(
        &mut producer,
        alice.clone(),
        escrow.clone(),
        "create",
        serde_json::json!({
            "beneficiary": beneficiary.as_str(),
            "approver": approver.as_str(),
            "timeoutHeight": 100,
            "label": "Household repair escrow"
        }),
        Amount::from_satoshis(50_000_000),
        120,
    );
    let create_receipt = producer.receipt(&create_id).unwrap();
    assert!(create_receipt.success, "{:?}", create_receipt.error);
    assert_eq!(create_receipt.events[0].event_name, "EscrowCreated");
    assert_ne!(root_before, producer.state().state_hash().unwrap());
    assert_eq!(
        producer.balance(&escrow).unwrap(),
        Amount::from_satoshis(50_000_000)
    );

    let unauthorized_id = call(
        &mut producer,
        alice,
        escrow.clone(),
        "release",
        serde_json::json!({ "escrowId": create_id.to_string() }),
        Amount::ZERO,
        220,
    );
    assert!(
        producer
            .receipt(&unauthorized_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("Only the approver")
    );
    assert_eq!(
        producer.balance(&escrow).unwrap(),
        Amount::from_satoshis(50_000_000)
    );

    let beneficiary_before = producer.balance(&beneficiary).unwrap();
    let release_id = call(
        &mut producer,
        approver.clone(),
        escrow.clone(),
        "release",
        serde_json::json!({ "escrowId": create_id.to_string() }),
        Amount::ZERO,
        320,
    );
    let release_receipt = producer.receipt(&release_id).unwrap();
    assert!(release_receipt.success, "{:?}", release_receipt.error);
    assert_eq!(release_receipt.events[0].event_name, "EscrowReleased");
    assert_eq!(producer.balance(&escrow).unwrap(), Amount::ZERO);
    assert_eq!(
        producer.balance(&beneficiary).unwrap(),
        beneficiary_before
            .checked_add(Amount::from_satoshis(50_000_000))
            .unwrap()
    );

    let duplicate_id = call(
        &mut producer,
        approver,
        escrow.clone(),
        "release",
        serde_json::json!({ "escrowId": create_id.to_string() }),
        Amount::ZERO,
        420,
    );
    assert!(
        producer
            .receipt(&duplicate_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("already settled")
    );
    let stored = producer
        .state()
        .contract_storage()
        .get(&escrow, &format!("escrow:{create_id}"))
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.get("status").and_then(|value| value.as_str()),
        Some("released")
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
    for id in [
        deploy_id,
        create_id,
        unauthorized_id,
        release_id,
        duplicate_id,
    ] {
        assert_eq!(producer.receipt(&id), follower.receipt(&id));
    }
}
