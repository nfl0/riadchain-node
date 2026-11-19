use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::executor::{NonEmptySignatureVerifier, derive_contract_deployment_address};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use riadchain_node::{Address, Amount, ChainId, GenesisConfig, RiadNode, TransactionId};

const RECURRING_CODE: &str =
    include_str!("../../../examples/household/contracts/recurring-payment.charlie");

fn address(n: u8) -> Address {
    Address::parse(format!("0x{n:040x}")).unwrap()
}

fn chain_id() -> ChainId {
    ChainId::parse("household-recurring-payment-test").unwrap()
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
                amount_satoshis: Amount::from_satoshis(500_000_000),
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
        gas_limit: Some(3_000_000),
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
fn recurring_payment_schedules_skips_insufficient_attempts_and_replays_deterministically() {
    let config = genesis();
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let alice = address(2);
    let recipient = address(3);
    let salt = "household-recurring-payment";
    let recurring =
        derive_contract_deployment_address(&alice, RECURRING_CODE, salt, false).unwrap();

    let deploy = contract_transaction(
        &producer,
        alice.clone(),
        ContractPayload::Deploy {
            code: RECURRING_CODE.to_owned(),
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

    let deposit_id = call(
        &mut producer,
        alice.clone(),
        recurring.clone(),
        "deposit",
        serde_json::json!({}),
        Amount::from_satoshis(15_000_000),
        120,
    );
    assert!(producer.receipt(&deposit_id).unwrap().success);

    let create_id = call(
        &mut producer,
        alice.clone(),
        recurring.clone(),
        "create",
        serde_json::json!({
            "name": "service-monthly",
            "recipient": recipient.as_str(),
            "amount": 10_000_000,
            "intervalBlocks": 3,
            "firstDelayBlocks": 2,
            "executionCount": 3,
            "label": "Household service subscription"
        }),
        Amount::ZERO,
        220,
    );
    let create_receipt = producer.receipt(&create_id).unwrap();
    assert!(create_receipt.success, "{:?}", create_receipt.error);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 3);

    producer.produce_block(400).unwrap();
    producer.produce_block(500).unwrap();
    assert_eq!(
        producer.balance(&recipient).unwrap(),
        Amount::from_satoshis(110_000_000)
    );
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 2);

    producer.produce_block(600).unwrap();
    producer.produce_block(700).unwrap();
    producer.produce_block(800).unwrap();
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 1);
    let payment_slot = (
        recurring.clone(),
        format!("recurring-state:{}:service-monthly", alice.as_str()),
    );
    let after_skip = producer
        .state()
        .contract_storage()
        .get(&payment_slot.0, &payment_slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_skip.get("status").and_then(|v| v.as_str()),
        Some("active")
    );
    assert_eq!(after_skip.get("attempts").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(after_skip.get("payments").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(
        producer.balance(&recipient).unwrap(),
        Amount::from_satoshis(110_000_000)
    );

    let top_up_id = call(
        &mut producer,
        alice.clone(),
        recurring.clone(),
        "deposit",
        serde_json::json!({}),
        Amount::from_satoshis(10_000_000),
        820,
    );
    assert!(producer.receipt(&top_up_id).unwrap().success);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 1);

    producer.produce_block(1000).unwrap();
    producer.produce_block(1100).unwrap();
    assert!(producer.state().scheduled_calls().is_empty().unwrap());
    let completed = producer
        .state()
        .contract_storage()
        .get(&payment_slot.0, &payment_slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        completed.get("status").and_then(|v| v.as_str()),
        Some("completed")
    );
    assert_eq!(completed.get("attempts").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(completed.get("payments").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(
        producer.balance(&recipient).unwrap(),
        Amount::from_satoshis(120_000_000)
    );
    assert_eq!(
        producer.balance(&recurring).unwrap(),
        Amount::from_satoshis(5_000_000)
    );

    let cancellable_id = call(
        &mut producer,
        alice.clone(),
        recurring.clone(),
        "create",
        serde_json::json!({
            "name": "archive-service",
            "recipient": recipient.as_str(),
            "amount": 1_000_000,
            "intervalBlocks": 3,
            "firstDelayBlocks": 2,
            "executionCount": 16,
            "label": "Cancellable archive subscription"
        }),
        Amount::ZERO,
        1120,
    );
    assert!(producer.receipt(&cancellable_id).unwrap().success);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 16);
    let cancel_id = call(
        &mut producer,
        alice.clone(),
        recurring.clone(),
        "cancel",
        serde_json::json!({ "name": "archive-service" }),
        Amount::ZERO,
        1220,
    );
    assert!(producer.receipt(&cancel_id).unwrap().success);
    assert!(producer.state().scheduled_calls().is_empty().unwrap());
    let cancelled = producer
        .state()
        .contract_storage()
        .get(
            &recurring,
            &format!("recurring-state:{}:archive-service", alice.as_str()),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        cancelled.get("status").and_then(|v| v.as_str()),
        Some("cancelled")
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
        deposit_id,
        create_id,
        top_up_id,
        cancellable_id,
        cancel_id,
    ] {
        assert_eq!(producer.receipt(&id), follower.receipt(&id));
    }
}
