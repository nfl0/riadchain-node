use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::executor::{NonEmptySignatureVerifier, derive_contract_deployment_address};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use riadchain_node::{Address, Amount, ChainId, GenesisConfig, RiadNode, TransactionId};

const AUTOMATION_CODE: &str =
    include_str!("../../../examples/household/contracts/state-condition-automation.charlie");
const SOURCE_CODE: &str = r#": set-signal msg-data@ "value" value@ "signal" store-storage true ;
: main msg-data@ "method" value@ "setSignal" = if set-signal exit then "Method not found" contract-throw ;
"#;
const ACTION_CODE: &str = r#": mark "count" storage@ dup null? if drop 0 then 1 + dup "count" store-storage ;
: main msg-data@ "method" value@ "mark" = if mark exit then "Method not found" contract-throw ;
"#;

fn address(n: u8) -> Address {
    Address::parse(format!("0x{n:040x}")).unwrap()
}

fn chain_id() -> ChainId {
    ChainId::parse("state-condition-automation-test").unwrap()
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

fn deploy(
    node: &mut RiadNode<NonEmptySignatureVerifier>,
    owner: &Address,
    code: &str,
    salt: &str,
    timestamp_ms: u64,
) -> (Address, TransactionId) {
    let address = derive_contract_deployment_address(owner, code, salt, false).unwrap();
    let transaction = contract_transaction(
        node,
        owner.clone(),
        ContractPayload::Deploy {
            code: code.to_owned(),
            salt: salt.to_owned(),
            upgrade_authority: None,
        },
        timestamp_ms,
    );
    let id = transaction.id.clone();
    node.submit_transaction(transaction).unwrap();
    node.produce_block(timestamp_ms + 80).unwrap();
    assert!(node.receipt(&id).unwrap().success);
    (address, id)
}

fn call(
    node: &mut RiadNode<NonEmptySignatureVerifier>,
    owner: &Address,
    contract: &Address,
    method: &str,
    data: serde_json::Value,
    timestamp_ms: u64,
) -> TransactionId {
    let transaction = contract_transaction(
        node,
        owner.clone(),
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: method.to_owned(),
            data,
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
        timestamp_ms,
    );
    let id = transaction.id.clone();
    node.submit_transaction(transaction).unwrap();
    node.produce_block(timestamp_ms + 80).unwrap();
    id
}

#[test]
fn point_condition_checks_trigger_one_action_and_replay() {
    let config = genesis();
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let owner = address(2);
    let (source, source_deploy) = deploy(&mut producer, &owner, SOURCE_CODE, "source", 20);
    let (action, action_deploy) = deploy(&mut producer, &owner, ACTION_CODE, "action", 120);
    let (automation, automation_deploy) =
        deploy(&mut producer, &owner, AUTOMATION_CODE, "automation", 220);

    let create_id = call(
        &mut producer,
        &owner,
        &automation,
        "create",
        serde_json::json!({
            "name": "garage-ready",
            "sourceContract": source.as_str(),
            "sourceSlot": "signal",
            "comparator": "gte",
            "expected": 7,
            "actionContract": action.as_str(),
            "actionMethod": "mark",
            "actionData": {},
            "pollIntervalBlocks": 2,
            "maxChecks": 4,
            "label": "Open the garage workflow when ready"
        }),
        320,
    );
    assert!(
        producer.receipt(&create_id).unwrap().success,
        "{:?}",
        producer.receipt(&create_id).unwrap().error
    );
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 4);

    let unauthorized_id = call(
        &mut producer,
        &owner,
        &automation,
        "check",
        serde_json::json!({
            "owner": owner.as_str(),
            "name": "garage-ready",
            "sequence": 1
        }),
        420,
    );
    assert!(!producer.receipt(&unauthorized_id).unwrap().success);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 4);
    producer.produce_block(600).unwrap();
    let automation_state_slot = (
        automation.clone(),
        format!("automation-state:{}:garage-ready", owner.as_str()),
    );
    let after_first_check = producer
        .state()
        .contract_storage()
        .get(&automation_state_slot.0, &automation_state_slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_first_check
            .get("status")
            .and_then(|value| value.as_str()),
        Some("active")
    );
    assert_eq!(
        after_first_check
            .get("checks")
            .and_then(|value| value.as_u64()),
        Some(1)
    );
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 3);

    let set_id = call(
        &mut producer,
        &owner,
        &source,
        "setSignal",
        serde_json::json!({ "value": 7 }),
        620,
    );
    assert!(producer.receipt(&set_id).unwrap().success);
    producer.produce_block(800).unwrap();
    let triggered = producer
        .state()
        .contract_storage()
        .get(&automation_state_slot.0, &automation_state_slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        triggered.get("status").and_then(|value| value.as_str()),
        Some("triggered")
    );
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 1);

    producer.produce_block(900).unwrap();
    producer.produce_block(1000).unwrap();
    assert!(producer.state().scheduled_calls().is_empty().unwrap());
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&action, "count")
            .unwrap()
            .and_then(|value| value.as_u64()),
        Some(1)
    );

    let cancellable_id = call(
        &mut producer,
        &owner,
        &automation,
        "create",
        serde_json::json!({
            "name": "temporary-condition",
            "sourceContract": source.as_str(),
            "sourceSlot": "signal",
            "comparator": "equals",
            "expected": 99,
            "actionContract": source.as_str(),
            "actionMethod": "setSignal",
            "actionData": { "value": 100 },
            "pollIntervalBlocks": 2,
            "maxChecks": 2,
            "label": "Cancellable condition"
        }),
        1020,
    );
    assert!(producer.receipt(&cancellable_id).unwrap().success);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 2);
    let cancel_id = call(
        &mut producer,
        &owner,
        &automation,
        "cancel",
        serde_json::json!({ "name": "temporary-condition" }),
        1120,
    );
    assert!(producer.receipt(&cancel_id).unwrap().success);
    assert!(producer.state().scheduled_calls().is_empty().unwrap());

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
        source_deploy,
        action_deploy,
        automation_deploy,
        create_id,
        unauthorized_id,
        set_id,
        cancellable_id,
        cancel_id,
    ] {
        assert_eq!(producer.receipt(&id), follower.receipt(&id));
    }
}
