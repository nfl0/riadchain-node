use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::executor::{NonEmptySignatureVerifier, derive_contract_deployment_address};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use riadchain_node::{Address, Amount, ChainId, GenesisConfig, RiadNode, TransactionId};

const APPROVAL_CODE: &str = include_str!("../../../examples/household/contracts/approval.charlie");

fn address(n: u8) -> Address {
    Address::parse(format!("0x{n:040x}")).unwrap()
}

fn chain_id() -> ChainId {
    ChainId::parse("household-approval-test").unwrap()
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
                amount_satoshis: Amount::from_satoshis(300_000_000),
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
fn approval_threshold_transfer_and_replay_are_deterministic() {
    let config = genesis();
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let alice = address(2);
    let bob = address(3);
    let recipient = address(4);
    let salt = "household-approval";
    let contract = derive_contract_deployment_address(&alice, APPROVAL_CODE, salt, false).unwrap();

    let deploy = contract_transaction(
        &producer,
        alice.clone(),
        ContractPayload::Deploy {
            code: APPROVAL_CODE.to_owned(),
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
        contract.clone(),
        "deposit",
        serde_json::json!({}),
        Amount::from_satoshis(50_000_000),
        120,
    );
    assert!(producer.receipt(&deposit_id).unwrap().success);
    assert_eq!(
        producer.balance(&contract).unwrap(),
        Amount::from_satoshis(50_000_000)
    );

    let root_before = producer.state().state_hash().unwrap();
    let proposal_id = call(
        &mut producer,
        alice.clone(),
        contract.clone(),
        "proposeTransfer",
        serde_json::json!({
            "recipient": recipient.as_str(),
            "amount": 20_000_000,
            "signers": [alice.as_str(), bob.as_str()],
            "threshold": 2,
            "expiresAtHeight": 100,
            "label": "Pay household maintenance"
        }),
        Amount::ZERO,
        220,
    );
    let proposal_receipt = producer.receipt(&proposal_id).unwrap();
    assert!(proposal_receipt.success, "{:?}", proposal_receipt.error);
    assert_eq!(proposal_receipt.events[0].event_name, "ApprovalProposed");
    assert_ne!(root_before, producer.state().state_hash().unwrap());

    let premature_id = call(
        &mut producer,
        alice.clone(),
        contract.clone(),
        "execute",
        serde_json::json!({ "proposalHash": proposal_id.to_string() }),
        Amount::ZERO,
        320,
    );
    assert!(
        producer
            .receipt(&premature_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("threshold not reached")
    );

    let approve_id = call(
        &mut producer,
        bob.clone(),
        contract.clone(),
        "approve",
        serde_json::json!({ "proposalHash": proposal_id.to_string() }),
        Amount::ZERO,
        420,
    );
    assert!(producer.receipt(&approve_id).unwrap().success);

    let execute_id = call(
        &mut producer,
        bob,
        contract.clone(),
        "execute",
        serde_json::json!({ "proposalHash": proposal_id.to_string() }),
        Amount::ZERO,
        520,
    );
    let execute_receipt = producer.receipt(&execute_id).unwrap();
    assert!(execute_receipt.success, "{:?}", execute_receipt.error);
    assert_eq!(execute_receipt.events[0].event_name, "ApprovalExecuted");
    assert_eq!(
        producer.balance(&contract).unwrap(),
        Amount::from_satoshis(30_000_000)
    );
    assert_eq!(
        producer.balance(&recipient).unwrap(),
        Amount::from_satoshis(20_000_000)
    );
    let stored = producer
        .state()
        .contract_storage()
        .get(&contract, &format!("approval:{proposal_id}"))
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.get("status").and_then(|v| v.as_str()),
        Some("executed")
    );
    assert_eq!(stored.get("approvals").and_then(|v| v.as_u64()), Some(2));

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
        proposal_id,
        premature_id,
        approve_id,
        execute_id,
    ] {
        assert_eq!(producer.receipt(&id), follower.receipt(&id));
    }
}
