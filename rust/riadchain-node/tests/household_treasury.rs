use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::executor::{NonEmptySignatureVerifier, derive_contract_deployment_address};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use riadchain_node::{Address, Amount, ChainId, GenesisConfig, RiadNode, TransactionId};

const TREASURY_CODE: &str = include_str!("../../../examples/household/contracts/treasury.charlie");

fn address(n: u8) -> Address {
    Address::parse(format!("0x{n:040x}")).unwrap()
}

fn chain_id() -> ChainId {
    ChainId::parse("household-treasury-test").unwrap()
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
                amount_satoshis: Amount::from_satoshis(400_000_000),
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
fn treasury_allowance_limits_revocation_and_replay_are_deterministic() {
    let config = genesis();
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let alice = address(2);
    let bob = address(3);
    let salt = "household-treasury";
    let treasury = derive_contract_deployment_address(&alice, TREASURY_CODE, salt, false).unwrap();

    let deploy = contract_transaction(
        &producer,
        alice.clone(),
        ContractPayload::Deploy {
            code: TREASURY_CODE.to_owned(),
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
    let deposit_id = call(
        &mut producer,
        alice.clone(),
        treasury.clone(),
        "deposit",
        serde_json::json!({}),
        Amount::from_satoshis(80_000_000),
        120,
    );
    assert!(producer.receipt(&deposit_id).unwrap().success);
    assert_ne!(root_before, producer.state().state_hash().unwrap());
    assert_eq!(
        producer.balance(&treasury).unwrap(),
        Amount::from_satoshis(80_000_000)
    );

    let approval_contract = Address::parse("0xc022222222222222222222222222222222222222").unwrap();
    let configure_id = call(
        &mut producer,
        alice.clone(),
        treasury.clone(),
        "configureApproval",
        serde_json::json!({
            "approvalContractValue": approval_contract.as_str(),
            "approvalAbove": 20_000_000
        }),
        Amount::ZERO,
        220,
    );
    assert!(producer.receipt(&configure_id).unwrap().success);

    let high_direct_id = call(
        &mut producer,
        alice.clone(),
        treasury.clone(),
        "withdraw",
        serde_json::json!({
            "owner": alice.as_str(),
            "recipient": bob.as_str(),
            "amount": 20_000_001
        }),
        Amount::ZERO,
        320,
    );
    assert!(
        producer
            .receipt(&high_direct_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("requires household approval")
    );

    let allowance_id = call(
        &mut producer,
        alice.clone(),
        treasury.clone(),
        "createAllowance",
        serde_json::json!({
            "owner": alice.as_str(),
            "name": "child-weekly",
            "recipient": bob.as_str(),
            "totalLimit": 20_000_000,
            "perClaimLimit": 5_000_000,
            "expiresAtHeight": 100,
            "label": "Weekly household allowance"
        }),
        Amount::ZERO,
        420,
    );
    assert!(producer.receipt(&allowance_id).unwrap().success);

    let claim_id = call(
        &mut producer,
        bob.clone(),
        treasury.clone(),
        "claimAllowance",
        serde_json::json!({
            "owner": alice.as_str(),
            "name": "child-weekly",
            "amount": 5_000_000
        }),
        Amount::ZERO,
        520,
    );
    let claim_receipt = producer.receipt(&claim_id).unwrap();
    assert!(claim_receipt.success, "{:?}", claim_receipt.error);
    assert_eq!(claim_receipt.events[0].event_name, "AllowanceClaimed");
    assert_eq!(
        producer.balance(&treasury).unwrap(),
        Amount::from_satoshis(75_000_000)
    );

    let revoke_id = call(
        &mut producer,
        alice.clone(),
        treasury.clone(),
        "revokeAllowance",
        serde_json::json!({ "owner": alice.as_str(), "name": "child-weekly" }),
        Amount::ZERO,
        620,
    );
    assert!(producer.receipt(&revoke_id).unwrap().success);

    let revoked_claim_id = call(
        &mut producer,
        bob,
        treasury.clone(),
        "claimAllowance",
        serde_json::json!({
            "owner": alice.as_str(),
            "name": "child-weekly",
            "amount": 1
        }),
        Amount::ZERO,
        720,
    );
    assert!(
        producer
            .receipt(&revoked_claim_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("not active")
    );
    let allowance = producer
        .state()
        .contract_storage()
        .get(
            &treasury,
            &format!("treasury-allowance:{}:child-weekly", alice.as_str()),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        allowance.get("status").and_then(|value| value.as_str()),
        Some("revoked")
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
        configure_id,
        high_direct_id,
        allowance_id,
        claim_id,
        revoke_id,
        revoked_claim_id,
    ] {
        assert_eq!(producer.receipt(&id), follower.receipt(&id));
    }
}
