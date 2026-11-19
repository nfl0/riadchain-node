use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::consensus::{calculate_gas_refund, calculate_required_fee};
use riadchain_node::executor::{
    ExecutionReceipt, NonEmptySignatureVerifier, PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
    REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS,
};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::protocol_version::{ProtocolActivation, ProtocolUpgradeSchedule};
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use riadchain_node::{Address, Amount, ChainId, GenesisConfig, RiadNode, TransactionId};

type Node = RiadNode<NonEmptySignatureVerifier>;

fn address(number: u64) -> Address {
    Address::parse(format!("0x{number:040x}")).unwrap()
}

fn transaction(node: &Node, payload: ContractPayload, gas_limit: u64) -> Transaction {
    let owner = address(1);
    let inputs = node.utxos(&owner).unwrap();
    let input_sum = inputs.iter().fold(Amount::ZERO, |sum, utxo| {
        sum.checked_add(utxo.amount).unwrap()
    });
    let attached_value = match &payload {
        ContractPayload::GrantCapability {
            fee_budget_satoshis,
            ..
        } => *fee_budget_satoshis,
        ContractPayload::TopUpCapability {
            amount_satoshis, ..
        } => *amount_satoshis,
        _ => Amount::ZERO,
    };
    let mut tx = Transaction {
        id: TransactionId::parse("0".repeat(64)).unwrap(),
        chain_id: node.chain_id().clone(),
        tx_type: TransactionType::Contract,
        inputs: inputs
            .into_iter()
            .map(|utxo| TxInput {
                tx_id: utxo.key.tx_id,
                output_index: utxo.key.output_index,
                address: owner.clone(),
                signature: "fixture-signature".to_owned(),
            })
            .collect(),
        outputs: vec![TxOutput {
            address: owner,
            amount_satoshis: Amount::from_satoshis(1),
        }],
        payload: TransactionPayload::Contract(payload),
        timestamp_ms: (node.tip().index + 1) * 100,
        expiry_height: None,
        gas_limit: Some(gas_limit),
    };
    // Byte fees are disabled only in this isolated genesis fixture, so updating
    // change does not alter the fee used to derive that change.
    let fee = calculate_required_fee(&tx, node.state().protocol_params()).unwrap();
    tx.outputs[0].amount_satoshis = input_sum
        .checked_sub(fee)
        .unwrap()
        .checked_sub(attached_value)
        .unwrap();
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}

fn produce_and_replay(
    producer: &mut Node,
    follower: &mut Node,
    tx: Transaction,
) -> ExecutionReceipt {
    let id = tx.id.clone();
    producer.submit_transaction(tx).unwrap();
    let height = producer.tip().index + 1;
    let local = producer.produce_block(height * 100).unwrap();
    let block = producer.tip().clone();
    let replayed = follower.accept_block(block).unwrap();
    assert_eq!(local, replayed);
    assert_eq!(producer.state(), follower.state());
    assert_eq!(
        producer.state().state_hash().unwrap(),
        follower.state().state_hash().unwrap()
    );
    producer.state().validate_materialization().unwrap();
    follower.state().validate_materialization().unwrap();
    assert!(producer.pending_ids().is_empty());
    producer.receipt(&id).unwrap().clone()
}

fn fixture(version: u32) -> (Node, Node, Address, TransactionId) {
    let mut params = ProtocolParams::regtest();
    params.fee_schedule.byte_rate_satoshis = Amount::ZERO;
    let config = GenesisConfig {
        chain_id: ChainId::parse("native-contract-gas").unwrap(),
        initial_validator: address(1),
        protocol_params: params,
        allocations: vec![TxOutput {
            address: address(1),
            amount_satoshis: Amount::from_satoshis(1_000_000_000),
        }],
        production_signers: Default::default(),
        timestamp_ms: 0,
    };
    let schedule = if version >= 2 {
        ProtocolUpgradeSchedule::from_activations(vec![ProtocolActivation {
            target_protocol_version: version,
            activation_height: 1,
        }])
        .unwrap()
    } else {
        ProtocolUpgradeSchedule::default()
    };
    let mut producer = RiadNode::from_genesis_with_protocol_schedule(
        config.clone(),
        NonEmptySignatureVerifier,
        schedule.clone(),
    )
    .unwrap();
    let mut follower =
        RiadNode::from_genesis_with_protocol_schedule(config, NonEmptySignatureVerifier, schedule)
            .unwrap();
    let deploy = transaction(
        &producer,
        ContractPayload::Deploy {
            code: ": main true ;".to_owned(),
            salt: "native-gas-target".to_owned(),
            upgrade_authority: None,
        },
        1_000,
    );
    assert!(produce_and_replay(&mut producer, &mut follower, deploy).success);
    let contract = producer
        .state()
        .contracts()
        .keys()
        .next()
        .unwrap()
        .unwrap()
        .clone();
    let grant = transaction(&producer, grant_payload(&contract), 1_000);
    let capability = grant.id.clone();
    assert!(produce_and_replay(&mut producer, &mut follower, grant).success);
    (producer, follower, contract, capability)
}

fn grant_payload(contract: &Address) -> ContractPayload {
    ContractPayload::GrantCapability {
        delegate: address(4),
        contract_address: contract.clone(),
        methods: vec!["run".to_owned()],
        expires_at_height: 100,
        max_gas_per_call: 10_000,
        max_calls_per_block: 1,
        delegate_as_actor: false,
        fee_budget_satoshis: Amount::from_satoshis(10_000),
        storage_budget_bytes: 0,
    }
}

#[test]
fn native_contract_gas_is_bounded_and_replayed_for_all_protocols() {
    for version in [1, 2, 3] {
        for gas_limit in [1, 999, 1_000, 50_000] {
            for operation in ["reward", "signer", "grant", "revoke", "topup"] {
                let (mut producer, mut follower, contract, capability_id) = fixture(version);
                let before_capabilities = producer.state().device_capabilities().clone();
                let before_rewards = producer.state().validator_rewards().clone();
                let before_signers = producer.state().production_signers().clone();
                let payload = match operation {
                    "reward" => ContractPayload::Call {
                        contract_address: Address::parse(REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS)
                            .unwrap(),
                        method: "claim".to_owned(),
                        data: serde_json::json!({ "amount": "1" }),
                        value_satoshis: Amount::ZERO,
                        token_spend: None,
                        authorization: None,
                    },
                    "signer" => ContractPayload::Call {
                        contract_address: Address::parse(PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS)
                            .unwrap(),
                        method: "setSigner".to_owned(),
                        data: serde_json::json!({ "signer": address(2) }),
                        value_satoshis: Amount::ZERO,
                        token_spend: None,
                        authorization: None,
                    },
                    "grant" => grant_payload(&contract),
                    "revoke" => ContractPayload::RevokeCapability { capability_id },
                    "topup" => ContractPayload::TopUpCapability {
                        capability_id,
                        amount_satoshis: Amount::from_satoshis(1_000),
                    },
                    _ => unreachable!(),
                };
                let tx = transaction(&producer, payload, gas_limit);
                let reserved_fee =
                    calculate_required_fee(&tx, producer.state().protocol_params()).unwrap();
                let receipt = produce_and_replay(&mut producer, &mut follower, tx);
                assert_eq!(
                    receipt.success,
                    gas_limit >= 1_000,
                    "{version}/{operation}/{gas_limit}: {receipt:?}"
                );
                assert_eq!(receipt.gas_used, gas_limit.min(1_000));
                assert_eq!(
                    receipt.gas_refund,
                    calculate_gas_refund(
                        gas_limit,
                        receipt.gas_used,
                        producer.state().protocol_params()
                    )
                    .unwrap()
                );
                assert_eq!(
                    receipt.fee_charged,
                    reserved_fee.checked_sub(receipt.gas_refund).unwrap()
                );
                assert_eq!(producer.tip().protocol_version, version);
                if gas_limit < 1_000 {
                    assert_eq!(receipt.error.as_deref(), Some("Out of gas"));
                    assert!(receipt.events.is_empty());
                    assert_eq!(producer.state().device_capabilities(), &before_capabilities);
                    assert_eq!(producer.state().production_signers(), &before_signers);
                    // Block rewards still accrue; a failed claim cannot remove
                    // its requested amount from the pre-block reward balance.
                    let expected_reward = before_rewards
                        .get(&address(1))
                        .unwrap()
                        .unwrap()
                        .checked_add(producer.state().protocol_params().block_subsidy_satoshis)
                        .unwrap()
                        .checked_add(receipt.fee_charged)
                        .unwrap();
                    assert_eq!(
                        producer
                            .state()
                            .validator_rewards()
                            .get(&address(1))
                            .unwrap()
                            .unwrap(),
                        expected_reward
                    );
                }
            }
        }
    }
}

#[test]
fn deferred_schedule_failure_preserves_p1_and_meters_p2_with_atomic_replay() {
    for version in [1, 2, 3] {
        let (mut producer, mut follower, _, _) = fixture(version);
        let source = format!(
            ": main 7 \"touched\" store-storage \"{}\" cancel-schedule! drop ;",
            "f".repeat(64)
        );
        let deploy = transaction(
            &producer,
            ContractPayload::Deploy {
                code: source.clone(),
                salt: "deferred-schedule-failure".to_owned(),
                upgrade_authority: None,
            },
            1_000,
        );
        assert!(produce_and_replay(&mut producer, &mut follower, deploy).success);
        let contract = producer
            .state()
            .contracts()
            .values()
            .map(|entry| entry.unwrap())
            .find(|record| record.code.as_str() == source)
            .unwrap()
            .address
            .clone();
        let tx = transaction(
            &producer,
            ContractPayload::Call {
                contract_address: contract.clone(),
                method: "run".to_owned(),
                data: serde_json::json!({}),
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: None,
            },
            50_000,
        );
        let reserved_fee = calculate_required_fee(&tx, producer.state().protocol_params()).unwrap();
        let receipt = produce_and_replay(&mut producer, &mut follower, tx);
        assert!(!receipt.success);
        assert_eq!(receipt.error.as_deref(), Some("unknown scheduled call"));
        if version == 1 {
            assert_eq!(receipt.gas_used, 0);
        } else {
            assert!(receipt.gas_used > 0 && receipt.gas_used < 50_000);
        }
        let refund =
            calculate_gas_refund(50_000, receipt.gas_used, producer.state().protocol_params())
                .unwrap();
        assert_eq!(receipt.gas_refund, refund);
        assert_eq!(
            receipt.fee_charged,
            reserved_fee.checked_sub(refund).unwrap()
        );
        assert!(receipt.events.is_empty());
        assert!(producer.state().scheduled_calls().is_empty().unwrap());
        assert!(
            producer
                .state()
                .contract_storage()
                .get(&contract, "touched")
                .unwrap()
                .is_none()
        );
    }
}
