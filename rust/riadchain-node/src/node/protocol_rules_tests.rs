use super::*;
use crate::canonical::{calculate_block_hash, calculate_transaction_id};
use crate::executor::{
    ExecutionReceipt, NonEmptySignatureVerifier, derive_contract_deployment_address,
};
use crate::protocol_version::{ProtocolActivation, ProtocolUpgradeSchedule, TEST_PROTOCOL_VERSION};
use crate::transaction::{ContractPayload, TransactionPayload, TxInput};
use serde_json::{Value, json};

type TestNode = RiadNode<NonEmptySignatureVerifier>;

fn owner() -> Address {
    Address::parse("0x1111111111111111111111111111111111111111").unwrap()
}

fn fixture(activation_height: Height, version: u32) -> (GenesisConfig, TestNode) {
    let config = GenesisConfig {
        chain_id: ChainId::parse("protocol-rules-test").unwrap(),
        initial_validator: owner(),
        protocol_params: ProtocolParams::regtest(),
        allocations: vec![TxOutput {
            address: owner(),
            amount_satoshis: Amount::from_satoshis(100_000_000_000),
        }],
        production_signers: BTreeMap::new(),
        timestamp_ms: 0,
    };
    let schedule = ProtocolUpgradeSchedule::from_activations(vec![ProtocolActivation {
        target_protocol_version: version,
        activation_height,
    }])
    .unwrap();
    let node = RiadNode::from_genesis_with_protocol_schedule(
        config.clone(),
        NonEmptySignatureVerifier,
        schedule,
    )
    .unwrap();
    (config, node)
}

fn transaction(node: &TestNode, payload: ContractPayload) -> Transaction {
    let funding = node
        .utxos(&owner())
        .unwrap()
        .into_iter()
        .max_by_key(|utxo| utxo.amount.as_u128())
        .unwrap();
    let mut tx = Transaction {
        id: TransactionId::parse("00".repeat(32)).unwrap(),
        chain_id: node.chain_id().clone(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: funding.key.tx_id,
            output_index: funding.key.output_index,
            address: owner(),
            signature: "fixture-signature".to_owned(),
        }],
        outputs: vec![TxOutput {
            address: owner(),
            amount_satoshis: funding
                .amount
                .checked_sub(Amount::from_satoshis(1_000_000))
                .unwrap(),
        }],
        payload: TransactionPayload::Contract(payload),
        timestamp_ms: node.tip().timestamp_ms + 100,
        expiry_height: None,
        gas_limit: Some(100_000),
    };
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}

fn call(node: &TestNode, contract: &Address, data: Value) -> Transaction {
    transaction(
        node,
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "run".to_owned(),
            data,
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
    )
}

fn next_block(node: &mut TestNode) -> BlockReceipt {
    let receipt = node.produce_block(node.tip().timestamp_ms + 100).unwrap();
    // Fixtures deploy through the real transition pipeline, so both root paths
    // must agree rather than tolerating an injected, uncommitted base state.
    assert_eq!(node.state().state_hash().unwrap(), node.tip().state_hash);
    assert_eq!(
        node.state().active_protocol_version(),
        node.tip().protocol_version,
    );
    receipt
}

fn commit(node: &mut TestNode, tx: Transaction) -> ExecutionReceipt {
    let id = tx.id.clone();
    node.submit_transaction(tx).unwrap();
    let receipt = next_block(node);
    receipt
        .receipts
        .into_iter()
        .find(|receipt| receipt.tx_id == id)
        .unwrap()
}

fn deploy(node: &mut TestNode, code: &str, salt: &str) -> Address {
    let address = derive_contract_deployment_address(&owner(), code, salt, false).unwrap();
    let tx = transaction(
        node,
        ContractPayload::Deploy {
            code: code.to_owned(),
            salt: salt.to_owned(),
            upgrade_authority: None,
        },
    );
    assert!(commit(node, tx).success);
    assert!(node.state().contracts().contains_key(&address).unwrap());
    address
}

fn view(node: &TestNode, contract: &Address) -> VmExecution {
    node.call_contract_view(contract, "run", json!({ "value": 42 }), Some(owner()))
        .unwrap()
}

#[test]
fn activation_uses_tip_rules_for_views_and_next_height_for_simulation_and_calls() {
    let (config, mut node) = fixture(3, TEST_PROTOCOL_VERSION);
    let source = ": main msg-data@ ;";
    let contract = deploy(&mut node, source, "epoch");
    assert_eq!(view(&node, &contract).gas_used, 1);

    let tx = call(&node, &contract, json!({ "value": 42 }));
    let before_activation = commit(&mut node, tx);
    assert_eq!(node.tip().index, 2); // H - 1
    assert_eq!(before_activation.gas_used, 1);
    let old_view = view(&node, &contract);
    assert_eq!(old_view.gas_used, 1);

    node.validate_contract(source).unwrap();
    let tx = call(&node, &contract, json!({ "value": 42 }));
    let snapshot = node.state().state_hash().unwrap();
    let tip = node.tip().clone();
    let simulation = node.simulate_transaction(tx.clone()).unwrap();
    assert!(simulation.success);
    assert_eq!(simulation.gas_used, 19);
    assert_eq!(node.tip(), &tip);
    assert_eq!(node.state().state_hash().unwrap(), snapshot);
    assert_eq!(node.pending_count(), 0);
    assert!(node.receipt(&tx.id).is_none());
    assert_eq!(view(&node, &contract), old_view);

    let activated = commit(&mut node, tx);
    assert_eq!(activated, simulation);
    assert_eq!(node.tip().index, 3); // H
    assert_eq!(node.tip().protocol_version, TEST_PROTOCOL_VERSION);
    let new_view = view(&node, &contract);
    assert_eq!(new_view.gas_used, 19);
    assert_eq!(new_view.return_value, old_view.return_value);
    let tx = call(&node, &contract, json!({ "value": 42 }));
    assert_eq!(commit(&mut node, tx).gas_used, 19);
    assert_eq!(node.tip().index, 4); // H + 1
    assert_eq!(view(&node, &contract), new_view);

    // Cache state is disposable: warming both epochs, rebuilding the executor,
    // and cold canonical replay must produce identical state and receipts.
    let warm = view(&node, &contract);
    node.executor = TransactionExecutor::with_protocol_schedule(
        NonEmptySignatureVerifier,
        node.protocol_schedule().clone(),
    )
    .unwrap();
    assert_eq!(view(&node, &contract), warm);
    assert_eq!(view(&node, &contract), warm);
    let blocks = node
        .blocks
        .iter()
        .map(|entry| entry.block.clone())
        .collect();
    let replay = TestNode::replay_from_blocks_with_genesis(
        config,
        NonEmptySignatureVerifier,
        node.protocol_schedule().clone(),
        blocks,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(replay.tip(), node.tip());
    assert_eq!(
        replay.state().state_hash().unwrap(),
        node.state().state_hash().unwrap()
    );
    assert_eq!(view(&replay, &contract), warm);
    for height in 1..=4 {
        assert_eq!(replay.block_receipts(height), node.block_receipts(height));
    }
}

#[test]
fn nested_calls_and_internal_deploy_init_inherit_the_enclosing_epoch() {
    let (_, mut node) = fixture(4, TEST_PROTOCOL_VERSION);
    let child_source = ": main msg-data@ ;";
    let child = deploy(&mut node, child_source, "child");
    let caller_source = format!(": main value-record \"echo\" \"{child}\" contract-call! ;");
    let caller = deploy(&mut node, &caller_source, "caller");
    let deployer_source = format!(
        ": main value-record {} \"internal-child\" contract-deploy! ;",
        serde_json::to_string(child_source).unwrap(),
    );
    let deployer = deploy(&mut node, &deployer_source, "deployer");
    assert_eq!(node.tip().index, 3);

    let nested_old = view(&node, &caller);
    let deploy_old = view(&node, &deployer);
    for execution in [&nested_old, &deploy_old] {
        assert_eq!(execution.call_trace.len(), 2);
        assert_eq!(execution.call_trace[1].gas_used, 1);
        assert_eq!(execution.call_trace[1].parent_call_index, 0);
    }
    assert_eq!(deploy_old.call_trace[1].method, "init");
    let original_contract_count = node.state().contracts().len().unwrap();
    let tx = call(&node, &caller, Value::Null);
    let nested_simulated = node.simulate_transaction(tx.clone()).unwrap();
    assert_eq!(nested_simulated.call_tree[1].gas_used, 19);
    assert_eq!(nested_simulated.gas_used, nested_old.gas_used + 18);
    assert_eq!(commit(&mut node, tx), nested_simulated);
    assert_eq!(view(&node, &caller).call_trace[1].gas_used, 19);

    let tx = call(&node, &deployer, Value::Null);
    let deploy_simulated = node.simulate_transaction(tx.clone()).unwrap();
    assert_eq!(deploy_simulated.call_tree[1].gas_used, 19);
    assert_eq!(deploy_simulated.gas_used, deploy_old.gas_used + 18);
    assert_eq!(
        node.state().contracts().len().unwrap(),
        original_contract_count
    );
    let deployed = commit(&mut node, tx);
    assert_eq!(deployed, deploy_simulated);
    assert_eq!(deployed.call_tree[1].method, "init");
    assert_eq!(
        node.state().contracts().len().unwrap(),
        original_contract_count + 1
    );
    assert!(
        node.state()
            .contracts()
            .contains_key(&deployed.call_tree[1].callee)
            .unwrap()
    );
}

#[test]
fn schedules_created_before_activation_use_due_height_rules_and_rollback_failures() {
    for fail in [false, true] {
        let (_, mut node) = fixture(3, TEST_PROTOCOL_VERSION);
        let source = format!(
            ": main msg-data@ \"value\" value@ \"result\" store-storage {} ;",
            if fail { "1 0 /" } else { "" },
        );
        let contract = deploy(&mut node, &source, "scheduled");
        let old_gas = if fail {
            node.call_contract_view(&contract, "run", json!({ "value": 42 }), Some(owner()))
                .unwrap_err()
                .contract_gas_used()
                .unwrap()
        } else {
            view(&node, &contract).gas_used
        };
        let tx = transaction(
            &node,
            ContractPayload::ScheduleCall {
                contract_address: contract.clone(),
                method: "run".to_owned(),
                data: json!({ "value": 42 }),
                execute_at_height: 3,
            },
        );
        let schedule_id = tx.id.clone();
        assert!(commit(&mut node, tx).success);
        assert_eq!(node.tip().index, 2);
        assert!(
            node.state()
                .scheduled_calls()
                .contains_key(&schedule_id)
                .unwrap()
        );
        assert!(
            node.state()
                .contract_storage()
                .get(&contract, "result")
                .unwrap()
                .is_none()
        );

        let receipt = next_block(&mut node);
        let scheduled = receipt
            .receipts
            .iter()
            .find(|receipt| {
                receipt
                    .events
                    .iter()
                    .any(|event| event.event_name == "ScheduledCallExecuted")
            })
            .unwrap();
        assert_eq!(scheduled.success, !fail);
        assert_eq!(scheduled.gas_used, old_gas + 18);
        assert_eq!(scheduled.call_tree[0].gas_used, scheduled.gas_used);
        assert!(
            !node
                .state()
                .scheduled_calls()
                .contains_key(&schedule_id)
                .unwrap()
        );
        if fail {
            assert!(
                scheduled
                    .error
                    .as_ref()
                    .unwrap()
                    .contains("Division by zero")
            );
            assert!(
                node.state()
                    .contract_storage()
                    .get(&contract, "result")
                    .unwrap()
                    .is_none()
            );
        } else {
            assert_eq!(
                node.state()
                    .contract_storage()
                    .get(&contract, "result")
                    .unwrap(),
                Some(ContractValue::from_json(&json!(42)).unwrap()),
            );
        }
        assert!(next_block(&mut node).receipts.iter().all(|receipt| {
            receipt
                .events
                .iter()
                .all(|event| event.event_name != "ScheduledCallExecuted")
        }));
    }
}

#[test]
fn failed_payload_at_activation_keeps_settlement_but_discards_staged_storage() {
    let (_, mut node) = fixture(3, TEST_PROTOCOL_VERSION);
    let contract = deploy(
        &mut node,
        ": main msg-data@ \"value\" value@ \"result\" store-storage 1 0 / ;",
        "rollback",
    );
    next_block(&mut node);
    let tx = call(&node, &contract, json!({ "value": 42 }));
    let before = node.state().state_hash().unwrap();
    let balance_before = node.balance(&owner()).unwrap();
    let simulated = node.simulate_transaction(tx.clone()).unwrap();
    assert!(!simulated.success);
    assert!(
        simulated
            .error
            .as_ref()
            .unwrap()
            .contains("Division by zero")
    );
    assert_eq!(node.state().state_hash().unwrap(), before);
    let id = tx.id.clone();
    let receipt = commit(&mut node, tx);
    assert_eq!(receipt, simulated);
    assert!(receipt.gas_used >= 19);
    assert_eq!(
        node.state().active_protocol_version(),
        TEST_PROTOCOL_VERSION
    );
    assert!(
        node.state()
            .contract_storage()
            .get(&contract, "result")
            .unwrap()
            .is_none()
    );
    assert!(node.receipt(&id).is_some());
    assert_eq!(
        node.balance(&owner()).unwrap(),
        balance_before.checked_sub(receipt.fee_charged).unwrap(),
    );
    assert_ne!(node.state().state_hash().unwrap(), before);
}

#[test]
fn rejected_activation_block_restores_protocol_and_all_payload_effects() {
    let (_, mut node) = fixture(3, TEST_PROTOCOL_VERSION);
    let contract = deploy(
        &mut node,
        ": main msg-data@ \"value\" value@ \"result\" store-storage ;",
        "block-rollback",
    );
    next_block(&mut node);
    let before = node.state().state_hash().unwrap();
    let tip_before = node.tip().clone();
    let mut producer = node.clone();
    let tx = call(&producer, &contract, json!({ "value": 42 }));
    commit(&mut producer, tx);
    let valid = producer.tip().clone();
    let mut invalid = valid.clone();
    invalid.state_hash = BlockHash::parse("00".repeat(32)).unwrap();
    invalid.hash = BlockHash::parse(calculate_block_hash(&invalid).unwrap()).unwrap();
    assert!(node.accept_block(invalid).is_err());
    assert_eq!(node.tip(), &tip_before);
    assert_eq!(node.state().state_hash().unwrap(), before);
    assert_eq!(node.state().active_protocol_version(), 1);
    assert!(
        node.state()
            .contract_storage()
            .get(&contract, "result")
            .unwrap()
            .is_none()
    );
    assert!(node.block_receipts(3).is_none());

    node.accept_block(valid).unwrap();
    assert_eq!(
        node.state().active_protocol_version(),
        TEST_PROTOCOL_VERSION
    );
    assert_eq!(
        node.state().state_hash().unwrap(),
        producer.state().state_hash().unwrap()
    );
    assert_eq!(node.block_receipts(3), producer.block_receipts(3));
}

#[test]
fn unknown_next_epoch_rejects_validation_admission_and_execution_before_mutation() {
    // Keep the unimplemented ID distinct from supported protocols and the test epoch.
    const UNKNOWN_PROTOCOL_VERSION: u32 = u32::MAX;
    let (_, mut node) = fixture(3, UNKNOWN_PROTOCOL_VERSION);
    let contract = deploy(&mut node, ": main msg-data@ ;", "unknown");
    next_block(&mut node);
    let snapshot = node.state().state_hash().unwrap();
    let tip = node.tip().clone();
    let tx = call(&node, &contract, Value::Null);
    let assert_unknown = |error| {
        assert!(matches!(
            error,
            NodeError::UnsupportedProtocolVersion {
                protocol_version: UNKNOWN_PROTOCOL_VERSION,
                activation_height: 3,
            }
        ));
    };
    assert_unknown(node.validate_contract(": main true ;").unwrap_err());
    assert_unknown(node.simulate_transaction(tx.clone()).unwrap_err());
    assert_unknown(node.submit_transaction(tx).unwrap_err());
    assert_unknown(node.produce_block(300).unwrap_err());
    assert_eq!(view(&node, &contract).gas_used, 1);
    assert_eq!(node.pending_count(), 0);
    assert_eq!(node.tip(), &tip);
    assert_eq!(node.state().state_hash().unwrap(), snapshot);
    assert_eq!(node.state().active_protocol_version(), 1);
    assert!(node.block_receipts(3).is_none());
}

#[test]
fn protocol_two_features_activate_without_rewriting_state_and_replay_identically() {
    let (config, mut node) = fixture(4, 2);
    // User-defined names retain their original meaning and price after activation.
    let shadow = deploy(
        &mut node,
        ": value-delete drop ; : main value-record \"ignored\" value-delete ;",
        "p2-shadow",
    );
    let shadow_gas = view(&node, &shadow).gas_used;
    let source = r#": main
        "method" msg@ "fail" = if
            9 "should-rollback" store-storage "rows/" null 256 storage-scan@
        else
        11 "rows/a" store-storage null "rows/b" store-storage
        99 "rows/c" store-storage "rows/c" delete-storage
        value-record dup null swap "kept" value! dup 7 swap "old" value!
        "old" value-delete "record" store-storage
        "rows/" null 1 storage-scan@ "page" store-storage
        "page" storage@ then ;"#;
    assert!(node.validate_contract(source).is_err());
    next_block(&mut node); // H2: next block still uses P1.
    assert!(node.validate_contract(source).is_err());
    next_block(&mut node); // H3: next block uses P2, tip still uses P1.
    let before = node.state().clone();
    assert!(node.validate_contract(source).is_ok());
    let contract = derive_contract_deployment_address(&owner(), source, "p2", false).unwrap();
    let deployment = transaction(
        &node,
        ContractPayload::Deploy {
            code: source.to_owned(),
            salt: "p2".to_owned(),
            upgrade_authority: None,
        },
    );
    assert!(
        node.simulate_transaction(deployment.clone())
            .unwrap()
            .success
    );
    assert_eq!(node.state(), &before);
    assert!(commit(&mut node, deployment).success); // H4 activation.
    assert_eq!(node.tip().protocol_version, 2);
    assert_eq!(view(&node, &shadow).gas_used, shadow_gas);
    let expected = json!({"entries": [{"key":"rows/a","value":{"__riadchainCanonicalBigInt":"11"}}], "next":"rows/a"});
    let snapshot = node.state().state_hash().unwrap();
    let cold = view(&node, &contract);
    let warm = view(&node, &contract);
    assert_eq!(
        cold.return_value.as_ref().unwrap().to_json().unwrap(),
        expected
    );
    assert_eq!(cold.return_value, warm.return_value);
    assert_eq!(cold.gas_used, warm.gas_used);
    node.executor = TransactionExecutor::with_protocol_schedule(
        NonEmptySignatureVerifier,
        node.protocol_schedule().clone(),
    )
    .unwrap();
    assert_eq!(view(&node, &contract), warm);
    assert_eq!(node.state().state_hash().unwrap(), snapshot);
    let tx = call(&node, &contract, json!({}));
    let simulation = node.simulate_transaction(tx.clone()).unwrap();
    assert!(simulation.success);
    assert_eq!(node.state().state_hash().unwrap(), snapshot);
    let receipt = commit(&mut node, tx);
    assert!(receipt.success);
    assert_eq!(receipt.gas_used, simulation.gas_used);
    assert_eq!(receipt.gas_used, cold.gas_used);
    let storage = node.state().contract_storage();
    assert!(storage.get(&contract, "rows/b").unwrap().unwrap().is_null());
    assert!(storage.get(&contract, "rows/c").unwrap().is_none());
    assert_eq!(
        storage
            .get(&contract, "record")
            .unwrap()
            .unwrap()
            .to_json()
            .unwrap(),
        json!({"kept":null})
    );
    let mut failed = transaction(
        &node,
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "fail".to_owned(),
            data: json!({}),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
    );
    failed.gas_limit = Some(1200);
    failed.id = TransactionId::parse(calculate_transaction_id(&failed).unwrap()).unwrap();
    let failed_receipt = commit(&mut node, failed);
    assert!(!failed_receipt.success);
    assert_eq!(failed_receipt.gas_used, 1200);
    assert!(failed_receipt.error.unwrap().contains("Out of gas"));
    assert!(
        node.state()
            .contract_storage()
            .get(&contract, "should-rollback")
            .unwrap()
            .is_none()
    );
    let mut replay = RiadNode::from_genesis_with_protocol_schedule(
        config,
        NonEmptySignatureVerifier,
        node.protocol_schedule().clone(),
    )
    .unwrap();
    for height in 1..=node.tip().index {
        replay
            .accept_block(node.block_by_height(height).unwrap().clone())
            .unwrap();
        assert_eq!(replay.block_receipts(height), node.block_receipts(height));
    }
    assert_eq!(replay.tip(), node.tip());
    assert_eq!(replay.state(), node.state());
}
