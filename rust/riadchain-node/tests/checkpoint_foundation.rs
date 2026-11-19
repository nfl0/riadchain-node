//! Protocol-3 identity and typed-byte operations through real node transitions.
use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::consensus::calculate_required_fee;
use riadchain_node::executor::{
    ExecutionReceipt, NonEmptySignatureVerifier, derive_contract_deployment_address,
};
use riadchain_node::protocol_version::{ProtocolActivation, ProtocolUpgradeSchedule};
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput,
};
use riadchain_node::{
    Address, Amount, ChainId, GenesisConfig, ProtocolParams, RiadNode, TransactionId, TxOutput,
};
use serde_json::json;

type Node = RiadNode<NonEmptySignatureVerifier>;
fn owner() -> Address {
    Address::parse(format!("0x{:040x}", 1)).unwrap()
}
fn fixture() -> (Node, Node) {
    let mut params = ProtocolParams::regtest();
    params.fee_schedule.byte_rate_satoshis = Amount::ZERO;
    let config = GenesisConfig {
        chain_id: ChainId::parse("checkpoint-foundation").unwrap(),
        initial_validator: owner(),
        protocol_params: params,
        allocations: vec![TxOutput {
            address: owner(),
            amount_satoshis: Amount::from_satoshis(100_000_000_000),
        }],
        production_signers: Default::default(),
        timestamp_ms: 0,
    };
    let schedule = ProtocolUpgradeSchedule::from_activations(vec![
        ProtocolActivation {
            target_protocol_version: 2,
            activation_height: 1,
        },
        ProtocolActivation {
            target_protocol_version: 3,
            activation_height: 5,
        },
    ])
    .unwrap();
    (
        RiadNode::from_genesis_with_protocol_schedule(
            config.clone(),
            NonEmptySignatureVerifier,
            schedule.clone(),
        )
        .unwrap(),
        RiadNode::from_genesis_with_protocol_schedule(config, NonEmptySignatureVerifier, schedule)
            .unwrap(),
    )
}
fn tx(node: &Node, payload: ContractPayload) -> Transaction {
    let utxos = node.utxos(&owner()).unwrap();
    let total = utxos
        .iter()
        .fold(Amount::ZERO, |sum, u| sum.checked_add(u.amount).unwrap());
    let mut tx = Transaction {
        id: TransactionId::parse("00".repeat(32)).unwrap(),
        chain_id: node.chain_id().clone(),
        tx_type: TransactionType::Contract,
        inputs: utxos
            .into_iter()
            .map(|u| TxInput {
                tx_id: u.key.tx_id,
                output_index: u.key.output_index,
                address: owner(),
                signature: "fixture".into(),
            })
            .collect(),
        outputs: vec![TxOutput {
            address: owner(),
            amount_satoshis: Amount::from_satoshis(1),
        }],
        payload: TransactionPayload::Contract(payload),
        timestamp_ms: (node.tip().index + 1) * 100,
        expiry_height: None,
        gas_limit: Some(200_000),
    };
    tx.outputs[0].amount_satoshis = total
        .checked_sub(calculate_required_fee(&tx, node.state().protocol_params()).unwrap())
        .unwrap();
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}
fn block(a: &mut Node, b: &mut Node) {
    let local = a.produce_block((a.tip().index + 1) * 100).unwrap();
    let replay = b.accept_block(a.tip().clone()).unwrap();
    assert_eq!(local, replay);
    assert_eq!(a.state(), b.state());
    assert_eq!(a.tip(), b.tip());
}
fn submit(a: &mut Node, b: &mut Node, payload: ContractPayload) -> ExecutionReceipt {
    let tx = tx(a, payload);
    let id = tx.id.clone();
    a.submit_transaction(tx).unwrap();
    block(a, b);
    a.receipt(&id).unwrap().clone()
}
fn deploy(a: &mut Node, b: &mut Node, code: &str, salt: &str) -> Address {
    let address = derive_contract_deployment_address(&owner(), code, salt, false).unwrap();
    assert!(
        submit(
            a,
            b,
            ContractPayload::Deploy {
                code: code.into(),
                salt: salt.into(),
                upgrade_authority: None
            }
        )
        .success
    );
    address
}
fn call(address: &Address) -> ContractPayload {
    ContractPayload::Call {
        contract_address: address.clone(),
        method: "record".into(),
        data: json!({"chainId":"attacker","genesisHash":"attacker"}),
        value_satoshis: Amount::ZERO,
        token_spend: None,
        authorization: None,
    }
}
fn invoke(address: &Address, method: &str, data: serde_json::Value) -> ContractPayload {
    ContractPayload::Call {
        contract_address: address.clone(),
        method: method.into(),
        data,
        value_satoshis: Amount::ZERO,
        token_spend: None,
        authorization: None,
    }
}
fn view(
    node: &Node,
    address: &Address,
    method: &str,
    data: serde_json::Value,
) -> riadchain_node::state::ContractValue {
    node.call_contract_view(address, method, data, None)
        .unwrap()
        .return_value
        .unwrap()
}

#[test]
fn protocol_three_identity_survives_nested_scheduled_simulated_and_replayed_execution() {
    let (mut a, mut b) = fixture();
    let genesis = a.tip().hash.to_string();
    let code = ": main chain-id@ \"chain\" store-storage genesis-hash@ \"genesis\" store-storage block-index@ \"height\" store-storage \"00ff80\" bytes-sha256 \"digest\" store-storage chain-id@ ;";
    // Admission and execution are distinct: old rules reject deployment's source.
    let early = submit(
        &mut a,
        &mut b,
        ContractPayload::Deploy {
            code: code.into(),
            salt: "early".into(),
            upgrade_authority: None,
        },
    );
    assert!(!early.success);
    assert!(early.error.unwrap().contains("chain-id@"));
    while a.tip().index < 4 {
        block(&mut a, &mut b);
    }
    let address = deploy(&mut a, &mut b, code, "identity");
    assert_eq!(a.tip().protocol_version, 3);
    let simulation = tx(&a, call(&address));
    let before = a.state().clone();
    assert!(a.simulate_transaction(simulation).unwrap().success);
    assert_eq!(a.state(), &before);
    assert!(submit(&mut a, &mut b, call(&address)).success);
    let nested = deploy(
        &mut a,
        &mut b,
        &format!(": main null \"record\" \"{address}\" contract-call! ;"),
        "nested",
    );
    assert!(submit(&mut a, &mut b, call(&nested)).success);
    let due = a.tip().index + 3;
    let scheduled = submit(
        &mut a,
        &mut b,
        ContractPayload::ScheduleCall {
            contract_address: address.clone(),
            method: "record".into(),
            data: json!({"chainId":"wrong"}),
            execute_at_height: due,
        },
    );
    assert!(scheduled.success);
    while a.tip().index < due {
        block(&mut a, &mut b);
    }
    assert!(
        a.state()
            .scheduled_calls()
            .get(&scheduled.tx_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        a.state()
            .contract_storage()
            .get(&address, "height")
            .unwrap()
            .unwrap()
            .as_u64(),
        Some(due)
    );
    assert_eq!(
        a.state()
            .contract_storage()
            .get(&address, "chain")
            .unwrap()
            .unwrap()
            .as_str(),
        Some("checkpoint-foundation")
    );
    assert_eq!(
        a.state()
            .contract_storage()
            .get(&address, "genesis")
            .unwrap()
            .unwrap()
            .as_str(),
        Some(genesis.as_str())
    );
    let view = a
        .call_contract_view(&address, "record", json!({}), None)
        .unwrap();
    assert_eq!(
        view.return_value.unwrap().as_str(),
        Some("checkpoint-foundation")
    );
}

#[test]
fn accepted_checkpoint_is_independent_of_outbox_failures_and_messages_execute_once() {
    let (mut a, mut b) = fixture();
    while a.tip().index < 4 {
        block(&mut a, &mut b);
    }
    let render = |code: &str| {
        code.replace(
            "0x1111111111111111111111111111111111111111",
            owner().as_str(),
        )
        .replace(
            "0x2222222222222222222222222222222222222222",
            owner().as_str(),
        )
    };
    let receiver = deploy(
        &mut a,
        &mut b,
        &render(include_str!(
            "../../../dapps/Checkpoint/contracts/receiver.charlie"
        )),
        "receiver",
    );
    let checkpoint = deploy(
        &mut a,
        &mut b,
        &render(include_str!(
            "../../../dapps/Checkpoint/contracts/checkpoint.charlie"
        )),
        "checkpoint",
    );
    assert!(
        submit(
            &mut a,
            &mut b,
            invoke(&receiver, "initialize", json!({"checkpoint":checkpoint}))
        )
        .success
    );
    assert!(
        submit(
            &mut a,
            &mut b,
            invoke(
                &checkpoint,
                "initialize",
                json!({"publisher":owner(),"receiver":receiver,"initialRoot":"00".repeat(32)})
            )
        )
        .success
    );
    assert!(
        !submit(
            &mut a,
            &mut b,
            invoke(
                &checkpoint,
                "initialize",
                json!({"publisher":owner(),"receiver":receiver,"initialRoot":"00".repeat(32)})
            )
        )
        .success
    );
    assert!(
        submit(
            &mut a,
            &mut b,
            invoke(&receiver, "setPaused", json!({"paused":true}))
        )
        .success
    );
    let anchor = a.tip().clone();
    let accepted = submit(
        &mut a,
        &mut b,
        invoke(
            &checkpoint,
            "accept",
            json!({"sequence":1,"publisherEpoch":1,"previousRoot":"00".repeat(32),"nextRoot":"11".repeat(32),"snapshotHeight":anchor.index,"snapshotHash":anchor.hash,"payloadHex":"5b2237225d","messages":[{"value":7}]}),
        ),
    );
    assert!(accepted.success, "{:?}", accepted.error);
    let head = view(&a, &checkpoint, "getHead", json!({}));
    assert_eq!(head.get("sequence").unwrap().as_u64(), Some(1));
    let message = json!({"sequence":1,"index":0,"message":{"value":7}});
    assert!(
        !submit(
            &mut a,
            &mut b,
            invoke(&checkpoint, "executeMessage", message.clone())
        )
        .success
    );
    assert_eq!(view(&a, &checkpoint, "getHead", json!({})), head);
    assert!(
        view(
            &a,
            &checkpoint,
            "getPending",
            json!({"sequence":1,"index":0})
        )
        .as_str()
        .is_some()
    );
    assert!(
        !submit(
            &mut a,
            &mut b,
            invoke(
                &checkpoint,
                "executeMessage",
                json!({"sequence":1,"index":0,"message":{"value":8}})
            )
        )
        .success
    );
    assert!(
        submit(
            &mut a,
            &mut b,
            invoke(&receiver, "setPaused", json!({"paused":false}))
        )
        .success
    );
    assert!(
        submit(
            &mut a,
            &mut b,
            invoke(&checkpoint, "executeMessage", message.clone())
        )
        .success
    );
    assert!(
        !submit(
            &mut a,
            &mut b,
            invoke(&checkpoint, "executeMessage", message)
        )
        .success
    );
    assert!(
        view(
            &a,
            &checkpoint,
            "getPending",
            json!({"sequence":1,"index":0})
        )
        .is_null()
    );
    assert_eq!(
        view(&a, &receiver, "getLatest", json!({}))
            .get("count")
            .unwrap()
            .as_u64(),
        Some(1)
    );
    assert_eq!(view(&a, &checkpoint, "getHead", json!({})), head);
    let invalid = submit(
        &mut a,
        &mut b,
        invoke(
            &checkpoint,
            "accept",
            json!({"sequence":2,"publisherEpoch":1,"previousRoot":"11".repeat(32),"nextRoot":"22".repeat(32),"snapshotHeight":anchor.index,"snapshotHash":anchor.hash,"payloadHex":"FF","messages":[{"value":7}]}),
        ),
    );
    assert!(!invalid.success);
    assert_eq!(view(&a, &checkpoint, "getHead", json!({})), head);
    assert!(
        view(
            &a,
            &checkpoint,
            "getPending",
            json!({"sequence":2,"index":0})
        )
        .is_null()
    );
}
