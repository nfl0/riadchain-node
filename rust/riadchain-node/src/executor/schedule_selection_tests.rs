use super::*;
use crate::protocol::ProtocolParams;

fn fixture(source: &str) -> (ChainState, Address, Address) {
    let mut state = ChainState::new(ProtocolParams::default()).unwrap();
    let owner = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
    let contract = Address::parse("0xc022222222222222222222222222222222222222").unwrap();
    StateTransition::default()
        .apply(
            &mut state,
            StateEffect::Contract {
                address: contract.clone(),
                before: None,
                after: Some(ContractRecord {
                    address: contract.clone(),
                    code: source.into(),
                    deployed_tx_id: TransactionId::parse("a".repeat(64)).unwrap(),
                    upgrade_authority: Some(owner.clone()),
                }),
            },
        )
        .unwrap();
    (state, owner, contract)
}

#[allow(clippy::too_many_arguments)]
fn schedule(
    state: &mut ChainState,
    owner: &Address,
    contract: &Address,
    id: u64,
    height: Height,
    gas: u64,
    method: &str,
    data: serde_json::Value,
) -> TransactionId {
    let id = TransactionId::parse(format!("{id:064x}")).unwrap();
    let code_hash = state
        .contracts()
        .get(contract)
        .unwrap()
        .unwrap()
        .code
        .code_hash()
        .to_owned();
    StateTransition::default()
        .apply(
            state,
            StateEffect::ScheduledCall {
                id: id.clone(),
                before: None,
                after: Some(ScheduledCall {
                    schedule_id: id.clone(),
                    caller: owner.clone(),
                    creator_contract: Some(contract.clone()),
                    contract_address: contract.clone(),
                    method: method.to_owned(),
                    data,
                    execute_at_height: height,
                    scheduled_at_height: 0,
                    gas_limit: gas,
                    code_hash: Some(code_hash),
                }),
            },
        )
        .unwrap();
    id
}

#[test]
fn due_selection_orders_height_then_id_and_stops_at_the_gas_prefix() {
    let (mut state, owner, contract) = fixture(": main true ;");
    let later = schedule(
        &mut state,
        &owner,
        &contract,
        1,
        2,
        15_000,
        "run",
        serde_json::Value::Null,
    );
    let second = schedule(
        &mut state,
        &owner,
        &contract,
        8,
        1,
        30_000,
        "run",
        serde_json::Value::Null,
    );
    let first = schedule(
        &mut state,
        &owner,
        &contract,
        2,
        1,
        25_000,
        "run",
        serde_json::Value::Null,
    );
    for id in 100..300 {
        schedule(
            &mut state,
            &owner,
            &contract,
            id,
            10_000,
            1,
            "run",
            serde_json::Value::Null,
        );
    }
    assert_eq!(
        scheduled_declared_gas_at_height(&state, 2, 55_000).unwrap(),
        55_000
    );
    let executor = TransactionExecutor::new(NonEmptySignatureVerifier);
    let (receipts, gas) = executor
        .execute_due_scheduled_calls(
            &mut state,
            &mut StateTransition::default(),
            2,
            200,
            55_000,
            ProtocolRules::V1,
        )
        .unwrap();
    assert_eq!(gas, 55_000);
    assert_eq!(receipts.len(), 2);
    for (receipt, id) in receipts.iter().zip([first, second]) {
        assert!(receipt.success);
        assert_eq!(
            receipt.tx_id.to_string(),
            keccak256_hex(format!("riadchain-scheduled-execution-v1:{id}:2").as_bytes())
        );
        assert!(!state.scheduled_calls().contains_key(&id).unwrap());
    }
    assert!(state.scheduled_calls().contains_key(&later).unwrap());
    assert_eq!(state.scheduled_calls().len().unwrap(), 201);
    state.validate_derived_views().unwrap();
}

#[test]
fn oversized_due_head_does_not_allow_a_later_small_call_to_pass() {
    let (mut state, owner, contract) = fixture(": main true ;");
    schedule(
        &mut state,
        &owner,
        &contract,
        1,
        1,
        50_001,
        "run",
        serde_json::Value::Null,
    );
    schedule(
        &mut state,
        &owner,
        &contract,
        2,
        1,
        10,
        "run",
        serde_json::Value::Null,
    );
    let base = state.clone();
    assert_eq!(
        scheduled_declared_gas_at_height(&state, 1, 50_000).unwrap(),
        0
    );
    let (receipts, gas) = TransactionExecutor::new(NonEmptySignatureVerifier)
        .execute_due_scheduled_calls(
            &mut state,
            &mut StateTransition::default(),
            1,
            100,
            50_000,
            ProtocolRules::V1,
        )
        .unwrap();
    assert!(receipts.is_empty());
    assert_eq!(gas, 0);
    assert_eq!(state, base);
}

#[test]
fn same_block_cancellation_keeps_the_original_gas_prefix() {
    let source =
        r#": main "method" msg@ "cancel" = if "id" msg@ cancel-schedule! else true then ;"#;
    let (mut state, owner, contract) = fixture(source);
    let target = schedule(
        &mut state,
        &owner,
        &contract,
        2,
        1,
        50_000,
        "run",
        serde_json::Value::Null,
    );
    let cancel = schedule(
        &mut state,
        &owner,
        &contract,
        1,
        1,
        50_000,
        "cancel",
        serde_json::json!({ "id": target.to_string() }),
    );
    let selected = schedule(
        &mut state,
        &owner,
        &contract,
        3,
        1,
        50_000,
        "run",
        serde_json::Value::Null,
    );
    let deferred = schedule(
        &mut state,
        &owner,
        &contract,
        4,
        1,
        50_000,
        "run",
        serde_json::Value::Null,
    );
    let base = state.clone();
    let executor = TransactionExecutor::new(NonEmptySignatureVerifier);
    let run_due = |state: &mut ChainState, transition: &mut StateTransition| {
        executor.execute_due_scheduled_calls(state, transition, 1, 100, 150_000, ProtocolRules::V1)
    };
    let preview = StateTransition::default()
        .preview(&mut state, run_due)
        .unwrap();
    assert_eq!(state, base);
    let (receipts, gas) = StateTransition::default()
        .execute_atomically_with_rollback(&mut state, run_due)
        .unwrap();
    assert_eq!(gas, 150_000);
    assert_eq!(receipts.len(), 2);
    for (receipt, id) in receipts.iter().zip([cancel, selected]) {
        assert!(receipt.success);
        assert_eq!(
            receipt.tx_id.to_string(),
            keccak256_hex(format!("riadchain-scheduled-execution-v1:{id}:1").as_bytes())
        );
        assert!(!state.scheduled_calls().contains_key(&id).unwrap());
    }
    assert!(receipts[0].events.iter().any(|event| {
        event.event_name == "ScheduledCallCancelled"
            && event.data["scheduleId"] == target.to_string()
    }));
    assert_eq!(preview, (receipts, gas));
    assert!(!state.scheduled_calls().contains_key(&target).unwrap());
    assert!(state.scheduled_calls().contains_key(&deferred).unwrap());
    state.validate_derived_views().unwrap();
}
